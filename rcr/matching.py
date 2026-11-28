"""RoConstruct-style matching system for MCPE 0.12.

Directory structure:
  work/<name>/
    matching.db              # SQLite: status, claims, scores
    match/
      pseudo/                # Ghidra pseudocode (agents work here)
        <addr>.cpp
      asm/                   # Raw assembly reference (read-only)
        <addr>.asm
      src/                   # Working C++ (agents modify to match)
        <addr>.cpp
    data.json                # Verified data spans
    scores.json              # Best match scores

Every file is named after the function's address and nothing else, and
carries the names rcr knows inside it: see :mod:`rcr.exportnames`.
"""
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .util import as_int_address, fmt_address, out_dir

# Match status values
STATUS_UNMATCHED = "unmatched"
STATUS_PARTIAL = "partial"
STATUS_MATCHED = "matched"
STATUS_CLAIMED = "claimed"
STATUS_SKIPPED = "skipped"

SCHEMA = """
CREATE TABLE IF NOT EXISTS match_functions (
    addr       TEXT PRIMARY KEY,      -- truncated rcr address (8 hex)
    size       INTEGER NOT NULL,
    band       TEXT NOT NULL,         -- auto, candidate, file, binary, residual
    owner      TEXT,                  -- cpprest, raknet, leveldb, etc.
    name       TEXT,                  -- best name we have
    ghidra_name TEXT,                 -- name from Ghidra export
    status     TEXT NOT NULL DEFAULT 'unmatched',
    claimed_by TEXT,                  -- worker/user who claimed it
    claimed_at REAL,                  -- timestamp
    score      REAL DEFAULT 0,        -- match score 0-100; written only by the verifier
    source_ref TEXT,                  -- aligned_to tree:rel or library_source
    notes      TEXT,
    updated_at REAL,
    evidence   TEXT,                  -- how the name was found, as JSON
    verify_state TEXT,                -- what the last verification said
    verified_at REAL,                 -- when it was last verified
    source_path TEXT,                 -- the worker's file that was compiled
    pseudo_path TEXT,                 -- the decompiled source that was read
    asm_path   TEXT,                  -- the disassembly that was read
    attempt_count INTEGER NOT NULL DEFAULT 0,
    first_attempted_at REAL
);

CREATE TABLE IF NOT EXISTS match_claims (
    addr       TEXT PRIMARY KEY,
    worker     TEXT NOT NULL,
    lease_token TEXT NOT NULL,
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS mf_status ON match_functions(status);
CREATE INDEX IF NOT EXISTS mf_owner ON match_functions(owner);
CREATE INDEX IF NOT EXISTS mf_band ON match_functions(band);
CREATE INDEX IF NOT EXISTS mc_expires ON match_claims(expires_at);
"""

#: The columns an older matching database is given, so the schema can
#: change without the old database having to be thrown away.
EXPECTED_COLUMNS: dict[str, list[tuple[str, str]]] = {
    "match_functions": [
        ("evidence", "TEXT"),
        ("verify_state", "TEXT"),
        ("verified_at", "REAL"),
        ("source_path", "TEXT"),
        ("pseudo_path", "TEXT"),
        ("asm_path", "TEXT"),
        ("attempt_count", "INTEGER NOT NULL DEFAULT 0"),
        ("first_attempted_at", "REAL"),
    ],
}

DEFAULT_LEASE_HOURS = 2

@dataclass
class MatchFunction:
    addr: str
    size: int
    band: str
    owner: Optional[str]
    name: Optional[str]
    ghidra_name: Optional[str]
    status: str
    claimed_by: Optional[str]
    claimed_at: Optional[float]
    score: float
    source_ref: Optional[str]
    notes: Optional[str]
    updated_at: float

def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _add_missing_columns(conn)
    return conn


def _add_missing_columns(conn: sqlite3.Connection) -> None:
    """Give an older matching database the columns the current schema has.

    A database that was made before the columns were added still has
    everything it had; the new columns are added beside it, so the old
    work is not lost.
    """
    for table, columns in EXPECTED_COLUMNS.items():
        try:
            existing = {row[1] for row in
                        conn.execute("PRAGMA table_info(%s)" % table)}
        except sqlite3.Error:
            continue
        if not existing:
            continue
        for name, decl in columns:
            if name in existing:
                continue
            try:
                conn.execute("ALTER TABLE %s ADD COLUMN %s %s"
                             % (table, name, decl))
            except sqlite3.Error:
                pass
    conn.commit()

def _now() -> float:
    return time.time()

def _normalize_addr(addr: str) -> str:
    """Normalize to rcr's 8-hex format."""
    try:
        return fmt_address(as_int_address(addr))
    except Exception:
        return addr.lower().replace("0x", "").zfill(8)

def _match_root(name: str) -> Path:
    return out_dir(name) / "match"

def _pseudo_dir(name: str) -> Path:
    return _match_root(name) / 'pseudo'

def _asm_dir(name: str) -> Path:
    return _match_root(name) / 'asm'

def _src_dir(name: str) -> Path:
    return _match_root(name) / 'src'

def _match_db_path(name: str) -> Path:
    """Where the matching database lives.

    It sits beside the export tree, in the same directory, so that
    everything about one client's matching work is in one place.
    """
    return _match_root(name) / 'matching.db'

def init_match_db(conn: sqlite3.Connection,
                  rcr_conn: sqlite3.Connection,
                  pseudo_path: Path,
                  name: str,
                  log: Any = None) -> dict[str, int]:
    """Build the matching database from the analysis and the decompilation.

    ``pseudo_path`` is where the decompilation lives.  It can be a
    JSON-lines file (what the decompiler writes when it is told to) or
    a tree of one file per function (what the Ghidra export is).  Both
    are read the same way: every function's address and its name are
    picked up, and the file's path is remembered so the worker can be
    pointed at it.
    """
    rcr_conn.row_factory = sqlite3.Row

    # Load all code functions from rcr
    rows = list(rcr_conn.execute(
        "SELECT f.addr, f.size, f.kind, a.tree, a.rel, a.symbol, a.cls, "
        "a.line, a.conf, a.band, o.owner, o.kind as o_kind "
        "FROM funcs f LEFT JOIN alignments a ON a.addr=f.addr "
        "LEFT JOIN ownership o ON o.addr=f.addr WHERE f.kind='code'"))
    if log is not None:
        log.step("%d code functions in the analysis" % len(rows))

    # The names the decompilation found, and where each file is.
    ghidra_names, pseudo_paths = _read_decompilation(pseudo_path)
    if log is not None:
        log.step("%d names from the decompilation" % len(ghidra_names))

    # Determine initial status
    to_insert = []
    for row in rows:
        addr = row['addr']
        band = row['band'] or 'residual'
        owner = row['owner']
        ghidra_name = ghidra_names.get(addr, '')
        name = row['symbol'] or ghidra_name

        # Initial status logic
        if band in ('auto', 'candidate'):
            status = STATUS_MATCHED
        elif band == 'file':
            status = STATUS_PARTIAL
        elif band == 'binary':
            status = STATUS_MATCHED
        else:
            status = STATUS_UNMATCHED

        source_ref = None
        if row['tree'] and row['rel']:
            source_ref = f"{row['tree']}:{row['rel']}"

        to_insert.append((
            addr, row['size'] or 0, band, owner, name, ghidra_name,
            status, None, None, 0.0, source_ref, None, _now(),
            pseudo_paths.get(addr),
        ))

    conn.executemany("""
        INSERT OR REPLACE INTO match_functions
        (addr, size, band, owner, name, ghidra_name, status,
         claimed_by, claimed_at, score, source_ref, notes, updated_at,
         pseudo_path)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, to_insert)
    conn.commit()

    stats = {}
    for s in (STATUS_UNMATCHED, STATUS_PARTIAL, STATUS_MATCHED,
              STATUS_CLAIMED, STATUS_SKIPPED):
        stats[s] = conn.execute(
            "SELECT COUNT(*) FROM match_functions WHERE status=?",
            (s,)).fetchone()[0]
    stats['total'] = len(to_insert)
    return stats


def _read_decompilation(pseudo_path: Path) -> tuple[dict[str, str],
                                                    dict[str, str]]:
    """The names a decompilation has, and where each function's file is.

    A decompilation is either a JSON-lines file or a tree of one file
    per function.  The tree is the Ghidra export: each file's header
    says which address it is and what the function is called.
    """
    names: dict[str, str] = {}
    paths: dict[str, str] = {}
    root = Path(pseudo_path)
    if not root.exists():
        return names, paths

    if root.is_file():
        with root.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                try:
                    addr = fmt_address(as_int_address(record["addr"]))
                except Exception:
                    continue
                if record.get("name"):
                    names[addr] = record["name"]
        return names, paths

    # A tree: one file per function, with the address in the header.
    functions = root / "functions"
    roots = [functions] if functions.exists() else [root]
    for base in roots:
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in (".c", ".cpp"):
                continue
            try:
                with path.open("r", encoding="utf-8", errors="replace") as fh:
                    head = fh.read(4096)
            except OSError:
                continue
            addr = ""
            name = ""
            for line in head.splitlines()[:20]:
                if "Address" in line and not addr:
                    _, _, tail = line.partition(":")
                    for token in tail.split():
                        try:
                            value = int(token.strip("*"), 16)
                        except ValueError:
                            continue
                        addr = fmt_address(value)
                        break
                elif "Raw Name" in line and not name:
                    _, _, tail = line.partition(":")
                    name = tail.strip()
            if not addr:
                continue
            if name:
                names[addr] = name
            paths[addr] = str(path)
    return names, paths

def _load_pseudo(pseudo_path: Path) -> dict[str, dict]:
    """Load Ghidra pseudo export into memory, keyed by rcr address."""
    out = {}
    with open(pseudo_path, 'r', encoding='utf-8') as f:
        for line in f:
            try:
                rec = json.loads(line)
                full_va = int(rec['addr'], 16) if isinstance(rec['addr'], str) else rec['addr']
                rcr_addr = f"{full_va & 0xffffffff:08x}"
                rec['_full_va'] = full_va
                out[rcr_addr] = rec
            except Exception:
                pass
    return out

def _address_from_header(text: str) -> str:
    """The rcr address out of a decompiler file's header."""
    for line in text.splitlines()[:20]:
        if "Address" not in line:
            continue
        _, _, tail = line.partition(":")
        for token in tail.split():
            token = token.strip().strip("*")
            try:
                value = int(token, 16)
            except ValueError:
                continue
            return fmt_address(value)
    return ""


def export_function_files(name: str,
                          pseudo_path: Path,
                          rcr_conn: sqlite3.Connection,
                          prune_folders: bool = False,
                          keep_src: bool = False,
                          addresses=None) -> dict:
    """Export every function to the flat pseudo/, asm/ and src/ folders.

    The files are named after the function's address and nothing else,
    and every one of them carries the names rcr knows: the demangled and
    mangled symbol, its aliases, its class and owner, the source it
    aligns to, its prototype, the functions it calls and the globals and
    literals it touches.  The writer is shared with ``rcr export tree``,
    so a tree produced here and a tree produced there are the same tree.

    ``pseudo_path`` may be a JSON-lines decompilation or the Ghidra
    export directory.  Both are read; the directory keeps each file's
    own header, which is where the prototype and locals come from.
    """
    from .export import export_tree, verify_tree
    from .exportnames import NameIndex

    root = _match_root(name)
    documents: dict = {}
    pseudo = Path(pseudo_path)
    if pseudo.is_dir():
        functions = pseudo / "functions"
        base = functions if functions.exists() else pseudo
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in (".c", ".cpp"):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            addr = _address_from_header(text)
            if addr:
                documents[addr] = text
        symbol_roots = [pseudo]
    else:
        for addr, record in _load_pseudo(pseudo).items():
            code = record.get("c") or ""
            if code:
                documents[addr] = code
        symbol_roots = [pseudo.parent]

    rows = list(rcr_conn.execute(
        "SELECT f.addr, f.size, f.kind, f.bytes, f.name, f.name_kind, "
        "f.name_source, a.cls, o.owner "
        "FROM funcs f LEFT JOIN alignments a ON a.addr=f.addr "
        "LEFT JOIN ownership o ON o.addr=f.addr WHERE f.kind='code'"))
    entries = [{
        "addr": row[0], "size": row[1] or 0, "kind": row[2],
        "bytes": row[3] or "", "name": row[4] or "",
        "name_kind": row[5] or "", "name_source": row[6] or "",
        "cls": row[7] or "", "owner": row[8] or "",
    } for row in rows]

    client = rcr_conn.execute("SELECT arch FROM clients WHERE name=?",
                              (name,)).fetchone()
    arch = (client[0] if client and client[0] else "x64")

    # A single address or a small batch can be re-exported without
    # touching the other twenty four thousand functions or their
    # manifest entries.
    wanted = set()
    if addresses:
        wanted = {_normalize_addr(addr) for addr in addresses}
        entries = [entry for entry in entries
                   if _normalize_addr(entry["addr"]) in wanted]

    names = NameIndex(rcr_conn, symbol_roots=symbol_roots)
    result = export_tree(root, entries, resume=False, names=names,
                         documents=documents, arch=arch,
                         prune_folders=prune_folders, keep_src=keep_src,
                         merge_manifest=bool(wanted))
    counts = verify_tree(root)
    exported = {_normalize_addr(entry["addr"]) for entry in entries}
    return {"pseudo_written": counts["pseudo"],
            "asm_written": counts["asm"],
            "src_written": counts["src"],
            "exported": len(entries),
            "missing": sorted(wanted - exported),
            "manifest_total": counts["total"],
            "skipped": result.skipped,
            "errors": result.errors[:20]}

def claim_function(conn: sqlite3.Connection,
                   addr: str,
                   worker: str,
                   lease_hours: float = DEFAULT_LEASE_HOURS) -> dict:
    """Claim a function for work."""
    addr = _normalize_addr(addr)
    now = _now()
    lease_token = fmt_address(int(now * 1000000) % 0xFFFFFFFF)
    expires = now + lease_hours * 3600
    
    row = conn.execute(
        "SELECT status, claimed_by FROM match_functions WHERE addr=?",
        (addr,)).fetchone()
    if not row:
        raise ValueError(f"Function {addr} not in matching database")
    
    if row['status'] == STATUS_CLAIMED and row['claimed_by'] != worker:
        raise ValueError(f"Already claimed by {row['claimed_by']}")
    
    conn.execute("""
        INSERT OR REPLACE INTO match_claims
        (addr, worker, lease_token, expires_at, created_at)
        VALUES (?,?,?,?,?)
    """, (addr, worker, lease_token, expires, now))
    
    conn.execute("""
        UPDATE match_functions SET status=?, claimed_by=?, claimed_at=?,
        updated_at=? WHERE addr=?
    """, (STATUS_CLAIMED, worker, now, now, addr))
    conn.commit()
    
    return {"addr": addr, "worker": worker, "lease_token": lease_token,
            "expires_at": expires}

def mark_attempt(conn: sqlite3.Connection, addr: str,
                 when: Optional[float] = None) -> None:
    """Record that a worker tried to verify a function.

    ``attempt_count`` is deliberately separate from the score.  A failed
    compile is still an attempt, and is what lets the portal distinguish
    a function nobody has touched from one that has failed repeatedly.
    """
    timestamp = float(when if when is not None else _now())
    conn.execute(
        "UPDATE match_functions SET attempt_count="
        "COALESCE(attempt_count, 0) + 1, "
        "first_attempted_at=COALESCE(first_attempted_at, ?), "
        "updated_at=? WHERE addr=?",
        (timestamp, timestamp, _normalize_addr(addr)))
    conn.commit()


def _status_for_verified_score(score: Optional[float]) -> str:
    """Restore the public status a released claim had before it was claimed."""
    if score is None:
        return STATUS_UNMATCHED
    if score >= 100:
        return STATUS_MATCHED
    if score >= 50:
        return STATUS_PARTIAL
    return STATUS_UNMATCHED


def release_claim(conn: sqlite3.Connection, addr: str, worker: str) -> bool:
    """Release a claim without erasing an already verified match."""
    addr = _normalize_addr(addr)
    row = conn.execute(
        "SELECT score FROM match_functions WHERE addr=?", (addr,)).fetchone()
    status = _status_for_verified_score(row["score"] if row else None)
    conn.execute("DELETE FROM match_claims WHERE addr=? AND worker=?",
                 (addr, worker))
    conn.execute("""
        UPDATE match_functions
        SET status=CASE WHEN status=? THEN status ELSE ? END,
            claimed_by=NULL, claimed_at=NULL, updated_at=?
        WHERE addr=? AND claimed_by=?
    """, (STATUS_SKIPPED, status, _now(), addr, worker))
    conn.commit()
    return True

def update_status(conn: sqlite3.Connection,
                  addr: str,
                  status: str,
                  score: Optional[float] = None,
                  notes: str = "") -> bool:
    """Update a function's match status.

    The score is never written here.  The score says how close the
    worker's compiled bytes are to the target's, and only the verifier
    can know that: it is the one thing that compiles the source and
    compares the bytes.  A score passed to this function is refused
    rather than quietly ignored, so that a caller who meant to set one
    finds out that they cannot.

    The evidence is not touched either.  The evidence says why the
    function was matched at all, and that comes from the cross matcher
    and the name donors.
    """
    addr = _normalize_addr(addr)
    if status not in (STATUS_UNMATCHED, STATUS_PARTIAL, STATUS_MATCHED,
                      STATUS_CLAIMED, STATUS_SKIPPED):
        raise ValueError(f"Invalid status: {status}")
    if score is not None:
        raise ValueError(
            "the score is written only by the verifier, after compiling "
            "the source; use 'rcr match verify'")

    conn.execute("""
        UPDATE match_functions SET status=?, notes=?, updated_at=?
        WHERE addr=?
    """, (status, notes, _now(), addr))
    conn.commit()
    return True


def mark_skipped(conn: sqlite3.Connection,
                 addresses: list[str],
                 reason: str,
                 verify_state: str = "linker_generated_plt",
                 allow_exact: bool = False) -> list[str]:
    """Record server-classified functions as skipped and release their claims.

    A byte-exact result is normally stronger evidence than structural
    classification, so a score-100 address is never converted to a skip.
    The explicit ``allow_exact`` override exists for targets whose bytes
    prove they are trivial generated stubs: their exact score says nothing
    about developer-written logic, so the server may reclassify them.  Every
    classified address becomes ``skipped`` in one transaction, and any active
    lease is removed with it.
    """
    normalized = []
    seen = set()
    for address in addresses:
        value = _normalize_addr(str(address))
        if value in seen:
            continue
        seen.add(value)
        normalized.append(value)

    changed: list[str] = []
    now = _now()
    for address in normalized:
        row = conn.execute(
            "SELECT status, score, notes, claimed_by "
            "FROM match_functions WHERE addr=?", (address,),
        ).fetchone()
        if not row:
            continue
        if float(row["score"] or 0) >= 100 and not allow_exact:
            continue
        if (row["status"] == STATUS_SKIPPED and
                str(row["notes"] or "") == reason):
            claim = conn.execute(
                "SELECT 1 FROM match_claims WHERE addr=?", (address,)).fetchone()
            if claim or row["claimed_by"]:
                conn.execute(
                    "DELETE FROM match_claims WHERE addr=?", (address,))
                conn.execute(
                    "UPDATE match_functions SET claimed_by=NULL, "
                    "claimed_at=NULL WHERE addr=?", (address,))
                changed.append(address)
            continue

        conn.execute("""
            UPDATE match_functions
            SET status=?, notes=?, verify_state=?, claimed_by=NULL,
                claimed_at=NULL, updated_at=?
            WHERE addr=?
        """, (STATUS_SKIPPED, reason, verify_state, now, address))
        conn.execute("DELETE FROM match_claims WHERE addr=?", (address,))
        changed.append(address)

    conn.commit()
    return changed


def normalize_statuses(conn: sqlite3.Connection) -> dict[str, int]:
    """Make existing statuses obey the verifier's exactness rule.

    A function imported with a high similarity but no compiling source is
    not ``matched``.  Only score 100 can be matched; 50-99 is partial;
    anything lower is unmatched.  Claims and skips are left alone.
    """
    now = _now()
    counts: dict[str, int] = {}
    for status, minimum, maximum in (
            (STATUS_MATCHED, 100, 100),
            (STATUS_PARTIAL, 50, 99),
            (STATUS_UNMATCHED, 0, 49)):
        cursor = conn.execute(
            "UPDATE match_functions SET status=?, updated_at=? "
            "WHERE status NOT IN (?, ?) AND score IS NOT NULL "
            "AND score>=? AND score<=? AND status<>?",
            (status, now, STATUS_CLAIMED, STATUS_SKIPPED,
             minimum, maximum, status))
        counts[status] = cursor.rowcount
    conn.commit()
    return counts

def list_functions(conn: sqlite3.Connection,
                   status: Optional[str] = None,
                   owner: Optional[str] = None,
                   band: Optional[str] = None,
                   limit: int = 100) -> list:
    """List functions with filters."""
    query = "SELECT * FROM match_functions WHERE 1=1"
    params = []
    if status:
        query += " AND status=?"
        params.append(status)
    if owner:
        query += " AND owner=?"
        params.append(owner)
    if band:
        query += " AND band=?"
        params.append(band)
    query += " ORDER BY updated_at DESC LIMIT ?"
    params.append(limit)
    
    rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]

def get_function(conn: sqlite3.Connection, addr: str) -> Optional[dict]:
    addr = _normalize_addr(addr)
    row = conn.execute("SELECT * FROM match_functions WHERE addr=?",
                       (addr,)).fetchone()
    return dict(row) if row else None

def purge_expired_claims(conn: sqlite3.Connection) -> int:
    """Remove expired claims."""
    now = _now()
    expired = conn.execute(
        "SELECT addr, worker FROM match_claims WHERE expires_at < ?",
        (now,)).fetchall()
    for row in expired:
        verified = conn.execute(
            "SELECT score FROM match_functions WHERE addr=?",
            (row['addr'],)).fetchone()
        status = _status_for_verified_score(
            verified["score"] if verified else None)
        conn.execute("DELETE FROM match_claims WHERE addr=?", (row['addr'],))
        conn.execute("""
            UPDATE match_functions SET status=?, claimed_by=NULL,
            claimed_at=NULL, updated_at=? WHERE addr=?
        """, (status, now, row['addr']))
    conn.commit()
    return len(expired)

def stats(conn: sqlite3.Connection) -> dict:
    """Get matching statistics, including exact progress buckets.

    The legacy ``unmatched`` count remains the number of rows whose
    status is ``unmatched``.  The progress buckets split those rows into
    work nobody has attempted and work that has already been tried.
    """
    counts = {}
    for s in (STATUS_UNMATCHED, STATUS_PARTIAL, STATUS_MATCHED,
              STATUS_CLAIMED, STATUS_SKIPPED):
        counts[s] = conn.execute(
            "SELECT COUNT(*) FROM match_functions WHERE status=?",
            (s,)).fetchone()[0]
    counts['total'] = sum(counts.values())
    counts['claimed_active'] = conn.execute(
        "SELECT COUNT(*) FROM match_claims WHERE expires_at > ?",
        (_now(),)).fetchone()[0]

    columns = {row[1] for row in conn.execute("PRAGMA table_info(match_functions)")}
    attempt_expression = ("COALESCE(attempt_count, 0)" if "attempt_count" in columns
                          else "0")
    not_started = conn.execute(
        "SELECT COUNT(*) FROM match_functions "
        f"WHERE status=? AND {attempt_expression}=0",
        (STATUS_UNMATCHED,)).fetchone()[0]
    needs_work = conn.execute(
        "SELECT COUNT(*) FROM match_functions "
        f"WHERE status=? AND {attempt_expression}>0",
        (STATUS_UNMATCHED,)).fetchone()[0]
    counts['not_started'] = not_started
    counts['needs_work'] = needs_work
    counts['in_progress'] = counts[STATUS_CLAIMED]
    counts['buckets'] = {
        'matched': counts[STATUS_MATCHED],
        'partial': counts[STATUS_PARTIAL],
        'not_started': not_started,
        'needs_work': needs_work,
        'in_progress': counts[STATUS_CLAIMED],
        'skipped': counts[STATUS_SKIPPED],
    }
    return counts