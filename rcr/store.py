"""SQLite store: one database per client under work/<client>/rcr.db.

Design notes
------------
* WAL journal so a reader (``rcr report``) and a writer (``rcr align``) can overlap.
* Every schema change bumps SCHEMA_VERSION and is applied idempotently, so a
  half-finished run is never a reason to delete somebody's analysis.
* Rows are written in batches from a single connection; analysis is CPU bound and
  single threaded, which keeps this trivially correct.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from .util import client_dir, dumps, loads

SCHEMA_VERSION = 5

SCHEMA = [
    # ---------------------------------------------------------------- meta
    """
    CREATE TABLE IF NOT EXISTS meta (
        key   TEXT PRIMARY KEY,
        value TEXT
    )
    """,
    # -------------------------------------------------------------- client
    """
    CREATE TABLE IF NOT EXISTS clients (
        name        TEXT PRIMARY KEY,
        exe         TEXT NOT NULL,
        exe_path    TEXT,
        sha256      TEXT,
        size        INTEGER,
        image_base  INTEGER,
        built       TEXT,
        arch        TEXT,
        machine     TEXT,
        analyzed_at REAL
    )
    """,
    # ----------------------------------------------------------- functions
    """
    CREATE TABLE IF NOT EXISTS funcs (
        addr        TEXT PRIMARY KEY,
        size        INTEGER NOT NULL,
        kind        TEXT NOT NULL,
        unit        TEXT,
        shape       TEXT,
        bytes       TEXT,
        calls       INTEGER DEFAULT 0,
        branches    INTEGER DEFAULT 0,
        cconv       TEXT,
        relocs      TEXT,
        call_targets TEXT,
        external_calls TEXT,
        imports     TEXT,
        strings     TEXT,
        data_refs   TEXT,
        global_reads  TEXT,
        global_writes TEXT,
        virtual_slots TEXT,
        stack_args    TEXT,
        this_reads    TEXT,
        this_writes   TEXT,
        constants     TEXT,
        siblings      TEXT,
        file_refs     TEXT,
        func_names    TEXT,
        rtti          TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS funcs_unit ON funcs(unit)",
    "CREATE INDEX IF NOT EXISTS funcs_kind ON funcs(kind)",
    "CREATE INDEX IF NOT EXISTS funcs_size ON funcs(size)",
    # --------------------------------------------------------------- edges
    # Direct call graph, as it appears in this binary.
    """
    CREATE TABLE IF NOT EXISTS edges (
        src TEXT NOT NULL,
        dst TEXT NOT NULL,
        PRIMARY KEY (src, dst)
    ) WITHOUT ROWID
    """,
    "CREATE INDEX IF NOT EXISTS edges_dst ON edges(dst)",
    # ----------------------------------------------------------------- rtti
    # One row per MSVC RTTI class found in the image, with its base chain.
    """
    CREATE TABLE IF NOT EXISTS rtti_classes (
        name      TEXT PRIMARY KEY,
        namespace TEXT,
        bases     TEXT,
        vftable   TEXT,
        funcs     TEXT,
        in_source INTEGER DEFAULT 0
    )
    """,
    # ------------------------------------------------------ source indexing
    # One row per reference source file, across every indexed tree.
    """
    CREATE TABLE IF NOT EXISTS source_files (
        id       INTEGER PRIMARY KEY,
        tree     TEXT NOT NULL,
        rel      TEXT NOT NULL,
        lang     TEXT,
        size     INTEGER,
        sha1     TEXT,
        lines    INTEGER,
        methods  INTEGER,
        literals INTEGER,
        UNIQUE(tree, rel)
    )
    """,
    "CREATE INDEX IF NOT EXISTS source_files_rel ON source_files(rel)",
    "CREATE INDEX IF NOT EXISTS source_files_tree ON source_files(tree)",
    """
    CREATE TABLE IF NOT EXISTS source_symbols (
        id       INTEGER PRIMARY KEY,
        file_id  INTEGER NOT NULL,
        kind     TEXT NOT NULL,
        name     TEXT,
        scope    TEXT,
        cls      TEXT,
        line     INTEGER,
        end_line INTEGER,
        params   TEXT,
        ret      TEXT,
        body_len INTEGER,
        FOREIGN KEY (file_id) REFERENCES source_files(id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS srcsym_name ON source_symbols(name)",
    "CREATE INDEX IF NOT EXISTS srcsym_cls ON source_symbols(cls)",
    "CREATE INDEX IF NOT EXISTS srcsym_kind ON source_symbols(kind)",
    "CREATE INDEX IF NOT EXISTS srcsym_file ON source_symbols(file_id)",
    """
    CREATE TABLE IF NOT EXISTS source_literals (
        id       INTEGER PRIMARY KEY,
        file_id  INTEGER NOT NULL,
        line     INTEGER,
        text     TEXT,
        fun      TEXT,
        FOREIGN KEY (file_id) REFERENCES source_files(id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS srclit_text ON source_literals(text)",
    "CREATE INDEX IF NOT EXISTS srclit_file ON source_literals(file_id)",
    # --------------------------------------------------------------- align
    # One row per binary function. conf is the alignment confidence; band is the
    # decision the report and the agent worker both key off (see align.py).
    """
    CREATE TABLE IF NOT EXISTS alignments (
        addr     TEXT PRIMARY KEY,
        file_id  INTEGER,
        tree     TEXT,
        rel      TEXT,
        symbol   TEXT,
        cls      TEXT,
        line     INTEGER,
        conf     REAL,
        band     TEXT,
        why      TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS align_file ON alignments(file_id)",
    "CREATE INDEX IF NOT EXISTS align_conf ON alignments(conf)",
    "CREATE INDEX IF NOT EXISTS align_band ON alignments(band)",
    # ------------------------------------------------------------- evidence
    # Every (function, source file, line) triple the aligner finds evidence
    # for, kept even when the winner is obvious, so a wrong winner stays
    # inspectable.
    """
    CREATE TABLE IF NOT EXISTS source_hits (
        addr   TEXT NOT NULL,
        tree   TEXT,
        rel    TEXT,
        line   INTEGER,
        name   TEXT,
        kind   TEXT,
        conf   REAL DEFAULT 0,
        why    TEXT,
        PRIMARY KEY (addr, rel, line)
    ) WITHOUT ROWID
    """,
    # --------------------------------------------------- reference binaries
    # Names recovered from a shipped PDB (or inherited through a cross
    # match).  One row per function address in that binary.
    """
    CREATE TABLE IF NOT EXISTS binary_symbols (
        addr    TEXT PRIMARY KEY,
        name    TEXT NOT NULL,
        aliases TEXT,
        kind    TEXT,
        module  TEXT,
        obj     TEXT,
        flags   INTEGER DEFAULT 0,
        size    INTEGER DEFAULT 0,
        source  TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS binary_symbols_name ON binary_symbols(name)",
    # ------------------------------------------------------- cross matches
    # One target function, matched to a function in a reference binary.
    # The reference may itself carry a name from its PDB or from another
    # cross match, and band says how much the evidence settles it.
    """
    CREATE TABLE IF NOT EXISTS cross_matches (
        addr     TEXT NOT NULL,
        ref      TEXT NOT NULL,
        ref_addr TEXT,
        ref_name TEXT,
        ref_cls  TEXT,
        ref_slot INTEGER DEFAULT -1,
        conf     REAL DEFAULT 0,
        band     TEXT,
        why      TEXT,
        PRIMARY KEY (addr, ref)
    ) WITHOUT ROWID
    """,
    "CREATE INDEX IF NOT EXISTS cross_ref ON cross_matches(ref)",
    "CREATE INDEX IF NOT EXISTS cross_band ON cross_matches(band)",
    # ------------------------------------------------------------ pseudocode
    # The decompiled C of every function, reduced to a token stream that can
    # be compared across builds.  The instruction shape changes completely
    # when the optimiser changes, but the logic behind it does not, so this
    # is what survives a rebuild.
    """
    CREATE TABLE IF NOT EXISTS pseudo (
        addr    TEXT PRIMARY KEY,
        name    TEXT,
        norm    TEXT,
        strings TEXT,
        classes TEXT,
        ntok    INTEGER DEFAULT 0,
        nparams INTEGER DEFAULT 0,
        src     TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS pseudo_ntok ON pseudo(ntok)",
    # --------------------------------------------------------------- exports
    # The binary's own export table.  Every name here was written by the
    # compiler, so it is the one name a function is certain to have.
    """
    CREATE TABLE IF NOT EXISTS exports (
        addr      TEXT PRIMARY KEY,
        name      TEXT NOT NULL,
        demangled TEXT,
        ordinal   INTEGER DEFAULT 0,
        owner     TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS exports_owner ON exports(owner)",
    # ------------------------------------------------------------ ownership
    # Who wrote each function: the game, or a third-party library.  The
    # residual list is only useful if it says which kind of work each
    # function needs.
    """
    CREATE TABLE IF NOT EXISTS ownership (
        addr     TEXT PRIMARY KEY,
        owner    TEXT,
        kind     TEXT,
        tier     TEXT,
        evidence TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS ownership_owner ON ownership(owner)",
    "CREATE INDEX IF NOT EXISTS ownership_kind ON ownership(kind)",
    # -------------------------------------------------------- library markers
    # A function that uses a string only one library uses belongs to that
    # library.  The addresses may come from another analysis of the same
    # binary; they are stored in the same shape as everything else, so
    # the ownership classifier can use them as anchors.
    """
    CREATE TABLE IF NOT EXISTS library_markers (
        addr     TEXT PRIMARY KEY,
        library  TEXT NOT NULL,
        evidence TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS markers_library ON library_markers(library)",
    # ----------------------------------------------------------- name quality
    # What we know about a function's name: the class it belongs to, the
    # donor that named it, and how much that donor settles it.  A row is
    # written for every candidate, promoted or not, so a promoted name that
    # later turns out wrong stays inspectable.
    """
    CREATE TABLE IF NOT EXISTS name_evidence (
        addr       TEXT NOT NULL,
        name       TEXT NOT NULL,
        source     TEXT NOT NULL,
        confidence REAL DEFAULT 0,
        cls        TEXT,
        method     TEXT,
        why        TEXT,
        created_at REAL,
        PRIMARY KEY (addr, name, source)
    ) WITHOUT ROWID
    """,
    "CREATE INDEX IF NOT EXISTS name_ev_src ON name_evidence(source)",
    "CREATE INDEX IF NOT EXISTS name_ev_conf ON name_evidence(confidence)",
    # ------------------------------------------------------------- vtables
    # The vtable inventory of the target, joined slot by slot against a
    # donor build.  ``cls`` and ``slot`` identify the virtual method;
    # ``addr`` is the target function that implements it; the donor columns
    # say what the donor build called the same slot.  This is the single
    # densest source of real names in a binary whose PDB was stripped.
    """
    CREATE TABLE IF NOT EXISTS vtable_slots (
        cls           TEXT NOT NULL,
        slot          INTEGER NOT NULL,
        addr          TEXT NOT NULL,
        donor_addr    TEXT,
        donor_name    TEXT,
        donor_mangled TEXT,
        offset        INTEGER DEFAULT 0,
        confidence    REAL DEFAULT 0,
        why           TEXT,
        promoted      INTEGER DEFAULT 0,
        PRIMARY KEY (cls, slot)
    ) WITHOUT ROWID
    """,
    "CREATE INDEX IF NOT EXISTS vt_addr ON vtable_slots(addr)",
    "CREATE INDEX IF NOT EXISTS vt_cls ON vtable_slots(cls)",
    # ----------------------------------------------------------- toolchains
    # The exact compiler this client was built with, pinned by its Rich
    # header, plus the flags it was invoked with.
    """
    CREATE TABLE IF NOT EXISTS toolchains (
        id           INTEGER PRIMARY KEY,
        name         TEXT,
        version      TEXT,
        compiler_path TEXT,
        flags        TEXT,
        linker_flags TEXT,
        env_script   TEXT,
        source       TEXT,
        verified     INTEGER DEFAULT 0,
        created_at   REAL
    )
    """,
    # -------------------------------------------------------- compile regions
    # POGO and Rich regions of the image, so a function can be attributed
    # to the object (and therefore the compiler and flags) that built it.
    """
    CREATE TABLE IF NOT EXISTS compile_regions (
        id        INTEGER PRIMARY KEY,
        section   TEXT,
        start     INTEGER,
        end       INTEGER,
        kind      TEXT,
        build     INTEGER,
        obj_count INTEGER,
        detail    TEXT
    )
    """,
]

# Columns each table is expected to have, so an older database can be brought
# up to date without deleting the analysis it already holds.
EXPECTED_COLUMNS = {
    "funcs": [
        ("bytes", "TEXT"),
        ("unit", "TEXT"),
        ("shape", "TEXT"),
        ("cconv", "TEXT"),
        ("virtual_slots", "TEXT"),
        ("func_names", "TEXT"),
        ("rtti", "TEXT"),
        # name quality
        ("name", "TEXT"),
        ("name_kind", "TEXT"),
        ("name_source", "TEXT"),
        ("name_confidence", "REAL"),
        ("name_updated_at", "REAL"),
        # compiler attribution
        ("compiler_build", "INTEGER"),
        ("compiler_family", "TEXT"),
        ("compiler_flags", "TEXT"),
        ("compiler_obj", "TEXT"),
        ("compiler_confidence", "REAL"),
        ("link_time_generated", "INTEGER"),
        ("byte_verifiable", "INTEGER"),
        ("origin", "TEXT"),
    ],
    "alignments": [
        ("file_id", "INTEGER"),
        ("tree", "TEXT"),
        ("rel", "TEXT"),
        ("symbol", "TEXT"),
        ("cls", "TEXT"),
        ("line", "INTEGER"),
        ("conf", "REAL"),
        ("band", "TEXT"),
        ("why", "TEXT"),
    ],
    "rtti_classes": [
        ("namespace", "TEXT"),
        ("bases", "TEXT"),
        ("vftable", "TEXT"),
        ("funcs", "TEXT"),
        ("in_source", "INTEGER DEFAULT 0"),
    ],
    "source_symbols": [
        ("scope", "TEXT"),
        ("cls", "TEXT"),
        ("end_line", "INTEGER"),
        ("params", "TEXT"),
        ("ret", "TEXT"),
        ("body_len", "INTEGER"),
    ],
    "source_literals": [
        ("fun", "TEXT"),
    ],
    "source_hits": [
        ("conf", "REAL DEFAULT 0"),
        ("why", "TEXT"),
    ],
}


def connect(name: str) -> sqlite3.Connection:
    """Open (and migrate) work/<client>/rcr.db."""
    path = client_dir(name) / "rcr.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA cache_size=-64000")
    migrate(conn)
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    for statement in SCHEMA:
        conn.execute(statement)
    _add_missing_columns(conn)
    current = int(_meta(conn, "schema_version") or 0)
    if current != SCHEMA_VERSION:
        _set_meta(conn, "schema_version", str(SCHEMA_VERSION))
    conn.commit()


def _add_missing_columns(conn: sqlite3.Connection) -> None:
    """Give an older database the columns the current schema expects.

    CREATE TABLE IF NOT EXISTS will not touch a table that already exists,
    so a schema change would otherwise leave the old database half
    upgraded and every later query would fail.
    """
    for table, columns in EXPECTED_COLUMNS.items():
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(%s)"
                                                       % table)}
        if not existing:
            continue
        for name, decl in columns:
            if name not in existing:
                conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, decl))


def _meta(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def _set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def set_json(conn: sqlite3.Connection, key: str, value: Any) -> None:
    _set_meta(conn, key, dumps(value))


def get_json(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    raw = _meta(conn, key)
    if raw is None:
        return default
    try:
        return loads(raw)
    except ValueError:
        return default


def insert_many(conn: sqlite3.Connection, sql: str,
                rows: Iterable[Sequence[Any]], chunk: int = 5000) -> int:
    """executemany in bounded chunks so giant analyses stay inside memory budget."""
    total = 0
    buf: list[Sequence[Any]] = []
    for row in rows:
        buf.append(row)
        if len(buf) >= chunk:
            conn.executemany(sql, buf)
            total += len(buf)
            buf = []
    if buf:
        conn.executemany(sql, buf)
        total += len(buf)
    return total


def count(conn: sqlite3.Connection, table: str) -> int:
    row = conn.execute("SELECT COUNT(*) AS n FROM " + table).fetchone()
    return int(row["n"]) if row else 0
