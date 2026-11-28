"""Import every Ghidra function into an rcr client database.

The rcr splitter is deliberately conservative: it follows code from roots and
stops where the evidence stops.  Ghidra's function finder is much more
aggressive and is what the exported tree is expected to cover.  This script
merges the two: it keeps rcr's measurements for functions it already knows and
adds every other function Ghidra found, with its decompilation, name,
disassembly bytes and a cleaned string list.

Usage: python import_ghidra_functions.py <client>
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path

from rcr.platform import load
from rcr.util import fmt_address

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
ADDR_RE = re.compile(r"^\s*\*?\s*Address\s*:\s*([0-9a-fA-F]{8})", re.M)
RAW_RE = re.compile(r"^\s*\*?\s*Raw Name\s*:\s*(.*?)\s*$", re.M)
NS_RE = re.compile(r"^\s*\*?\s*Class\s*:\s*(.*?)\s*$", re.M)
ASM_ADDR_RE = re.compile(r"^([0-9a-fA-F]{8})\s")
ASM_BYTES_RE = re.compile(
    r"^\s*([0-9a-fA-F]{8})\s+([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s+\S",
    re.M)
C_STRING_RE = re.compile(r'"((?:\\.|[^"\\])*)"')
TEMPORARY = re.compile(r"^(?:FUN_|fun_|sub_|SUB_|LAB_|DAT_|thunk_|nullsub_|j_|loc_|code_|Unwind@|Catch@|__|IMAGE_|undefined|Ordinal)")

# ELF sections that hold symbol names, section names, relocations and notes.
# A printable run in one of these is metadata, not a string literal the
# program uses.  rcr's generic string collector cannot tell the difference.
METADATA_SECTIONS = (
    ".shstrtab", ".strtab", ".dynstr", ".symtab", ".dynsym", ".comment",
    ".note", ".rel", ".rela", ".gnu.version", ".gnu.hash", ".hash",
    ".dynamic", ".got", ".plt", ".eh_frame", ".eh_frame_hdr", ".tbss",
)


def unescape(text: str) -> str:
    out = []
    i = 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            out.append({"n": "\n", "r": "\r", "t": "\t", "0": "\0",
                        '"': '"', "\\": "\\"}.get(nxt, nxt))
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def section_name(image, va: int) -> str:
    for section in image.sections:
        if section.va <= va < section.va + max(section.vsize, 1):
            return section.name
    return ""


def is_metadata(section: str) -> bool:
    s = section.lower()
    return any(s.startswith(prefix) for prefix in METADATA_SECTIONS)


def metadata_strings(image) -> set[str]:
    """Printable runs that live in ELF bookkeeping sections.

    rcr's generic collector scans every non-executable section, so symbol
    names, section names and GCC comments can look like literals.  Ghidra's
    decompilation does not reference them; these are the strings that came
    from the old database and need to be dropped.
    """
    out: set[str] = set()
    for section in image.sections:
        if not is_metadata(section.name) or not section.vsize:
            continue
        blob = image.image[section.va:section.va + section.vsize]
        for match in re.finditer(rb"[\x20-\x7e]{4,}", blob):
            out.add(match.group().decode("latin-1"))
    return out


def suspicious(text: str) -> str:
    """Return a reason when a string is likely a garbage/run artefact."""
    if not text:
        return "empty"
    if len(text) > 300:
        return "overlong merge run"
    printable = sum(1 for ch in text if ch.isprintable())
    if printable < len(text) * 0.9:
        return "non-printable bytes"
    alnum = sum(1 for ch in text if ch.isalnum())
    if len(text) >= 8 and alnum < 2:
        return "punctuation run"
    if text.startswith(".txt") or " " in text and len(text) > 200:
        return "possible concatenated run"
    return ""


def clean_strings(candidates: list[str], forbidden: set[str] | None = None
                  ) -> tuple[list[str], list[dict]]:
    """Deduplicate and drop ELF metadata / clearly broken strings."""
    kept: list[str] = []
    flagged: list[dict] = []
    seen: set[str] = set()
    forbidden = forbidden or set()
    for raw in candidates:
        text = raw.strip()
        if not text or text in seen:
            continue
        seen.add(text)
        if text in forbidden:
            flagged.append({"text": text[:240], "reason": "ELF metadata section"})
            continue
        reason = suspicious(text)
        if reason:
            flagged.append({"text": text[:240], "reason": reason})
            continue
        kept.append(text[:300])
        if len(kept) >= 24:
            break
    return kept, flagged


def function_candidates(conn, addr: str, doc_strings: list[str], image
                       ) -> tuple[list[str], list[str]]:
    """All string candidates for one function, with its data references."""
    candidates = list(doc_strings)
    row = conn.execute("SELECT strings,data_refs FROM funcs WHERE addr=?",
                       (addr,)).fetchone()
    data_refs: list[str] = []
    if row:
        if row[0]:
            try:
                candidates.extend(json.loads(row[0]))
            except Exception:
                pass
        if row[1]:
            try:
                data_refs = json.loads(row[1])
            except Exception:
                data_refs = []
    # Add strings that are physically referenced by this function.
    for ref in data_refs:
        try:
            rva = int(str(ref), 16) & 0xFFFFFFFF
        except ValueError:
            continue
        section = section_name(image, image.base + rva)
        if is_metadata(section):
            continue
        blob = image.read(image.base + rva, 240)
        run = re.match(rb"[\x20-\x7e]{4,}", blob)
        if run:
            candidates.append(run.group().decode("latin-1"))
    return candidates, data_refs


def parse_doc(text: str, next_addr: int | None, base_delta: int = 0) -> dict:
    m = ADDR_RE.search(text)
    if not m:
        return {}
    entry = (int(m.group(1), 16) - base_delta) & 0xFFFFFFFF
    raw = RAW_RE.search(text)
    ns = NS_RE.search(text)
    raw_name = raw.group(1).strip() if raw else "FUN_%08x" % entry
    size = 0
    marker = text.find(" * ASM")
    if marker >= 0:
        for line in text[marker:].splitlines():
            a = ASM_BYTES_RE.match(line)
            if a:
                addr = (int(a.group(1), 16) - base_delta) & 0xFFFFFFFF
                if entry <= addr <= entry + 0x20000:
                    length = len(a.group(2).replace(" ", "")) // 2
                    size = max(size, addr - entry + length)
    if not size and next_addr and next_addr > entry:
        size = min(next_addr - entry, 4096)
    doc_strings = [unescape(s) for s in C_STRING_RE.findall(text)]
    return {
        "addr": "%08x" % entry,
        "size": min(size or 16, 0x20000),
        "raw_name": raw_name,
        "name": raw_name,
        "name_kind": "temporary" if TEMPORARY.match(raw_name) else "ghidra",
        "namespace": ns.group(1).strip() if ns else "",
        "doc_strings": doc_strings,
        "doc": text,
        "decompiled": "decompilation failed" not in text,
    }


def detect_base_delta(image, docs: dict[str, dict]) -> int:
    """Ghidra's ELF loader can add a fixed delta to every address.

    The decompiler documents carry Ghidra addresses, but rcr keys functions by
    the ELF virtual address.  Matching the first instruction's bytes back to
    the image gives the delta exactly; the common case for these objects is
    0x10000.  Returning zero keeps PE/PDB imports unchanged.
    """
    deltas: dict[int, int] = {}
    blob = image.image
    base = int(getattr(image, "base", 0) or 0)
    checked = 0
    for addr, rec in docs.items():
        matches = ASM_BYTES_RE.findall(rec["doc"])[:4]
        if not matches:
            continue
        try:
            needle = bytes.fromhex(
                " ".join(item[1] for item in matches).replace(" ", ""))
        except ValueError:
            continue
        if len(needle) < 8:
            continue
        checked += 1
        position = 0
        votes: set[int] = set()
        while len(votes) < 4:
            offset = blob.find(needle, position)
            if offset < 0:
                break
            delta = int(addr, 16) - (base + offset)
            # An image base is page aligned.  Rejecting unaligned coincidences
            # is what stops a short instruction prefix from voting for -1.
            if 0 <= delta <= 0x100000 and delta % 0x1000 == 0:
                votes.add(delta)
            position = offset + 1
        for delta in votes:
            deltas[delta] = deltas.get(delta, 0) + 1
        if checked >= 800:
            break
    if not deltas:
        return 0
    best, count = max(deltas.items(), key=lambda kv: kv[1])
    return best if count >= 5 else 0


def load_ghidra_docs(image, gdir: Path) -> tuple[dict[str, dict], int]:
    """Parse all Ghidra docs and rekey them to the image's address space."""
    raw: dict[str, dict] = {}
    for path in sorted(gdir.rglob("*.cpp")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rec = parse_doc(text, None)
        if rec:
            raw[rec["addr"]] = rec

    delta = detect_base_delta(image, raw)
    docs: dict[str, dict] = {}
    for rec in raw.values():
        new_addr = (int(rec["addr"], 16) - delta) & 0xFFFFFFFF
        rec = dict(rec)
        rec["addr"] = "%08x" % new_addr
        docs[rec["addr"]] = rec

    addrs = sorted(int(addr, 16) for addr in docs)
    for index, va in enumerate(addrs):
        nxt = addrs[index + 1] if index + 1 < len(addrs) else None
        addr = "%08x" % va
        docs[addr]["size"] = parse_doc(
            docs[addr]["doc"], nxt, delta)["size"]
    return docs, delta


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit("usage: import_ghidra_functions.py <client>")
    client = sys.argv[1]
    db = ROOT / "work" / client / "rcr.db"
    gdir = ROOT / "out" / client / "ghidra_export" / "functions"
    if not db.is_file() or not gdir.is_dir():
        raise SystemExit("missing db or ghidra export for %s" % client)

    conn = sqlite3.connect(str(db))
    row = conn.execute("SELECT exe_path FROM clients WHERE name=?", (client,)).fetchone()
    if not row:
        raise SystemExit("client not registered: %s" % client)
    image = load(Path(row[0]))
    forbidden = metadata_strings(image)
    print("image", image.arch, "base", hex(image.base),
          "metadata strings", len(forbidden), flush=True)

    known = {r[0]: r for r in conn.execute("SELECT addr,size,kind FROM funcs")}
    docs, delta = load_ghidra_docs(image, gdir)
    print("ghidra docs", len(docs), "base delta", hex(delta), flush=True)

    inserted = 0
    updated = 0
    flagged_all: list[dict] = []
    for addr, rec in docs.items():
        va = int(addr, 16)
        existing = known.get(addr)
        size = rec["size"] or (existing[1] if existing else 16)
        size = min(max(size, 1), 0x20000)
        try:
            code = image.read(image.base + va, size)
        except Exception:
            code = b""
        if not code:
            continue

        candidates, data_refs = function_candidates(
            conn, addr, rec["doc_strings"], image)

        strings, flagged = clean_strings(candidates, forbidden)
        for item in flagged:
            item["addr"] = addr
        flagged_all.extend(flagged)

        name = rec["raw_name"] if rec["name_kind"] != "temporary" else ""
        if not existing:
            conn.execute(
                "INSERT INTO funcs (addr,size,kind,bytes,name,name_kind,"
                "name_source,origin,strings,data_refs) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (addr, size, "code", code.hex(), name, rec["name_kind"],
                 "ghidra", "ghidra", json.dumps(strings),
                 json.dumps(data_refs)))
            inserted += 1
        else:
            old_name = conn.execute(
                "SELECT name,name_kind FROM funcs WHERE addr=?", (addr,)).fetchone()
            if old_name and (not old_name[0] or
                             (old_name[1] == "temporary" and name)):
                conn.execute(
                    "UPDATE funcs SET name=?,name_kind=?,name_source=?,"
                    "size=?,bytes=?,strings=? WHERE addr=?",
                    (name or old_name[0], rec["name_kind"], "ghidra",
                     size, code.hex(), json.dumps(strings), addr))
                updated += 1
            else:
                conn.execute(
                    "UPDATE funcs SET size=?,bytes=?,strings=? WHERE addr=?",
                    (size, code.hex(), json.dumps(strings), addr))

        conn.execute(
            "INSERT INTO pseudo (addr,name,strings,src,ntok) VALUES (?,?,?,?,?) "
            "ON CONFLICT(addr) DO UPDATE SET name=excluded.name, "
            "strings=excluded.strings, src=excluded.src, ntok=excluded.ntok",
            (addr, rec["raw_name"], json.dumps(strings), rec["doc"],
             max(1, len(rec["doc"].split()))))

    # Ghidra's function finder is not authoritative: rcr can still know a
    # function it did not rediscover.  Audit those strings too.
    for addr in known:
        if addr in docs:
            continue
        candidates, _data_refs = function_candidates(conn, addr, [], image)
        strings, flagged = clean_strings(candidates, forbidden)
        for item in flagged:
            item["addr"] = addr
        flagged_all.extend(flagged)
        conn.execute("UPDATE funcs SET strings=? WHERE addr=?",
                     (json.dumps(strings), addr))
        conn.execute("UPDATE pseudo SET strings=? WHERE addr=?",
                     (json.dumps(strings), addr))

    conn.commit()
    total = conn.execute("SELECT count(*) FROM funcs WHERE kind='code'").fetchone()[0]
    print("inserted", inserted, "renamed", updated, "total code funcs", total,
          "flagged strings", len(flagged_all), flush=True)

    audit = ROOT / "out" / client / "strings_audit.json"
    audit.parent.mkdir(parents=True, exist_ok=True)
    audit.write_text(json.dumps({
        "client": client,
        "functions": total,
        "ghidra_functions": len(docs),
        "ghidra_base_delta": hex(delta),
        "suspicious_strings": flagged_all,
        "metadata_sections_ignored": list(METADATA_SECTIONS),
        "metadata_strings_seen": len(forbidden),
    }, indent=2), encoding="utf-8")
    print("audit", audit, flush=True)
    conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
