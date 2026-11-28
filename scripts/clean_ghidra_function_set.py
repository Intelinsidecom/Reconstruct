"""Remove rcr-only function fragments that Ghidra places inside real functions.

The splitter can invent a function at an arbitrary evidence address.  When
Ghidra has a function whose body covers that address, the rcr row is not a
second function: it is a fragment of the real one.  Keeping it produces a
duplicate src/asm tree and, because the splitter's size is a reach estimate,
often a 100 KB "function".  This script keeps only rcr rows outside every
Ghidra body, and caps their size at the next function boundary.

Usage: python scripts/clean_ghidra_function_set.py [client ...]
"""

from __future__ import annotations

import bisect
import json
import sqlite3
import sys
from pathlib import Path

from import_ghidra_functions import load_ghidra_docs
from rcr.platform import load

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
CLIENTS = sys.argv[1:] or [
    "mcpe0132_ax86",
    "mcpe0132_ax86_libgnustl",
    "mcpe0132_ax86_libfmod",
]
ADDR_TABLES = (
    "funcs", "pseudo", "alignments", "binary_symbols", "exports",
    "library_markers", "name_evidence", "ownership", "source_hits",
    "vtable_slots",
)
MAX_SIZE = 4096


def ghidra_functions(client: str) -> dict[str, dict]:
    conn = sqlite3.connect(ROOT / "work" / client / "rcr.db")
    row = conn.execute("SELECT exe_path FROM clients WHERE name=?",
                       (client,)).fetchone()
    conn.close()
    image = load(Path(row[0]))
    root = ROOT / "out" / client / "ghidra_export" / "functions"
    docs, delta = load_ghidra_docs(image, root)
    return docs


def merged_bodies(docs: dict[str, dict]) -> list[tuple[int, int]]:
    spans = sorted((int(addr, 16), int(addr, 16) + int(rec["size"]))
                   for addr, rec in docs.items())
    out: list[tuple[int, int]] = []
    for start, end in spans:
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def clean(client: str) -> dict:
    docs = ghidra_functions(client)
    bodies = merged_bodies(docs)
    starts = [start for start, _end in bodies]
    conn = sqlite3.connect(ROOT / "work" / client / "rcr.db")
    rows = conn.execute("SELECT addr,size,kind FROM funcs").fetchall()

    delete: list[str] = []
    resize: list[tuple[int, str]] = []
    kept_starts: set[int] = set()
    for addr, size, kind in rows:
        if kind != "code" or addr in docs:
            continue
        va = int(addr, 16)
        index = bisect.bisect_right(starts, va) - 1
        inside = index >= 0 and va < bodies[index][1]
        if inside:
            delete.append(addr)
        else:
            kept_starts.add(va)

    for addr, size, kind in rows:
        if kind != "code" or addr in docs or addr in delete:
            continue
        va = int(addr, 16)
        boundary = sorted(kept_starts | {int(a, 16) for a in docs})
        index = bisect.bisect_right(boundary, va)
        next_start = boundary[index] if index < len(boundary) else va + MAX_SIZE
        new_size = max(1, min(int(size or 0), next_start - va, MAX_SIZE))
        resize.append((new_size, addr))

    for table in ADDR_TABLES:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table,)).fetchone()
        if not exists:
            continue
        columns = [row[1] for row in conn.execute(
            "PRAGMA table_info(%s)" % table)]
        for column in ("addr", "ref_addr", "donor_addr"):
            if column not in columns:
                continue
            conn.executemany(
                "DELETE FROM %s WHERE %s=?" % (table, column),
                [(addr,) for addr in delete])
    # A capped size is only correct if the stored bytes are capped too. Older
    # runs resized the row but left the original long reach in `bytes`, which
    # made asm/src and byte matching disagree with the manifest.
    image_row = conn.execute(
        "SELECT exe_path FROM clients WHERE name=?", (client,)).fetchone()
    image = load(Path(image_row[0])) if image_row else None
    byte_updates = []
    for new_size, addr in resize:
        if image is None:
            continue
        va = int(addr, 16)
        try:
            code = image.read(image.base + va, new_size)
        except Exception:
            code = b""
        byte_updates.append((new_size, code.hex(), addr))
    conn.executemany("UPDATE funcs SET size=?, bytes=? WHERE addr=?", byte_updates)
    conn.commit()

    total = conn.execute(
        "SELECT COUNT(*) FROM funcs WHERE kind='code'").fetchone()[0]
    report = {
        "client": client,
        "ghidra_functions": len(docs),
        "deleted_fragments": len(delete),
        "resized_gap_functions": len(resize),
        "total_code_functions": total,
        "max_gap_size": MAX_SIZE,
    }
    path = ROOT / "out" / client / "function_prune_report.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    conn.close()
    print(json.dumps(report))
    return report


if __name__ == "__main__":
    for name in CLIENTS:
        clean(name)
