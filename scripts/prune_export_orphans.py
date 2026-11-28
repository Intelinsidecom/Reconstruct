"""Delete files no longer named by a client's manifest.

Usage: python scripts/prune_export_orphans.py [client ...]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
CLIENTS = sys.argv[1:] or [
    "mcpe0132_ax86",
    "mcpe0132_ax86_libgnustl",
    "mcpe0132_ax86_libfmod",
]
KINDS = ("pseudo", "asm", "src")


def prune(client: str) -> None:
    root = ROOT / "out" / client / "match"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    valid = {row["addr"] for row in manifest.get("functions", [])}
    removed = 0
    for kind in KINDS:
        directory = root / kind
        if not directory.is_dir():
            continue
        for path in directory.iterdir():
            if not path.is_file():
                continue
            stem = path.stem
            if stem.startswith("0x"):
                stem = stem[2:]
            if stem not in valid:
                path.unlink()
                removed += 1
    print(client, "removed", removed)


if __name__ == "__main__":
    for name in CLIENTS:
        prune(name)
