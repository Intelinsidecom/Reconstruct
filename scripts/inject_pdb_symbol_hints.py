"""Inject labelled cross-build PDB hints into rcr function trees.

The injected text is always marked as external evidence. It never overwrites
Ghidra output and is idempotent: rerunning replaces the marked block only.

Usage:
    python scripts/inject_pdb_symbol_hints.py [--limit N]
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
OUT = ROOT / "out"
HINTS = OUT / "symbol_hints" / "pdb_symbols.json"

BEGIN = "// --- cross-build symbol hints (external evidence, NOT target truth) ---"
END = "// --- end cross-build symbol hints ---"
SPLASH_BEGIN = "// --- shipped title-menu splash asset (external evidence, NOT compiled literals) ---"
SPLASH_END = "// --- end shipped title-menu splash asset ---"

CLIENTS = (
    "mcpe012_ax86",
    "mcpe0132_ax86",
    "mcpe0132_ax86_libgnustl",
    "mcpe0132_ax86_libfmod",
)

# A 1-4 byte target is a thunk/stub. Cross-build locals for a full function
# with the same name do not describe those bytes, so they are not printed.
STUB_BYTE_LIMIT = 4


def clean_comment(value: object) -> str:
    return " ".join(str(value or "").split())


def local_line(loc: dict[str, Any]) -> str:
    name = clean_comment(loc.get("name")) or "<unnamed>"
    kind = clean_comment(loc.get("kind")) or "local"
    parts = [kind]
    if loc.get("type_index") is not None:
        parts.append(f"type_index={loc['type_index']}")
    if loc.get("offset") is not None:
        parts.append(f"offset={loc['offset']}")
    if loc.get("register") is not None:
        parts.append(f"register={loc['register']}")
    if loc.get("flags") is not None:
        parts.append(f"flags=0x{int(loc['flags']):x}")
    return f"//   {name} - {', '.join(parts)}"


def global_line(name: str, origin: str) -> str:
    return f"//   {clean_comment(name)} [{origin}]"


def find_text_globals(text: str, names: set[str] | list[str], limit: int = 12) -> list[str]:
    """Find global names that occur as identifiers in the target file text."""
    lookup = names if isinstance(names, set) else set(names)
    found: list[str] = []
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_:]*", text)
    for token in tokens:
        if len(found) >= limit:
            break
        candidates = (token, token.lstrip("_"))
        for candidate in candidates:
            if candidate in lookup and candidate not in found:
                found.append(candidate)
                break
    return found


def build_block(hints: list[dict[str, Any]], source_map: dict[str, dict[str, Any]],
                file_text: str, size: int = 0) -> str:
    lines = [
        BEGIN,
        "// The names below come from Windows cross-build PDBs. They are hints only;",
        "// target bytes in this Android x86 function remain authoritative.",
    ]
    stub = int(size or 0) <= STUB_BYTE_LIMIT
    seen_local_names: set[str] = set()
    seen_global_names: set[str] = set()
    for hint in hints:
        source = source_map.get(hint.get("source_id") or "", {})
        lines.extend([
            "//",
            f"// source: {hint.get('source_id')} | rank {hint.get('source_rank')} "
            f"| PDB GUID {hint.get('pdb_guid')} age {hint.get('pdb_age')}",
            f"// function: {clean_comment(hint.get('function_name'))} "
            f"| kind: {clean_comment(hint.get('kind'))} "
            f"| confidence: {clean_comment(hint.get('confidence'))}",
            f"// target name: {clean_comment(hint.get('match_origin'))} "
            f"| matched key: {clean_comment(hint.get('match_key'))}",
        ])
        if hint.get("module"):
            lines.append(f"// module: {clean_comment(hint['module'])}")
        lines.append(f"// reason: {clean_comment(hint.get('confidence_reason'))}")
        if stub:
            lines.append(
                "// locals/globals/public refs omitted: target is a %d-byte "
                "stub/thunk; cross-build locals do not apply." % int(size or 0)
            )
            continue

        locals_ = hint.get("locals") or []
        unique_locals: list[dict[str, Any]] = []
        repeated = 0
        for loc in locals_:
            key = clean_comment(loc.get("name")).lower()
            if not key:
                continue
            if key in seen_local_names:
                repeated += 1
                continue
            seen_local_names.add(key)
            unique_locals.append(loc)
        lines.append("// locals:")
        if unique_locals:
            lines.extend(local_line(loc) for loc in unique_locals[:40])
            if len(unique_locals) > 40:
                lines.append(f"//   ... {len(unique_locals) - 40} more local(s) omitted")
        elif repeated:
            lines.append("//   (all local names already listed above)")
        else:
            lines.append("//   (no private local symbols in this source)")

        globals_ = hint.get("globals") or []
        refs = hint.get("public_refs") or []
        text_globals = find_text_globals(
            file_text, source.get("global_symbol_names_set") or set()
        )
        lines.append("// globals/public refs:")
        added = 0
        for glob in globals_:
            name = clean_comment((glob or {}).get("name_demangled") or (glob or {}).get("name"))
            if name and name.lower() not in seen_global_names:
                lines.append(global_line(name, "scope"))
                seen_global_names.add(name.lower())
                added += 1
        for name in refs:
            name = clean_comment(name)
            if name and name.lower() not in seen_global_names:
                lines.append(global_line(name, "public"))
                seen_global_names.add(name.lower())
                added += 1
        hint_name = clean_comment(hint.get("function_name")).lower().lstrip("_")
        for name in text_globals:
            candidate = name.lower().lstrip("_")
            if candidate == hint_name:
                continue
            if name.lower() not in seen_global_names:
                lines.append(global_line(name, "text-matched"))
                seen_global_names.add(name.lower())
                added += 1
        if not added:
            lines.append("//   (none available)")
    lines.append(END)
    return "\n".join(lines) + "\n"


def strip_marked_block(text: str, begin: str, end: str) -> str:
    start = text.find(begin)
    if start < 0:
        return text
    stop = text.find(end, start)
    if stop < 0:
        return text[:start]
    stop += len(end)
    while stop < len(text) and text[stop] in "\r\n":
        stop += 1
    return text[:start] + text[stop:]


def strip_block(text: str) -> str:
    return strip_marked_block(text, BEGIN, END)


def strip_splash_block(text: str) -> str:
    """Keep injected asset data out of text-matched global name evidence."""
    return strip_marked_block(text, SPLASH_BEGIN, SPLASH_END)


def inject(path: Path, block: str) -> bool:
    if not path.is_file():
        return False
    original = path.read_text(encoding="utf-8", errors="replace")
    new_text = block + "\n" + strip_block(original).lstrip("\r\n")
    if new_text == original:
        return False
    path.write_text(new_text, encoding="utf-8", newline="\n")
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=0, help="Only inject first N functions per client (0 = all)")
    parser.add_argument("--client", action="append", default=[],
                        help="Only inject this client; repeatable (default: all)")
    args = parser.parse_args()

    data = json.loads(HINTS.read_text(encoding="utf-8"))
    source_map = {s["source_id"]: s for s in data.get("sources", [])}
    for source in source_map.values():
        source["global_symbol_names_set"] = {
            clean_comment(name) for name in source.get("global_symbol_names", [])
            if len(name) >= 5
        }
    totals = {"functions": 0, "files": 0}
    clients = tuple(args.client) if args.client else CLIENTS
    for client in clients:
        client_data = data.get("clients", {}).get(client, {})
        functions = client_data.get("functions") or []
        if args.limit:
            functions = functions[: args.limit]
        tree = OUT / client / "match"
        sizes: dict[str, int] = {}
        manifest_path = tree / "manifest.json"
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            sizes = {
                str(row.get("addr")): int(row.get("size") or 0)
                for row in manifest.get("functions", [])
            }
        for function in functions:
            addr = function.get("addr") or ""
            hints = function.get("hints") or []
            if not addr or not hints:
                continue
            totals["functions"] += 1
            for subdir, extension in (("pseudo", ".cpp"), ("src", ".cpp")):
                path = tree / subdir / f"{addr}{extension}"
                if not path.is_file():
                    continue
                text = strip_block(path.read_text(encoding="utf-8", errors="replace"))
                evidence_text = strip_splash_block(text)
                block = build_block(hints, source_map, evidence_text, sizes.get(addr, 0))
                if inject(path, block):
                    totals["files"] += 1
    print(f"injected hint blocks into {totals['files']} files for {totals['functions']} functions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
