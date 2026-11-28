"""Inject labelled title-menu splash asset evidence into rcr function trees.

The banner phrases in MCPE 0.13.2 are shipped data in ``assets/splashes.json``.
The Android binary stores only the JSON key and asset paths, so the phrases are
documented here as external asset evidence and never presented as compiled
string literals in the target functions.

The script also writes canonical copies under ``out/splash_assets`` and is
idempotent: rerunning replaces only its own marked blocks.

Usage:
    python scripts/inject_splash_asset_strings.py
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
OUT = ROOT / "out"
ASSET = Path(
    r"E:\RobloxClientRecomp\Minecraft - Pocket Edition 0.13.2 (780130201) (x86)"
    r"\assets\splashes.json"
)
UI = Path(
    r"E:\RobloxClientRecomp\Minecraft - Pocket Edition 0.13.2 (780130201) (x86)"
    r"\assets\ui\start_screen.json"
)
ASSET_OUT = OUT / "splash_assets"
CLIENT = "mcpe0132_ax86"

BEGIN = "// --- shipped title-menu splash asset (external evidence, NOT compiled literals) ---"
END = "// --- end shipped title-menu splash asset ---"
PDB_END = "// --- end cross-build symbol hints ---"

TARGETS = {
    "002dfc40": {
        "function": "SplashTextRenderer::_loadSplashes",
        "mode": "full",
        "lines": [
            '// resolved literal: "splashes" at 0x0076ed5e; PIC displacement 0x48f107.',
            '// operation: Json::Value::operator[](..., "splashes") reads the shipped JSON array.',
            "// the complete shipped list is reproduced below as asset data, not target bytes:",
        ],
    },
    "002e0c60": {
        "function": "SplashTextRenderer::render",
        "mode": "reference",
        "lines": [
            '// resolved literal: "splashes.json" at 0x0076ed7f; PIC displacement 0x48e108.',
            "// role: renders the randomly selected banner splash supplied from the shipped array.",
            "// exact phrases are not compiled here; see the canonical decoded list.",
        ],
    },
    "0045ad60": {
        "function": "Touch::StartMenuScreen::chooseRandomSplash",
        "mode": "reference",
        "lines": [
            '// resolved literal: "splashes.json" at 0x0076ed7f; PIC displacement 0x314014.',
            "// role: chooses a random title-menu banner splash from the shipped JSON array.",
            '// not the same string: "random.splash" at 0x0076fee5 is a water/fishing event string.',
        ],
    },
    "004eb420": {
        "function": "Touch::StartMenuScreen::render",
        "mode": "reference",
        "lines": [
            '// resolved literal: "gui/title.png" at 0x00771f3f; PIC displacement 0x286b11.',
            "// title banner UI: start_screen.json lines 66-74 use gui/titleOriginal.png for title_image;",
            "//   this function also constructs gui/title.png, so both are shipped title-screen assets.",
            '// "splash_text_renderer" at 0x00774b37 is a UI JSON renderer name, not a direct code literal.',
        ],
    },
}

CODE_REFERENCES = [
    {
        "string": "splashes",
        "literal_address": "0x0076ed5e",
        "function": "002dfc40",
        "function_name": "SplashTextRenderer::_loadSplashes",
        "pic_displacement": "0x48f107",
        "role": "JSON array key read by Json::Value::operator[]",
    },
    {
        "string": "splashes.json",
        "literal_address": "0x0076ed7f",
        "function": "002e0c60",
        "function_name": "SplashTextRenderer::render",
        "pic_displacement": "0x48e108",
        "role": "asset file path used by the splash renderer",
    },
    {
        "string": "splashes.json",
        "literal_address": "0x0076ed7f",
        "function": "0045ad60",
        "function_name": "Touch::StartMenuScreen::chooseRandomSplash",
        "pic_displacement": "0x314014",
        "role": "asset file path used to choose a title-menu splash",
    },
    {
        "string": "gui/title.png",
        "literal_address": "0x00771f3f",
        "function": "004eb420",
        "function_name": "Touch::StartMenuScreen::render",
        "pic_displacement": "0x286b11",
        "role": "title-screen texture path constructed by the menu renderer",
    },
]

UI_PLACEMENT = [
    {
        "source": "assets/ui/start_screen.json",
        "lines": "76-83",
        "control": "splash_text",
        "renderer": "splash_text_renderer",
        "role": "splash text custom renderer under the title banner",
    },
    {
        "source": "assets/ui/start_screen.json",
        "lines": "66-74",
        "control": "title_image",
        "texture": "gui/titleOriginal.png",
        "role": "title banner image",
    },
]


def normalize_splash(value: object) -> str:
    text = str(value)
    # Defensive: the shipped file is UTF-8, but keep a surrogateescape fallback
    # so a raw section-sign byte cannot be lost if a future copy differs.
    return text.replace("\udca7", "\u00a7")


def write_bytes_if_changed(path: Path, data: bytes) -> bool:
    if path.is_file() and path.read_bytes() == data:
        return False
    path.write_bytes(data)
    return True


def write_text_if_changed(path: Path, text: str) -> bool:
    if path.is_file() and path.read_text(encoding="utf-8", errors="replace") == text:
        return False
    path.write_text(text, encoding="utf-8", newline="\n")
    return True


def strip_marked(text: str, begin: str, end: str) -> str:
    start = text.find(begin)
    if start < 0:
        return text
    stop = text.find(end, start)
    if stop < 0:
        return text
    stop += len(end)
    while stop < len(text) and text[stop] in "\r\n":
        stop += 1
    return text[:start] + text[stop:]


def strip_splash_block(text: str) -> str:
    return strip_marked(text, BEGIN, END)


def inject_block(path: Path, block: str) -> bool:
    if not path.is_file():
        return False
    original = path.read_text(encoding="utf-8", errors="replace")
    text = strip_splash_block(original).lstrip("\r\n")

    # Keep the block adjacent to, but after, the PDB hint block. The PDB injector
    # always rebuilds its own block at the top, so this ordering is stable.
    pos = text.find(PDB_END)
    if pos >= 0:
        pos += len(PDB_END)
        while pos < len(text) and text[pos] in "\r\n":
            pos += 1
        new_text = text[:pos] + block + "\n\n" + text[pos:]
    else:
        new_text = block + "\n\n" + text
    return write_text_if_changed(path, new_text)


def common_header(info: dict[str, object]) -> list[str]:
    return [
        BEGIN,
        "// Shipped title-menu splash strings are runtime asset data, not compiled literals.",
        f"// source asset: {ASSET}",
        f"// canonical copy: {ASSET_OUT / 'splashes.json'}",
        f"// sha256: {info['sha256']} | bytes: {info['bytes']} "
        f"| entries: {info['count']} (unique: {info['unique']})",
        f"// decoded list: {ASSET_OUT / 'splashes_list.txt'}",
        "// The .so stores the JSON key and asset paths only; the phrases live in splashes.json.",
        '// UI placement: assets/ui/start_screen.json lines 76-83 put splash_text under the title banner',
        '//   with renderer "splash_text_renderer"; lines 66-74 define the title_image texture.',
    ]


def build_block(addr: str, info: dict[str, object], splashes: list[str]) -> str:
    target = TARGETS[addr]
    lines = common_header(info)
    lines.append(f"// function: {target['function']}")
    lines.extend(target["lines"])
    if target["mode"] == "full":
        for index, value in enumerate(splashes, 1):
            lines.append(f"//   splash[{index:03d}]: {value}")
    else:
        lines.append(
            f"// full {info['count']}-entry list: {ASSET_OUT / 'splashes_list.txt'}"
        )
    lines.append(END)
    return "\n".join(lines)


def main() -> int:
    raw = ASSET.read_bytes()
    text = raw.decode("utf-8", "surrogateescape")
    data = json.loads(text)
    splashes = [normalize_splash(value) for value in data["splashes"]]
    info = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "count": len(splashes),
        "unique": len(set(splashes)),
    }

    ASSET_OUT.mkdir(parents=True, exist_ok=True)
    asset_changes = 0
    asset_changes += int(write_bytes_if_changed(ASSET_OUT / "splashes.json", raw))
    asset_changes += int(
        write_text_if_changed(
            ASSET_OUT / "splashes_list.txt", "\n".join(splashes) + "\n"
        )
    )

    manifest = {
        "source_asset": str(ASSET),
        "ui_file": str(UI),
        "source_sha256": info["sha256"],
        "source_bytes": info["bytes"],
        "json_key": "splashes",
        "entry_count": info["count"],
        "unique_entry_count": info["unique"],
        "encoding": "UTF-8; U+00A7 section-sign colour codes preserved",
        "compiled_literals": False,
        "canonical_files": {
            "asset_copy": str(ASSET_OUT / "splashes.json"),
            "decoded_list": str(ASSET_OUT / "splashes_list.txt"),
        },
        "code_references": CODE_REFERENCES,
        "ui_placement": UI_PLACEMENT,
        "injected_functions": {
            addr: {
                "name": target["function"],
                "list_mode": target["mode"],
                "files": ["pseudo", "src"],
            }
            for addr, target in TARGETS.items()
        },
    }
    asset_changes += int(
        write_text_if_changed(
            ASSET_OUT / "manifest.json",
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        )
    )

    tree = OUT / CLIENT / "match"
    file_changes = 0
    for addr in TARGETS:
        block = build_block(addr, info, splashes)
        for subdir in ("pseudo", "src"):
            path = tree / subdir / f"{addr}.cpp"
            if not path.is_file():
                raise SystemExit(f"missing target file: {path}")
            file_changes += int(inject_block(path, block))

    print(
        f"splash assets: {asset_changes} file(s); splash blocks: "
        f"{file_changes} files for {len(TARGETS)} functions "
        f"({info['count']} entries, sha256 {info['sha256']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
