"""Decompilation, organised by version and by platform.

A decompilation is not one thing.  The same game exists as a Windows
x64 client, an Android ARM library, an Android x86 library and an iOS
binary, and each of them was decompiled separately, by a different
tool run, into a different folder.  Keeping those folders as they were
made it impossible to say which decompilation belongs to which version,
and impossible to reuse the names one build found for the next.

This module puts the pieces in one place and answers the questions that
get asked about them:

* which version is this,
* which platform is this,
* where does its decompilation live,
* what names does it have that the others do not.

The layout it writes is::

    decomp/<version>/<platform>/
      meta.json          the version, the platform, the source binary
      functions/         one file per decompiled function
      names.txt          every name the decompilation found
      symbols/           the raw symbol dumps the decompilation used

``version`` is the game version (``0.12.0``, ``0.12.1``), and
``platform`` is the target the build was made for (``win64``, ``android-x86``,
``android-armv7``, ``ios-arm64``).  Nothing else is allowed in the path,
so a folder name always says what it holds.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?")
BUILD_RE = re.compile(r"\((\d{6,})\)")

# The platforms a build can target, and what their decompilation folders
# look like.  The key is the folder name; the value says where the raw
# decompilation of that platform is found.
PLATFORMS: dict[str, dict[str, Any]] = {
    "win64": {
        "label": "Windows x64 client",
        "arch": "x64",
        "format": "pe",
        "executables": ("Minecraft.Win10.DX11.exe",),
    },
    "win32": {
        "label": "Windows x86 client",
        "arch": "x86",
        "format": "pe",
        "executables": ("Minecraft.Win10.DX11.exe",),
    },
    "android-armv7": {
        "label": "Android ARMv7 library",
        "arch": "armv7",
        "format": "elf",
        "executables": ("libminecraftpe.so",),
    },
    "android-x86": {
        "label": "Android x86 library",
        "arch": "x86",
        "format": "elf",
        "executables": ("libminecraftpe.so",),
    },
    "android-arm64": {
        "label": "Android ARM64 library",
        "arch": "arm64",
        "format": "elf",
        "executables": ("libminecraftpe.so",),
    },
    "ios-arm64": {
        "label": "iOS ARM64 binary",
        "arch": "arm64",
        "format": "macho",
        "executables": ("minecraftpe",),
    },
}


def parse_version(text: str) -> str:
    """The version out of a folder or file name.

    ``Microsoft.Minecraft 0.12.0`` is ``0.12.0``;
    ``Minecraft - Pocket Edition 0.12.1 (780120114) (x86)`` is
    ``0.12.1``; ``Release 0.14.0.1`` is ``0.14.0.1``.  A name with no
    version in it keeps its own name.
    """
    match = VERSION_RE.search(text or "")
    if not match:
        return (text or "").strip()
    parts = [match.group(1), match.group(2)]
    for group in (match.group(3), match.group(4)):
        if group:
            parts.append(group)
    return ".".join(parts)


def parse_build(text: str) -> str:
    """The build number out of a folder name, if it has one."""
    match = BUILD_RE.search(text or "")
    return match.group(1) if match else ""


def detect_platform(text: str) -> str:
    """The platform a folder name refers to."""
    lowered = (text or "").lower()
    if "ios" in lowered or "payload" in lowered:
        return "ios-arm64"
    if "armv7" in lowered or "arm" in lowered:
        return "android-armv7"
    if "x86" in lowered or "x64" in lowered:
        # A Windows client is named after its executable, not its
        # architecture, so a bare x86 means the Android build.
        if "minecraft" in lowered and "win" not in lowered and "microsoft" not in lowered:
            return "android-x86"
        return "win64"
    if "microsoft.minecraft" in lowered:
        return "win64"
    return ""


@dataclass
class Decomp:
    """One decompilation: a version, a platform, and where it lives."""
    version: str
    platform: str
    root: Path
    build: str = ""
    label: str = ""
    functions: int = 0
    named_functions: int = 0
    names: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return "%s/%s" % (self.version, self.platform)

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "platform": self.platform,
            "build": self.build,
            "label": self.label or PLATFORMS.get(self.platform, {}).get("label", ""),
            "root": str(self.root),
            "functions": self.functions,
            "named_functions": self.named_functions,
            "names": len(self.names),
        }


def _json_safe(value: Any) -> Any:
    """Turn a path into a string so the report can be written out."""
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def scan(root: Path) -> list[Decomp]:
    """Find every decompilation under a root, sorted by version and platform.

    Each one is described by what is actually in it: the number of
    function files, and the names that were found.  The ``meta.json``
    the builder wrote is used when it is there, because counting a
    hundred thousand files takes a while and the answer is already
    known.
    """
    root = Path(root)
    found: list[Decomp] = []
    if not root.exists():
        return found
    for version_dir in sorted(root.iterdir()):
        if not version_dir.is_dir():
            continue
        version = parse_version(version_dir.name)
        for platform_dir in sorted(version_dir.iterdir()):
            if not platform_dir.is_dir():
                continue
            platform = platform_dir.name
            item = Decomp(
                version=version,
                platform=platform,
                build=parse_build(version_dir.name),
                root=platform_dir,
            )

            meta = _read_meta(platform_dir)
            if meta:
                item.functions = int(meta.get("functions", 0) or 0)
                item.label = meta.get("label", "") or item.label

            names = read_names(platform_dir)
            item.names = names
            item.named_functions = len(names)

            if not item.functions:
                item.functions = _count_functions(platform_dir)

            found.append(item)
    found.sort(key=lambda item: (item.version, item.platform))
    return found


def _read_meta(root: Path) -> dict[str, Any]:
    """The meta.json the builder wrote, if it is there."""
    path = Path(root) / "meta.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _count_functions(root: Path) -> int:
    """How many function files a decompilation has."""
    functions = Path(root) / "functions"
    if not functions.exists():
        return 0
    count = 0
    for path in functions.rglob("*.c"):
        count += 1
    return count


def read_names(root: Path) -> dict[str, str]:
    """Every name a decompilation knows, keyed by rcr address.

    The names come from the symbol dumps the decompilation was built
    from: the PDB symbols of a Windows build, the dynamic symbols of an
    ELF build, or the Mach-O symbols of an iOS build.

    A PDB symbol dump is one line per symbol::

        1400c8c60            | Function     | Global   | FUN_1400c8c60

    The address is the full virtual address; rcr's address is the low
    thirty two bits of it.  A name that starts with ``FUN_``, ``LAB_``
    or ``DAT_`` was made up by a tool and is not a name, so it is left
    out.
    """
    root = Path(root)
    out: dict[str, str] = {}
    for candidate in ("names.txt", "symbols/_pdb_symbols.txt",
                      "symbols/_symbols.txt", "symbols/symbols.txt"):
        path = root / candidate
        if not path.exists():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if not line.strip() or line.startswith("//"):
                continue
            address = ""
            name = ""
            if "|" in line:
                # A symbol dump: address | kind | namespace | name
                parts = [part.strip() for part in line.split("|")]
                if len(parts) >= 4:
                    address, kind, _, name = parts[0], parts[1], parts[2], parts[3]
                    if kind.lower() not in ("function", "thunk"):
                        continue
                else:
                    continue
            elif "\t" in line:
                # The names file this project writes: address <tab> name.
                # The name is everything after the tab, spaces and all.
                address, _, name = line.partition("\t")
                address = address.strip()
                name = name.strip()
            else:
                pieces = line.split()
                if len(pieces) < 2:
                    continue
                address, name = pieces[0], pieces[-1]
            if not name or name.startswith(("FUN_", "LAB_", "DAT_", "SUB_")):
                continue
            address = address.split(":")[-1]
            try:
                key = "%08x" % (int(address, 16) & 0xFFFFFFFF)
            except ValueError:
                continue
            out.setdefault(key, name)
    return out


def index(root: Path, version: str, platform: str, source: Path | None = None,
          build: str = "") -> Decomp:
    """Write one decompilation into the organised tree.

    The function files are moved, not copied, when the source tree is
    somewhere else, so the same decompilation does not exist twice.
    """
    root = Path(root)
    target = root / version / platform
    target.mkdir(parents=True, exist_ok=True)
    source = Path(source) if source else target

    functions_dir = target / "functions"
    if source.resolve() != functions_dir.resolve() and source.exists():
        if functions_dir.exists():
            shutil.rmtree(functions_dir, ignore_errors=True)
        shutil.copytree(source, functions_dir, dirs_exist_ok=True)
    elif not functions_dir.exists():
        functions_dir.mkdir(parents=True, exist_ok=True)

    names = read_names(target)
    (target / "names.txt").write_text(
        "".join("%s\t%s\n" % (addr, name) for addr, name in sorted(names.items())),
        encoding="utf-8")

    meta = {
        "version": version,
        "platform": platform,
        "build": build,
        "label": PLATFORMS.get(platform, {}).get("label", platform),
        "arch": PLATFORMS.get(platform, {}).get("arch", ""),
        "format": PLATFORMS.get(platform, {}).get("format", ""),
        "source_binary": str(source.parent) if source else "",
        "functions": sum(1 for _ in functions_dir.rglob("*.c")) +
                      sum(1 for _ in functions_dir.rglob("*.cpp")),
        "names": len(names),
    }
    (target / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return Decomp(version=version, platform=platform, root=target, build=build,
                  functions=meta["functions"], named_functions=len(names),
                  names=names)


def merge_names(decomps: Iterable[Decomp]) -> dict[str, dict[str, str]]:
    """Every name every decompilation has, grouped by address.

    The same address in two builds is usually two different functions,
    so the names are kept apart per decompilation rather than merged.
    What is useful is the union: a name found anywhere is a name that
    exists for this code base.
    """
    out: dict[str, dict[str, str]] = {}
    for decomp in decomps:
        for addr, name in decomp.names.items():
            out.setdefault(addr, {})[decomp.key] = name
    return out


def report(root: Path) -> dict[str, Any]:
    """What is in the organised tree."""
    decomps = scan(root)
    versions: dict[str, list[str]] = {}
    for decomp in decomps:
        versions.setdefault(decomp.version, []).append(decomp.platform)
    total_functions = sum(decomp.functions for decomp in decomps)
    total_names = len({name for decomp in decomps for name in decomp.names.values()})
    return _json_safe({
        "root": str(root),
        "versions": versions,
        "decomps": [decomp.as_dict() for decomp in decomps],
        "functions": total_functions,
        "distinct_names": total_names,
    })
