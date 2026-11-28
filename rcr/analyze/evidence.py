"""Evidence extraction: what the compiler left behind inside the binary.

Three kinds of evidence, all recovered from the image without any PDB:

  1. String literals, with the address they live at, so a function that
     references a string can be tied back to the source line that defines it.
  2. __FILE__/__LINE__ assert anchors. Roblox's assertion macros bake the
     source path and line number into the binary as literal text. That is the
     highest-precision evidence available: it names an exact file and line.
  3. __FUNCTION__ names, which MSVC emits for some assertion macros and which
     give a real qualified function name.

Everything here is format-independent except where noted, because the same
evidence appears in the PE, ELF and Mach-O clients.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from ..platform import BinaryImage

PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

# "C:\p4v\Branches\WinUWP_dev\Client\App\include\Reflection/Event.h"
# The separator is not consistent: the build machine mixes backslashes and
# forward slashes inside one path.
SOURCE_PATH = re.compile(
    rb"[A-Za-z]:[\\/][A-Za-z0-9_.\-\\/ ]{4,180}\.(?:cpp|cxx|cc|c|h|hpp|inl|mm|m)")
# "... file: C:\...\Humanoid.cpp line: 305"
ASSERT_LINE = re.compile(
    rb"file:\s*([A-Za-z]:[\\/][^\x00\r\n]{4,200}?\.(?:cpp|cxx|cc|c|h|hpp|inl))"
    rb"\s+line:\s*(\d+)")
# "GuiService::OpenBrowserWindow()" and friends
QUALIFIED = re.compile(
    rb"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_~]*){1,6}\(\)")


@dataclass
class StringLiteral:
    va: int
    text: str
    encoding: str = "ascii"

    def as_dict(self) -> dict[str, Any]:
        return {"va": self.va, "text": self.text, "encoding": self.encoding}


@dataclass
class Evidence:
    """All the recovered evidence for one client, built once and reused."""

    strings: dict[int, StringLiteral] = field(default_factory=dict)
    file_paths: dict[int, str] = field(default_factory=dict)
    asserts: dict[int, list[dict[str, Any]]] = field(default_factory=dict)
    qual_names: dict[int, list[str]] = field(default_factory=dict)
    path_to_asserts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    string_starts: list[int] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "strings": len(self.strings),
            "source_paths": len(self.file_paths),
            "assert_anchors": sum(len(v) for v in self.asserts.values()),
            "assert_files": len(self.path_to_asserts),
            "qualified_names": sum(len(v) for v in self.qual_names.values()),
        }

    def string_at(self, va: int) -> StringLiteral | None:
        """The string that contains an address.

        The compiler merges adjacent literals into one run of bytes, so a
        reference often points into the middle of a longer string rather
        than at its start.
        """
        if not self.string_starts:
            return None
        index = bisect.bisect_right(self.string_starts, va) - 1
        if index < 0:
            return None
        literal = self.strings.get(self.string_starts[index])
        if literal is None:
            return None
        if literal.va <= va < literal.va + len(literal.text):
            return literal
        return None


def collect_strings(image: BinaryImage, min_length: int = 4) -> dict[int, StringLiteral]:
    """Every printable string literal in the image, keyed by its VA."""
    out: dict[int, StringLiteral] = {}
    for section in image.sections:
        if section.executable:
            continue
        start = section.va - image.base
        blob = image.image[start:start + section.vsize]
        if not blob:
            continue
        for match in PRINTABLE.finditer(blob):
            if len(match.group()) < min_length:
                continue
            va = section.va + match.start()
            text = match.group().decode("latin-1")
            out.setdefault(va, StringLiteral(va=va, text=text))
        for match in UTF16.finditer(blob):
            raw = match.group()
            try:
                text = raw.decode("utf-16le")
            except UnicodeDecodeError:
                continue
            if len(text) < min_length:
                continue
            va = section.va + match.start()
            out.setdefault(va, StringLiteral(va=va, text=text, encoding="utf16"))
    return out


def collect_file_paths(image: BinaryImage) -> dict[int, str]:
    """Source paths baked into the image.

    Keyed by the address of the printable run the path sits in, which is the
    address code refers to. A path is rarely the whole string: it is usually
    part of an assertion message.
    """
    out: dict[int, str] = {}
    for section in image.sections:
        if section.executable:
            continue
        start = section.va - image.base
        blob = image.image[start:start + section.vsize]
        if not blob:
            continue
        for match in SOURCE_PATH.finditer(blob):
            low = _run_start(blob, match.start())
            va = section.va + low
            out.setdefault(va, match.group().decode("latin-1"))
    return out


def _run_start(blob: bytes, position: int) -> int:
    """The start of the printable run a position sits in."""
    low = position
    while low > 0 and 0x20 <= blob[low - 1] <= 0x7E:
        low -= 1
    return low


def collect_asserts(image: BinaryImage) -> tuple[dict[int, list[dict[str, Any]]],
                                                dict[str, list[dict[str, Any]]]]:
    """'file: <path> line: <n>' anchors.

    The key is the address of the *whole* printable run the anchor sits in,
    because that is the address the code refers to. The run usually starts
    with the assertion text itself:

        "!testInDatamodel || serviceProvider!=NULL file: C:\\...\\Players.cpp line: 513"

    so keying on the path alone would never match anything.
    """
    by_va: dict[int, list[dict[str, Any]]] = {}
    by_path: dict[str, list[dict[str, Any]]] = {}
    for section in image.sections:
        if section.executable:
            continue
        start = section.va - image.base
        blob = image.image[start:start + section.vsize]
        if not blob:
            continue
        for match in ASSERT_LINE.finditer(blob):
            path = match.group(1).decode("latin-1")
            line = int(match.group(2))
            va = section.va + _run_start(blob, match.start())
            record = {"va": va, "path": path, "line": line}
            by_va.setdefault(va, []).append(record)
            by_path.setdefault(path, []).append(record)
    return by_va, by_path


def collect_qualified_names(image: BinaryImage) -> dict[int, list[str]]:
    """'Namespace::Method()' strings, keyed by VA."""
    out: dict[int, list[str]] = {}
    for section in image.sections:
        if section.executable:
            continue
        start = section.va - image.base
        blob = image.image[start:start + section.vsize]
        if not blob:
            continue
        for match in QUALIFIED.finditer(blob):
            va = section.va + match.start()
            out.setdefault(va, []).append(match.group().decode("latin-1"))
    return out


def collect(image: BinaryImage) -> Evidence:
    """Gather every kind of evidence from an image."""
    evidence = Evidence()
    evidence.strings = collect_strings(image)
    evidence.file_paths = collect_file_paths(image)
    evidence.asserts, evidence.path_to_asserts = collect_asserts(image)
    evidence.qual_names = collect_qualified_names(image)
    evidence.string_starts = sorted(evidence.strings)
    return evidence


def referenced_evidence(evidence: Evidence, data_refs: Iterable[int]) -> dict[str, Any]:
    """Summarise which evidence a function's data references point at."""
    strings: list[str] = []
    files: list[dict[str, Any]] = []
    names: list[str] = []
    for va in data_refs:
        literal = evidence.strings.get(va)
        if literal is None:
            literal = evidence.string_at(va)
        if literal is not None:
            strings.append(literal.text)
        path = evidence.file_paths.get(va)
        if path:
            files.append({"path": path})
        for record in evidence.asserts.get(va, ()):
            files.append(record)
        for name in evidence.qual_names.get(va, ()):
            names.append(name)
    return {
        "strings": strings[:16],
        "files": files[:16],
        "func_names": names[:8],
    }
