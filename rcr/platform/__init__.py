"""Platform layer: one adapter per executable format."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Section:
    name: str
    va: int
    vsize: int
    raw: int
    offset: int
    chars: int
    executable: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "va": self.va,
            "vsize": self.vsize,
            "raw": self.raw,
            "offset": self.offset,
            "executable": self.executable,
        }


@dataclass
class Symbol:
    va: int
    name: str
    kind: str = "unknown"
    ordinal: int = 0


@dataclass
class BinaryImage:
    """Memory-mapped view of one executable, whatever its container format.

    The code section is resolved once, not on every access. Slicing it per
    lookup would copy eleven megabytes for every function that is walked.
    """

    path: Path
    kind: str = "unknown"
    arch: str = "unknown"
    base: int = 0
    entry: int = 0
    image: bytes = b""
    sections: list[Section] = field(default_factory=list)
    symbols: dict[int, str] = field(default_factory=dict)
    symbol_sizes: dict[int, int] = field(default_factory=dict)
    exports: dict[int, str] = field(default_factory=dict)
    imports: dict[int, str] = field(default_factory=dict)
    relocs: list[int] = field(default_factory=list)
    timestamp: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    _text_section: Section | None = field(default=None, init=False, repr=False,
                                          compare=False)
    _text_bytes: bytes | None = field(default=None, init=False, repr=False,
                                      compare=False)
    _text_ready: bool = field(default=False, init=False, repr=False, compare=False)

    def finalize(self) -> None:
        """Resolve the code section and its bytes once."""
        section = None
        # Prefer the canonical '.text' section; '.textbss' and similar are
        # sometimes marked executable but contain no real compiled code.
        text_section = None
        fallback_section = None
        for candidate in self.sections:
            if candidate.executable:
                if candidate.name == ".text":
                    text_section = candidate
                elif fallback_section is None:
                    fallback_section = candidate
        section = text_section or fallback_section
        self._text_section = section
        if section is None:
            self._text_bytes = b""
        else:
            start = section.va - self.base
            self._text_bytes = self.image[start:start + section.vsize]
        self._text_ready = True

    @property
    def text(self) -> Section | None:
        if not self._text_ready:
            self.finalize()
        return self._text_section

    @property
    def text_va(self) -> int:
        section = self.text
        return section.va if section else 0

    @property
    def text_end(self) -> int:
        section = self.text
        return section.va + section.vsize if section else 0

    @property
    def text_bytes(self) -> bytes:
        if not self._text_ready:
            self.finalize()
        return self._text_bytes or b""

    def in_text(self, va: int) -> bool:
        section = self.text
        return section is not None and section.va <= va < section.va + section.vsize

    def in_image(self, va: int) -> bool:
        offset = va - self.base
        return 0 <= offset < len(self.image)

    def read(self, va: int, size: int) -> bytes:
        offset = va - self.base
        if offset < 0 or offset >= len(self.image):
            return b""
        return bytes(self.image[offset:offset + size])

    def dword(self, va: int) -> int | None:
        raw = self.read(va, 4)
        if len(raw) < 4:
            return None
        return int.from_bytes(raw, "little")

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "kind": self.kind,
            "arch": self.arch,
            "base": self.base,
            "entry": self.entry,
            "sections": [s.as_dict() for s in self.sections],
            "symbols": len(self.symbols),
            "exports": len(self.exports),
            "imports": len(self.imports),
            "relocs": len(self.relocs),
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }


class UnsupportedFormat(Exception):
    """No adapter claimed this file."""


_ADAPTERS: list[Any] = []


def register(adapter: Any) -> Any:
    _ADAPTERS.append(adapter)
    return adapter


def load(path: Path) -> BinaryImage:
    """Load path with the first adapter that accepts its magic bytes."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(str(path))
    head = path.read_bytes()[:4]
    for adapter in _ADAPTERS:
        if adapter.accepts(head):
            return adapter.load(path)
    raise UnsupportedFormat("%s: no adapter recognised %r" % (path.name, head))


from . import pe as _pe  # noqa: E402,F401
from . import elf as _elf  # noqa: E402,F401
