"""Read names out of a PDB without DbgHelp.

DbgHelp is not usable from this process (it crashes on x64 PDBs), so the
MSF container and the CodeView symbol records are read directly.  Only the
streams that carry names are touched:

* the DBI stream, for the module list and the stream each module's symbols
  live in;
* each module stream, for S_PROC32 records - every function the compiler
  emitted, including file-static helpers that are absent from the public
  symbol table;
* the public symbol stream, for S_PUB32 records.

The result is a map from an image address (in the same truncated form the
rest of rcr stores) to the best name known for that address.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Iterator

S_PUB32 = 0x110E
# S_LPROC32, S_GPROC32 and their ID variants.
PROC_KINDS = (0x110A, 0x110B, 0x110F, 0x1110, 0x1146, 0x1147)
PROC32_ID = (0x1146, 0x1147)

_REC_ALIGN = 4


class PdbError(Exception):
    pass


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


class Streams:
    """Random access to the streams inside an MSF file."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 64 or data[:32] != (b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"):
            raise PdbError("not an MSF 7.00 file")
        page_size, _free_map, num_pages, dir_size, _reserved, block_map = \
            struct.unpack_from("<IIIIII", data, 32)
        if page_size == 0 or page_size % 512:
            raise PdbError("bad page size %d" % page_size)
        self.data = data
        self.page_size = page_size
        self.num_pages = num_pages

        directory = self._blocks(block_map, (dir_size + page_size - 1) // page_size)
        directory = directory[:dir_size]
        stream_count = _u32(directory, 0)
        sizes = struct.unpack_from("<%dI" % stream_count, directory, 4)
        cursor = 4 + 4 * stream_count
        self.streams: list[tuple[int, tuple[int, ...]]] = []
        for size in sizes:
            if size == 0xFFFFFFFF:
                self.streams.append((0, ()))
                continue
            count = (size + page_size - 1) // page_size
            pages = struct.unpack_from("<%dI" % count, directory, cursor)
            cursor += 4 * count
            self.streams.append((size, pages))

    def _blocks(self, first: int, count: int) -> bytes:
        pages = struct.unpack_from("<%dI" % count, self.data,
                                   first * self.page_size)
        return b"".join(
            self.data[page * self.page_size:(page + 1) * self.page_size]
            for page in pages)

    def get(self, index: int) -> bytes:
        if index < 0 or index >= len(self.streams):
            return b""
        size, pages = self.streams[index]
        return b"".join(
            self.data[page * self.page_size:(page + 1) * self.page_size]
            for page in pages)[:size]

    def __len__(self) -> int:
        return len(self.streams)


def _records(stream: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield (kind, body) for every CodeView record in a symbol stream."""
    pos = 0
    if len(stream) >= 4 and _u32(stream, 0) == 4:
        pos = 4
    while pos + 4 <= len(stream):
        length, kind = struct.unpack_from("<HH", stream, pos)
        if length < 2:
            break
        body = stream[pos + 4:pos + length]
        yield kind, body
        step = (length + _REC_ALIGN - 1) & ~(_REC_ALIGN - 1)
        if step == 0:
            break
        pos += step


def _module_list(dbi: bytes, size: int,
                 header_offset: int = 0) -> list[tuple[str, str, int]]:
    """Return (module name, object path, symbol stream) for each module.

    In this PDB generation every module record carries a 64 byte header,
    then the module name and the object path, each NUL terminated and
    padded to four bytes.  The symbol stream index is a u16 at offset 34
    of that header; trusting it is what lets a module be found even when
    empty or linker-only streams are interleaved with it.

    The module substream starts just after the sixty four byte fixed
    header.  ``header_offset`` says where that header is: in the newer
    PDBs it is at the start of the stream, and in the older ones the
    four character signature comes first.
    """
    start = header_offset + 64
    body = dbi[start:start + size]
    out: list[tuple[str, str, int]] = []
    pos = 0
    while pos + 64 <= len(body):
        header = body[pos:pos + 64]
        stream_index = _u16(header, 34) if len(header) >= 36 else 0
        pos += 64

        end = body.find(b"\0", pos)
        if end < 0:
            break
        module = body[pos:end].decode("latin-1", "replace")
        pos = end + 1
        while pos % _REC_ALIGN:
            pos += 1

        end = body.find(b"\0", pos)
        if end < 0:
            break
        obj = body[pos:end].decode("latin-1", "replace")
        pos = end + 1
        while pos % _REC_ALIGN:
            pos += 1

        out.append((module, obj, stream_index))
    return out


def _best_name(names: list[str]) -> str:
    """Pick the name worth showing when one address has several."""
    def score(name: str) -> int:
        value = min(len(name), 96)
        if "::" in name:
            value += 24
        if "`" in name:
            value -= 90
        if "<" in name:
            value -= 40
        if name.startswith("std::"):
            value -= 30
        if name.endswith("::dtor") or "catch$" in name:
            value -= 70
        if name.startswith("__") or name.startswith("_"):
            value -= 10
        return value

    return max(names, key=score)


#: The DBI stream's version number.  A PDB written by the 2005
#: compiler and later says ``0x01310977``; the older ones say
#: ``0x20325620``.
DBI_VERSIONS = (0x01310977, 0x20325620)

#: The DBI stream starts with a version signature.  In an older PDB
#: that signature is the four bytes ``V70``; in a newer one it is the
#: marker ``0xffffffff`` followed by the version number.  Either way,
#: the version number is at offset four.
DBI_SIGNATURES = (b"V70", b"V60", b"V2 ")


def find_dbi_stream(streams: "Streams") -> int:
    """Which stream in the PDB is the DBI stream.

    The DBI stream is usually stream three, but not always.  A
    fastlink PDB leaves stream three empty and puts the DBI stream
    somewhere else, so the stream is found by looking for the version
    number at the start of each stream rather than by its position.

    The version number is at offset four.  What is at offset zero
    depends on the PDB's age: an older PDB puts the four character
    signature ``V70`` there, and a newer one puts the marker
    ``0xffffffff`` there.
    """
    for index in range(len(streams)):
        try:
            blob = streams.get(index)
        except (PdbError, IndexError, struct.error):
            continue
        if len(blob) < 64:
            continue
        version = struct.unpack_from("<I", blob, 4)[0]
        if version not in DBI_VERSIONS:
            continue
        marker = blob[:4]
        if marker not in DBI_SIGNATURES and \
                struct.unpack_from("<I", blob, 0)[0] != 0xFFFFFFFF:
            continue
        # The age follows the version number.  A DBI stream always has
        # a small age, and the stream indexes that follow it have to
        # be inside the file.
        age = struct.unpack_from("<I", blob, 8)[0]
        if age > 0xFFFF:
            continue
        return index
    raise PdbError("PDB has no DBI stream")


def read_symbols(pdb_path: str | Path, image_path: str | Path) -> list[dict[str, Any]]:
    """Read every named function address from a PDB.

    Addresses are returned in the truncated form rcr uses for the image
    (``(image_base + rva) & 0xffffffff``), so they can be joined straight
    against ``funcs.addr``.
    """
    import pefile

    raw = Path(pdb_path).read_bytes()
    streams = Streams(raw)
    if len(streams) < 4:
        raise PdbError("PDB has no DBI stream")

    dbi_index = find_dbi_stream(streams)
    dbi = streams.get(dbi_index)

    # The DBI header is sixty four bytes of fixed fields:
    #
    #   VersionSignature(4) VersionHeader(4) Age(4)
    #   GlobalStreamIndex(2) BuildNumber(2) PublicStreamIndex(2)
    #   PdbDllVersion(2) SymRecordStream(2) PdbDllRbld(2) ModInfoSize(4)
    #   SectionContributionSize(4) SectionMapSize(4) SourceInfoSize(4)
    #   TypeServerMapSize(4) MFCTypeServerIndex(2) OptionalDbgHeaderSize(2)
    #   ECSubstreamSize(4) Flags(2) Machine(2) Padding(4)
    #
    # The header is at the start of the stream in the newer PDBs.  In
    # the older ones the four character signature ``V70`` comes first
    # and the header follows it, so the header's offset is worked out
    # rather than assumed.
    header_offset = 0
    if dbi[:4] in DBI_SIGNATURES:
        header_offset = 4
    header = struct.unpack_from("<iIIHHHHHHiiiiiIiiHHI", dbi, header_offset)
    public_stream = header[5]
    symbol_stream = header[7]
    module_size = header[9]

    image = pefile.PE(str(image_path), fast_load=True)
    base = int(image.OPTIONAL_HEADER.ImageBase)
    sections = [(int(s.VirtualAddress), int(s.Misc_VirtualSize))
                for s in image.sections]

    def address(segment: int, offset: int) -> int | None:
        if segment <= 0 or segment > len(sections):
            return None
        start, size = sections[segment - 1]
        if offset >= size + 0x10000:
            return None
        return (base + start + offset) & 0xFFFFFFFF

    found: dict[int, dict[str, Any]] = {}

    def record(addr: int | None, name: str, kind: str, module: str,
               obj: str, flags: int = 0, size: int = 0) -> None:
        if addr is None or not name:
            return
        entry = found.get(addr)
        if entry is None:
            found[addr] = {
                "addr": addr, "name": name, "aliases": [],
                "kind": kind, "module": module, "obj": obj,
                "flags": flags, "size": size,
            }
            return
        if name not in entry["aliases"] and name != entry["name"]:
            entry["aliases"].append(name)
        if kind == "proc" and entry["kind"] != "proc":
            entry["name"] = name
            entry["kind"] = "proc"
        if size and not entry["size"]:
            entry["size"] = size

    for module, obj, stream_index in _module_list(dbi, module_size,
                                                  header_offset):
        stream = streams.get(stream_index)
        if not stream:
            continue
        for kind, body in _records(stream):
            if kind not in PROC_KINDS or len(body) < 35:
                continue
            length = _u32(body, 12)
            offset = _u32(body, 28)
            segment = _u16(body, 32)
            flags = body[34]
            name = body[35:].split(b"\0", 1)[0].decode("latin-1", "replace")
            record(address(segment, offset), name, "proc", module, obj,
                   flags, length if 0 < length < 1 << 24 else 0)

    # Public symbols cover things the module streams do not, and mark which
    # addresses are real functions rather than data.
    for kind, body in _records(streams.get(public_stream)):
        if kind != S_PUB32 or len(body) < 10:
            continue
        flags, offset, segment = struct.unpack_from("<IIH", body, 0)
        name = body[10:].split(b"\0", 1)[0].decode("latin-1", "replace")
        if not name:
            continue
        record(address(segment, offset), name,
               "public", "", "", flags, 0)

    out = []
    for addr, entry in found.items():
        names = [entry["name"]] + entry["aliases"]
        if entry["kind"] != "proc":
            entry["name"] = _best_name(names)
        out.append(entry)
    out.sort(key=lambda item: item["addr"])
    return out


def find_pdb(image_path: str | Path) -> Path | None:
    """The PDB that sits next to an executable, when there is one."""
    exe = Path(image_path)
    for candidate in (exe.with_suffix(".pdb"),
                      exe.parent / "uwp.pdb",
                      exe.parent / (exe.stem + ".pdb")):
        if candidate.is_file():
            return candidate
    return None
