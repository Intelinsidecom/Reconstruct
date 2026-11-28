"""PE adapter: sections, imports, exports, Rich header, debug and POGO directories."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pefile

from . import BinaryImage, Section, register

MACHINES = {
    0x014C: "x86",
    0x8664: "x64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
}

TOOLSETS = {
    50727: "VS2005 (cl 14.00.50727)",
    21022: "VS2008 RTM (cl 15.00.21022)",
    30729: "VS2008 SP1 (cl 15.00.30729)",
    23026: "VS2015 RTM (cl 19.00.23026)",
    23406: "VS2015 RTM+ (cl 19.00.23406)",
    23506: "VS2015 Update 1 (cl 19.00.23506)",
    24210: "VS2015 Update 1 (cl 19.00.24210)",
    24215: "VS2015 Update 1 (cl 19.00.24215)",
    24218: "VS2015 Update 1 (cl 19.00.24218)",
    24225: "VS2015 Update 1 (cl 19.00.24225)",
    24234: "VS2015 Update 2 (cl 19.00.24234)",
    23918: "VS2015 Update 2 (cl 19.00.23918)",
    23023: "VS2015 RTM (cl 19.00.23023)",
    24231: "VS2015 Update 2 (cl 19.00.24231)",
}

DEBUG_TYPES = {index: name for index, name in (
    (0, "UNKNOWN"), (1, "COFF"), (2, "CODEVIEW"), (3, "FPO"), (4, "MISC"),
    (5, "EXCEPTION"), (6, "FIXUP"), (7, "OMAP_TO_SRC"), (8, "OMAP_FROM_SRC"),
    (9, "BORLAND"), (10, "RESERVED10"), (11, "CLSID"),
    (12, "VC_FEATURE"), (13, "POGO"), (14, "ILTCG"), (15, "MPX"),
    (16, "REPRO"), (17, "EMBEDDED_PDB"), (18, "SPGO"), (19, "PDBCHECKSUM"),
    (20, "TYPEMAP"), (21, "SOURCELINK"),
)}


class PEImage(BinaryImage):
    @staticmethod
    def accepts(head: bytes) -> bool:
        return head[:2] == b"MZ"

    @classmethod
    def load(cls, path: Path) -> "PEImage":
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG"],
        ])

        image = cls(path=Path(path))
        image.kind = "pe"
        image.arch = MACHINES.get(pe.FILE_HEADER.Machine, "machine_%#x" % pe.FILE_HEADER.Machine)
        image.base = pe.OPTIONAL_HEADER.ImageBase
        image.entry = image.base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        image.timestamp = int(pe.FILE_HEADER.TimeDateStamp)
        image.image = pe.get_memory_mapped_image()

        for section in pe.sections:
            name = section.Name.rstrip(b"\0").decode("latin-1")
            image.sections.append(Section(
                name=name,
                va=image.base + section.VirtualAddress,
                vsize=section.Misc_VirtualSize,
                raw=section.SizeOfRawData,
                offset=section.PointerToRawData,
                chars=section.Characteristics,
                executable=bool(section.Characteristics & 0x20000000),
            ))

        image.exports = _exports(pe)
        image.imports = _imports(pe)
        image.relocs, image.reloc_widths = _relocs(pe)
        image.metadata["rich"] = _rich(path)
        image.metadata["debug"] = _debug_all(pe, Path(path).read_bytes())
        image.metadata["pogo"] = _pogo(image.metadata["debug"])
        image.metadata["checksum"] = int(getattr(pe.OPTIONAL_HEADER, "CheckSum", 0) or 0)
        image.metadata["size_of_image"] = int(pe.OPTIONAL_HEADER.SizeOfImage)
        image.metadata["dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        # An ARM build keeps the unwind table, which lists every
        # function's start and its size.  That is the authoritative
        # list of functions, and it is the only place one can be had:
        # an ARM image has no padding between its functions that a
        # splitter could use to tell them apart.
        image.metadata["pdata"] = _pdata(image)
        image.finalize()
        return image


def _pdata(image: "PEImage") -> list[tuple[int, int]]:
    """The function list from the unwind table, as (start, size).

    An ARM image keeps a ``RUNTIME_FUNCTION`` record for every
    function that has an exception handler: the address the function
    starts at, the address it ends at, and the address of its unwind
    information.  The table lives in the ``.pdata`` section.

    The record is sixteen bytes: the address the function starts at,
    the unwind information for that address, the address the function
    ends at, and the unwind information for that address.  The unwind
    information holds the handler in its high bits and a few flags in
    its low bits, and both are ignored here: what matters is where
    the function starts and how long it is.

    The addresses are relative to the image, and the low bit of the
    start says whether the function is Thumb code.
    """
    data = image.image
    base = image.base

    # The .pdata section.
    pdata = None
    for section in image.sections:
        if section.name == ".pdata":
            pdata = section
            break
    if pdata is None:
        return []

    start = pdata.va - base
    blob = data[start:start + pdata.vsize]

    out: list[tuple[int, int]] = []
    for offset in range(0, len(blob) - 16 + 1, 16):
        begin, _begin_unwind, end, _end_unwind = struct.unpack_from(
            "<IIII", blob, offset)
        if begin == 0 or end <= begin:
            continue
        # The low bit of both addresses says whether the code is
        # Thumb.  It is not part of the address.
        begin &= ~1
        end &= ~1
        if end <= begin:
            continue
        # A record that does not point into the image is not a record.
        if begin >= len(data) or end > len(data):
            continue
        # A function cannot be bigger than the code section.
        if end - begin > len(data):
            continue
        # The function has to be in a section that can hold code.
        address = base + begin
        if not any(section.executable and
                   section.va <= address < section.va + section.vsize
                   for section in image.sections):
            continue
        out.append((address, end - begin))
    return out


def _exports(pe: pefile.PE) -> dict[int, str]:
    out: dict[int, str] = {}
    directory = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not directory:
        return out
    base = pe.OPTIONAL_HEADER.ImageBase
    for symbol in directory.symbols:
        name = symbol.name.decode("latin-1") if symbol.name else "#%d" % symbol.ordinal
        out[base + symbol.address] = name
    return out


def _imports(pe: pefile.PE) -> dict[int, str]:
    """{IAT slot VA: 'dll!name'}"""
    out: dict[int, str] = {}
    directory = getattr(pe, "DIRECTORY_ENTRY_IMPORT", None)
    if not directory:
        return out
    for entry in directory:
        dll = entry.dll.decode("latin-1") if entry.dll else "unknown"
        for import_ in entry.imports:
            name = import_.name.decode("latin-1") if import_.name else "#%d" % import_.ordinal
            out[int(import_.address)] = "%s!%s" % (dll, name)
    return out


def _relocs(pe: pefile.PE) -> tuple[list[int], dict[int, int]]:
    """Base relocation VAs and the width of each relocated field.

    Type 3 (HIGHLOW) is a 32-bit field; type 10 (DIR64) is a 64-bit field.
    Both appear in x64 PE images; missing either one makes an exact match
    look like a byte difference.
    """
    base = pe.OPTIONAL_HEADER.ImageBase
    widths: dict[int, int] = {}
    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) or []:
        for entry in block.entries:
            if entry.type == 3:
                widths[base + entry.rva] = 4
            elif entry.type == 10:
                widths[base + entry.rva] = 8
    sites = sorted(widths)
    return sites, widths


def _rich(path: Path) -> list[dict[str, Any]]:
    """Decoder for the Rich header: (comp_id, countCleanup, build, prodid).

    pefile's parse_rich_header gives the raw pair list; the low 16 bits of each
    comp_id are the toolset build. Sorted by object count, what dominates decides
    which cl.exe the image was produced with.
    """
    try:
        pe = pefile.PE(str(path), fast_load=True)
        rich = pe.parse_rich_header() or {}
    except Exception:
        return []
    values = rich.get("values") or []
    rows: dict[int, dict[str, Any]] = {}
    for index in range(0, len(values) - 1, 2):
        comp_id = values[index]
        count = values[index + 1]
        build = comp_id & 0xFFFF
        prod_id = (comp_id >> 16) & 0xFFFF
        if not build:
            continue
        row = rows.setdefault(build, {"build": build, "prodid": prod_id,
                                     "count": 0, "counts": {}})
        row["count"] += count
        row["counts"][prod_id] = row["counts"].get(prod_id, 0) + count
    out = []
    for build, row in rows.items():
        row["toolset"] = TOOLSETS.get(build, "unknown build %d" % build)
        out.append(row)
    out.sort(key=lambda item: -item["count"])
    return out


def _debug_all(pe: pefile.PE, file_bytes: bytes) -> list[dict[str, Any]]:
    """Decode the IMAGE_DEBUG_DIRECTORY entries: CodeView path, PGO, VC feature.

    The CodeView RSDS record is the single most valuable artifact in a
    symbol-less build: it names the exact link-time PDB, and therefore the
    build directory the client was produced from.

    PointerToRawData is a *file* offset, so blobs are read from the file
    bytes rather than from the memory-mapped image.
    """
    out: list[dict[str, Any]] = []
    directory = getattr(pe, "DIRECTORY_ENTRY_DEBUG", None)
    if not directory:
        return out
    base = pe.OPTIONAL_HEADER.ImageBase
    for entry in directory:
        struct_ = entry.struct
        kind = int(struct_.Type)
        size = int(struct_.SizeOfData)
        offset = int(struct_.PointerToRawData)
        blob = file_bytes[offset:offset + size] if size else b""
        row: dict[str, Any] = {
            "type": kind,
            "name": DEBUG_TYPES.get(kind, "TYPE_%d" % kind),
            "size": size,
            "va": base + int(struct_.AddressOfRawData),
            "offset": offset,
        }
        if kind == 2 and blob[:4] == b"RSDS" and len(blob) >= 24:
            row["guid"] = blob[4:20].hex()
            row["age"] = struct.unpack_from("<I", blob, 20)[0]
            row["pdb"] = blob[24:].split(b"\0")[0].decode("latin-1")
        elif kind == 2 and blob[:4] == b"NB10" and len(blob) >= 16:
            row["pdb"] = blob[16:].split(b"\0")[0].decode("latin-1")
        elif kind in (13, 18) and blob[:4] in (b"GCTL", b"LCTG"):
            # POGO section table: the linker's map of every contributed section,
            # with its RVA and size. Layout verified against the 2016 UWP image:
            #   "GCTL" | u32 | u32 | { NUL-terminated name padded to 4 bytes,
            #                           u32 rva, u32 size }*
            row["pogo"] = blob[:4].decode("ascii")
            row["sections"] = _gctl_sections(blob)
        out.append(row)
    return out


def _gctl_sections(blob: bytes) -> list[dict[str, Any]]:
    """Parse a GCTL/LCTG section table into [{name, rva, size}]."""
    out: list[dict[str, Any]] = []
    cursor = 12
    while cursor < len(blob):
        end = blob.find(b"\0", cursor)
        if end < 0:
            break
        name = blob[cursor:end].decode("latin-1")
        if not name:
            break
        cursor = end + 1
        while cursor % 4:
            cursor += 1
        if cursor + 8 > len(blob):
            break
        rva, size = struct.unpack_from("<II", blob, cursor)
        cursor += 8
        out.append({"name": name, "rva": rva, "size": size})
    return out


def _pogo(debug: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarise the POGO table.

    The important number is how much of .text came from LTCG-merged sections:
    code in those sections was re-optimised by the linker, so recompiling the
    same source with the same cl.exe will not reproduce the shipped bytes.
    """
    for entry in debug:
        if entry.get("pogo"):
            sections = entry.get("sections", [])
            ltcd = [s for s in sections if s["name"].startswith(".text$")]
            return {
                "kind": entry["pogo"],
                "sections": sections,
                "text_sections": ltcd,
                "ltcg_text_bytes": sum(s["size"] for s in ltcd),
            }
    return {}


register(PEImage)
