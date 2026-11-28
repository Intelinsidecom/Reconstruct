"""How close two sets of bytes are.

The comparison follows RoConstruct's rule: a score of 100 means the bytes
are byte-identical once every relocated field on *either* side has been
masked out.  A relocation is a field the linker fills in, so its literal
bytes carry no information about the source.  As in RoConstruct, the mask
is the union of both sides' relocation positions; a candidate that puts a
constant where the target has a relocation is not distinguished by the
byte comparison alone.  RoConstruct checks referenced data separately;
this score is the code-byte signal, and 100 means the code bytes are exact.

A score below 100 is only a fuzzy hint.  It is computed from the same
masked bytes, but it never verifies a function.  That is the important
part of RoConstruct's exactness: 99% is not "almost matched"; it is not
matched.
"""

from __future__ import annotations

import difflib
import struct
from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Iterable, Optional

try:  # Capstone is used only by the shared-tail branch closure.
    from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_32, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM
except Exception:  # pragma: no cover - verification still works without it
    CS_ARCH_X86 = CS_GRP_JUMP = CS_MODE_32 = CS_MODE_64 = None
    Cs = None
    X86_OP_IMM = None


@dataclass
class Score:
    """The result of comparing two sets of bytes."""

    score: int = 0
    reason: str = "no_candidate"
    size: int = 0
    candidate_size: int = 0
    differences: int = 0
    relocations: int = 0
    reloc_only: bool = False
    first_difference: int = -1

    @property
    def exact(self) -> bool:
        return self.score == 100 and self.reason in ("exact", "exact_reloc")

    def as_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "reason": self.reason,
            "size": self.size,
            "candidate_size": self.candidate_size,
            "differences": self.differences,
            "relocations": self.relocations,
            "reloc_only": self.reloc_only,
            "first_difference": self.first_difference,
            "exact": self.exact,
        }


# Relocation type -> width of the field the linker writes.  The i386 and
# AMD64 numbers overlap, so both sets are kept here.  Anything unknown is
# treated as a four-byte field, which is what RoConstruct does.
_RELOC_WIDTHS = {
    0x0001: 8,   # AMD64 ADDR64
    0x0002: 4,   # AMD64 ADDR32
    0x0003: 4,   # AMD64 ADDR32NB
    0x0004: 4,   # AMD64 REL32
    0x0005: 1,   # AMD64 REL8
    0x0009: 1,   # AMD64 SECREL7
    0x000A: 4,   # i386 REL32 / AMD64 SREL32
    0x000B: 8,   # AMD64 PAIR
    0x0014: 4,   # i386 RELR32
}

_COFF_MACHINES = {
    0x014C,   # i386
    0x8664,   # amd64
    0xAA64,   # arm64
    0x01C0,   # arm
    0x01C4,   # armnt
    0x0200,   # ia64
    0x5032,   # riscv32
    0x5064,   # riscv64
}


def _reloc_items(relocs: Optional[Iterable[Any]]) -> list[tuple[int, int]]:
    """Normalize relocations to ``(offset, width)`` pairs.

    Callers may pass a set/list of offsets, or a dict whose values are
    field widths.  The latter is what :func:`coff_functions` returns.
    """
    if not relocs:
        return []
    if isinstance(relocs, dict):
        return [(int(off), int(width)) for off, width in relocs.items()]
    return [(int(off), 4) for off in relocs]


def _relocation_layout(relocs: Optional[Iterable[Any]]) -> dict[int, int]:
    """Return the normalized offset/width layout of a relocation map."""
    return {offset: width for offset, width in _reloc_items(relocs)}


def expand_relocations(relocs: Optional[Iterable[Any]], width: int = 4) -> set[int]:
    """Turn each relocation start into every byte of the field it covers."""
    out: set[int] = set()
    for offset, field_width in _reloc_items(relocs):
        out.update(range(offset, offset + (field_width or width)))
    return out


def _masked_bytes(code: bytes, mask: set[int]) -> bytes:
    """Zero every byte in ``mask`` without changing the length."""
    out = bytearray(code)
    for index in mask:
        if 0 <= index < len(out):
            out[index] = 0
    return bytes(out)


def masked(code: bytes, relocs: Optional[Iterable[Any]]) -> bytes:
    """RoConstruct's ``masked``: zero the relocated fields on one side."""
    return _masked_bytes(code, expand_relocations(relocs))


def _strip_padding(code: bytes, relocs: Optional[Iterable[Any]]) -> bytes:
    """Strip trailing int3 padding, but never part of a relocated field."""
    keep = 0
    for offset, width in _reloc_items(relocs):
        if 0 <= offset < len(code):
            keep = max(keep, min(len(code), offset + width))
    return code[:max(len(code.rstrip(b"\xcc")), keep)]


def exact_match(target: bytes, target_relocs: Optional[Iterable[Any]],
                candidate: bytes,
                candidate_relocs: Optional[Iterable[Any]],
                strict_relocations: bool = False) -> bool:
    """Byte-identical once relocated fields are masked.

    The historical/authoritative mode masks the union of both relocation
    maps.  Strict mode is used for inferred ELF relocations: each side is
    masked only by its own map, and the two function lengths must agree.
    """
    a = _strip_padding(target, target_relocs)
    b = _strip_padding(candidate, candidate_relocs)
    if strict_relocations:
        if len(target) != len(candidate) or len(a) != len(b):
            return False
        if _relocation_layout(target_relocs) != _relocation_layout(candidate_relocs):
            return False
        return (_masked_bytes(a, expand_relocations(target_relocs))
                == _masked_bytes(b, expand_relocations(candidate_relocs)))
    mask = expand_relocations(target_relocs) | expand_relocations(candidate_relocs)
    return _masked_bytes(a, mask) == _masked_bytes(b, mask)


def similarity_ratio(target: bytes, target_relocs: Optional[Iterable[Any]],
                     candidate: bytes,
                     candidate_relocs: Optional[Iterable[Any]]) -> float:
    """Fuzzy similarity of the masked bytes; never a verification signal."""
    mask = expand_relocations(target_relocs) | expand_relocations(candidate_relocs)
    a = _masked_bytes(_strip_padding(target, target_relocs), mask)
    b = _masked_bytes(_strip_padding(candidate, candidate_relocs), mask)
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def score_bytes(target: bytes, candidate: bytes,
                relocs: Optional[Iterable[Any]] = None,
                target_relocs: Optional[Iterable[Any]] = None,
                candidate_relocs: Optional[Iterable[Any]] = None,
                strict_relocations: bool = False) -> Score:
    """Compare target and candidate using RoConstruct's scoring rule.

    ``target_relocs`` are offsets in the target image (usually derived from
    the PE base-relocation table).  ``candidate_relocs`` are offsets in the
    compiled object.  The old third argument is still accepted as the
    candidate relocations, so older callers keep working.

    ``strict_relocations`` is reserved for inferred ELF relocation maps.
    Fuzzy scoring still uses the historical union mask, but an exact score
    then requires equal lengths and equality after each side is masked only
    with its own relocation map.
    """
    result = Score()
    if candidate_relocs is None:
        candidate_relocs = relocs

    a = _strip_padding(target, target_relocs)
    b = _strip_padding(candidate, candidate_relocs)
    result.size = len(a)
    result.candidate_size = len(b)
    if not b:
        result.reason = "no_candidate"
        return result

    target_mask = expand_relocations(target_relocs)
    candidate_mask = expand_relocations(candidate_relocs)
    mask = target_mask | candidate_mask
    result.relocations = len(mask)
    union_a = _masked_bytes(a, mask)
    union_b = _masked_bytes(b, mask)

    if strict_relocations:
        own_a = _masked_bytes(a, target_mask)
        own_b = _masked_bytes(b, candidate_mask)
        exact = (len(target) == len(candidate)
                 and len(own_a) == len(own_b)
                 and _relocation_layout(target_relocs)
                 == _relocation_layout(candidate_relocs)
                 and own_a == own_b)
    else:
        own_a, own_b = union_a, union_b
        exact = union_a == union_b

    differences = sum(x != y for x, y in zip(own_a, own_b))
    differences += abs(len(own_a) - len(own_b))
    result.differences = differences
    result.first_difference = next(
        (index for index, (x, y) in enumerate(zip(own_a, own_b)) if x != y),
        -1 if len(own_a) == len(own_b) else min(len(own_a), len(own_b)))

    if exact:
        result.score = 100
        result.reason = "exact_reloc" if mask else "exact"
        result.reloc_only = bool(mask)
        return result

    if strict_relocations and union_a == union_b:
        # The union mask hid a relocation-layout disagreement.  It remains
        # a useful fuzzy match, but it is not an exact verification.
        result.score = 99
        result.reason = "relocation-layout_mismatch"
        return result

    # This is RoConstruct's score(): a capped fuzzy ratio on the same
    # union-masked bytes.  It is a search hint only, never an exact match.
    ratio = difflib.SequenceMatcher(None, union_a, union_b, autojunk=False).ratio()
    result.score = min(99, int(100 * ratio))
    if len(union_a) != len(union_b):
        result.reason = "size_mismatch_fuzzy_%d" % result.score
    else:
        result.reason = "fuzzy_%d" % result.score
    return result


def score_match(target: bytes, candidate: bytes, relocs: list[int],
                target_relocs: Optional[Iterable[Any]] = None,
                strict_relocations: bool = False) -> tuple[int, str]:
    """The old interface: a score and a reason."""
    result = score_bytes(target, candidate, target_relocs=target_relocs,
                         candidate_relocs=relocs,
                         strict_relocations=strict_relocations)
    return result.score, result.reason


def target_reloc_offsets(code: bytes) -> set[int]:
    """Kept for compatibility; target relocations come from the PE table.

    Guessing relocations from opcodes is not exact: an immediate can look
    like a call and a real absolute reference need not look like one.  The
    caller now supplies the relocation table from the image instead.
    """
    return set()


# --- the object file -------------------------------------------------------------
def _parse_coff_table(obj_data: bytes) -> Optional[tuple[int, list[dict[str, Any]],
                                                      list[dict[str, Any]]]]:
    """Read the section and symbol tables of a COFF object file.

    Shared by the scorer and the diagnostics helper.  A malformed or
    unsupported object returns ``None``.
    """
    if len(obj_data) < 20:
        return None
    machine, nsec, _, symptr, nsym, optsz, _ = struct.unpack_from(
        "<HHIIIHH", obj_data, 0)
    if machine not in _COFF_MACHINES:
        return None

    # The COFF string table starts with its own size (four bytes, the
    # size including the field itself) and the names follow.  A symbol
    # whose name is longer than eight bytes stores an offset into that
    # content, not into the size field, so the size field has to be
    # skipped.  Reading from the size field instead produced the four
    # size bytes as the function's name, which made every candidate look
    # like it had no functions at all.
    strtab = symptr + nsym * 18
    sections: list[dict[str, Any]] = []
    for index in range(nsec):
        offset = 20 + optsz + 40 * index
        if offset + 40 > len(obj_data):
            break
        raw = obj_data[offset:offset + 8].rstrip(b"\0").decode("latin-1")
        (vsize, vaddr, rawsize, rawptr, relptr, lnnptr, nrel, nlnno,
         flags) = struct.unpack_from("<IIIIIIHHI", obj_data, offset + 8)
        sections.append({
            "number": index + 1, "name": raw, "vsize": vsize,
            "vaddr": vaddr, "rawsize": rawsize, "rawptr": rawptr,
            "relptr": relptr, "nrel": nrel, "flags": flags,
        })

    symbols: list[dict[str, Any]] = []
    index = 0
    while index < nsym:
        offset = symptr + index * 18
        if offset + 18 > len(obj_data):
            break
        name_bytes = obj_data[offset:offset + 8]
        value, section, type_, class_, aux = struct.unpack_from(
            "<IhHBB", obj_data, offset + 8)
        if name_bytes[:4] == b"\0\0\0\0":
            # A long COFF name is four zero bytes followed by a 4-byte
            # offset into the string table.  Reading the offset from the
            # start of the record always returned zero, so every long
            # symbol name collapsed to the first string-table entry.
            name_offset = struct.unpack_from("<I", obj_data, offset + 4)[0]
            # The stored offset is relative to the string table itself,
            # whose first four bytes are its size.  Adding the size field
            # twice truncated the leading characters of every long name.
            start = strtab + name_offset
            end = obj_data.find(b"\0", start)
            name = obj_data[start:end].decode("latin-1") if start <= end < len(obj_data) else ""
        else:
            name = name_bytes.rstrip(b"\0").decode("latin-1")
        symbols.append({"name": name, "value": value, "section": section,
                        "type": type_, "class": class_})
        index += 1 + aux
    return machine, sections, symbols


def coff_diagnostics(obj_data: bytes) -> dict[str, Any]:
    """Summarize an object when no function could be scored.

    A source can compile cleanly yet emit no code at all: an inline
    member function defined in a class body and never called is simply
    discarded.  Reporting the sections and symbols makes that visible
    instead of hiding it behind the generic ``no_functions_in_obj``.
    """
    table = _parse_coff_table(obj_data)
    if table is None:
        return {"sections": [], "symbols": [], "code_emitted": False}
    _machine, sections, symbols = table
    code = [section for section in sections
            if section["rawsize"] > 0
            and (section["name"].startswith(".text") or section["flags"] & 0x20)]
    return {
        "sections": [{"name": s["name"], "rawsize": s["rawsize"]}
                     for s in sections],
        "symbols": [s["name"] for s in symbols if s["name"]][:20],
        "code_emitted": bool(code),
    }


def coff_functions(obj_data: bytes,
                   expected_name: str = "") -> list[tuple[str, bytes, dict[int, int]]]:
    """The functions in a COFF object file.

    Returns ``(name, bytes, {reloc_offset: field_width})`` triples.  This
    follows RoConstruct's parser: symbols name the starts, the next start
    gives the end, embedded catch labels are not boundaries, and trailing
    int3 padding is stripped while relocated fields are kept.
    """
    table = _parse_coff_table(obj_data)
    if table is None:
        return []
    machine, sections, symbols = table

    starts: dict[int, set[int]] = {}
    labels: dict[tuple[int, int], list[str]] = {}
    function_syms: list[dict[str, Any]] = []
    for sym in symbols:
        secnum = sym["section"]
        if secnum <= 0 or secnum > len(sections):
            continue
        if sym["type"] != 0x20 or sections[secnum - 1]["flags"] & 0x800:
            continue
        if not sym["name"]:
            continue
        starts.setdefault(secnum, set()).add(sym["value"])
        labels.setdefault((secnum, sym["value"]), []).append(sym["name"])
        function_syms.append(sym)

    ends: dict[tuple[int, int], int] = {}
    for secnum, values in starts.items():
        ordered = sorted(values)
        rawsize = sections[secnum - 1]["rawsize"]
        for value, following in zip(ordered, ordered[1:] + [rawsize]):
            ends[(secnum, value)] = min(following, rawsize)

    out: list[tuple[str, bytes, dict[int, int]]] = []
    for sym in function_syms:
        secnum, value, name = sym["section"], sym["value"], sym["name"]
        section = sections[secnum - 1]
        rawsize = section["rawsize"]
        nxt = ends.get((secnum, value), rawsize)

        # Embedded catch handlers share the owner's continuation; they are
        # not separate functions.
        while nxt < rawsize:
            tail_labels = labels.get((secnum, nxt), [])
            if not tail_labels or not all(
                    label.startswith("__catch$" + name + "$")
                    for label in tail_labels):
                break
            nxt = ends.get((secnum, nxt), rawsize)

        all_relocs = _section_relocations(obj_data, section)
        relocs = _function_relocations(all_relocs, value, nxt)
        body = obj_data[section["rawptr"] + value:section["rawptr"] + nxt]
        body = _strip_padding(body, relocs)
        out.append((name, body, relocs))

        # Runtime helpers can have several entry labels sharing a local
        # tail.  Keep the usual symbol slice plus its unmodified branch
        # closure, as RoConstruct does.
        if len(starts.get(secnum, ())) > 1 and Cs is not None:
            shared_end = _branch_closure(obj_data, section, starts[secnum],
                                         labels, ends, value, nxt, machine,
                                         all_relocs)
            if shared_end > nxt:
                shared_relocs = _function_relocations(all_relocs, value, shared_end)
                shared = obj_data[section["rawptr"] + value:
                                  section["rawptr"] + shared_end]
                out.append((name, _strip_padding(shared, shared_relocs),
                            shared_relocs))

    # A code section without a function symbol is not the requested
    # function.  Never manufacture the expected name from raw section
    # bytes: an emitted helper must not be scored for another address.
    return out


def _section_relocations(obj_data: bytes,
                         section: dict[str, Any]) -> list[tuple[int, int, int]]:
    """All ``(offset, symbol, type)`` records of one section."""
    out: list[tuple[int, int, int]] = []
    relptr = section.get("relptr", 0)
    for index in range(section.get("nrel", 0)):
        offset = relptr + 10 * index
        if offset + 10 > len(obj_data):
            break
        # A COFF relocation is VirtualAddress (4), SymbolTableIndex (4),
        # Type (2).  Reading the symbol index as a 16-bit field shifted the
        # relocation type into the high half and made every AMD64 REL32 a
        # type 0, so call/jmp operands were never masked and exact matches
        # were scored as one-byte differences.
        out.append(struct.unpack_from("<IIH", obj_data, offset))
    return out


def _function_relocations(relocs: list[tuple[int, int, int]],
                          start: int, end: int) -> dict[int, int]:
    """The recognized relocation fields inside one function."""
    out: dict[int, int] = {}
    for offset, _symbol, type_ in relocs:
        if not start <= offset < end or type_ not in _RELOC_WIDTHS:
            continue
        width = _RELOC_WIDTHS[type_]
        relative = offset - start
        out[relative] = max(out.get(relative, 0), width)
    return out


def _branch_closure(obj_data: bytes, section: dict[str, Any],
                    starts: set[int], labels: dict[tuple[int, int], list[str]],
                    ends: dict[tuple[int, int], int], value: int, tail: int,
                    machine: int,
                    relocs: list[tuple[int, int, int]]) -> int:
    """Follow local unconditional/conditional jumps into a shared tail."""
    rawptr, rawsize = section["rawptr"], section["rawsize"]
    absolute_relocs = [offset for offset, _symbol, _type in relocs]
    mode = CS_MODE_64 if machine == 0x8664 else CS_MODE_32
    decoder = Cs(CS_ARCH_X86, mode)
    decoder.detail = True
    ordered = sorted(starts)
    scan = value
    while scan < tail:
        limit = tail
        for instruction in decoder.disasm(
                obj_data[rawptr + scan:rawptr + limit], scan):
            if not instruction.group(CS_GRP_JUMP) or not instruction.operands:
                continue
            if instruction.operands[0].type != X86_OP_IMM:
                continue
            if any(instruction.address <= r < instruction.address + instruction.size
                   for r in absolute_relocs):
                continue
            destination = instruction.operands[0].imm
            if not tail <= destination < rawsize:
                continue
            position = bisect_right(ordered, destination) - 1
            if position < 0:
                continue
            entry = ordered[position]
            if any(label.startswith("__catch$")
                   for label in labels.get((section_index(section), entry), [])):
                continue
            tail = max(tail, ends.get((section_index(section), entry), rawsize))
        scan = limit
    return tail


def section_index(section: dict[str, Any]) -> int:
    """The one-based COFF section number, stored on each section."""
    return int(section.get("number", 0)) or 1


# --- ELF32 relocatable objects (Android x86) ------------------------------------
_ELF_MAGIC = b"\x7fELF"
_SHT_PROGBITS = 1
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_RELA = 4
_SHT_NOBITS = 8
_SHT_REL = 9
_SHF_EXECINSTR = 0x4
_STT_FUNC = 2

# i386 relocation widths.  Unknown and marker-only relocation types are
# deliberately not treated as four-byte fields: doing so would mask bytes
# that the relocation does not actually describe.
_ELF32_RELOC_WIDTHS = {
    0: 0,   # R_386_NONE
    1: 4,   # R_386_32
    2: 4,   # R_386_PC32
    3: 4,   # R_386_GOT32
    4: 4,   # R_386_PLT32
    5: 4,   # R_386_COPY
    6: 4,   # R_386_GLOB_DAT
    7: 4,   # R_386_JUMP_SLOT
    8: 4,   # R_386_RELATIVE
    9: 4,   # R_386_GOTOFF
    10: 4,  # R_386_GOTPC
    11: 4,  # R_386_32PLT
    14: 4,  # R_386_TLS_TPOFF
    15: 0,  # R_386_TLS_IE (marker)
    16: 0,  # R_386_TLS_GOTIE (marker)
    17: 0,  # R_386_TLS_LE (marker)
    18: 0,  # R_386_TLS_GD (marker)
    19: 0,  # R_386_TLS_LDM (marker)
    20: 2,  # R_386_16
    21: 2,  # R_386_PC16
    22: 1,  # R_386_8
    23: 1,  # R_386_PC8
    24: 4,  # R_386_TLS_GD_32
    25: 0,  # R_386_TLS_GD_PUSH (marker)
    26: 0,  # R_386_TLS_GD_CALL (marker)
    27: 0,  # R_386_TLS_GD_POP (marker)
    28: 4,  # R_386_TLS_LDM_32
    29: 0,  # R_386_TLS_LDM_PUSH (marker)
    30: 0,  # R_386_TLS_LDM_CALL (marker)
    31: 0,  # R_386_TLS_LDM_POP (marker)
    32: 4,  # R_386_TLS_LDO_32
    33: 4,  # R_386_TLS_IE_32
    34: 4,  # R_386_TLS_LE_32
    35: 4,  # R_386_TLS_DTPMOD32
    36: 4,  # R_386_TLS_DTPOFF32
    37: 4,  # R_386_TLS_TPOFF32
    38: 4,  # R_386_SIZE32
    39: 4,  # R_386_TLS_GOTDESC
    40: 0,  # R_386_TLS_DESC_CALL (marker)
    41: 4,  # R_386_TLS_DESC
    42: 4,  # R_386_IRELATIVE
    43: 4,  # R_386_GOT32X
}


def _elf_string(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        return ""
    end = table.find(b"\0", offset)
    if end < 0:
        end = len(table)
    return table[offset:end].decode("latin-1")


def _parse_elf32(obj_data: bytes) -> Optional[tuple[list[dict[str, Any]], bytes]]:
    """Read section headers and the section-name table of an ELF32 object."""
    if len(obj_data) < 52 or obj_data[:4] != _ELF_MAGIC:
        return None
    if obj_data[4] != 1 or obj_data[5] != 1:  # ELF32, little endian
        return None
    try:
        (_e_type, e_machine, _e_version, _e_entry, _e_phoff, e_shoff,
         _e_flags, _e_ehsize, _e_phentsize, _e_phnum, e_shentsize,
         e_shnum, e_shstrndx) = struct.unpack_from("<HHIIIIIHHHHHH", obj_data, 16)
    except struct.error:
        return None
    if e_machine != 3 or e_shentsize < 40 or not e_shnum:  # EM_386
        return None

    sections: list[dict[str, Any]] = []
    for index in range(e_shnum):
        offset = e_shoff + e_shentsize * index
        if offset + 40 > len(obj_data):
            break
        (name_off, type_, flags, addr, file_off, size, link, info,
         align, entsize) = struct.unpack_from("<IIIIIIIIII", obj_data, offset)
        data = b""
        if type_ != _SHT_NOBITS and file_off + size <= len(obj_data):
            data = obj_data[file_off:file_off + size]
        sections.append({"index": index, "name_off": name_off, "type": type_,
                         "flags": flags, "addr": addr, "offset": file_off,
                         "size": size, "link": link, "info": info,
                         "align": align, "entsize": entsize, "data": data})

    names = b""
    if 0 <= e_shstrndx < len(sections):
        names = sections[e_shstrndx]["data"]
    for section in sections:
        section["name"] = _elf_string(names, section["name_off"])
    return sections, names


def elf_diagnostics(obj_data: bytes) -> dict[str, Any]:
    """Summarize an ELF object when no function could be scored."""
    table = _parse_elf32(obj_data)
    if table is None:
        return {"sections": [], "symbols": [], "code_emitted": False}
    sections, _ = table
    code = [section for section in sections
            if section["size"] > 0 and section["flags"] & _SHF_EXECINSTR]
    symbols: list[str] = []
    for section in sections:
        if section["type"] != _SHT_SYMTAB or section["entsize"] < 16:
            continue
        strings_at = section["link"]
        strings = (sections[strings_at]["data"]
                   if 0 <= strings_at < len(sections) else b"")
        for offset in range(0, len(section["data"]), section["entsize"]):
            if offset + 16 > len(section["data"]):
                break
            name_off, _value, _size, info, _other, _shndx = struct.unpack_from(
                "<IIIBBH", section["data"], offset)
            if (info & 0xf) == _STT_FUNC:
                name = _elf_string(strings, name_off)
                if name:
                    symbols.append(name)
    return {
        "sections": [{"name": s["name"], "rawsize": s["size"]}
                     for s in sections if s["size"]],
        "symbols": symbols[:20],
        "code_emitted": bool(code),
    }


def elf_functions(obj_data: bytes,
                  expected_name: str = "") -> list[tuple[str, bytes, dict[int, int]]]:
    """The functions in an ELF32 relocatable object.

    Returns the same triples as :func:`coff_functions`: name, bytes, and a
    map of function-relative relocation offsets to field widths.  GCC gives
    function symbols an exact ``st_size``, so no next-symbol guessing is
    needed for ordinary objects.
    """
    table = _parse_elf32(obj_data)
    if table is None:
        return []
    sections, _ = table

    relocations: dict[int, list[tuple[int, int, int]]] = {}
    for section in sections:
        if section["type"] not in (_SHT_REL, _SHT_RELA):
            continue
        step = 12 if section["type"] == _SHT_RELA else 8
        if section["entsize"] > step:
            step = section["entsize"]
        for offset in range(0, len(section["data"]), step):
            if offset + 8 > len(section["data"]):
                break
            r_offset, r_info = struct.unpack_from("<II", section["data"], offset)
            relocations.setdefault(section["info"], []).append(
                (r_offset, r_info >> 8, r_info & 0xff))

    out: list[tuple[str, bytes, dict[int, int]]] = []
    for symtab in sections:
        if symtab["type"] != _SHT_SYMTAB or symtab["entsize"] < 16:
            continue
        strings_at = symtab["link"]
        strings = (sections[strings_at]["data"]
                   if 0 <= strings_at < len(sections) else b"")
        step = symtab["entsize"]
        symbols: list[tuple[str, int, int, int, int]] = []
        for offset in range(0, len(symtab["data"]), step):
            if offset + 16 > len(symtab["data"]):
                break
            name_off, value, size, info, _other, shndx = struct.unpack_from(
                "<IIIBBH", symtab["data"], offset)
            if (info & 0xf) != _STT_FUNC or shndx <= 0 or shndx >= len(sections):
                continue
            section = sections[shndx]
            if not section["flags"] & _SHF_EXECINSTR:
                continue
            # An unnamed function symbol cannot be treated as the requested
            # target.  The pipeline must see the real emitted identity and
            # reject it when it does not match.
            name = _elf_string(strings, name_off)
            symbols.append((name, value, size, shndx, offset))
            if not size:
                continue
            start, end = value, value + size
            if end > section["size"]:
                end = section["size"]
            body = section["data"][start:end]
            relocs: dict[int, int] = {}
            for r_offset, _symbol, type_ in relocations.get(shndx, []):
                if start <= r_offset < end:
                    width = _ELF32_RELOC_WIDTHS.get(type_, 0)
                    if width:
                        relocs[r_offset - start] = max(
                            relocs.get(r_offset - start, 0), width)
            if body:
                out.append((name, _strip_padding(body, relocs), relocs))

        # GCC leaves st_size at zero for a few assembler-generated symbols.
        # Derive their extent from the next function start in the section.
        for name, value, size, shndx, _offset in symbols:
            if size:
                continue
            section = sections[shndx]
            following = [other for _n, other, _s, sec, _o in symbols
                         if sec == shndx and other > value]
            end = min(following) if following else section["size"]
            body = section["data"][value:end]
            if not body:
                continue
            relocs = {}
            for r_offset, _symbol, type_ in relocations.get(shndx, []):
                if value <= r_offset < end:
                    width = _ELF32_RELOC_WIDTHS.get(type_, 0)
                    if width:
                        relocs[r_offset - value] = max(
                            relocs.get(r_offset - value, 0), width)
            out.append((name, _strip_padding(body, relocs), relocs))
    return out
