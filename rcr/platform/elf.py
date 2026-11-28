"""ELF adapter: sections, dynamic symbols, relocations, strings and vtables.

The Android build of the game is an ELF shared object, and it is the only
donor that still carries live names for this code base: its dynamic symbol
table holds every non-hidden function, mangled in the Itanium ABI, and
its ``_ZTV`` symbols mark every vtable.  Reading it is therefore the same
job as reading a PE, and it belongs in the same platform layer so the rest
of rcr does not have to know which container a file came in.

What is different from PE, and why it matters here:

* A shared object is position independent.  Code reaches its data through
  the GOT, so a string is referenced by a *displacement* from the GOT
  base rather than by its address.  :func:`ELFImage.string_references`
  undoes that.
* The RTTI is the Itanium kind, so there is no Complete Object Locator;
  a vtable is found by its ``_ZTV<class>`` symbol instead.
"""

from __future__ import annotations

import bisect
import re
import struct
from pathlib import Path
from typing import Any

from . import BinaryImage, Section, register

MACHINES = {
    3: "x86",
    62: "x64",
    40: "arm",
    183: "armv7",
    183 + 1: "arm64",
    243: "riscv64",
}

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8
SHT_REL = 9
SHT_DYNSYM = 11

STT_FUNC = 2
STT_OBJECT = 1

R_386_RELATIVE = 8
R_386_GLOB_DAT = 6
R_386_JUMP_SLOT = 7
R_X86_64_RELATIVE = 8
R_X86_64_IRELATIVE = 37
R_ARM_RELATIVE = 23
R_AARCH64_RELATIVE = 1027

# The string table of a C++ shared object is full of things that look
# like text but are not: format strings, file names, and the wide strings
# the engine uses for its user visible messages.
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


class ELFImage(BinaryImage):
    """One ELF object, mapped the way the loader would map it."""

    @staticmethod
    def accepts(head: bytes) -> bool:
        return head[:4] == b"\x7fELF"

    @classmethod
    def load(cls, path: Path) -> "ELFImage":
        raw = Path(path).read_bytes()
        image = cls(path=Path(path))
        image.kind = "elf"
        image.image = raw
        if len(raw) < 52 or raw[4] != 1:
            # ELF64 is not needed by any donor we have, but it is cheap to
            # carry: the header layout is the only thing that differs.
            raise ValueError("%s: only 32-bit ELF is supported" % path.name)
        image.arch = MACHINES.get(struct.unpack_from("<H", raw, 0x12)[0], "unknown")
        image.entry = struct.unpack_from("<I", raw, 0x18)[0]
        image.base = 0
        image.timestamp = 0

        e_shoff = struct.unpack_from("<I", raw, 0x20)[0]
        e_shentsize = struct.unpack_from("<H", raw, 0x2E)[0]
        e_shnum = struct.unpack_from("<H", raw, 0x30)[0]
        e_shstrndx = struct.unpack_from("<H", raw, 0x32)[0]

        headers = []
        for index in range(e_shnum):
            offset = e_shoff + index * e_shentsize
            (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
             sh_link, sh_info, sh_align, sh_entsize) = struct.unpack_from(
                "<IIIIIIIIII", raw, offset)
            headers.append({
                "name_off": sh_name, "type": sh_type, "flags": sh_flags,
                "addr": sh_addr, "offset": sh_offset, "size": sh_size,
                "link": sh_link, "info": sh_info, "entsize": sh_entsize,
            })

        strtab = headers[e_shstrndx] if e_shstrndx < len(headers) else None
        for header in headers:
            header["name"] = _cstr(raw, strtab["offset"] + header["name_off"]) \
                if strtab else ""

        # The image is mapped, not the file: a shared object's file offset
        # and its virtual address differ, and every reader downstream wants
        # the address.
        top = max((h["addr"] + h["size"] for h in headers
                   if h["type"] != SHT_NOBITS and h["addr"]), default=len(raw))
        mapped = bytearray(max(top, len(raw)))
        mapped[:len(raw)] = raw
        for header in headers:
            if header["type"] == SHT_NOBITS or not header["size"]:
                continue
            start = header["offset"]
            mapped[header["addr"]:header["addr"] + header["size"]] = \
                raw[start:start + header["size"]]
        image.image = bytes(mapped)

        for header in headers:
            if not header["size"]:
                continue
            image.sections.append(Section(
                name=header["name"],
                va=header["addr"],
                vsize=header["size"],
                raw=header["size"],
                offset=header["offset"],
                chars=header["flags"],
                executable=bool(header["flags"] & 0x4),
            ))

        image.symbols = _symbols(image, headers)
        image.symbol_sizes = _symbol_sizes(image, headers)
        image.relocs = _relocations(image, headers)
        image.metadata["strings"] = _strings(image, headers)
        image.metadata["vtables"] = _vtables(image, headers)
        image.finalize()
        return image

    # -- helpers used by the donor ----------------------------------------
    def section_by_name(self, name: str) -> Section | None:
        for section in self.sections:
            if section.name == name:
                return section
        return None

    def vtables(self) -> dict[str, list[int]]:
        """class name -> the virtual functions its vtable points at."""
        return self.metadata.get("vtables", {})

    def strings(self) -> dict[int, str]:
        """The address of every literal -> its text."""
        return self.metadata.get("strings", {})

    def is_elf32_x86(self) -> bool:
        """Whether this is the 32-bit Intel x86 ELF variant."""
        return self.kind == "elf" and self.arch == "x86"

    def got_ranges(self) -> list[tuple[int, int]]:
        """The half-open virtual-address ranges of ``.got``/``.got.plt``."""
        out: list[tuple[int, int]] = []
        for name in (".got", ".got.plt"):
            section = self.section_by_name(name)
            if section is None or section.vsize <= 0:
                continue
            start = int(section.va)
            out.append((start, start + int(section.vsize)))
        return out

    def got_bases(self) -> list[int]:
        """The addresses a PIC code base register may hold.

        A position independent object reaches its data through the GOT.
        The base register is usually the GOT itself, sometimes the GOT
        plus a small bias that the startup code adds.  Both are tried, so
        a string is found whether the compiler used one or the other.

        The Thumb compiler does something else: it puts the base of a
        table in a register with ``add reg, pc``, and there is one such
        base for every table.  Those bases are found from the code and
        added here, so that a literal in a table is found too.
        """
        out: list[int] = []
        for name in (".got", ".got.plt"):
            section = self.section_by_name(name)
            if section and section.va not in out:
                out.append(section.va)
        for base in self._code_bases():
            if base not in out:
                out.append(base)
        return out

    def _code_bases(self, limit: int = 64) -> list[int]:
        """The base addresses the code itself uses.

        The Thumb compiler reaches a table by putting the table's
        address in a register with ``add reg, pc``, where the other
        operand comes from the literal pool.  The pool word is a
        negative number, so the sum is the table's address.  Each
        table has its own base, and the code holds an offset from that
        base for every entry it uses.

        The bases are found by decoding, and the most used ones are
        returned: a library has hundreds of tables, but only a handful
        carry the literals.
        """
        from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

        text = self.text
        if text is None or self.arch not in ("arm", "armv7"):
            return []
        sizes = getattr(self, "symbol_sizes", {}) or {}
        starts = sorted(address for address in self.symbols
                        if text.va <= address < text.va + text.vsize)
        if not starts:
            return []

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = False
        counts: dict[int, int] = {}
        for index, address in enumerate(starts):
            real = address & ~1
            size = sizes.get(address, 0)
            if not size:
                size = (starts[index + 1] if index + 1 < len(starts)
                        else text.va + text.vsize) - address
            if size <= 0 or size > 0x100000:
                continue
            body = self.image[real:real + size]
            registers: dict[str, int] = {}
            for decoded, insn_size, mnemonic, operands in md.disasm_lite(body, real):
                if mnemonic.startswith("ldr") and "[pc" in operands:
                    match = re.search(r"#(0x[0-9a-f]+|\d+)", operands)
                    if not match:
                        continue
                    displacement = int(match.group(1), 0)
                    position = (decoded + 4 + displacement) & ~3
                    if not (0 <= position < len(self.image) - 4):
                        continue
                    registers[operands.split(",")[0].strip()] = \
                        struct.unpack_from("<I", self.image, position)[0]
                elif mnemonic in ("add", "add.w") and "pc" in operands:
                    register = operands.split(",")[0].strip()
                    value = registers.get(register)
                    if value is None:
                        continue
                    base = (decoded + 4 + value) & 0xFFFFFFFF
                    counts[base] = counts.get(base, 0) + 1
        # The most used bases come first: the scan is slow, and the
        # common ones carry the most literals.
        return [base for base, _count in sorted(counts.items(),
                                                 key=lambda kv: -kv[1])][:limit]

    def string_references(self, log: Any = None) -> dict[int, set[int]]:
        """string address -> the addresses in .text that mention it.

        In a position independent object a string is loaded with
        ``mov reg, [base+displacement]``, so the displacement in the code
        is the string's address minus the base register.  Every candidate
        base is tried and the code is scanned once per base.

        The scan is done with :func:`bytes.find` rather than a Python
        loop over every four byte window: the code section is five
        megabytes and there are thousands of literals, and a C level
        search is the difference between a second and an hour.

        The library is Thumb code, and a Thumb instruction's length
        depends on where the decode starts, so the code cannot be read
        in one straight pass: the decoder gives up after a few
        instructions.  The symbols say where each function starts, so
        the code is decoded one function at a time, which is both
        correct and much faster.
        """
        literals = self.strings()
        if not literals:
            return {}
        text = self.text
        if text is None:
            return {}
        out: dict[int, set[int]] = {}

        # The literals are reached in two ways: through the GOT, which
        # is a displacement from a base register, and through the
        # literal pool, which sits near the code and holds the
        # address itself.  The pool is found by decoding.
        bases = self.got_bases()
        code = self.image[text.va:text.va + text.vsize]
        if log is not None:
            log.step("scanning .text (%d bytes) for %d literals across %d GOT bases"
                     % (len(code), len(literals), len(bases)))
        for base_index, base in enumerate(bases):
            if log is not None:
                log.step("  GOT base %d: %s" % (base_index, hex(base)))
            done = 0
            for address, literal in literals.items():
                displacement = (address - base) & 0xFFFFFFFF
                needle = struct.pack("<I", displacement)
                start = 0
                while True:
                    found = code.find(needle, start)
                    if found < 0:
                        break
                    out.setdefault(address, set()).add(text.va + found)
                    start = found + 1
                    if len(out[address]) > 64:
                        break
                done += 1
                if log is not None and done % 500 == 0:
                    log.progress("literal scan", done, len(literals),
                                 every=500,
                                 extra="%d literals referenced" % len(out))
            if log is not None:
                log.progress("literal scan", len(literals), len(literals),
                             every=500,
                             extra="%d literals referenced" % len(out))
        if log is not None:
            log.step("literal scan found %d references to %d literals"
                     % (sum(len(v) for v in out.values()), len(out)))

        # The literal pool.  A Thumb function reads its constants from
        # a pool that sits near the code, and the pool entry holds the
        # address of the thing.  The code is decoded one function at a
        # time, using the symbols for the function boundaries.
        pool_hits = self._pool_references(literals, log=log)
        for address, sites in pool_hits.items():
            out.setdefault(address, set()).update(sites)
        if log is not None:
            log.step("literal pool found %d references to %d literals"
                     % (sum(len(v) for v in pool_hits.values()),
                        len(pool_hits)))
            log.step("literal scan found %d references to %d literals"
                     % (sum(len(v) for v in out.values()), len(out)))
        return out

    def _pool_references(self, literals: dict[int, str],
                         log: Any = None) -> dict[int, set[int]]:
        """The literals that are reached through the code itself.

        A position independent Thumb function cannot put an absolute
        address in its code.  It names a literal through a chain:

        ``the code``       holds an offset from a base, in a literal
                          pool that sits near the code, and adds the
                          offset to the program counter to get the
                          base
        ``the base``      is the start of the global offset table
        ``the table``     holds a pointer to the object
        ``the object``    holds the literal's address

        The chain is several steps, so the code is followed rather
        than guessed at: the base is found from the ``add reg, pc``
        that the compiler emits, and the pointer chain is followed
        until it reaches a literal or runs out.

        The code is decoded one function at a time -- the symbols give
        the boundaries -- because a Thumb instruction's length depends
        on where the decode starts.
        """
        from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

        text = self.text
        if text is None:
            return {}
        sizes = getattr(self, "symbol_sizes", {}) or {}
        starts = sorted(address for address in self.symbols
                        if text.va <= address < text.va + text.vsize)
        if not starts:
            return {}

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = False
        out: dict[int, set[int]] = {}
        literal_addresses = set(literals)
        done = 0
        for index, address in enumerate(starts):
            real = address & ~1
            size = sizes.get(address, 0)
            if not size:
                size = (starts[index + 1] if index + 1 < len(starts)
                        else text.va + text.vsize) - address
            if size <= 0 or size > 0x100000:
                continue
            body = self.image[real:real + size]
            if not body:
                continue
            instructions = list(md.disasm_lite(body, real))
            # What each register holds: a pool word, a computed base,
            # or a pointer read through the base.
            registers: dict[str, tuple[str, int, int]] = {}
            base = None
            base_register = ""
            for decoded, insn_size, mnemonic, operands in instructions:
                if mnemonic.startswith("ldr") and "[pc" in operands:
                    match = re.search(r"#(0x[0-9a-f]+|\d+)", operands)
                    if not match:
                        continue
                    displacement = int(match.group(1), 0)
                    position = (decoded + 4 + displacement) & ~3
                    if not (0 <= position < len(self.image) - 4):
                        continue
                    value = struct.unpack_from("<I", self.image, position)[0]
                    register = operands.split(",")[0].strip()
                    registers[register] = ("pool", decoded, value)
                elif mnemonic in ("add", "add.w") and "pc" in operands:
                    register = operands.split(",")[0].strip()
                    source = registers.get(register)
                    if source is None or source[0] != "pool":
                        continue
                    # The program counter reads four bytes past the
                    # instruction, and the pool word is usually
                    # negative, so the sum is the table's address.
                    base = (decoded + 4 + source[2]) & 0xFFFFFFFF
                    base_register = register
                    registers[register] = ("base", decoded, base)
                elif mnemonic.startswith("ldr") and base is not None:
                    # A load through the base: ``ldr r6, [r4, r6]``
                    # where r4 holds the base and r6 holds the index.
                    match = re.match(r"(\w+)\s*,\s*\[(\w+)\s*(?:,\s*(\w+))?\]",
                                     operands)
                    if not match:
                        continue
                    target, first, second = match.groups()
                    if first != base_register:
                        continue
                    source = registers.get(second) if second else None
                    if source is None or source[0] != "pool":
                        continue
                    entry = (base + source[2]) & 0xFFFFFFFF
                    for literal in self._follow_pointers(entry, literal_addresses):
                        out.setdefault(literal, set()).add(decoded)
                    registers[target] = ("pointer", decoded, entry)
            done += 1
            if log is not None and done % 2000 == 0:
                log.progress("literal pool", done, len(starts), every=2000,
                             extra="%d literals referenced" % len(out))
        if log is not None:
            log.progress("literal pool", len(starts), len(starts), every=2000,
                         extra="%d literals referenced" % len(out))
        return out

    def _follow_pointers(self, address: int,
                         literals: set[int],
                         depth: int = 4) -> list[int]:
        """The literals that a chain of pointers reaches.

        A table entry holds a pointer, and that pointer leads to the
        thing.  The chain is followed until it reaches a literal or
        runs out.
        """
        out: list[int] = []
        seen: set[int] = set()
        current = address
        for _ in range(depth):
            if current in seen or not (0 <= current < len(self.image) - 4):
                break
            seen.add(current)
            value = struct.unpack_from("<I", self.image, current)[0]
            if value in literals:
                out.append(value)
                break
            if not value:
                break
            current = value
        return out

    def literal_xrefs(self, log: Any = None) -> dict[int, set[int]]:
        """string address -> the functions that mention it.

        Same as :meth:`string_references`, but the code addresses are
        resolved to the function that contains them.
        """
        references = self.string_references(log=log)
        if not references:
            return {}
        starts = sorted(self.symbols)
        out: dict[int, set[int]] = {}
        for literal, sites in references.items():
            for site in sites:
                index = bisect.bisect_right(starts, site) - 1
                if index < 0:
                    continue
                owner = starts[index]
                out.setdefault(literal, set()).add(owner)
        return out


def _cstr(raw: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(raw):
        return ""
    end = raw.find(b"\0", offset)
    if end < 0:
        end = len(raw)
    return raw[offset:end].decode("latin-1", "replace")


def _symbols(image: ELFImage, headers: list[dict[str, Any]]) -> dict[int, str]:
    """Every named symbol, keyed by address."""
    out: dict[int, str] = {}
    for header in headers:
        if header["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        if not header["entsize"]:
            continue
        strtab = headers[header["link"]] if header["link"] < len(headers) else None
        if not strtab:
            continue
        count = header["size"] // header["entsize"]
        for index in range(count):
            offset = header["offset"] + index * header["entsize"]
            if offset + 16 > len(image.image):
                break
            st_name, st_value, st_size, st_info, st_other, st_shndx = \
                struct.unpack_from("<IIIBBH", image.image, offset)
            if not st_value or (st_info & 0xF) not in (STT_FUNC, STT_OBJECT):
                continue
            name = _cstr(image.image, strtab["offset"] + st_name)
            if not name:
                continue
            out.setdefault(st_value, name)
    return out


def _symbol_sizes(image: ELFImage, headers: list[dict[str, Any]]) -> dict[int, int]:
    """The size of every named function, keyed by address.

    A Thumb instruction's length depends on where the decode starts,
    so the code cannot be read in one straight pass: the decoder gives
    up after a few instructions.  The function boundaries say where
    each function starts and how long it is, so the code can be read
    one function at a time.
    """
    out: dict[int, int] = {}
    for header in headers:
        if header["type"] not in (SHT_SYMTAB, SHT_DYNSYM):
            continue
        if not header["entsize"]:
            continue
        count = header["size"] // header["entsize"]
        for index in range(count):
            offset = header["offset"] + index * header["entsize"]
            if offset + 16 > len(image.image):
                break
            st_name, st_value, st_size, st_info, st_other, st_shndx = \
                struct.unpack_from("<IIIBBH", image.image, offset)
            if not st_value or (st_info & 0xF) != STT_FUNC or not st_size:
                continue
            out.setdefault(st_value, st_size)
    return out


def _relocations(image: ELFImage, headers: list[dict[str, Any]]) -> list[int]:
    """The addresses every relocation touches.

    Only the site is kept; the addend is what says where a pointer in a
    data table points, and the donor needs that separately.
    """
    out: list[int] = []
    for header in headers:
        if header["type"] not in (SHT_REL, SHT_RELA):
            continue
        entsize = header["entsize"] or (8 if header["type"] == SHT_REL else 12)
        count = header["size"] // entsize
        for index in range(count):
            offset = header["offset"] + index * entsize
            if offset + 4 > len(image.image):
                break
            r_offset = struct.unpack_from("<I", image.image, offset)[0]
            out.append(r_offset)
    return out


def _relocation_targets(image: ELFImage, headers: list[dict[str, Any]]) -> dict[int, int]:
    """address -> the address a relative relocation points at.

    A ``SHT_REL`` entry carries no addend of its own: the value it
    patches lives in the section being relocated, at the site the entry
    names.  A ``SHT_RELA`` entry carries the addend itself.
    """
    out: dict[int, int] = {}
    for header in headers:
        if header["type"] not in (SHT_REL, SHT_RELA):
            continue
        entsize = header["entsize"] or (8 if header["type"] == SHT_REL else 12)
        count = header["size"] // entsize
        for index in range(count):
            offset = header["offset"] + index * entsize
            if offset + 8 > len(image.image):
                break
            r_offset, r_info = struct.unpack_from("<II", image.image, offset)
            kind = r_info & 0xFF
            if kind not in (R_386_RELATIVE, R_X86_64_RELATIVE, R_ARM_RELATIVE,
                            R_AARCH64_RELATIVE):
                continue
            if header["type"] == SHT_RELA:
                addend = struct.unpack_from("<i", image.image, offset + 8)[0]
            else:
                if r_offset + 4 > len(image.image):
                    continue
                addend = struct.unpack_from("<i", image.image, r_offset)[0]
            out[r_offset] = addend & 0xFFFFFFFF
    return out


def _strings(image: ELFImage, headers: list[dict[str, Any]]) -> dict[int, str]:
    """Every literal in the read only data: its address -> its text.

    The direction matters.  Every other part of rcr keys literals by
    their address, because that is what the code refers to: the target
    database stores a function's literals as text, and the donor has to
    be able to compare the two directly.
    """
    out: dict[int, str] = {}
    for header in headers:
        if header["name"] not in (".rodata", ".data.rel.ro", ".rodata.str1.1"):
            continue
        if not header["size"]:
            continue
        blob = image.image[header["addr"]:header["addr"] + header["size"]]
        for match in _ASCII_RUN.finditer(blob):
            out.setdefault(header["addr"] + match.start(),
                           match.group().decode("ascii", "replace"))
        for match in _UTF16_RUN.finditer(blob):
            try:
                text = match.group().decode("utf-16-le")
            except UnicodeDecodeError:
                continue
            out.setdefault(header["addr"] + match.start(), text)
    return out


def _vtables(image: ELFImage, headers: list[dict[str, Any]]) -> dict[str, list[int]]:
    """class name -> the virtual functions its vtable points at.

    The Itanium ABI puts the vtable's own header (the offset to top and
    the typeinfo pointer) in front of the function pointers, and the
    symbol's size says how long the whole thing is.
    """
    out: dict[str, list[int]] = {}
    targets = _relocation_targets(image, headers)
    for header in headers:
        if header["type"] != SHT_DYNSYM:
            continue
        if not header["entsize"]:
            continue
        strtab = headers[header["link"]] if header["link"] < len(headers) else None
        if not strtab:
            continue
        count = header["size"] // header["entsize"]
        for index in range(count):
            offset = header["offset"] + index * header["entsize"]
            if offset + 16 > len(image.image):
                break
            st_name, st_value, st_size, st_info, st_other, st_shndx = \
                struct.unpack_from("<IIIBBH", image.image, offset)
            if (st_info & 0xF) != STT_OBJECT or not st_value:
                continue
            name = _cstr(image.image, strtab["offset"] + st_name)
            if not name.startswith("_ZTV"):
                continue
            cls = _vtable_class(name)
            if not cls:
                continue
            slots: list[int] = []
            cursor = st_value + 8
            for _ in range(400):
                if cursor + 4 > len(image.image):
                    break
                value = struct.unpack_from("<I", image.image, cursor)[0]
                if not value:
                    break
                slots.append(targets.get(cursor, value))
                cursor += 4
            if slots:
                out[cls] = slots
    return out


def _vtable_class(mangled: str) -> str:
    """``_ZTV6Packet`` -> ``Packet``; ``_ZTVN3Foo3BarE`` -> ``Foo::Bar``.

    A vtable symbol spells its class directly, so it is read here rather
    than through the general demangler: the general one is written for
    function names and would stop at the first length-prefixed component
    of a nested class.
    """
    body = mangled[4:] if mangled.startswith("_ZTV") else mangled[3:]
    if not body:
        return ""
    if body.startswith("N"):
        parts: list[str] = []
        cursor = 1
        while cursor < len(body):
            char = body[cursor]
            if char == "E":
                break
            if char.isdigit():
                end = cursor
                while end < len(body) and body[end].isdigit():
                    end += 1
                length = int(body[cursor:end])
                parts.append(body[end:end + length])
                cursor = end + length
                continue
            cursor += 1
        return "::".join(p for p in parts if p)
    length = 0
    cursor = 0
    while cursor < len(body) and body[cursor].isdigit():
        length = length * 10 + int(body[cursor])
        cursor += 1
    if not length:
        return ""
    return body[cursor:cursor + length]


register(ELFImage)
