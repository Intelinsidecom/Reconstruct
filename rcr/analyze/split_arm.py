"""ARM-specific function splitting for Windows Phone 8.1 binaries.

This module handles the case where actual code resides in .rdata instead of .text,
which is common in ARM WP8.1 binaries.
"""

from dataclasses import dataclass, field
from typing import Iterable, Any
import bisect
import re
from collections import deque

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_ARCH_X86, CS_MODE_32

from ..platform import BinaryImage, Section

# Window size for batched disassembly
WINDOW = 64

# How many decoded instructions are remembered.  A large image has
# millions of instructions, and remembering every one of them takes
# more memory than the machine has.  The cache works because a window
# is decoded once and the instructions in it are reused; once the
# window is old enough that nothing will ask for it again, it is
# dropped.
CACHE_LIMIT = 200_000

# ARM/Thumb termination instructions
STOP_ARM = {"bx", "blx"}  # bx lr, bx pc, blx lr, blx pc
STOP_ARM_POP_REGS = {"pc", "lr"}  # pop {pc}, pop {lr}
STOP_X86 = {"ret", "iret", "sysret", "jmp"}

# Thunk patterns (x86 specific)
THUNKS = [(kind, re.compile(pattern)) for kind, pattern in (
    ("thunk", r"^jmp dword ptr \[N\]( ; jmp dword ptr \[N\])+$"),
    ("thunk", r"^mov eax, dword ptr \[(ecx|esp \+ 4)\] ; jmp dword ptr \[eax( \+ \w+)?\]$"),
    ("adjustor", r"^sub dword ptr \[esp \+ 4\], \w+ ; jmp N$"),
    ("adjustor", r"^sub ecx, dword ptr \[ecx - 4\] ; sub ecx, \w+ ; jmp N$"),
)]


@dataclass
class Function:
    addr: int
    size: int
    kind: str = "code"
    head: bytes = b""
    relocs: list[int] = field(default_factory=list)
    calls: int = 0
    call_targets: list[int] = field(default_factory=list)
    callers: list[int] = field(default_factory=list)
    shape: str = ""
    unit: str = ""
    siblings: list[int] = field(default_factory=list)
    branches: int = 0
    constants: list[int] = field(default_factory=list)
    calling_convention: str = "caller"
    stack_args: list[int] = field(default_factory=list)
    this_reads: list[int] = field(default_factory=list)
    this_writes: list[int] = field(default_factory=list)
    global_reads: list[int] = field(default_factory=list)
    global_writes: list[int] = field(default_factory=list)
    virtual_slots: list[int] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    external_calls: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    data_refs: list[int] = field(default_factory=list)
    file_refs: list[dict[str, Any]] = field(default_factory=list)
    func_names: list[str] = field(default_factory=list)
    rtti: dict[str, Any] = field(default_factory=dict)
    frame_size: int = 0
    
    @property
    def end(self) -> int:
        return self.addr + self.size


def disassembler(arch: str) -> Cs:
    """Create a Capstone disassembler for the given architecture."""
    if arch == "armv7":
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = False
        return md
    elif arch in ("x86", "x86_64"):
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = False
        return md
    else:
        raise ValueError(f"Unsupported architecture: {arch}")


def get_executable_sections(image: BinaryImage) -> list[Section]:
    """Get all sections that contain executable code.
    
    For ARM WP8.1, code may be in .rdata even though it's not marked executable.
    """
    sections = []
    for section in image.sections:
        if section.executable:
            sections.append(section)
        # ARM WP8.1: .rdata contains actual game code
        elif image.arch == "armv7" and section.name == ".rdata":
            sections.append(section)
    return sections


def find_functions(image: BinaryImage, seeds: Iterable[int] | None = None,
                   progress=None,
                   cache: dict[int, tuple[int, str, str]] | None = None,
                   ) -> list[Function]:
    """Recursive descent over all executable sections. Returns functions sorted by address."""
    md = disassembler(image.arch)
    relocs = image.relocs
    reloc_set = set(relocs)
    
    # Get all executable sections (including .rdata for ARM)
    sections = get_executable_sections(image)
    if not sections:
        # Fallback to just .text
        if image.text:
            sections = [image.text]
    
    # Build combined code view and address ranges
    section_ranges = []  # list of (start_va, end_va, section)
    for section in sections:
        offset = section.va - image.base
        section_code = image.image[offset:offset + section.vsize]
        if section_code:
            section_ranges.append((section.va, section.va + section.vsize, section, section_code))
    
    # Discover seeds across all executable sections
    starts: set[int] = set()
    if seeds is None:
        starts.update(discover_seeds(image, relocs, sections))
    else:
        starts.update(seeds)
    
    # MSVC aligns functions to 16 after int3 padding
    for sec_start, sec_end, section, code in section_ranges:
        for index in range(16, len(code), 16):
            if code[index - 1] == 0xCC and code[index] != 0xCC:
                candidate = sec_start + index
                if candidate not in reloc_set:
                    starts.add(candidate)

    # An ARM image has no padding between its functions that a splitter
    # could use to tell them apart, but it keeps an unwind table that
    # lists every function's start and its size.  That table is the
    # function list, so it is used instead of the padding rule.
    unwind = image.metadata.get("pdata") or []
    if unwind:
        return _split_from_unwind(image, unwind, md, section_ranges,
                                  relocs, reloc_set, progress, cache)

    # Filter starts to valid ranges
    valid_starts = set()
    for start in starts:
        for sec_start, sec_end, _, _ in section_ranges:
            if sec_start <= start < sec_end:
                valid_starts.add(start)
                break
    starts = valid_starts
    
    seen: set[int] = set()
    calls: set[int] = set()
    work: list[int] = list(starts)
    
    # Helper to get code bytes for an address
    def get_section_info(addr: int):
        for sec_start, sec_end, section, code in section_ranges:
            if sec_start <= addr < sec_end:
                return sec_start, sec_end, section, code
        return None, None, None, None
    
    # Helper to check if an address looks like a function start
    def looks_like_code(addr: int) -> bool:
        sec_start, sec_end, section, code = get_section_info(addr)
        if not code:
            return False
        offset = addr - sec_start
        if offset < 0 or offset + 2 > len(code):
            return False
        # ARM Thumb requires 2-byte alignment
        if addr & 1:
            return False
        word = int.from_bytes(code[offset:offset+2], 'little')
        # ARM Thumb function prologue patterns:
        if (word & 0xf800) == 0xb000:  # sub sp, #imm
            return True
        if (word & 0xfe00) == 0xb400:  # push (with lr bit possible)
            return True
        if (word & 0xf800) == 0xf000:  # b.w / blx / etc (32-bit thumb)
            return True
        if (word & 0xf800) == 0xe000:  # b (16-bit thumb)
            return True
        return False
    
    if cache is None:
        cache = {}
    
    def decode_at(address: int) -> tuple[int, str, str] | None:
        entry = cache.get(address)
        if entry is not None:
            return entry
        sec_start, sec_end, section, code = get_section_info(address)
        if not code:
            return None
        offset = address - sec_start
        if offset < 0 or offset >= len(code):
            return None
        for decoded, size, mnemonic, operands in md.disasm_lite(
                code[offset:offset + WINDOW], address):
            cache[decoded] = (size, mnemonic, operands)
        entry = cache.get(address)
        if entry is not None:
            return entry
        # Try address+2 for Thumb 32-bit instruction alignment issues
        if address + 2 < sec_end:
            entry2 = cache.get(address + 2)
            if entry2 is not None:
                return entry2
            offset2 = address + 2 - sec_start
            if offset2 >= 0 and offset2 < len(code):
                for decoded, size, mnemonic, operands in md.disasm_lite(
                        code[offset2:offset2 + WINDOW], address + 2):
                    cache[decoded] = (size, mnemonic, operands)
                entry2 = cache.get(address + 2)
                if entry2 is not None:
                    return entry2
        return None
    
    while work:
        address = work.pop()
        sec_start, sec_end, section, code = get_section_info(address)
        if not code:
            continue
        while sec_start <= address < sec_end and address not in seen:
            seen.add(address)
            entry = decode_at(address)
            if entry is None:
                # Skip undecodable bytes
                address += 2
                continue
            size, mnemonic, operands = entry
            
            if mnemonic == "call" and operands.startswith("0x"):
                target = int(operands, 16)
                # Check if target is in any executable section
                for ts, te, _, _ in section_ranges:
                    if ts <= target < te:
                        starts.add(target)
                        work.append(target)
                        break
                calls.add(address)
            elif mnemonic.startswith(("j", "loop")):
                if operands.startswith("0x"):
                    work.append(int(operands, 16))
                if mnemonic == "jmp":
                    break
            # ARM/Thumb branch and link: bl / bl.w (function call)
            elif mnemonic in ("bl", "bl.w") or (mnemonic == "blx" and operands.startswith("0x")):
                if operands.startswith("0x"):
                    target = int(operands, 16)
                    # Check if target is in any executable section
                    for ts, te, _, _ in section_ranges:
                        if ts <= target < te:
                            starts.add(target)
                            work.append(target)
                            break
                # Continue to fallthrough (next instruction after call)
            # ARM/Thumb unconditional branch: b, b.w - these are jumps (goto), not calls
            elif mnemonic in ("b", "b.w") and not operands.startswith(("l", "e", "n", "g", "h", "i", "s", "c", "v")):
                # b<cond> are conditional branches, don't break
                # b and b.w are unconditional - follow target ONLY, don't fall through
                if operands.startswith("0x"):
                    target = int(operands, 16)
                    # Check if target is in any executable section
                    for ts, te, _, _ in section_ranges:
                        if ts <= target < te:
                            starts.add(target)
                            work.append(target)
                            break
                # Unconditional branch terminates this function - don't fall through
                break
            
            # ARM/Thumb termination: bx lr, bx pc, blx lr, blx pc, pop {pc}, pop {lr}
            elif mnemonic in STOP_ARM:
                op = operands.strip()
                if op in ("lr", "pc") or op.startswith(("lr,", "pc,")):
                    # Add address after return as potential function start if it looks like code
                    next_addr = address + size
                    next_addr = (next_addr + 1) & ~1
                    if looks_like_code(next_addr):
                        starts.add(next_addr)
                        work.append(next_addr)
                    break
            elif mnemonic == "pop":
                # pop {pc} or pop {lr} or pop {..., pc} or pop {..., lr}
                op = operands.strip()
                if "pc" in op or "lr" in op:
                    # Add address after return as potential function start if it looks like code
                    next_addr = address + size
                    next_addr = (next_addr + 1) & ~1
                    if looks_like_code(next_addr):
                        starts.add(next_addr)
                        work.append(next_addr)
                    break
            elif mnemonic in STOP_X86:
                break
            address += size
    
    if progress and len(seen) % 200000 == 0:
        progress(len(seen), len(work))
    
    # Build sorted list of function starts
    call_sites = sorted(calls)
    functions: list[Function] = []
    
    # Group seeds by section
    for sec_start, sec_end, section, code in section_ranges:
        section_starts = sorted([s for s in starts if sec_start <= s < sec_end])
        for i, start in enumerate(section_starts):
            following = section_starts[i + 1] if i + 1 < len(section_starts) else sec_end
            body = code[start - sec_start:following - sec_start].rstrip(b"\xcc")
            if not body:
                continue
            stop = start + len(body)
            low = bisect.bisect_left(relocs, start)
            high = bisect.bisect_left(relocs, stop)
            function = Function(addr=start, size=len(body))
            function.head = body[:4]
            function.relocs = [reloc - start for reloc in relocs[low:high]]
            function.calls = (bisect.bisect_left(call_sites, stop)
                              - bisect.bisect_left(call_sites, start))
            functions.append(function)
    
    # Sort all functions by address
    functions.sort(key=lambda f: f.addr)
    return functions


def _split_from_unwind(image: BinaryImage,
                       unwind: list[tuple[int, int]],
                       md: Cs,
                       section_ranges: list,
                       relocs: list[int],
                       reloc_set: set[int],
                       progress=None,
                       cache: dict[int, tuple[int, str, str]] | None = None,
                       ) -> list[Function]:
    """The functions of an ARM image, taken from its unwind table.

    An ARM image keeps an unwind table that lists every function's
    start and its size.  That is the authoritative function list: an
    ARM image has no padding between its functions that a splitter
    could use to tell them apart, so without the table the splitter
    merges thousands of functions into one.

    Each function is still walked, so that its calls and its
    relocations are known.  A call target that is not in the table is
    added: some functions are too small to need an unwind record.
    """
    if cache is None:
        cache = {}

    cache_limit = CACHE_LIMIT
    # The order in which the instructions were decoded, so that the
    # oldest can be dropped when the cache is full.  A deque drops
    # from the front in constant time; a list would copy itself on
    # every insertion once it was full, which turned the split into a
    # crawl.
    cache_order: deque[int] = deque()

    def remember(address: int, value: tuple[int, str, str]) -> None:
        cache[address] = value
        cache_order.append(address)
        if len(cache_order) > cache_limit:
            for _ in range(len(cache_order) - cache_limit):
                cache.pop(cache_order.popleft(), None)

    def section_info(addr: int):
        for sec_start, sec_end, section, code in section_ranges:
            if sec_start <= addr < sec_end:
                return sec_start, sec_end, section, code
        return None, None, None, None

    def decode_at(address: int) -> tuple[int, str, str] | None:
        entry = cache.get(address)
        if entry is not None:
            return entry
        sec_start, sec_end, section, code = section_info(address)
        if not code:
            return None
        offset = address - sec_start
        if offset < 0 or offset >= len(code):
            return None
        for decoded, size, mnemonic, operands in md.disasm_lite(
                code[offset:offset + WINDOW], address):
            remember(decoded, (size, mnemonic, operands))
        entry = cache.get(address)
        if entry is not None:
            return entry
        # Try address+2 for Thumb 32-bit instruction alignment issues
        if address + 2 < sec_end:
            offset2 = address + 2 - sec_start
            if 0 <= offset2 < len(code):
                for decoded, size, mnemonic, operands in md.disasm_lite(
                        code[offset2:offset2 + WINDOW], address + 2):
                    remember(decoded, (size, mnemonic, operands))
                entry2 = cache.get(address + 2)
                if entry2 is not None:
                    return entry2
        return None

    def in_code(target: int) -> bool:
        for ts, te, _, _ in section_ranges:
            if ts <= target < te:
                return True
        return False

    # The table is the function list.  A Thumb function's address has
    # its low bit set, and the code is at the address without it.
    records: list[tuple[int, int]] = []
    for address, size in unwind:
        start = address & ~1
        if not in_code(start):
            continue
        records.append((start, size))
    records.sort()

    starts: set[int] = {start for start, _ in records}
    calls: list[int] = []
    # Every address a branch names.  A branch can land on a function
    # that has no unwind record, so these are the seeds for the
    # functions in the gaps between the records.
    branch_targets: set[int] = set()

    for index, (start, size) in enumerate(records):
        sec_start, sec_end, section, code = section_info(start)
        if not code:
            continue
        stop = min(start + size, sec_end)
        address = start
        while address < stop:
            instruction = decode_at(address)
            if instruction is None:
                address += 2
                continue
            insn_size, mnemonic, operands = instruction

            # A relocated pointer inside the instruction may be a code
            # pointer.
            for probe in range(address, address + insn_size - 3):
                if probe not in reloc_set:
                    continue
                target = int.from_bytes(
                    code[probe - sec_start:probe - sec_start + 4], "little")
                if not in_code(target):
                    continue
                if mnemonic == "jmp" and "[" in operands:
                    cursor = target
                    while cursor in reloc_set:
                        nxt = int.from_bytes(
                            code[cursor - sec_start:cursor - sec_start + 4],
                            "little")
                        if not in_code(nxt):
                            break
                        starts.add(nxt)
                        cursor += 4
                elif "[" not in operands.split(",")[-1]:
                    starts.add(target)

            if mnemonic == "call" and operands.startswith("0x"):
                target = int(operands, 16)
                if in_code(target):
                    starts.add(target)
                    calls.append(address)
            elif mnemonic in ("bl", "bl.w", "blx", "blx.w"):
                if operands.startswith("0x"):
                    target = int(operands, 16)
                    if in_code(target):
                        starts.add(target & ~1)
                        branch_targets.add(target & ~1)
                        calls.append(address)
            elif mnemonic in ("b", "b.w") and \
                    not operands.startswith(("l", "e", "n", "g", "h", "i",
                                             "s", "c", "v")):
                if operands.startswith("0x"):
                    target = int(operands, 16)
                    if in_code(target):
                        starts.add(target & ~1)
                        branch_targets.add(target & ~1)
                # The branch does not end the walk: the unwind table
                # says where the function ends, and a function can
                # have code after a branch, so the whole of it is
                # decoded.

            address += insn_size

        if progress and index % 2000 == 0:
            progress(index, len(records))

    # The unwind table only lists the functions that need unwind
    # information.  A leaf function that cannot throw has no record,
    # so it sits in a gap between two records.  The gaps are decoded
    # to find those functions: one starts where a branch lands, or
    # where the code saves the link register.
    gap_starts = _find_gap_functions(
        image, records, branch_targets, decode_at, in_code, section_info,
        progress=progress)
    starts.update(gap_starts)

    # The functions, in address order.  A function's size comes from
    # the unwind table, so it is exact rather than guessed.
    order = sorted(starts)
    call_sites = sorted(calls)
    functions: list[Function] = []
    sizes = dict(records)
    for start in order:
        size = sizes.get(start, 0)
        if not size:
            following = next((value for value in order if value > start), 0)
            if not following:
                continue
            size = following - start
        sec_start, sec_end, section, code = section_info(start)
        if not code:
            continue
        stop = min(start + size, sec_end)
        body = code[start - sec_start:stop - sec_start].rstrip(b"\xcc")
        if not body:
            continue
        low = bisect.bisect_left(relocs, start)
        high = bisect.bisect_left(relocs, stop)
        function = Function(addr=start, size=len(body))
        function.head = body[:4]
        function.relocs = [reloc - start for reloc in relocs[low:high]]
        function.calls = (bisect.bisect_left(call_sites, stop)
                          - bisect.bisect_left(call_sites, start))
        functions.append(function)

    if progress:
        progress(len(records), len(records))
    functions.sort(key=lambda f: f.addr)
    return functions


def _find_gap_functions(image: BinaryImage,
                        records: list[tuple[int, int]],
                        branch_targets: set[int],
                        decode_at,
                        in_code,
                        section_info,
                        progress=None) -> set[int]:
    """The functions that the unwind table does not list.

    An ARM image keeps an unwind record only for the functions that
    need unwind information.  A leaf function that cannot throw has
    no record, so it sits in a gap between two records.  The gaps
    hold real code -- often the code that loads a string -- and
    without this the analysis sees nothing there.

    A function in a gap starts in one of two ways: a branch lands on
    it, or it saves the link register, which is what a function does
    when it has to call something.  The two rules are used together,
    because neither alone finds every one.
    """
    starts: set[int] = set()
    if not records:
        return starts

    # The gaps: the space between one record and the next.
    gaps: list[tuple[int, int]] = []
    for index in range(len(records) - 1):
        gap_start = records[index][0] + records[index][1]
        gap_end = records[index + 1][0]
        if gap_end > gap_start:
            gaps.append((gap_start, gap_end))

    for gap_index, (gap_start, gap_end) in enumerate(gaps):
        sec_start, sec_end, section, code = section_info(gap_start)
        if not code:
            continue
        # A gap is usually small, but it can be a whole veneer table.
        if gap_end - gap_start > 0x10000:
            continue

        address = gap_start
        while address < gap_end:
            instruction = decode_at(address)
            if instruction is None:
                address += 2
                continue
            insn_size, mnemonic, operands = instruction

            # A branch that lands here says this is the start of a
            # function.
            if address in branch_targets:
                starts.add(address)

            # The code saves the link register: this is a function
            # that calls something.
            if mnemonic.startswith("push") and "lr" in operands:
                starts.add(address)

            # A branch inside the gap is another seed: the code it
            # skips to is a function too.
            if mnemonic in ("b", "b.w") and \
                    not operands.startswith(("l", "e", "n", "g", "h", "i",
                                             "s", "c", "v")):
                if operands.startswith("0x"):
                    target = int(operands, 16) & ~1
                    if gap_start <= target < gap_end:
                        branch_targets.add(target)

            address += insn_size

        if progress and gap_index % 2000 == 0:
            progress(gap_index, len(gaps))

    # Only the starts that are not already a recorded function are
    # new; the rest are known already.
    known = {start for start, _ in records}
    return starts - known


def instructions_for(image: BinaryImage, cache: dict[int, tuple[int, str, str]],
                     function: Function,
                     md: Cs | None = None) -> list[tuple[int, int, str, str]]:
    """The decoded instructions of one function, taken from the shared cache.
    
    Falls back to a fresh decode when the descent never walked a byte.
    """
    if md is None:
        md = disassembler(image.arch)
    
    # Find which section this function is in
    sec_start, sec_end, section, code = None, None, None, None
    for s in get_executable_sections(image):
        offset = s.va - image.base
        s_code = image.image[offset:offset + s.vsize]
        if s.va <= function.addr < s.va + s.vsize:
            sec_start, sec_end, section, code = s.va, s.va + s.vsize, s, s_code
            break
    
    if not code:
        return []
    
    out: list[tuple[int, int, str, str]] = []
    address = function.addr
    while address < function.end:
        entry = cache.get(address)
        if entry is None:
            offset = address - sec_start
            if offset < 0 or offset >= len(code):
                break
            for decoded, size, mnemonic, operands in md.disasm_lite(
                    code[offset:offset + WINDOW], address):
                cache[decoded] = (size, mnemonic, operands)
            entry = cache.get(address)
            if entry is None:
                # Skip undecodable bytes (data island) - advance by 2 (Thumb alignment)
                data_start = address
                skipped = 0
                while address < function.end:
                    entry2 = cache.get(address)
                    if entry2 is not None:
                        break
                    offset2 = address - sec_start
                    if offset2 < 0 or offset2 >= len(code):
                        break
                    for decoded, size, mnemonic, operands in md.disasm_lite(
                            code[offset2:offset2 + WINDOW], address):
                        cache[decoded] = (size, mnemonic, operands)
                    entry2 = cache.get(address)
                    if entry2 is not None:
                        break
                    address += 2
                    skipped += 2
                    if skipped > 64:  # limit to avoid infinite loop
                        break
                if skipped > 0:
                    out.append((data_start, skipped, "data", f"{skipped} bytes"))
                    continue
        size, mnemonic, operands = entry
        out.append((address, size, mnemonic, operands))
        address += size
    return out


def discover_seeds(image: BinaryImage, relocs: list[int], sections: list[Section] | None = None) -> list[int]:
    """Entry point, outside pointers into executable sections, and MSVC alignment padding."""
    seeds: set[int] = set()
    
    if sections is None:
        sections = get_executable_sections(image)
    
    # Build section ranges
    section_ranges = []
    for section in sections:
        offset = section.va - image.base
        section_code = image.image[offset:offset + section.vsize]
        if section_code:
            section_ranges.append((section.va, section.va + section.vsize, section, section_code))
    
    if image.entry:
        seeds.add(image.entry)
    
    # Helper to check if an address looks like a function start (has prologue)
    def looks_like_code(addr: int) -> bool:
        for sec_start, sec_end, _, code in section_ranges:
            if sec_start <= addr < sec_end:
                offset = addr - sec_start
                if offset < 0 or offset + 2 > len(code):
                    return False
                # ARM Thumb requires 2-byte alignment
                if addr & 1:
                    return False
                word = int.from_bytes(code[offset:offset+2], 'little')
                if (word & 0xf800) == 0xb000:  # sub sp, #imm
                    return True
                if (word & 0xfe00) == 0xb400:  # push (with lr bit possible)
                    return True
                if (word & 0xf800) == 0xf000:  # b.w / blx / etc (32-bit thumb)
                    return True
                if (word & 0xf800) == 0xe000:  # b (16-bit thumb)
                    return True
                return False
        return False
    
    # Scan executable sections for function prologues
    # ARM Thumb prologue patterns (NOT epilogues):
    # - sub sp, #imm (0xb080-0xb0ff) - stack ALLOCATION on entry
    # - push {lr} / push {r4, lr} / push {..., lr} (0xb5xx where bit 14=1) - frame SETUP
    # NOT:
    # - add sp, #imm (0xb000-0xb07f) - stack DEALLOCATION on exit (epilogue)
    # - pop {pc} / pop {lr} - frame TEARDOWN (epilogue)
    for sec_start, sec_end, section, code in section_ranges:
        # Skip .text for prologue scanning - it's too large and contains IAT thunks
        if section.name == ".text" and section.executable:
            continue
        # Scan for prologues at 2-byte aligned addresses
        for offset in range(0, len(code) - 2, 2):
            word = int.from_bytes(code[offset:offset+2], 'little')
            # push with LR bit set (0xb5xx = push {..., lr})
            # or push {r4, lr} etc. (0xb4xx where bit 14=1)
            if (word & 0xfe00) == 0xb400:
                if (word & 0x4000):  # LR bit is set
                    addr = sec_start + offset
                    seeds.add(addr)
            elif (word & 0xf800) == 0xb000:
                # sub sp, #imm: bit 7 must be 1 (0xb080-0xb0ff)
                if (word & 0x0080):
                    addr = sec_start + offset
                    seeds.add(addr)
    
    # Pointers stored outside .text that point into it: vtables and callback
    # tables are the usual home. But filter out pointers to data (IAT, etc.)
    for reloc in relocs:
        # Check if reloc is in a non-executable section
        reloc_in_exec = False
        for sec_start, sec_end, section, _ in section_ranges:
            if section.executable and sec_start <= reloc < sec_end:
                reloc_in_exec = True
                break
        if reloc_in_exec:
            continue
        value = image.dword(reloc)
        if value is not None:
            # Check if value points into any executable section
            for sec_start, sec_end, _, _ in section_ranges:
                if sec_start <= value < sec_end:
                    if looks_like_code(value):
                        seeds.add(value)
                    break
    return sorted(seeds)


def kind_of(instructions: list[tuple[int, int, str, str]], size: int,
            relocs: list[int], shape: str | None = None,
            head: bytes = b"") -> str:
    """Label a function from its instruction shape.

    'thunk' (import jump), 'adjustor' (this-pointer fixup + jmp), 'gen' (EH
    handler, deleting destructor, guard reset), 'eh' (unwind funclet), 'bad'
    (data, not code) or 'code'. Only 'code' counts toward progress.
    """
    if not instructions:
        return "bad"
    total_insn = sum(item[1] for item in instructions)
    if total_insn != size:
        # Allow up to 2 bytes of undecodable data per function
        if total_insn >= size - 2:
            # Tiny difference - could be alignment padding or data bytes
            pass
        else:
            return "bad"  # split mid-instruction or data: not a real function
    if len(instructions) == 1 and head[:1] == b"\xeb":
        return "bad"  # lone short jump: the tail of another function

    # ARM/Thumb termination: bx lr, bx pc, blx lr, blx pc, pop {pc}, pop {lr}
    def is_return(insn):
        mnemonic, operands = insn[2], insn[3]
        if mnemonic in ("bx", "blx"):
            return operands.strip() in ("lr", "pc")
        if mnemonic == "pop":
            return "pc" in operands or "lr" in operands
        return mnemonic.startswith("ret") or mnemonic.startswith("jmp")

    # Thunk: single unconditional branch to import
    if len(instructions) == 1:
        mnemonic, operands = instructions[0][2], instructions[0][3]
        if mnemonic in ("jmp", "b", "b.w") and operands.startswith("0x"):
            return "thunk"
    
    # Adjustor: this-pointer fixup followed by jmp
    if len(instructions) == 2:
        first_mnemonic, first_operands = instructions[0][2], instructions[0][3]
        second_mnemonic, second_operands = instructions[1][2], instructions[1][3]
        if first_mnemonic in ("sub", "add") and "ecx" in first_operands.lower() and \
           second_mnemonic in ("jmp", "b", "b.w") and second_operands.startswith("0x"):
            return "adjustor"
    
    # EH funclet / generated function: starts with push {lr} or similar
    # Only for very short functions that look like compiler-generated stubs
    if shape and shape.startswith("push") and len(instructions) < 10:
        return "gen"
    
    # Must end with a return instruction (or have one in the last few instructions)
    if not instructions[-1][2].startswith(("ret", "jmp")) and not is_return(instructions[-1]):
        # Check if the last few instructions contain a return
        found_return = False
        for insn in instructions[-5:]:
            if is_return(insn):
                found_return = True
                break
        if not found_return:
            # For ARM, if function is large and has a reasonable shape, might still be code
            # Check if it has a prologue and isn't just data
            if len(instructions) > 5 and shape and (shape.startswith("sub") or shape.startswith("push")):
                return "code"
            return "bad"
    
    return "code"


def shape_string(instructions: list[tuple[int, int, str, str]]) -> str:
    """Create a normalized instruction shape string."""
    if not instructions:
        return ""
    parts = []
    for _, size, mnemonic, operands in instructions:
        # Normalize operands
        norm = operands
        # Replace immediates with N
        norm = re.sub(r"#0x[0-9a-fA-F]+", "#N", norm)
        norm = re.sub(r"#\d+", "#N", norm)
        # Replace addresses with N
        norm = re.sub(r"0x[0-9a-fA-F]+", "N", norm)
        # Replace register offsets
        norm = re.sub(r"\[r(\d+), #\d+\]", "[r\\1, #N]", norm)
        parts.append(f"{mnemonic} {norm}")
    return " ; ".join(parts)