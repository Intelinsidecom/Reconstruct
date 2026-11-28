"""Function discovery: split the executable's code into functions.

The algorithm is recursive descent over the instruction stream, the approach
RoConstruct proved out on the 2007-2012 desktop clients:

  * seeds come from the entry point, from pointers that live outside .text but
    point into it (vtables, callback tables), and from MSVC's 16-byte function
    alignment (a 16-aligned address preceded by int3 padding)
  * from a seed we walk forward one instruction at a time; direct call targets,
    code pointers stored in the stream, and switch jump tables become new seeds
  * a global "seen" set means every instruction is decoded at most once, so the
    whole pass is linear in the size of .text rather than in the seed count
  * each extent is then classified: real code, compiler-generated stub, import
    thunk, this-pointer adjustor, EH funclet, or garbage

Only "code" functions are Roblox's own logic. Everything else is skipped when
counting coverage, but kept in the database because it is useful context.
"""

from __future__ import annotations

import bisect
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Iterable

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

from ..platform import BinaryImage

# Function termination patterns per architecture
STOP_X86 = {"ret", "retf", "int3", "hlt", "ud2"}
STOP_ARM = {"bx", "blx"}  # bx lr, bx pc, blx lr, blx pc
STOP_ARM_POP_REGS = {"pc", "lr"}  # pop {pc}, pop {lr}

STOP = STOP_X86  # default, will be overridden per image

# How many bytes are decoded per capstone call while walking the code.
WINDOW = 64

# How many decoded instructions are remembered.  A large image has
# millions of instructions, and remembering every one of them takes
# more memory than the machine has.  The cache works because a window
# is decoded once and the instructions in it are reused; once the
# window is old enough that nothing will ask for it again, it is
# dropped.
CACHE_LIMIT = 200_000

# Compiler-generated shapes. Matched against the operand-independent shape of
# a function, so a name is never required.
GENERATED = [re.compile(pattern) for pattern in (
    # __ehhandler$: security cookie check, then jump to __CxxFrameHandler3
    r"^mov edx, dword ptr \[esp \+ 8\] ; lea eax, \[edx [+-] \w+\] ; .*xor ecx, eax ; call N ; mov eax, N ; jmp N$",
    # scalar deleting destructor (??_G)
    r"^push esi ; mov esi, ecx ; (mov dword ptr \[esi\], N ; )?call (dword ptr \[N\]|N) ; test byte ptr \[esp \+ 8\], 1 ; "
    r"je N ; push esi ; call (dword ptr \[N\]|N) ; add esp, 4 ; mov eax, esi ; pop esi ; ret 4$",
    r"^test byte ptr \[esp \+ 4\], 1 ; push esi ; mov esi, ecx ; mov dword ptr \[esi\], N ; je N ; push esi ; "
    r"call (dword ptr \[N\]|N) ; add esp, 4 ; mov eax, esi ; pop esi ; ret 4$",
    # static-local guard reset in unwind code: $S &= ~bit
    r"^mov eax, dword ptr \[N\] ; and eax, N ; mov dword ptr \[N\], eax ; ret$",
    # EH-guarded dynamic initializer of a global object
    r"^mov eax, dword ptr fs:\[0\] ; push -1 ; push N ; push eax ; mov dword ptr fs:\[0\], esp ; mov ecx, N ; .* ; "
    r"mov dword ptr fs:\[0\], ecx ; add esp, \w+ ; ret$",
)]

# Linker and compiler thunks no source can produce.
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

    @property
    def end(self) -> int:
        return self.addr + self.size


def disassembler(arch: str) -> Cs:
    """Capstone configured for the image's architecture."""
    if arch == "x64":
        from capstone import CS_MODE_64
        return Cs(CS_ARCH_X86, CS_MODE_64)
    if arch in ("arm", "armv7"):
        from capstone import CS_ARCH_ARM, CS_MODE_THUMB
        return Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    if arch == "arm64":
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
        return Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return Cs(CS_ARCH_X86, CS_MODE_32)


# Operand-independent shape. Only hexadecimal immediates are generalised
# away; decimal ones are kept, because the generated-code patterns below
# depend on seeing "ret 4" and "push -1" as written.
SHAPE_HEX = re.compile(r"0x[0-9a-f]+")


def shape_string(instructions: Iterable[tuple[int, int, str, str]]) -> str:
    """Operand-independent instruction signature."""
    return " ; ".join(
        ("%s %s" % (mnemonic, SHAPE_HEX.sub("N", operands.lower()))).strip()
        for _, _, mnemonic, operands in instructions)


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

    if size <= 4 and not is_return(instructions[-1]):
        return "bad"  # tiny and never returns: data bytes, not code

    if shape is None:
        shape = shape_string(instructions)
    if any(pattern.search(shape) for pattern in GENERATED):
        return "gen"
    for kind, pattern in THUNKS:
        if pattern.search(shape):
            return kind

    first, last = instructions[0], instructions[-1]
    if len(instructions) == 1 and first[2] == "jmp" and first[3].startswith("dword ptr [0x"):
        return "thunk"
    if last[2] == "jmp" and len(instructions) == 2 and first[2] in ("sub", "add") \
            and first[3].startswith("ecx,"):
        return "adjustor"
    if "[ebp" in first[3] and not any(m == "push" and o == "ebp"
                                       for _, _, m, o in instructions):
        return "eh"
    if len(instructions) == 2 and first[2] == "mov" and first[3].startswith("eax, 0x") \
            and last[2] == "jmp" and relocs == [1]:
        return "eh"
    return "code"


def find_functions(image: BinaryImage, seeds: Iterable[int] | None = None,
                   progress=None,
                   cache: dict[int, tuple[int, str, str]] | None = None,
                   ) -> list[Function]:
    """Recursive descent over .text. Returns functions sorted by address.

    The decode cache is filled in place so a later pass can reuse the
    instructions instead of disassembling the image a second time.
    """
    md = disassembler(image.arch)
    text_va = image.text_va
    text_end = image.text_end
    code = image.text_bytes
    relocs = image.relocs
    reloc_set = set(relocs)
    end = text_va + len(code)

    def read_dword(va: int) -> int:
        offset = va - text_va
        if offset < 0 or offset + 4 > len(code):
            return 0
        return int.from_bytes(code[offset:offset + 4], "little")

    starts: set[int] = set()
    if seeds is None:
        starts.update(discover_seeds(image, relocs))
    else:
        starts.update(seeds)

    # MSVC aligns functions to 16 after int3 padding, so an aligned non-cc byte
    # after a cc byte is very likely a function entry.
    for index in range(16, len(code), 16):
        if code[index - 1] == 0xCC and code[index] != 0xCC:
            candidate = text_va + index
            if candidate not in reloc_set:
                starts.add(candidate)

    starts = {value for value in starts if text_va <= value < end}
    seen: set[int] = set()
    calls: set[int] = set()
    work: list[int] = list(starts)

    # Helper to check if an address looks like a function start
    def looks_like_code(addr: int) -> bool:
        offset = addr - text_va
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

    # Capstone is called once per instruction if the instruction is decoded in
    # isolation, and that dominates the runtime of a multi-megabyte image.
    # Decoding a small window at a time and remembering the result turns the
    # pass into a handful of batched calls; the answers are identical because
    # an instruction decoded at a given address always has the same bytes.
    if cache is None:
        cache = {}

    # The cache is bounded.  A large image has millions of instructions,
    # and remembering every one of them takes more memory than the
    # machine has.  The cache works because a window is decoded once and
    # the instructions in it are reused; once the window is old enough
    # that nothing will ask for it again, it is dropped.  The bound is
    # generous enough that the reuse still happens and small enough that
    # the memory stays flat.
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

    def decode_at(address: int) -> tuple[int, str, str] | None:
        entry = cache.get(address)
        if entry is not None:
            return entry
        offset = address - text_va
        if offset < 0 or offset >= len(code):
            return None
        for decoded, size, mnemonic, operands in md.disasm_lite(
                code[offset:offset + WINDOW], address):
            remember(decoded, (size, mnemonic, operands))
        entry = cache.get(address)
        if entry is not None:
            return entry
        # Try address+2 for Thumb 32-bit instruction alignment issues
        if address + 2 < end:
            entry2 = cache.get(address + 2)
            if entry2 is not None:
                return entry2
            offset2 = address + 2 - text_va
            if offset2 >= 0 and offset2 < len(code):
                for decoded, size, mnemonic, operands in md.disasm_lite(
                        code[offset2:offset2 + WINDOW], address + 2):
                    remember(decoded, (size, mnemonic, operands))
                entry2 = cache.get(address + 2)
                if entry2 is not None:
                    return entry2
        return None

    while work:
        address = work.pop()
        while text_va <= address < end and address not in seen:
            instruction = decode_at(address)
            if instruction is None:
                starts.discard(address)
                break
            seen.add(address)
            size, mnemonic, operands = instruction

            # A relocated pointer inside the instruction may be a code pointer.
            for probe in range(address, address + size - 3):
                if probe not in reloc_set:
                    continue
                target = read_dword(probe)
                if not text_va <= target < end:
                    continue
                if mnemonic == "jmp" and "[" in operands:
                    # jmp [idx*4 + table]: follow the relocation chain
                    cursor = target
                    while cursor in reloc_set and text_va <= read_dword(cursor) < end:
                        work.append(read_dword(cursor))
                        cursor += 4
                elif "[" not in operands.split(",")[-1]:
                    starts.add(target)
                    work.append(target)

            if mnemonic == "call" and operands.startswith("0x"):
                target = int(operands, 16)
                if text_va <= target < end:
                    starts.add(target)
                    work.append(target)
                    calls.add(address)
            elif mnemonic.startswith(("j", "loop")):
                if operands.startswith("0x"):
                    work.append(int(operands, 16))
                if mnemonic == "jmp":
                    break
            # ARM/Thumb unconditional branch: b, b.w (like x86 jmp)
            elif mnemonic in ("b", "b.w") and not operands.startswith(("l", "e", "n", "g", "h", "i", "s", "c", "v")):
                # b<cond> are conditional branches, don't break
                # b and b.w are unconditional
                if operands.startswith("0x"):
                    work.append(int(operands, 16))
                # Add fallthrough address as potential function start if it looks like code
                next_addr = address + size
                next_addr = (next_addr + 1) & ~1
                if text_va <= next_addr < end and next_addr not in seen and looks_like_code(next_addr):
                    starts.add(next_addr)
                    work.append(next_addr)
                break

            # ARM/Thumb termination: bx lr, bx pc, blx lr, blx pc, pop {pc}, pop {lr}
            elif mnemonic in STOP_ARM:
                op = operands.strip()
                if op in ("lr", "pc") or op.startswith(("lr,", "pc,")):
                    # Add address after return as potential function start if it looks like code
                    next_addr = address + size
                    # Align to 2-byte boundary for Thumb
                    next_addr = (next_addr + 1) & ~1
                    if text_va <= next_addr < end and next_addr not in seen and looks_like_code(next_addr):
                        starts.add(next_addr)
                        work.append(next_addr)
                    break
            elif mnemonic == "pop":
                # pop {pc} or pop {lr} or pop {..., pc} or pop {..., lr}
                op = operands.strip()
                if "pc" in op or "lr" in op:
                    # Add address after return as potential function start if it looks like code
                    next_addr = address + size
                    # Align to 2-byte boundary for Thumb
                    next_addr = (next_addr + 1) & ~1
                    if text_va <= next_addr < end and next_addr not in seen and looks_like_code(next_addr):
                        starts.add(next_addr)
                        work.append(next_addr)
                    break
            elif mnemonic in STOP_X86:
                break
            address += size

        if progress and len(seen) % 200000 == 0:
            progress(len(seen), len(work))

    order = sorted(value for value in starts if value in seen) + [end]
    call_sites = sorted(calls)
    functions: list[Function] = []
    for start, following in zip(order, order[1:]):
        body = code[start - text_va:following - text_va].rstrip(b"\xcc")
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
    return functions



def instructions_for(image: BinaryImage, cache: dict[int, tuple[int, str, str]],
                     function: Function,
                     md: Cs | None = None) -> list[tuple[int, int, str, str]]:
    """The decoded instructions of one function, taken from the shared cache.

    Falls back to a fresh decode when the descent never walked a byte, which
    happens for a handful of data islands inside .text.
    """
    if md is None:
        md = disassembler(image.arch)
    code = image.text_bytes
    out: list[tuple[int, int, str, str]] = []
    address = function.addr
    while address < function.end:
        entry = cache.get(address)
        if entry is None:
            offset = address - image.text_va
            if offset < 0 or offset >= len(code):
                break
            for decoded, size, mnemonic, operands in md.disasm_lite(
                    code[offset:offset + WINDOW], address):
                cache[decoded] = (size, mnemonic, operands)
            entry = cache.get(address)
            if entry is None:
                # Skip undecodable bytes (data island) - advance by 2 (Thumb alignment)
                # and try again, up to a limit
                # Track skipped bytes as "data" pseudo-instructions
                data_start = address
                skipped = 0
                while address < function.end:
                    entry2 = cache.get(address)
                    if entry2 is not None:
                        break
                    offset2 = address - image.text_va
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


def discover_seeds(image: BinaryImage, relocs: list[int]) -> list[int]:
    """Entry point, outside pointers into .text, and MSVC alignment padding."""
    seeds: set[int] = set()
    text_va = image.text_va
    text_end = image.text_end
    code = image.text_bytes

    if image.entry:
        seeds.add(image.entry)

    # Helper to check if an address looks like a function start (has prologue)
    def looks_like_code(addr: int) -> bool:
        offset = addr - text_va
        if offset < 0 or offset + 2 > len(code):
            return False
        # ARM Thumb requires 2-byte alignment
        if addr & 1:
            return False
        word = int.from_bytes(code[offset:offset+2], 'little')
        # ARM Thumb function prologue patterns:
        # push {fp, lr} / push {r4, lr} / push {..., lr} = 0xb5xx with bit 14 set
        # sub sp, #imm = 0xb0xx
        # movw = 0xf240 / 0xf2c0 (first half of 32-bit load)
        # b/w branch = 0xe000 / 0xf000
        if (word & 0xf800) == 0xb000:  # sub sp, #imm
            return True
        if (word & 0xfe00) == 0xb400:  # push (with lr bit possible)
            return True
        if (word & 0xf800) == 0xf000:  # b.w / blx / etc (32-bit thumb)
            return True
        if (word & 0xf800) == 0xe000:  # b (16-bit thumb)
            return True
        return False

    # Pointers stored outside .text that point into it: vtables and callback
    # tables are the usual home. But filter out pointers to data (IAT, etc.)
    for reloc in relocs:
        if text_va <= reloc < text_end:
            continue
        value = image.dword(reloc)
        if value is not None and text_va <= value < text_end:
            if looks_like_code(value):
                seeds.add(value)
    return sorted(seeds)


def reloc_sites_in(function: Function, relocs: list[int]) -> list[int]:
    """Relocation offsets relative to the function start."""
    low = bisect.bisect_left(relocs, function.addr)
    high = bisect.bisect_left(relocs, function.end)
    return [reloc - function.addr for reloc in relocs[low:high]]
