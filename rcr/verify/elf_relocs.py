"""Conservative relocation inference for ELF32 x86 target functions.

A linked Android x86 shared object has no useful ``.text`` relocation
records: the dynamic linker has already filled them in.  That does not mean
that the function has no link-time fields, though.  This module recognizes
the small, characteristic subset that can be recovered safely:

* the four-byte displacement of a direct ``call rel32``; and
* the PIC ``get_pc``/``add ebx, imm32`` prologue, followed by disp32 memory
  references based on the resulting GOT pointer.

The helper is deliberately strict.  Instructions are decoded with Capstone
at instruction boundaries (there is no raw scan for ``E8`` bytes), the
helper must have the expected bytes in the mapped final ELF, and the
computed EBX value must equal one of the linker's known GOT base
addresses.  EBX-relative fields are considered only while that base is
live, and linear decoding stops at an unconditional terminator.
"""

from __future__ import annotations

import struct
from typing import Any, Iterable, Optional, Protocol

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from capstone.x86 import (
        X86_INS_CALL,
        X86_OP_IMM,
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_EBX,
    )
except Exception:  # pragma: no cover - Capstone is a runtime dependency
    CS_ARCH_X86 = CS_MODE_32 = None
    Cs = None
    X86_INS_CALL = X86_OP_IMM = X86_OP_MEM = X86_OP_REG = X86_REG_EBX = None


# GCC's i386 get-PC thunk used by the EBX-based PIC pattern.  The analogous
# EAX helper is intentionally not accepted: it cannot establish the EBX GOT
# base used by the following instruction.
PIC_HELPER_PATTERNS = (
    bytes.fromhex("8b1c24c3"),  # mov ebx, [esp]; ret
)

_MASK32 = 0xFFFFFFFF
_MAX_HELPER_PREFIX = 32

# Legacy prefixes which may precede a 32-bit ModR/M instruction.  This is
# only a fallback for Capstone 5, whose X86OpMem does not expose the
# disp_offset/disp_size fields added in newer Capstone releases.
_LEGACY_PREFIXES = frozenset({
    0x66, 0x67, 0xF0, 0xF2, 0xF3,
    0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65,
})


class MappedImage(Protocol):
    """The small part of :class:`ELFImage` needed by the inference helper."""

    base: int

    def read(self, va: int, size: int) -> bytes:
        ...


def _read_mapped(image: Any, va: int, size: int) -> bytes:
    """Read a mapped range from an ELFImage-like object or raw bytes."""
    if size <= 0:
        return b""
    if isinstance(image, (bytes, bytearray, memoryview)):
        offset = int(va)
        data = bytes(image)
        if offset < 0 or offset >= len(data):
            return b""
        return data[offset:offset + size]

    reader = getattr(image, "read", None)
    if reader is None:
        return b""
    # ELFImage.read already applies the image base and returns the mapped
    # range itself; it is not a whole-image buffer.
    return bytes(reader(va, size))


def _decode_x86_32(code: bytes, address: int) -> list[Any]:
    if Cs is None or CS_ARCH_X86 is None or CS_MODE_32 is None:
        return []
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    try:
        return list(decoder.disasm(code, address & _MASK32))
    except Exception:
        return []


def _is_direct_rel32_call(instruction: Any) -> bool:
    """Whether an instruction is exactly ``call rel32``."""
    if (X86_INS_CALL is None or instruction.id != X86_INS_CALL
            or len(instruction.bytes) != 5 or instruction.bytes[0] != 0xE8):
        return False
    operands = instruction.operands
    return bool(operands and operands[0].type == X86_OP_IMM)


def _call_target(instruction: Any) -> int:
    """The 32-bit target of a direct rel32 call."""
    displacement = struct.unpack_from("<i", bytes(instruction.bytes), 1)[0]
    return (int(instruction.address) + int(instruction.size) + displacement) & _MASK32


def _helper_has_pic_pattern(image: Any, target: int) -> bool:
    """Whether the mapped bytes at *target* are a canonical PIC helper.

    Only a sequence of decoded NOP instructions may precede the canonical
    four-byte pattern.  Looking for the pattern anywhere in a large mapped
    image would make an unrelated call look like a get-PC thunk.
    """
    blob = _read_mapped(image, target, _MAX_HELPER_PREFIX + 4)
    if len(blob) < 4:
        return False

    cursor = 0
    while cursor + 4 <= len(blob):
        if blob[cursor:cursor + 4] in PIC_HELPER_PATTERNS:
            return True

        # Decode the prefix at instruction boundaries.  This accepts both
        # one-byte NOPs and the multi-byte alignment NOPs emitted by GCC.
        if Cs is None or CS_ARCH_X86 is None or CS_MODE_32 is None:
            return False
        decoder = Cs(CS_ARCH_X86, CS_MODE_32)
        try:
            decoded = list(decoder.disasm(blob[cursor:], target + cursor, count=1))
        except Exception:
            return False
        if not decoded or decoded[0].mnemonic != "nop":
            return False
        cursor += int(decoded[0].size)
        if cursor > _MAX_HELPER_PREFIX:
            return False
    return False


def _add_ebx_imm32(instruction: Any) -> Optional[int]:
    """Return the immediate offset of ``add ebx, imm32``, if exact.

    In 32-bit x86 this instruction has the fixed ``81 c3 imm32`` encoding,
    so the immediate is the final four bytes of the instruction.
    """
    if instruction.mnemonic != "add" or len(instruction.operands) < 2:
        return None
    destination, immediate = instruction.operands[:2]
    raw = bytes(instruction.bytes)
    if (destination.type != X86_OP_REG or destination.reg != X86_REG_EBX
            or immediate.type != X86_OP_IMM or len(raw) != 6
            or raw[0] != 0x81 or raw[1] != 0xC3):
        return None
    return len(raw) - 4


def _fallback_disp_location(raw: bytes) -> Optional[tuple[int, int]]:
    """Find a 32-bit x86 ModR/M displacement in an instruction encoding.

    Capstone 5 exposes the displacement value but not its byte offset or
    width.  Newer Capstone releases provide both fields, and the caller
    uses those directly.  This conservative encoder fallback keeps the
    helper usable with the minimum supported Capstone version.
    """
    cursor = 0
    while cursor < len(raw) and raw[cursor] in _LEGACY_PREFIXES:
        cursor += 1
    if cursor >= len(raw):
        return None

    # Skip the opcode.  0F 38/0F 3A are the three-byte opcode families.
    if raw[cursor] == 0x0F:
        cursor += 1
        if cursor < len(raw) and raw[cursor] in (0x38, 0x3A):
            cursor += 1
        cursor += 1
    else:
        cursor += 1
    if cursor >= len(raw):
        return None

    modrm = raw[cursor]
    cursor += 1
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    if mod == 3:
        return None

    if rm == 4:
        if cursor >= len(raw):
            return None
        sib = raw[cursor]
        cursor += 1
        if mod == 0 and (sib & 7) == 5:
            width = 4
        elif mod == 1:
            width = 1
        elif mod == 2:
            width = 4
        else:
            width = 0
    elif mod == 0 and rm == 5:
        width = 4
    elif mod == 1:
        width = 1
    elif mod == 2:
        width = 4
    else:
        width = 0

    if not width or cursor + width > len(raw):
        return None
    return cursor, width


def _memory_disp_location(instruction: Any, memory: Any) -> Optional[tuple[int, int]]:
    """Return ``(byte_offset, byte_width)`` for a memory displacement."""
    # Capstone 6 exposes these fields directly.  Prefer them whenever the
    # installed version provides them, including a disp8 width so the
    # caller can reject it explicitly.
    offset = getattr(memory, "disp_offset", None)
    width = getattr(memory, "disp_size", None)
    if isinstance(offset, int) and isinstance(width, int):
        if offset < 0 or width < 0 or offset + width > len(instruction.bytes):
            return None
        return offset, width
    return _fallback_disp_location(bytes(instruction.bytes))


def _is_known_got_base(base: int, got_bases: Iterable[int]) -> bool:
    """Whether *base* is one of the linker's known GOT base addresses."""
    return any(int(base) == int(candidate) for candidate in got_bases)


def _writes_ebx(instruction: Any) -> bool:
    """Whether an instruction overwrites EBX.

    Capstone's register-access data is authoritative when available.  The
    operand fallback covers older Capstone builds that do not implement
    ``regs_access`` for a particular instruction.
    """
    try:
        _read, written = instruction.regs_access()
        if X86_REG_EBX in written:
            return True
    except Exception:
        pass

    mnemonic = str(instruction.mnemonic or "").lower()
    operands = instruction.operands
    if not operands:
        return False
    destination = operands[0]
    if (destination.type == X86_OP_REG and destination.reg == X86_REG_EBX
            and mnemonic not in {"cmp", "test", "push", "call", "jmp"}):
        return True
    return False


def _is_unconditional_terminator(instruction: Any) -> bool:
    """Whether linear decoding must stop after this instruction."""
    mnemonic = str(instruction.mnemonic or "").lower()
    return mnemonic in {
        "ret", "retf", "iret", "hlt", "ud2", "int3", "jmp",
    }


def infer_elf32_x86_relocations(
    code: bytes,
    function_va: int,
    mapped_image: Any,
    got_bases: Iterable[int],
) -> dict[int, int]:
    """Infer the safe relocation fields in one ELF32 x86 function.

    ``function_va`` is the function's virtual address in the final ELF.
    ``mapped_image`` is an :class:`ELFImage` (or any object with the same
    ``base``/``read`` interface), and ``got_bases`` are the exact known
    virtual addresses of the linker's GOT bases.

    The returned map is function-relative and maps a displacement's byte
    offset to its width.  It is deliberately an inference result, not
    authoritative ELF relocation metadata.
    """
    if not code or Cs is None:
        return {}

    function_va = int(function_va) & _MASK32
    instructions = _decode_x86_32(bytes(code), function_va)
    if not instructions:
        return {}

    relocations: dict[int, int] = {}
    known_got_bases = frozenset(int(base) for base in got_bases)

    for index, instruction in enumerate(instructions):
        instruction_offset = int(instruction.address) - function_va
        if instruction_offset < 0 or instruction_offset >= len(code):
            continue
        # A linear decoder must not interpret bytes after an unconditional
        # terminator as instructions.  They may be padding or inline data.
        if _is_unconditional_terminator(instruction):
            break

        if not _is_direct_rel32_call(instruction):
            continue

        # Every direct rel32 call has a link-time displacement, even when
        # the call is not part of the recognized PIC prologue.
        relocations[instruction_offset + 1] = 4

        if index + 1 >= len(instructions):
            continue
        add = instructions[index + 1]
        if (int(add.address) != int(instruction.address) + int(instruction.size)):
            continue
        immediate_offset = _add_ebx_imm32(add)
        if immediate_offset is None:
            continue

        target = _call_target(instruction)
        if not _helper_has_pic_pattern(mapped_image, target):
            continue

        # The helper returns the address of the instruction after the call.
        # Adding the encoded immediate yields the EBX base used by the
        # function.  It must equal one of the linker's known GOT bases, not
        # merely point at an arbitrary interior GOT entry.
        return_address = (int(instruction.address) + int(instruction.size)) & _MASK32
        immediate = int(add.operands[1].imm) & _MASK32
        ebx_base = (return_address + immediate) & _MASK32
        if ebx_base not in known_got_bases:
            continue

        add_offset = int(add.address) - function_va
        relocations[add_offset + immediate_offset] = 4

        # Only disp32 memory references based on a still-live EBX are
        # fields in this pattern.  Stop at the first instruction that
        # overwrites EBX.  An 8-bit displacement is ordinary code and must
        # not be hidden by the relocation mask.
        for later in instructions[index + 2:]:
            if _is_unconditional_terminator(later):
                break
            if _writes_ebx(later):
                break
            for operand in later.operands:
                if operand.type != X86_OP_MEM or operand.mem.base != X86_REG_EBX:
                    continue
                location = _memory_disp_location(later, operand.mem)
                if location is None:
                    continue
                disp_offset, disp_size = location
                if disp_size != 4:
                    continue
                later_offset = int(later.address) - function_va
                relocations[later_offset + disp_offset] = 4

    return relocations
