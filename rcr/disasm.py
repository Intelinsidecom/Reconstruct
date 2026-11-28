"""Disassembly for the exported functions.

The export gives a worker three files per function: the decompiled C,
the disassembly, and an empty C++ file to fill in.  The disassembly has
to be *real*: it is what the worker is trying to reproduce, and a
placeholder tells them nothing.

Capstone is used to decode the bytes that were already saved in the
``funcs.bytes`` column, so the disassembly is exactly the bytes the
analysis found, not a re-read of the binary that might disagree with it.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Optional

from capstone import (CS_ARCH_ARM, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_32,
                       CS_MODE_64, CS_MODE_THUMB, Cs)

from .util import as_int_address, fmt_address


def disassembler(arch: str) -> Optional[Cs]:
    """A Capstone decoder for one architecture."""
    arch = (arch or "").lower()
    if arch in ("x64", "x86_64", "amd64"):
        return Cs(CS_ARCH_X86, CS_MODE_64)
    if arch in ("x86", "i386", "x86_32"):
        return Cs(CS_ARCH_X86, CS_MODE_32)
    if arch in ("armv7", "arm", "thumb"):
        return Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    if arch in ("arm64", "aarch64"):
        return Cs(CS_ARCH_ARM64, 0)
    return None


def function_asm(data: bytes, addr: str, arch: str,
                 name: str = "", size: int = 0,
                 comments: Optional[list[str]] = None,
                 annotate: Optional[Callable[[Any], str]] = None) -> str:
    """The disassembly of one function.

    ``addr`` is rcr's address: the image base plus the RVA, truncated to
    thirty two bits.  The bytes are the ones the analysis saved, so the
    addresses in the listing are the ones in the database.
    """
    lines: list[str] = []
    lines.append("; %s" % (name or ("sub_" + addr)))
    lines.append("; addr: 0x%s" % addr)
    if size:
        lines.append("; size: %d" % size)
    for comment in (comments or []):
        lines.append("; %s" % comment)
    lines.append("")

    if not data:
        lines.append("; no bytes recorded for this function")
        return "\n".join(lines) + "\n"

    md = disassembler(arch)
    if md is None:
        lines.append("; no disassembler for architecture %r" % arch)
        lines.append("; bytes: %s" % data.hex())
        return "\n".join(lines) + "\n"

    try:
        instructions = list(md.disasm(data, int(addr, 16)))
    except Exception as exc:
        lines.append("; disassembly failed: %s" % exc)
        lines.append("; bytes: %s" % data.hex())
        return "\n".join(lines) + "\n"

    if not instructions:
        lines.append("; the bytes at this address do not decode")
        lines.append("; bytes: %s" % data.hex())
        return "\n".join(lines) + "\n"

    last_end: int | None = None
    for instruction in instructions:
        operand = instruction.op_str
        raw = instruction.bytes.hex()
        line = "%08x  %-24s %s %s" % (
            instruction.address, raw, instruction.mnemonic, operand)
        if annotate is not None:
            try:
                note = annotate(instruction)
            except Exception:
                note = ""
            if note:
                line += "  ; " + note
        lines.append(line)
        last_end = instruction.address + len(instruction.bytes)

    if last_end is not None:
        consumed = last_end - int(addr, 16)
        if 0 <= consumed < len(data):
            tail = data[consumed:]
            lines.append("; %d trailing byte(s) do not decode: %s" %
                         (len(tail), tail.hex()))
    return "\n".join(lines) + "\n"


def batch_asm(rows: list[tuple[str, bytes]], arch: str,
              progress: Optional[Callable[[int, int], None]] = None,
              ) -> dict[str, str]:
    """Disassemble many functions at once.

    One Capstone object is reused for all of them: creating one per
    function costs more than the decoding does.
    """
    md = disassembler(arch)
    out: dict[str, str] = {}
    if md is None:
        return out
    total = len(rows)
    for index, (addr, data) in enumerate(rows):
        try:
            instructions = list(md.disasm(data, int(addr, 16)))
        except Exception:
            instructions = []
        lines = []
        for instruction in instructions:
            lines.append("%08x  %-24s %s %s" % (
                instruction.address, instruction.bytes.hex(),
                instruction.mnemonic, instruction.op_str))
        out[addr] = "\n".join(lines) + ("\n" if lines else "")
        if progress and index % 2000 == 0:
            progress(index, total)
    return out
