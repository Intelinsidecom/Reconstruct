"""Analysis orchestration: image -> functions -> evidence -> rows.

The output of ``rcr analyze`` is a set of rows, one per function, each carrying
everything known about that function:

    address, size, kind          what and how big
    call graph                   who it calls, who calls it
    shape                        operand-independent instruction signature
    RTTI                         owning class, when the binary says so
    evidence                     strings, source file/line anchors, function names
    ABI hints                    this-pointer offsets, stack args, virtual slots

A row is the unit the aligner works on and the unit the agent is handed.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Iterable

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

from ..platform import BinaryImage
from . import evidence as evidence_module
from . import rtti as rtti_module

# Architecture-specific split modules
from .split import Function as X64Function, disassembler as x64_disassembler, find_functions as x64_find_functions, instructions_for as x64_instructions_for, kind_of as x64_kind_of, shape_string as x64_shape_string
from .split_arm import Function as ArmFunction, disassembler as arm_disassembler, find_functions as arm_find_functions, instructions_for as arm_instructions_for, kind_of as arm_kind_of, shape_string as arm_shape_string


def get_split_module(arch: str):
    """Get the appropriate split module for the architecture."""
    if arch == "armv7":
        return {
            "Function": ArmFunction,
            "disassembler": arm_disassembler,
            "find_functions": arm_find_functions,
            "instructions_for": arm_instructions_for,
            "kind_of": arm_kind_of,
            "shape_string": arm_shape_string,
        }
    else:  # x64, x86
        return {
            "Function": X64Function,
            "disassembler": x64_disassembler,
            "find_functions": x64_find_functions,
            "instructions_for": x64_instructions_for,
            "kind_of": x64_kind_of,
            "shape_string": x64_shape_string,
        }

HEX = re.compile(r"0x[0-9a-f]+")
DEC = re.compile(r"\b\d+\b")
NUMBER = re.compile(r"0x[0-9a-f]+|\b\d+\b")
MEM_OFF = re.compile(r"\[.*?\+\s*(0x[0-9a-f]+|\d+)\s*\]")
#: The object pointer's field.  On x86 that is ``[ecx + N]``; on ARM
#: it is ``[r0, #N]``.
MEM_THIS = re.compile(r"\[(?:ecx|r0)\s*(?:,\s*|\+\s*)(0x[0-9a-f]+|\d+)\s*\]")
HAS_DIGIT = re.compile(r"\d")

# Data references. A displacement in "[rax + N]" is an offset inside a
# structure, not an address, so it must never be treated as one. Only an
# absolute address or a RIP-relative address names memory in the image.
RIP_REL = re.compile(r"\[\s*rip\s*([+-])\s*(0x[0-9a-f]+|\d+)\s*\]")
BRACKET = re.compile(r"\[[^\]]*\]")
BRACKET_ABS = re.compile(r"^\s*(?:[a-z]+\s+ptr\s+)?(0x[0-9a-f]+|\d+)\s*$")

#: The mnemonics that are a call.  x86 says ``call``; ARM says ``bl`` or
#: ``blx``.
CALL_MNEMONICS = ("call", "bl", "blx", "bl.w", "blx.w")

#: The register that holds the object pointer.  On x86 that is ``ecx``;
#: on ARM it is ``r0``.
THIS_REGISTER = {"ecx", "r0"}

#: A load from a literal pool: ``ldr r0, [pc, #0x1c]``.  The value
#: loaded is at the address the instruction points at, and on ARM that
#: address is reached through the program counter.
PC_REL = re.compile(r"\[\s*pc\s*([+-])\s*(0x[0-9a-f]+|\d+)\s*\]")

#: The immediate in a ``movw`` or a ``movt``.  Capstone puts the
#: mnemonic in its own field and prints the operands on their own,
#: so the immediate is taken from the operands alone.
IMMEDIATE = re.compile(r"#(0x[0-9a-f]+|\d+)")

#: The two halves of a thirty two bit address: ``movw r0, #0x1234``
#: followed by ``movt r0, #0x5678``.  The two instructions are not
#: always next to each other, so the half is remembered until the
#: other half uses it.
MOVW = IMMEDIATE
MOVT = IMMEDIATE


def normalize_shape(lines: Iterable[str]) -> str:
    """Collapse repeated instructions and ignore the ret operand."""
    out: list[str] = []
    for line in lines:
        head = line.split(" ", 1)[0]
        text = head if head == "ret" else line
        if not out or out[-1] != text:
            out.append(text)
    return " ; ".join(out)


def _numbers(text: str) -> list[int]:
    """Every numeric literal in an operand string, hex or decimal."""
    out: list[int] = []
    for token in NUMBER.findall(text):
        if token.startswith("0x"):
            out.append(int(token, 16))
        else:
            out.append(int(token))
    return out


def _data_references(address: int, size: int, operands: str) -> list[int]:
    """The addresses an instruction actually refers to.

    Capstone prints memory operands in a few shapes:

        [rip + 0x1234]     a RIP-relative address, relative to the *next*
                           instruction, which is addressed as
                           ``address + size + displacement``
        [0x140123456]      an absolute address
        [rax + 0x10]       a field of an object; 0x10 is not an address

    Only the first two are data references. The old implementation took every
    number in the operand text, so a struct field offset was mistaken for an
    address and the string that the instruction really loaded was never
    found. That made the literal signal useless on binaries that do not embed
    assertion paths, which is most non-Roblox builds.

    On ARM there is a third shape: ``ldr r0, [pc, #0x1c]`` loads from
    the literal pool, which sits near the code, and the address it
    names is the pool entry rather than the pool itself.  The pool
    entry is followed, so that the address it holds is found.
    """
    refs: list[int] = []
    for match in RIP_REL.finditer(operands):
        displacement = int(match.group(2), 0)
        if match.group(1) == "-":
            displacement = -displacement
        refs.append(address + size + displacement)

    # An ARM load from the literal pool.  The pool entry holds the
    # address, and the entry is at the program counter plus the
    # displacement, aligned down to four bytes.
    for match in PC_REL.finditer(operands):
        displacement = int(match.group(2), 0)
        if match.group(1) == "-":
            displacement = -displacement
        pool = (address + 4 + displacement) & ~3
        refs.append(pool)

    for match in BRACKET.finditer(operands):
        absolute = BRACKET_ABS.match(match.group(0))
        if absolute:
            refs.append(int(absolute.group(1), 0))

    # An immediate can be a pointer too: ``mov rcx, 0x140123456`` is how MSVC
    # materialises the address of a global or a vtable. Numbers inside the
    # brackets were handled above and must not be counted twice.
    outside = BRACKET.sub("", operands)
    refs.extend(_numbers(outside))
    return refs


def analyse(image: BinaryImage, progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Analyse an image and return {"functions": [...], "meta": {...}}."""
    say = progress or (lambda _message: None)
    started = time.time()

    say("collecting evidence")
    evidence = evidence_module.collect(image)
    say("  %s" % evidence.summary())

    say("recovering RTTI")
    classes = rtti_module.recover(image)
    owners = rtti_module.function_owners(classes)
    say("  %d classes, %d functions owned" % (len(classes), len(owners)))

    say("splitting functions")
    split = get_split_module(image.arch)
    cache: dict[int, tuple[int, str, str]] = {}
    functions = split["find_functions"](image, cache=cache)
    say("  %d candidate functions" % len(functions))
    by_addr = {function.addr: function for function in functions}

    say("building call graph")
    md = split["disassembler"](image.arch)
    base = image.base
    image_end = base + len(image.image)
    text_va = image.text_va
    text_end = image.text_end
    import_names = image.imports
    # The half of a thirty two bit address that is in the register.
    pending_half: int | None = None
    pending_register = ""
    pending_address = 0
    for function in functions:
        targets: list[int] = []
        calls = 0
        branches = 0
        constants: list[int] = []
        stack_args: list[int] = []
        this_reads: list[int] = []
        this_writes: list[int] = []
        global_reads: list[int] = []
        global_writes: list[int] = []
        virtual_slots: list[int] = []
        data_refs: list[int] = []
        cconv = "caller"
        pending_half = None
        pending_register = ""
        pending_address = 0

        instructions = split["instructions_for"](image, cache, function, md)
        shape = split["shape_string"](instructions)
        function.kind = split["kind_of"](instructions, function.size, function.relocs,
                                shape=shape, head=function.head)

        for insn_address, insn_size, mnemonic, operands in instructions:
            if mnemonic in CALL_MNEMONICS:
                calls += 1
                if operands.startswith("0x"):
                    target = int(operands, 16)
                    if target in by_addr:
                        targets.append(target)
                    else:
                        function.external_calls.append("%#x" % target)
            elif mnemonic.startswith("j") or mnemonic == "loop":
                branches += 1
            elif mnemonic == "ret":
                if operands.strip():
                    cconv = "callee"
                    stack_args.extend(_numbers(operands))
            elif mnemonic in ("push", "mov", "cmp", "add", "sub", "and", "or", "xor", "test"):
                constants.extend(value for value in _numbers(operands) if value > 3)

            # On ARM a thirty two bit address is built in two halves:
            # ``movw r0, #0x1234`` and then ``movt r0, #0x5678``.  The
            # pair names one address.  The two instructions are not
            # always next to each other, so the half is remembered
            # until it is used, but the same register has to be used
            # for both halves or the address is not one address.
            if mnemonic == "movw":
                match = MOVW.search(operands)
                if match:
                    pending_half = int(match.group(1), 0)
                    pending_register = operands.split(",")[0].strip()
                    pending_address = insn_address
                    continue
            elif mnemonic == "movt":
                match = MOVT.search(operands)
                register = operands.split(",")[0].strip()
                if match and pending_half is not None and \
                        register == pending_register and \
                        insn_address - pending_address <= 16:
                    high = int(match.group(1), 0)
                    data_refs.append((high << 16) | pending_half)
                    pending_half = None
                    pending_register = ""
                    continue
            if pending_half is not None:
                # The half was not used, so it is not an address.
                pending_half = None
                pending_register = ""

            if "[" in operands:
                for match in MEM_THIS.finditer(operands):
                    offset = int(match.group(1), 0)
                    if mnemonic in ("mov", "add", "sub", "or", "and", "xor", "inc", "dec"):
                        this_writes.append(offset)
                    else:
                        this_reads.append(offset)
                for match in MEM_OFF.finditer(operands):
                    offset = int(match.group(1), 0)
                    if not any(register in operands for register in THIS_REGISTER):
                        if mnemonic in ("mov", "add", "sub", "or", "and", "xor"):
                            global_writes.append(offset)
                        else:
                            global_reads.append(offset)
            if HAS_DIGIT.search(operands):
                for value in _data_references(insn_address, insn_size, operands):
                    if base <= value < image_end and not (text_va <= value < text_end):
                        data_refs.append(value)
                        # On ARM the reference is often to a literal
                        # pool entry, which holds the address of the
                        # thing rather than being the thing.  The
                        # entry is followed so that the string is
                        # found.
                        pooled = image.dword(value)
                        if pooled is not None and \
                                base <= pooled < image_end and \
                                pooled != value and \
                                not (text_va <= pooled < text_end):
                            data_refs.append(pooled)

        function.calls = calls
        function.branches = branches
        function.constants = sorted(set(constants))[:32]
        function.stack_args = sorted(set(stack_args))
        function.this_reads = sorted(set(this_reads))
        function.this_writes = sorted(set(this_writes))
        function.global_reads = sorted(set(global_reads))
        function.global_writes = sorted(set(global_writes))
        function.data_refs = sorted(set(data_refs))
        function.call_targets = sorted(set(targets))
        function.calling_convention = cconv
        function.shape = shape
        function.imports = sorted({
            import_names[va] for va in data_refs if va in import_names
        })

        owner = owners.get(function.addr)
        if owner:
            function.rtti = {
                "class": owner[0].name,
                "namespace": owner[0].namespace,
                "full_name": owner[0].full_name,
                "bases": owner[0].bases,
                "slot": owner[0].slots.index(function.addr)
                        if function.addr in owner[0].slots else -1,
                "also_in": [entry.full_name for entry in owner[1:]],
            }

        found = evidence_module.referenced_evidence(evidence, function.data_refs)
        function.strings = found["strings"]
        function.file_refs = found["files"]
        function.func_names = found["func_names"]

    say("resolving units")
    _assign_units(functions, classes)

    rows = [_row(function, image) for function in functions]
    meta = {
        "arch": image.arch,
        "kind": image.kind,
        "base": image.base,
        "entry": image.entry,
        "image_bytes": len(image.image),
        "text_bytes": len(image.text_bytes),
        "sections": [section.as_dict() for section in image.sections],
        "exports": len(image.exports),
        "imports": len(image.imports),
        "relocs": len(image.relocs),
        "rich": image.metadata.get("rich", []),
        "debug": image.metadata.get("debug", []),
        "pogo": image.metadata.get("pogo", {}),
        "evidence": evidence.summary(),
        "classes": len(classes),
        "seconds": round(time.time() - started, 2),
    }
    return {
        "functions": rows,
        "classes": [entry.as_dict() for entry in classes],
        "meta": meta,
    }


def _assign_units(functions: list[Function], classes: list[rtti_module.RTTIClass]) -> None:
    """Give every function a unit: its RTTI class, or a 64 KB segment."""
    for function in functions:
        if function.rtti:
            function.unit = function.rtti.get("full_name") or function.rtti.get("class", "")
        else:
            function.unit = "seg_%08x" % (function.addr & ~0xFFFF)

    # Group once, then look neighbours up in the group. Comparing every
    # function against every other function is quadratic and does not scale.
    groups: dict[str, list[Function]] = {}
    for function in functions:
        groups.setdefault(function.unit, []).append(function)
    for group in groups.values():
        group.sort(key=lambda item: item.addr)
        for index, function in enumerate(group):
            neighbours = group[max(0, index - 2):index + 3]
            function.siblings = [item.addr for item in neighbours
                                 if item.addr != function.addr and item.kind == "code"]


def _row(function: Function, image: BinaryImage) -> dict[str, Any]:
    from ..util import fmt_address
    return {
        "addr": fmt_address(function.addr),
        "size": function.size,
        "kind": function.kind,
        "unit": function.unit,
        "shape": function.shape,
        "bytes": image.read(function.addr, function.size).hex(),
        "calls": function.calls,
        "branches": function.branches,
        "cconv": function.calling_convention,
        "relocs": function.relocs,
        "call_targets": [fmt_address(target) for target in function.call_targets],
        "external_calls": function.external_calls,
        "imports": function.imports,
        "strings": function.strings,
        "data_refs": [fmt_address(va) for va in function.data_refs],
        "global_reads": [fmt_address(va) for va in function.global_reads],
        "global_writes": [fmt_address(va) for va in function.global_writes],
        "virtual_slots": function.virtual_slots,
        "stack_args": function.stack_args,
        "this_reads": function.this_reads,
        "this_writes": function.this_writes,
        "constants": function.constants,
        "siblings": [fmt_address(va) for va in function.siblings],
        "file_refs": function.file_refs,
        "func_names": function.func_names,
        "rtti": function.rtti,
    }
