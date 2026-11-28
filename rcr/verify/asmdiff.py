"""Instruction-level "what's wrong" report for a candidate function.

Ported from RoConstruct's ``roc.match``: a byte score says how far a
candidate is, while the instruction-aware diagnosis says what to change.
Relocated fields are masked on both sides (shown as ``sym``) so a model
is never asked to fix a link-time address.

The report has three parts:

* ``text`` - a unified diff where ``-`` is the target and ``+`` is yours,
  the format RoConstruct's workers are taught to read.
* ``diagnosis`` - conservative classes (immediate, stack frame, register
  allocation, scheduling-only, ...) with confidence and evidence.
* ``note`` - a one-line summary suitable for an LLM repair prompt.
"""
from __future__ import annotations

import difflib
import re
from typing import Any, Iterable, Optional

from ..disasm import disassembler
from .score import exact_match, expand_relocations, masked, similarity_ratio

try:  # Scoring still works without capstone; the diagnosis becomes empty.
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
except Exception:  # pragma: no cover
    CS_ARCH_X86 = CS_MODE_64 = None
    Cs = None


ALIGN_PENALTY_REGALLOC = 1
ALIGN_PENALTY_ARGS = 5
ALIGN_PENALTY_DELETE = 100
ALIGN_PENALTY_INSERT = 100
ALIGN_PENALTY_REORDER = 60

# x86-64 plus the 32-bit names; the table is only used for classification,
# so over-listing registers is harmless.
_REGS = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
    "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh",
) + tuple("r%d" % number for number in range(8, 16)) + \
      tuple("r%dd" % number for number in range(8, 16))

_NUMBER = re.compile(r"-?(?:0x[0-9a-f]+|\d+)", re.I)


def _decoder(arch: str) -> Optional[Any]:
    md = disassembler(arch)
    if md is None and Cs is not None and CS_ARCH_X86 is not None:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
    return md


def asm_lines(code: bytes, relocs: Iterable[Any], arch: str = "x64") -> list[str]:
    """``mnemonic operands`` lines with relocated/out-of-range values as sym."""
    md = _decoder(arch)
    if md is None or not code:
        return []
    touched = expand_relocations(relocs)
    out: list[str] = []
    try:
        decoded = list(md.disasm_lite(code, 0))
    except Exception:
        return []
    for address, size, mnemonic, operands in decoded:
        if any(address <= offset < address + size for offset in touched):
            operands = re.sub(_NUMBER, "sym", operands)
        elif mnemonic == "call" and re.fullmatch(r"-?(?:0x[0-9a-f]+|\d+)", operands):
            # In a standalone .obj a direct call's rel32 field is zero
            # until linking, so capstone prints the *next instruction*.
            # That number is a linker artifact, not a source-level target.
            operands = "sym"
        elif mnemonic.startswith("j") and operands.startswith(("0x", "-")):
            try:
                destination = int(operands, 0)
            except ValueError:
                destination = 0
            if not 0 <= destination < len(code):
                operands = "sym"
        out.append(("%s %s" % (mnemonic, operands)).strip())
    return out


def _parts(code: bytes, arch: str) -> list[tuple[str, str]]:
    md = _decoder(arch)
    if md is None or not code:
        return []
    try:
        return [(mnemonic, operands)
                for _address, _size, mnemonic, operands in md.disasm_lite(code, 0)]
    except Exception:
        return []


def _squash_regs(operands: str) -> str:
    """Registers collapse to ``r`` so renaming is a cheap alignment delta."""
    pieces = []
    for token in re.split(r"(\W)", operands.lower()):
        pieces.append("r" if token in _REGS else token)
    return "".join(pieces)


def align_insns(target_lines: list[str], candidate_lines: list[str]) -> dict[str, Any]:
    """Needleman-Wunsch alignment of the two instruction streams."""
    n, m = len(target_lines), len(candidate_lines)
    cells = (n + 1) * (m + 1)
    dp = [0] * cells

    def at(i: int, j: int) -> int:
        return dp[i * (m + 1) + j]

    for i in range(1, n + 1):
        dp[i * (m + 1)] = i * ALIGN_PENALTY_DELETE
    for j in range(1, m + 1):
        dp[j] = j * ALIGN_PENALTY_INSERT

    def parts(index: int, lines: list[str]) -> tuple[str, str]:
        mnemonic, _separator, key = lines[index].partition(" ")
        return mnemonic, key

    for i in range(1, n + 1):
        left_mnemonic, left_key = parts(i - 1, target_lines)
        for j in range(1, m + 1):
            right_mnemonic, right_key = parts(j - 1, candidate_lines)
            best = min(at(i - 1, j) + ALIGN_PENALTY_DELETE,
                       at(i, j - 1) + ALIGN_PENALTY_INSERT)
            if left_mnemonic == right_mnemonic:
                if left_key == right_key:
                    substitution = 0
                elif _squash_regs(left_key) == _squash_regs(right_key):
                    substitution = ALIGN_PENALTY_REGALLOC
                else:
                    substitution = ALIGN_PENALTY_ARGS
                best = min(best, at(i - 1, j - 1) + substitution)
            dp[i * (m + 1) + j] = best

    steps: list[dict[str, Any]] = []
    i, j = n, m
    while i or j:
        current = at(i, j)
        matched = False
        if i and j:
            left_mnemonic, left_key = parts(i - 1, target_lines)
            right_mnemonic, right_key = parts(j - 1, candidate_lines)
            substitution = None
            if left_mnemonic == right_mnemonic:
                if left_key == right_key:
                    substitution = 0
                elif _squash_regs(left_key) == _squash_regs(right_key):
                    substitution = ALIGN_PENALTY_REGALLOC
                else:
                    substitution = ALIGN_PENALTY_ARGS
            if substitution is not None and at(i - 1, j - 1) + substitution == current:
                name = {0: "same", ALIGN_PENALTY_REGALLOC: "regalloc",
                        ALIGN_PENALTY_ARGS: "args"}[substitution]
                steps.append({"op": name, "i": i - 1, "j": j - 1})
                i -= 1
                j -= 1
                matched = True
        if matched:
            continue
        if i and at(i - 1, j) + ALIGN_PENALTY_DELETE == current:
            steps.append({"op": "del", "i": i - 1, "j": None})
            i -= 1
        elif j and at(i, j - 1) + ALIGN_PENALTY_INSERT == current:
            steps.append({"op": "ins", "i": None, "j": j - 1})
            j -= 1
        else:
            break
    steps.reverse()

    deletions = [step for step in steps if step["op"] == "del"]
    insertions = [step for step in steps if step["op"] == "ins"]
    used: set[int] = set()
    cost = at(n, m)
    for deletion in deletions:
        for index, insertion in enumerate(insertions):
            if index in used:
                continue
            if target_lines[deletion["i"]] == candidate_lines[insertion["j"]]:
                used.add(index)
                deletion["op"] = insertion["op"] = "reorder"
                cost -= (ALIGN_PENALTY_DELETE + ALIGN_PENALTY_INSERT
                         - ALIGN_PENALTY_REORDER)
                break
    return {"cost": cost, "steps": steps}


def _histogram(parts: list[tuple[str, str]], column: int) -> dict[str, int]:
    out: dict[str, int] = {}
    for row in parts:
        out[row[column]] = out.get(row[column], 0) + 1
    return out


def _register_use(parts: list[tuple[str, str]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for _mnemonic, operands in parts:
        text = " " + operands.lower() + " "
        for register in _REGS:
            if re.search(r"\b%s\b" % re.escape(register), text):
                out[register] = out.get(register, 0) + 1
    return out


def _frame_size(parts: list[tuple[str, str]]) -> Optional[int]:
    for mnemonic, operands in parts:
        if mnemonic == "sub" and re.match(r"(?:e?sp|rsp), ", operands):
            token = operands.split(", ", 1)[1].strip().rstrip("h")
            try:
                return int(token, 16) if token.lower().startswith("0x") else int(token)
            except ValueError:
                return None
    return None


def _eh_epilogue_tail(parts: list[tuple[str, str]]) -> list[str]:
    """The MSVC catch-funclet `jmp; mov reg, [rsp+N]` tail before `ret`."""
    ret_index = next((index for index in range(len(parts) - 1, -1, -1)
                      if parts[index][0] == "ret"), len(parts))
    tail = parts[max(0, ret_index - 8):ret_index]
    for index in range(len(tail) - 1):
        mnemonic, operands = tail[index]
        next_mnemonic, next_operands = tail[index + 1]
        if mnemonic != "jmp" or next_mnemonic != "mov":
            continue
        if not re.search(r"qword\s+ptr\s+\[\s*rsp\s*\+\s*0x[0-9a-f]+\s*\]",
                         next_operands, re.I):
            continue
        return ["%s %s" % (mnemonic, operands),
                "%s %s" % (next_mnemonic, next_operands)]
    return []


def _has_home_save(parts: list[tuple[str, str]]) -> bool:
    """Whether a function saves RCX into its pre-prologue home slot."""
    return any(mnemonic == "mov"
               and re.match(r"qword\s+ptr\s+\[\s*rsp\s*\+\s*8\s*\]\s*,\s*rcx",
                            operands, re.I)
               for mnemonic, operands in parts)


_INVERTED_BRANCHES = {
    "je": "jne", "jne": "je", "jz": "jnz", "jnz": "jz",
    "jl": "jge", "jge": "jl", "jle": "jg", "jg": "jle",
    "jb": "jae", "jae": "jb", "jbe": "ja", "ja": "jbe",
    "js": "jns", "jns": "js", "jo": "jno", "jno": "jo",
}


def diagnose(target: bytes, candidate: bytes,
             target_relocs: Optional[Iterable[Any]] = None,
             candidate_relocs: Optional[Iterable[Any]] = None,
             arch: str = "x64",
             strict_relocations: bool = False) -> dict[str, Any]:
    """Conservative, instruction-aware mismatch diagnosis.

    ``strict_relocations`` uses each side's own relocation map for the
    exactness decision.  It is enabled for inferred ELF maps, where a
    union mask could otherwise hide a relocation on an unrelated constant.
    """
    t_lines = asm_lines(target, target_relocs or (), arch)
    c_lines = asm_lines(candidate, candidate_relocs or (), arch)
    t_parts, c_parts = _parts(target, arch), _parts(candidate, arch)

    t_op, c_op = _histogram(t_parts, 0), _histogram(c_parts, 0)
    opcode_delta = {name: c_op.get(name, 0) - t_op.get(name, 0)
                    for name in sorted(set(t_op) | set(c_op))
                    if c_op.get(name, 0) != t_op.get(name, 0)}
    t_reg, c_reg = _register_use(t_parts), _register_use(c_parts)
    register_delta = {name: c_reg.get(name, 0) - t_reg.get(name, 0)
                      for name in sorted(set(t_reg) | set(c_reg))
                      if c_reg.get(name, 0) != t_reg.get(name, 0)}

    def stack_refs(parts: list[tuple[str, str]]) -> int:
        return sum(1 for _mnemonic, operands in parts
                   if re.search(r"\[(?:r?sp|r?bp)", operands, re.I))

    def branch_counts(parts: list[tuple[str, str]]) -> tuple[int, int, int]:
        mnemonics = [mnemonic for mnemonic, _ in parts]
        return (sum(1 for name in mnemonics if name.startswith("j") and name != "jmp"),
                mnemonics.count("jmp"), mnemonics.count("call"))

    t_branches, c_branches = branch_counts(t_parts), branch_counts(c_parts)
    diff_lines = list(difflib.unified_diff(
        t_lines, c_lines, "target", "yours", lineterm="", n=3))

    immediate_diffs: list[dict[str, Any]] = []
    stack_offset_diffs: list[dict[str, Any]] = []
    position_aligned = (len(t_parts) == len(c_parts)
                        and all(left[0] == right[0]
                                for left, right in zip(t_parts, c_parts)))
    if position_aligned:
        for index, ((_tm, top), (_cm, cop)) in enumerate(zip(t_parts, c_parts)):
            if "sym" in t_lines[index] or "sym" in c_lines[index]:
                continue
            left_numbers, right_numbers = (_NUMBER.findall(top),
                                           _NUMBER.findall(cop))
            if len(left_numbers) != 1 or len(right_numbers) != 1:
                continue
            if left_numbers[0].lower() == right_numbers[0].lower():
                continue
            if (re.sub(re.escape(left_numbers[0]), "<imm>", top, flags=re.I).lower()
                    == re.sub(re.escape(right_numbers[0]), "<imm>", cop,
                              flags=re.I).lower()):
                row = {"instruction": index, "target": left_numbers[0],
                       "candidate": right_numbers[0]}
                immediate_diffs.append(row)
                if re.search(r"\[(?:r?sp|r?bp)", top, re.I):
                    stack_offset_diffs.append(row)

    inverted = (len(t_parts) == len(c_parts)
                and any(_INVERTED_BRANCHES.get(left[0]) == right[0]
                        for left, right in zip(t_parts, c_parts))
                and all(left[0] == right[0]
                        or _INVERTED_BRANCHES.get(left[0]) == right[0]
                        for left, right in zip(t_parts, c_parts)))
    t_ret = next((operands for mnemonic, operands in reversed(t_parts)
                  if mnemonic == "ret"), None)
    c_ret = next((operands for mnemonic, operands in reversed(c_parts)
                  if mnemonic == "ret"), None)

    alignment = align_insns(t_lines, c_lines)
    steps = alignment["steps"]
    step_counts = {name: sum(step["op"] == name for step in steps)
                   for name in ("same", "regalloc", "args", "del", "ins", "reorder")}

    exact = exact_match(target, target_relocs or (), candidate,
                        candidate_relocs or (), strict_relocations)
    union_exact = exact_match(target, target_relocs or (), candidate,
                              candidate_relocs or ())
    if exact:
        mismatch = "exact"
    elif strict_relocations and union_exact:
        mismatch = "relocation-layout mismatch"
    elif immediate_diffs and not stack_offset_diffs:
        mismatch = "immediate/constant mismatch"
    elif inverted:
        mismatch = "branch-condition mismatch"
    elif t_ret is not None and c_ret is not None and t_ret != c_ret:
        mismatch = "calling-convention mismatch"
    elif stack_offset_diffs:
        mismatch = "stack-frame/layout mismatch"
    elif len(t_parts) != len(c_parts):
        mismatch = "missing/extra instruction"
    elif len(target) != len(candidate):
        mismatch = "code-size mismatch"
    elif stack_refs(t_parts) != stack_refs(c_parts) or \
            _frame_size(t_parts) != _frame_size(c_parts):
        mismatch = "stack-frame/layout mismatch"
    elif t_op == c_op and t_reg != c_reg:
        mismatch = "register allocation difference"
    elif step_counts["reorder"] and not (step_counts["ins"] or step_counts["del"]
                                         or step_counts["regalloc"]):
        mismatch = "scheduling-only"
    elif t_op != c_op:
        mismatch = "instruction-selection mismatch"
    else:
        mismatch = "unknown"

    classifications: list[dict[str, Any]] = []

    def add_class(category: str, confidence: float, evidence: list[str]) -> None:
        classifications.append({"category": category,
                                "confidence": round(confidence, 2),
                                "evidence": evidence})

    if exact:
        add_class("exact", 1.0, ["relocation-masked bytes identical"])
    if strict_relocations and union_exact and not exact:
        add_class("relocation-layout mismatch", 1.0,
                  ["union-masked bytes match, but each side's own "
                   "relocation map does not"])
    if immediate_diffs:
        add_class("immediate/constant mismatch", 0.94,
                  ["same opcode/shape, numeric operand differs",
                   "first: %s -> %s" % (immediate_diffs[0]["target"],
                                        immediate_diffs[0]["candidate"])])
    if inverted:
        add_class("branch-condition mismatch", 0.95,
                  ["paired conditional branch is inverted"])
    if t_ret != c_ret:
        add_class("calling-convention mismatch", 0.98,
                  ["ret cleanup differs: target=%s candidate=%s" % (t_ret, c_ret)])
    if stack_offset_diffs or _frame_size(t_parts) != _frame_size(c_parts) or \
            stack_refs(t_parts) != stack_refs(c_parts):
        add_class("stack-frame/layout mismatch", 0.9,
                  ["stack references or frame size differ",
                   "frame target=%s candidate=%s"
                   % (_frame_size(t_parts), _frame_size(c_parts))])
    if step_counts["regalloc"] and not (step_counts["args"] or step_counts["del"]
                                        or step_counts["ins"]):
        add_class("register allocation difference", 0.82,
                  ["alignment pairs same opcodes with register-only changes",
                   "register deltas=%s" % sorted(register_delta),
                   "fix to try: hoist a chained member load into a named local "
                   "before the if/call that uses it"])
    if step_counts["reorder"] and not (step_counts["ins"] or step_counts["del"]
                                       or step_counts["regalloc"]):
        add_class("scheduling-only", 0.85,
                  ["alignment pairs the same opcodes with only order differing",
                   "MSVC scheduler store/save timing; source edits rarely help"])
    if len(t_parts) != len(c_parts):
        add_class("missing/extra instruction", 0.9,
                  ["instruction counts differ: target=%d candidate=%d"
                   % (len(t_parts), len(c_parts))])
    candidate_eh_tail = _eh_epilogue_tail(c_parts)
    target_eh_tail = _eh_epilogue_tail(t_parts)
    if candidate_eh_tail and not target_eh_tail:
        coupling = ("EH coupling: %s is a candidate-only funclet tail. The "
                    "target's `mov [rsp+8], rcx` home-save and EH state usually "
                    "come from a member with a non-trivial destructor (for "
                    "example std::shared_ptr), not from an explicit try/catch. "
                    "Change the member cleanup shape first -- a small owner "
                    "whose destructor calls an opaque noinline helper is a "
                    "measured lever on this client. Keep the constructor body "
                    "plain and re-score; do not remove EH just to delete the "
                    "tail or repeat an empty catch."
                    % "; ".join(candidate_eh_tail))
        add_class("MSVC EH funclet epilogue", 0.86,
                  ["candidate-only tail before ret",
                   "target home-save present: %s" % _has_home_save(t_parts),
                   coupling])
    if t_op != c_op:
        add_class("instruction-selection mismatch", 0.78,
                  ["opcode histograms differ"])
    if not classifications and mismatch != "exact":
        add_class("unknown", 0.0, ["no conservative rule matched"])

    byte_diffs: list[dict[str, Any]] = []
    if len(target) == len(candidate):
        if strict_relocations:
            compared_target = masked(target, target_relocs)
            compared_candidate = masked(candidate, candidate_relocs)
            for offset, (left_byte, right_byte) in enumerate(
                    zip(compared_target, compared_candidate)):
                if left_byte == right_byte:
                    continue
                byte_diffs.append({
                    "offset": offset,
                    "target": target[offset],
                    "candidate": candidate[offset],
                })
        else:
            tmask = expand_relocations(target_relocs)
            cmask = expand_relocations(candidate_relocs)
            for offset, (left_byte, right_byte) in enumerate(zip(target, candidate)):
                if offset in tmask or offset in cmask or left_byte == right_byte:
                    continue
                byte_diffs.append({"offset": offset, "target": left_byte,
                                   "candidate": right_byte})

    bits: list[str] = []
    if opcode_delta:
        bits.append("opcode %s" % ", ".join("%s%+d" % item
                                            for item in sorted(opcode_delta.items())[:6]))
    if register_delta:
        bits.append("regs %s" % ", ".join("%s%+d" % item
                                          for item in sorted(register_delta.items())[:6]))
    if t_branches[0] != c_branches[0]:
        bits.append("branches target=%d yours=%d" % (t_branches[0], c_branches[0]))
    if stack_refs(t_parts) != stack_refs(c_parts):
        bits.append("stack refs target=%d yours=%d"
                    % (stack_refs(t_parts), stack_refs(c_parts)))
    if byte_diffs and similarity_ratio(target, target_relocs or (),
                                       candidate, candidate_relocs or ()) >= 0.9:
        bits.append("same-length byte diffs target>yours %s"
                    % ",".join("+%x:%02x>%02x" % (row["offset"], row["target"],
                                                 row["candidate"])
                               for row in byte_diffs[:6]))
    note = ""
    if bits:
        note = ("\n[Mismatch: %s. Fix structure first; same ops with different "
                "registers need no change.]" % "; ".join(bits))[:400]

    return {
        "exact": exact,
        "similarity": round(similarity_ratio(target, target_relocs or (),
                                             candidate, candidate_relocs or ()), 4),
        "target_insns": len(t_parts),
        "candidate_insns": len(c_parts),
        "opcode_delta": opcode_delta,
        "register_delta": register_delta,
        "branches": {"target_jcc": t_branches[0], "candidate_jcc": c_branches[0],
                     "target_jmp": t_branches[1], "candidate_jmp": c_branches[1],
                     "target_call": t_branches[2], "candidate_call": c_branches[2]},
        "immediate_diffs": immediate_diffs,
        "stack_offset_diffs": stack_offset_diffs,
        "branch_condition_diff": inverted,
        "return_cleanup": {"target": t_ret, "candidate": c_ret},
        "frame_size": {"target": _frame_size(t_parts),
                       "candidate": _frame_size(c_parts)},
        "mismatch_class": mismatch,
        "classifications": classifications,
        "alignment": {"cost": alignment["cost"], "steps": step_counts},
        "byte_diffs": byte_diffs,
        "diff_preview": diff_lines[:40],
        "note": note,
    }


def instruction_diff(target: bytes, candidate: bytes,
                     target_relocs: Optional[Iterable[Any]] = None,
                     candidate_relocs: Optional[Iterable[Any]] = None,
                     arch: str = "x64", target_addr: int = 0,
                     max_rows: int = 40,
                     strict_relocations: bool = False) -> dict[str, Any]:
    """Build the full report consumed by the verifier and the LLM prompt."""
    diagnosis = diagnose(target, candidate, target_relocs, candidate_relocs,
                         arch, strict_relocations)
    t_lines = asm_lines(target, target_relocs or (), arch)
    c_lines = asm_lines(candidate, candidate_relocs or (), arch)
    diff_lines = list(difflib.unified_diff(
        t_lines, c_lines, "target", "yours", lineterm="", n=3))
    if diff_lines:
        detail = "\n".join(diff_lines[:max_rows])
    elif diagnosis["mismatch_class"] == "relocation-layout mismatch":
        detail = "  (relocation layouts differ)"
    else:
        detail = "  (identical after relocation masking)"
    text = ("WHAT'S WRONG (assembly diff '-' target, '+' yours; "
            "relocated values shown as sym):\n" + detail)
    if len(diff_lines) > max_rows:
        text += "\n... %d more diff lines" % (len(diff_lines) - max_rows)
    text += diagnosis["note"]

    hints: list[str] = []
    for classification in diagnosis["classifications"]:
        for item in classification["evidence"]:
            if item.startswith(("fix to try:", "MSVC scheduler", "EH coupling:")):
                hints.append(item)
    if len(t_lines) != len(c_lines):
        target_only = [line for line in t_lines if line not in c_lines][:5]
        candidate_only = [line for line in c_lines if line not in t_lines][:5]
        if target_only:
            hints.append("target-only instructions to emit: " + "; ".join(target_only))
        if candidate_only:
            hints.append("candidate-only instructions to remove: "
                         + "; ".join(candidate_only))

    return {
        "text": text,
        "note": diagnosis["note"],
        "hints": hints,
        "summary": "%s; target %d insns/%d B, candidate %d insns/%d B"
                   % (diagnosis["mismatch_class"], diagnosis["target_insns"],
                      len(target), diagnosis["candidate_insns"], len(candidate)),
        "mismatch_class": diagnosis["mismatch_class"],
        "first_difference": next((index for index, (left, right)
                                  in enumerate(zip(t_lines, c_lines))
                                  if left != right), None),
        "diagnosis": diagnosis,
    }
