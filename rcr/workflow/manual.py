"""The safe editing model behind the manual function window.

A human is allowed to write C++ for one function, and to adjust the
``roc-flags`` note.  They are *not* allowed to edit the whole source file:
the address header, metadata comments, includes, helper definitions, the
function's name and its signature are locked.  The GUI therefore only shows
the body of the target function in an editable widget and rebuilds the file
from a preserved prefix and suffix.

Keeping that rule in this module (instead of in the widgets) means the same
checks run for a GUI session, a future remote editor, and the tests.  The
verifier remains the authority for the score; nothing here writes a score.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .. import matching, store
from ..util import fmt_address, out_dir
from ..verify import pipeline
from ..verify.classify import is_android_x86_pic_plt_thunk
from .match import claim_function, get_function_info

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from capstone.x86 import (
        X86_INS_CALL,
        X86_OP_IMM,
        X86_OP_MEM,
        X86_OP_REG,
        X86_REG_EBX,
    )
except Exception:  # pragma: no cover - Capstone is a verifier dependency
    CS_ARCH_X86 = CS_MODE_32 = Cs = None
    X86_INS_CALL = X86_OP_IMM = X86_OP_MEM = None
    X86_OP_REG = X86_REG_EBX = None


class ManualEditError(ValueError):
    """A draft would change something a human may not change."""


@dataclass
class ManualSession:
    """One address opened for manual work.

    ``prefix`` ends with the target function's opening brace and ``suffix``
    starts with its closing brace.  Both are kept verbatim; only ``body`` and
    the ``roc-flags`` directive inside ``prefix`` can change.
    """

    client: str
    addr: str
    source_path: Path
    prefix: str
    body: str
    suffix: str
    signature: str
    flags: str
    trusted_flags: str
    allowed_names: tuple[str, ...]


_FLAGS_LINE = re.compile(
    r"^[ \t]*//[ \t]*(?:roc|rcr)-flags:[ \t]*(.*)$")


def _norm(addr: str) -> str:
    return str(addr).lower().replace("0x", "").zfill(8)


def _current_flags(source: str) -> str:
    return pipeline.source_directives(source).get("flags", "")


def _mask(source: str) -> str:
    """Blank comments and literals without changing any offsets."""
    return pipeline._mask_source_comments_and_strings(source or "")


def _body_error(body: str) -> str:
    """Refuse body text that could escape the single function we expose."""
    masked = _mask(body)
    for line in masked.splitlines():
        if line.lstrip().startswith("#"):
            return ("preprocessor directives are not allowed in the C++ body "
                    "(includes and macros live in the locked part of the file)")
    depth = 0
    for char in masked:
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return "the body closes the function early"
    if depth:
        return "the body has unbalanced braces"
    return ""


def sanitize_flags(raw: str) -> str:
    """Make one safe, single-line value for the flags comment."""
    text = str(raw or "")
    text = "".join(char for char in text
                   if char.isprintable() or char == "\t")
    text = " ".join(text.split())
    if len(text) > 500:
        raise ManualEditError("flags are too long (500 characters maximum)")
    return text


def _replace_flags(prefix: str, flags: str) -> str:
    """Change only the ``roc-flags`` comment; leave every other byte alone."""
    lines = prefix.splitlines(keepends=True)
    out: list[str] = []
    replaced = False
    for line in lines:
        bare = line.rstrip("\r\n")
        if _FLAGS_LINE.match(bare):
            if not replaced:
                ending = line[len(bare):]
                out.append("// roc-flags: " + flags + ending)
                replaced = True
            continue
        out.append(line)
    if not replaced:
        ending = "\r\n" if any(line.endswith("\r\n") for line in lines[:4]) else "\n"
        out.insert(0, "// roc-flags: " + flags + ending)
    return "".join(out)


def split_function_source(source: str, addr: str,
                          allowed_names: Iterable[str] = ()) -> tuple[str, str, str, str]:
    """Split a source file around the body of one target function.

    Returns ``(prefix, body, suffix, signature)``.  ``prefix`` includes the
    opening brace; ``suffix`` includes the closing brace.  Names are matched
    on comment-stripped text, so a name mentioned in a header comment cannot
    be mistaken for the definition.
    """
    addr = _norm(addr)
    masked = _mask(source)
    names = {f"sub_{addr}", f"func_{addr}"}
    names.update(name for name in allowed_names if name)
    candidates: list[tuple[int, str]] = []
    for name in sorted(names, key=len, reverse=True):
        pattern = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"\s*\(")
        for match in pattern.finditer(masked):
            line_end = masked.find("\n", match.start())
            if line_end < 0:
                line_end = len(masked)
            line = masked[match.start():line_end]
            if line.rstrip().endswith(";"):
                continue  # a declaration or a call, not a definition
            candidates.append((match.start(), name))
    if not candidates:
        raise ManualEditError(
            "no editable definition of the target function was found; "
            "the source must define the function under one of: %s"
            % ", ".join(sorted(names)))

    start = min(candidates)[0]
    opening = masked.find("{", start)
    if opening < 0:
        raise ManualEditError("the target function has no body")
    depth = 0
    closing = -1
    for index in range(opening, len(masked)):
        char = masked[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                closing = index
                break
    if closing < 0:
        raise ManualEditError("the target function's body is not closed")
    signature = " ".join(masked[start:opening].split())
    return source[:opening + 1], source[opening + 1:closing], source[closing:], signature


def compose_source(session: ManualSession, body: str, flags: str) -> str:
    """Rebuild a candidate without ever editing the protected text."""
    error = _body_error(body)
    if error:
        raise ManualEditError(error)
    prefix = _replace_flags(session.prefix, sanitize_flags(flags))
    source = prefix + body + session.suffix
    rejected = pipeline.reject_unsafe_source(source)
    if rejected:
        raise ManualEditError(
            "unsafe C++ rejected by the verifier: %s" % rejected)
    return source


def validate_candidate(session: ManualSession, source: str,
                       conn: Any = None) -> None:
    """Refuse drafts that define a different function than the target."""
    allowed = set(session.allowed_names) | {
        f"sub_{session.addr}", f"func_{session.addr}"}
    defined = [name for name in pipeline.function_names_from_source(source)
               if name in allowed]
    if len(defined) != 1:
        raise ManualEditError(
            "the source must define exactly one function for %s; the "
            "function name and signature are locked" % session.addr)
    if conn is not None and not pipeline.requested_function_name(
            conn, session.addr, source):
        raise ManualEditError(
            "the verifier would not accept this source for %s because the "
            "target function name was changed" % session.addr)


def build_candidate(session: ManualSession, body: str, flags: str,
                    conn: Any = None) -> str:
    """Validate and compose the exact text a check or submit may use."""
    source = compose_source(session, body, flags)
    validate_candidate(session, source, conn)
    return source


def _header_values(text: str, key: str, limit: int = 12) -> list[str]:
    """Values of ``// key:`` comment lines, if any."""
    wanted = key.strip().lower()
    pattern = re.compile(r"^[ \t]*//[ \t]*([^:]+?)[ \t]*:[ \t]*(.*)$")
    out: list[str] = []
    for line in text.splitlines()[:400]:
        match = pattern.match(line)
        if not match or match.group(1).strip().lower() != wanted:
            continue
        value = match.group(2).strip()
        if not value or value.startswith("(no ") or value == "(none available)":
            continue
        if value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def _prototype_name(prototype: str) -> str:
    match = re.search(r"([A-Za-z_~][A-Za-z0-9_:~]*)\s*\(", prototype or "")
    return match.group(1) if match else ""


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def load_session(client: str, addr: str, worker: str = "human",
                 claim: bool = True) -> ManualSession:
    """Claim (unless told otherwise) and open one function for editing."""
    addr = _norm(addr)
    if claim:
        source_path = claim_function(client, addr, worker)
    else:
        source_path = out_dir(client) / "match" / "src" / f"{addr}.cpp"
    if not source_path.is_file():
        raise ManualEditError("no source file for %s: %s" % (addr, source_path))
    source = source_path.read_text(encoding="utf-8", errors="replace")

    pseudo_text = _read_text(out_dir(client) / "match" / "pseudo" / f"{addr}.cpp")
    asm_text = _read_text(out_dir(client) / "match" / "asm" / f"{addr}.asm")
    headers: dict[str, str] = {}
    for text in (pseudo_text, asm_text):
        for key in ("name", "prototype", "raw name", "demangled"):
            for value in _header_values(text, key, 1):
                headers.setdefault(key.lower(), value)

    conn = store.connect(client)
    try:
        trusted_flags = pipeline.function_flags(conn, addr)
        allowed = set(pipeline.target_function_names(conn, addr))
    finally:
        conn.close()
    row = get_function_info(client, addr) or {}
    for key in ("name", "ghidra_name"):
        if row.get(key):
            allowed.add(str(row[key]))
    for key in ("name", "raw name", "demangled", "prototype"):
        name = _prototype_name(headers.get(key, "")) if key == "prototype" else headers.get(key, "")
        if name:
            allowed.add(name)

    prefix, body, suffix, signature = split_function_source(
        source, addr, allowed)
    flags = _current_flags(source) or trusted_flags
    return ManualSession(
        client=client,
        addr=addr,
        source_path=source_path,
        prefix=prefix,
        body=body,
        suffix=suffix,
        signature=signature,
        flags=flags,
        trusted_flags=trusted_flags,
        allowed_names=tuple(sorted(allowed)),
    )


def _summary(client: str, addr: str, pseudo_text: str) -> dict[str, Any]:
    from ..exportnames import NameIndex

    conn = store.connect(client)
    try:
        return NameIndex(conn).summary(addr, pseudo_text)
    except Exception:
        return {}
    finally:
        conn.close()


_PIC_HELPER_BYTES = bytes.fromhex("8b1c24c3")


def _target_bytes(row: Any) -> bytes:
    try:
        return bytes.fromhex(str(row["bytes"] or ""))
    except (TypeError, ValueError):
        return b""


def _call_kind(row: Any) -> str:
    code = _target_bytes(row) if row else b""
    helper = code.lstrip(b"\x90")
    if helper.startswith(_PIC_HELPER_BYTES):
        return "PIC get-PC helper (compiler-generated; no C++ body)"
    if is_android_x86_pic_plt_thunk(code):
        return "PIC PLT thunk (linker-generated; no C++ body)"
    if row and str(row["kind"] or "") != "code":
        return "generated/data, not source code"
    return "ordinary target function"


def target_facts(conn: Any, addr: str) -> dict[str, list[str]]:
    """Decode actionable call and GOT facts from the target bytes.

    The analysis database often has no ``calls``/``data_refs`` rows for
    compiler-generated glue.  The target bytes are authoritative, so decode
    them here instead of relying on name-import metadata.  The output is
    deliberately plain text because it goes straight into the GUI.
    """
    addr = _norm(addr)
    facts: dict[str, list[str]] = {"calls": [], "data": [], "hints": []}
    row = conn.execute(
        "SELECT addr, bytes, name, kind FROM funcs WHERE addr=?",
        (addr,)).fetchone()
    if not row or Cs is None:
        return facts
    code = _target_bytes(row)
    if not code:
        return facts

    base = int(addr, 16)
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    try:
        instructions = list(decoder.disasm(code, base))
    except Exception:
        return facts

    hints: list[str] = []
    for insn in instructions:
        offset = int(insn.address) - base
        if (X86_INS_CALL is not None and insn.id == X86_INS_CALL
                and insn.operands
                and insn.operands[0].type == X86_OP_IMM):
            target = int(insn.operands[0].imm) & 0xFFFFFFFF
            target_addr = fmt_address(target)
            target_row = conn.execute(
                "SELECT addr, bytes, name, kind FROM funcs WHERE addr=?",
                (target_addr,)).fetchone()
            name = (str(target_row["name"] or "") if target_row else "") or (
                "sub_%s" % target_addr)
            kind = _call_kind(target_row)
            facts["calls"].append(
                "+0x%x  call 0x%s  %s  [%s]" % (offset, target_addr, name, kind))
            if "no C++ body" in kind:
                hints.append(
                    "Call at +0x%x is %s; its body is generated, not source."
                    % (offset, kind.lower()))

        for operand in insn.operands:
            if (X86_OP_MEM is None or operand.type != X86_OP_MEM
                    or operand.mem.base != X86_REG_EBX):
                continue
            mnemonic = str(insn.mnemonic or "").lower()
            if mnemonic == "lea":
                kind = "GOT-relative address (local/hidden object)"
                hint = (
                    "The [ebx+sym] lea at +0x%x computes the ADDRESS of a "
                    "local/hidden object. Declare it static or hidden and "
                    "pass &object; an extern declaration emits mov instead."
                    % offset)
            else:
                kind = "GOT load (external object)"
                hint = (
                    "The [ebx+sym] %s at +0x%x loads the VALUE stored in a "
                    "GOT slot. That is the shape produced by an extern "
                    "object; use lea/static for a hidden object."
                    % (mnemonic, offset))
            facts["data"].append(
                "+0x%x  %s %s  [%s]" % (offset, mnemonic, insn.op_str, kind))
            hints.append(hint)

    facts["hints"] = list(dict.fromkeys(hints))
    return facts


def _manifest_entry(client: str, addr: str) -> dict[str, Any]:
    path = out_dir(client) / "match" / "manifest.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    for row in data.get("functions", []):
        if str(row.get("addr", "")).lower().replace("0x", "").zfill(8) == addr:
            return row
    return {}


def _render_pair(lines: list[str], label: str, value: Any) -> None:
    if value not in (None, "", [], {}, 0):
        lines.append("%-15s %s" % (label + ":", value))


def _render_list(lines: list[str], label: str, values: Iterable[Any],
                 limit: int = 12) -> None:
    items = [str(value).strip() for value in values if str(value).strip()]
    if not items:
        return
    lines.append("%s:" % label)
    for item in items[:limit]:
        lines.append("  " + item[:220])
    if len(items) > limit:
        lines.append("  ... %d more" % (len(items) - limit))


def build_info(session: ManualSession) -> dict[str, str]:
    """Text for the read-only inspector panels."""
    addr = session.addr
    pseudo_path = out_dir(session.client) / "match" / "pseudo" / f"{addr}.cpp"
    asm_path = out_dir(session.client) / "match" / "asm" / f"{addr}.asm"
    pseudo_text = _read_text(pseudo_path)
    asm_text = _read_text(asm_path) or (
        "; no assembly export for %s" % addr)
    pseudo_text = pseudo_text or "// no decompilation export for %s" % addr

    row = get_function_info(session.client, addr) or {}
    manifest = _manifest_entry(session.client, addr)
    summary = _summary(session.client, addr, pseudo_text)
    facts_conn = store.connect(session.client)
    try:
        facts = target_facts(facts_conn, addr)
    finally:
        facts_conn.close()
    headers: dict[str, str] = {}
    for text in (pseudo_text, asm_text):
        for key in ("name", "name kind", "prototype", "raw name",
                    "demangled", "cconv", "class", "locals", "called from"):
            values = _header_values(text, key, 1)
            if values and key not in headers:
                headers[key] = values[0]

    lines: list[str] = []
    try:
        rendered_addr = fmt_address(int(addr, 16))
    except ValueError:
        rendered_addr = addr
    _render_pair(lines, "address", rendered_addr)
    _render_pair(lines, "size", row.get("size") or manifest.get("size"))
    _render_pair(lines, "name", headers.get("name") or row.get("name") or summary.get("name"))
    _render_pair(lines, "name kind", headers.get("name kind"))
    _render_pair(lines, "prototype", headers.get("prototype") or summary.get("prototype"))
    _render_pair(lines, "raw name", headers.get("raw name") or summary.get("raw_name"))
    _render_pair(lines, "demangled", headers.get("demangled") or summary.get("demangled"))
    _render_pair(lines, "cconv", headers.get("cconv") or summary.get("cconv"))
    _render_pair(lines, "class", headers.get("class") or summary.get("class"))
    _render_pair(lines, "owner", row.get("owner") or summary.get("owner"))
    _render_pair(lines, "band", row.get("band") or summary.get("band"))
    _render_pair(lines, "source", summary.get("source"))
    _render_pair(lines, "status", row.get("status"))
    _render_pair(lines, "score", row.get("score"))
    _render_pair(lines, "trusted flags", session.trusted_flags)
    lines.append("")
    locals_ = summary.get("locals") or _header_values(pseudo_text, "locals")
    callers = summary.get("callers") or _header_values(pseudo_text, "called from")
    _render_list(lines, "locals", locals_)
    _render_list(lines, "callers", callers)
    _render_list(lines, "calls", summary.get("calls", []))
    _render_list(lines, "variables", summary.get("variables", []))
    _render_list(lines, "imports", summary.get("imports", []))
    _render_list(lines, "strings", summary.get("strings", []))
    lines.append("")
    lines.append("See the Calls / GOT tab for decoded call targets and PIC hints.")

    target_lines: list[str] = []
    if facts["calls"]:
        target_lines.append("Calls in the target bytes")
        target_lines.extend("  " + item for item in facts["calls"])
        target_lines.append("")
    if facts["data"]:
        target_lines.append("GOT / data references")
        target_lines.extend("  " + item for item in facts["data"])
        target_lines.append("")
    if facts["hints"]:
        target_lines.append("How to reproduce this shape")
        target_lines.extend("  - " + item for item in facts["hints"])
    if not target_lines:
        target_lines.append("No decoded call/GOT facts are available for this target.")
    return {
        "asm": asm_text,
        "pseudo": pseudo_text,
        "info": "\n".join(lines),
        "target": "\n".join(target_lines),
        "signature": session.signature,
    }
