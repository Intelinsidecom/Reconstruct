"""LLM Agent for automated function matching.

Integrates with the workflow to:
1. Claim a function based on criteria
2. Build evidence packet prompt
3. Send to LLM
4. Parse response
5. Check against rules
6. Compile with toolchain
7. Compare score with server
8. Submit if higher
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Callable

from ..store import connect as store_connect
from .. import matching
from ..verify import pipeline
from .packet import build_packet, render_packet
from .match import (
    claim_function, check_function, check_function_detailed, submit_function,
    list_candidates, get_function_info, release_function, set_match_status,
    _src_dir
)
from .focus import (
    lock_focus, add_note, release_focus, park_focus, record_attempt,
    get_brief, get_notes, save_variant, list_variants,
    cleanup_focus, get_focus_state, get_recent_measurements,
    record_model_response, get_last_model_response, find_attempt_by_hash,
)
from ..util import out_dir, client_dir

# Provider responses can contain Unicode arrows, quotes or symbols in their
# one-sentence explanations.  A Windows console using cp1252 raises
# UnicodeEncodeError when printing them, which killed the whole work loop.
# Keep output readable by replacing characters the console cannot encode.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            if str(getattr(_stream, "encoding", "") or "").lower() not in (
                    "utf-8", "utf8"):
                _stream.reconfigure(errors="replace")
        except (OSError, ValueError):
            pass

from .config import (
    WorkflowConfig, load_config, get_provider_config,
    create_agent_config_from_workflow, set_last_client,
)


#: Keywords that look like a function name but never are one.
_CXX_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default",
    "return", "sizeof", "catch", "throw", "new", "delete", "and", "or",
    "not", "operator", "static_cast", "dynamic_cast", "const_cast",
    "reinterpret_cast", "decltype", "typeid", "alignof", "noexcept",
    "template", "typename", "class", "struct", "union", "enum", "namespace",
    "using", "typedef", "public", "private", "protected", "virtual", "friend",
    "explicit", "constexpr", "inline", "extern", "register", "volatile",
    "mutable", "goto", "asm", "this", "nullptr", "true", "false",
}


def _mask_comments_and_strings(source: str) -> str:
    """Blank out comments and string/char literals, preserving offsets.

    The result has the same length as ``source`` so offsets found in the
    masked text still refer to the original text.
    """
    out = list(source)
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char == "/" and index + 1 < length and source[index + 1] == "/":
            end = source.find("\n", index)
            if end < 0:
                end = length
            for pos in range(index, end):
                out[pos] = " "
            index = end
            continue
        if char == "/" and index + 1 < length and source[index + 1] == "*":
            end = source.find("*/", index + 2)
            end = length if end < 0 else end + 2
            for pos in range(index, end):
                if out[pos] != "\n":
                    out[pos] = " "
            index = end
            continue
        if char in ('"', "'"):
            quote = char
            pos = index + 1
            while pos < length:
                if source[pos] == "\\":
                    pos += 2
                    continue
                if source[pos] == quote:
                    pos += 1
                    break
                if source[pos] == "\n":
                    break
                pos += 1
            for offset in range(index, min(pos, length)):
                if out[offset] != "\n":
                    out[offset] = " "
            index = max(pos, index + 1)
            continue
        index += 1
    return "".join(out)


def _defined_name(definition: str) -> str:
    """The name of the function defined by ``definition``.

    Handles a member initializer list: in ``Foo::Foo() : m_x(1) {`` the
    argument list is the first one, not the last one.
    """
    if not definition:
        return ""
    head = definition.split("{", 1)[0]
    open_index = head.find("(")
    if open_index < 0:
        return ""
    # Walk back over the qualifiers (``web::http::``) to the name.
    name_end = open_index
    while name_end > 0 and head[name_end - 1] in " \t":
        name_end -= 1
    name_start = name_end - 1
    while name_start >= 0 and (head[name_start].isalnum()
                               or head[name_start] in "_~:"):
        name_start -= 1
    name_start += 1
    name = head[name_start:name_end]
    if not name:
        return ""
    # The last component is the function name; the rest are the class
    # or namespace qualifiers.
    parts = [part for part in name.split("::") if part]
    if not parts:
        return ""
    name = parts[-1].strip()
    if not re.match(r"^[A-Za-z_~][A-Za-z0-9_]*$", name):
        return ""
    return name


def _body_span(definition: str) -> Optional[tuple[int, int]]:
    """The ``(start, end)`` offsets of a function body, braces included."""
    start = definition.find("{")
    if start < 0:
        return None
    depth = 0
    for index in range(start, len(definition)):
        if definition[index] == "{":
            depth += 1
        elif definition[index] == "}":
            depth -= 1
            if depth == 0:
                return start, index + 1
    return None


def _in_class_body(source: str, offset: int) -> bool:
    """Whether ``offset`` lies inside a class, struct or union body."""
    masked = _mask_comments_and_strings(source[:offset])
    stack: list[bool] = []
    for index, char in enumerate(masked):
        if char == "{":
            start = max(masked.rfind(";", 0, index),
                        masked.rfind("}", 0, index),
                        masked.rfind("{", 0, index)) + 1
            header = masked[start:index]
            stack.append(bool(re.search(r"\b(class|struct|union)\b", header)))
        elif char == "}" and stack:
            stack.pop()
    return bool(stack and stack[-1])


def _declaration(definition: str) -> str:
    """Turn a function definition into the declaration it replaces."""
    head = definition.split("{", 1)[0]
    depth = 0
    for index, char in enumerate(head):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return head[:index + 1].strip() + ";"
    return head.strip().rstrip(":").strip() + ";"


# GCC function attributes can contain one level of nested parentheses, for
# example ``__attribute__((regparm(3)))``.  Keep that shape out of comments and
# strings by matching against the masked copy of the source.
_ATTRIBUTE_RE_TEXT = (
    r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)"
)

_SPECIAL_MEMBER_RE = re.compile(
    r"(?m)(?P<lead>^[ \t]*|(?<=[;{}])[ \t]*)"
    r"(?P<void>\bvoid[ \t]+)?"
    r"(?P<leading>(?:" + _ATTRIBUTE_RE_TEXT + r"[ \t]*)*)"
    r"(?P<name>(?:(?:[A-Za-z_]\w*)[ \t]*::[ \t]*)*(?:~?[A-Za-z_]\w*))"
    r"[ \t]*\((?P<params>[^()]*)\)"
    r"(?P<trailing>(?:[ \t]*" + _ATTRIBUTE_RE_TEXT + r")*)"
    r"(?P<after>[ \t]*)(?=[{:;])",
)


def normalize_cxx_special_members(source: str) -> str:
    """Repair constructor and destructor definitions emitted by a model.

    Decompiler metadata prints special members with a ``void`` return type and
    some prompts tell the model to place a GCC attribute before the function
    name.  Both forms are invalid C++:

        void __attribute__((regparm(3))) Class::~Class()  // invalid

    GCC accepts the attribute after the declarator, and constructors and
    destructors must have no return type:

        Class::~Class() __attribute__((regparm(3))) { ... }

    Only qualified names whose last two components match are rewritten, so an
    ordinary member function is never mistaken for a special member.
    """
    text = str(source or "")
    masked = _mask_comments_and_strings(text)
    edits: list[tuple[int, int, str]] = []
    for match in _SPECIAL_MEMBER_RE.finditer(masked):
        qualified = re.sub(r"[ \t]*::[ \t]*", "::", match.group("name"))
        parts = [part for part in qualified.split("::") if part]
        if len(parts) < 2:
            continue
        leaf = parts[-1]
        owner = parts[-2]
        if leaf.startswith("~"):
            leaf = leaf[1:]
        if leaf != owner or not re.fullmatch(r"[A-Za-z_]\w*", leaf):
            continue

        attributes = re.findall(
            _ATTRIBUTE_RE_TEXT,
            match.group("leading") + match.group("trailing"),
        )
        normalized = qualified + "(" + match.group("params") + ")"
        if attributes:
            # Preserve first-seen order; a model that duplicated the attribute
            # should not make the compiler see two identical declarations.
            unique = list(dict.fromkeys(attributes))
            normalized += " " + " ".join(unique)
        normalized = match.group("lead") + normalized + match.group("after")
        if normalized != match.group(0):
            edits.append((match.start(), match.end(), normalized))

    for start, end, replacement in reversed(edits):
        text = text[:start] + replacement + text[end:]
    return text


def _strip_constructor_return(source: str) -> str:
    """Remove invalid return types from generated special members."""
    return normalize_cxx_special_members(source)


def _replace_lines(original: str, removed: list[str], added: list[str]) -> str:
    """Replace the first occurrence of ``removed`` in ``original``."""
    original_lines = original.splitlines()
    removed = [line.rstrip() for line in removed]
    count = len(removed)
    for start in range(0, len(original_lines) - count + 1):
        window = [line.rstrip() for line in original_lines[start:start + count]]
        if window == removed:
            new_lines = original_lines[:start] + added + original_lines[start + count:]
            return "\n".join(new_lines) + ("\n" if original.endswith("\n") else "")
    return original


def _obj_field(obj: Any, name: str) -> Any:
    """Read a field from an SDK object, a dict, or nothing."""
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _parts_text(value: Any, include_thinking: bool = False) -> str:
    """Flatten provider content blocks into text."""
    if value is None:
        return ""
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith(("[", "{")):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                pass
            else:
                if isinstance(parsed, list):
                    texts = []
                    for part in parsed:
                        if isinstance(part, dict):
                            text = part.get("text")
                            if not text and include_thinking:
                                text = part.get("thinking")
                        else:
                            text = part
                        if text:
                            texts.append(str(text))
                    if texts:
                        return "\n".join(texts)
        return value
    if isinstance(value, (list, tuple)):
        texts = []
        for part in value:
            if isinstance(part, dict):
                text = part.get("text")
                if not text and include_thinking:
                    text = part.get("thinking")
            else:
                text = part
            if text:
                texts.append(str(text))
        return "\n".join(texts)
    return str(value)


def _message_fields_from(message: Any) -> dict[str, str]:
    """Separate the answer from any exposed reasoning on one message."""
    content = _parts_text(_obj_field(message, "content"))
    reasoning = _parts_text(_obj_field(message, "reasoning_content"),
                            include_thinking=True)
    if not reasoning:
        reasoning = _parts_text(_obj_field(message, "reasoning"),
                                include_thinking=True)
    text = _parts_text(_obj_field(message, "text"))
    return {
        "content": content,
        "reasoning": reasoning,
        "text": content or reasoning or text,
    }


def _message_fields(response: Any) -> dict[str, str]:
    """All text a provider returned, whatever shape it used.

    Reasoning models can put the answer in ``reasoning_content`` or leave
    ``content`` empty when the token budget was spent thinking.  Both are
    captured separately so a later model can be handed the same thought
    process without confusing it with a byte-measured fact.
    """
    choices = _obj_field(response, "choices")
    if not choices:
        # Ollama returns a bare ``message``; Anthropic returns content blocks.
        message = _obj_field(response, "message")
        if message is not None:
            return _message_fields_from(message)
        blocks = _obj_field(response, "content")
        if isinstance(blocks, str):
            return {"content": blocks, "reasoning": "", "text": blocks}
        if blocks:
            reasoning_blocks = []
            for block in blocks if isinstance(blocks, (list, tuple)) else []:
                thought = (_obj_field(block, "thinking")
                           if isinstance(block, dict)
                           else getattr(block, "thinking", None))
                if thought:
                    reasoning_blocks.append(str(thought))
            content = _parts_text(blocks)
            reasoning = "\n".join(reasoning_blocks)
            return {"content": content, "reasoning": reasoning,
                    "text": content or reasoning}
        return {"content": "", "reasoning": "", "text": ""}

    message = _obj_field(choices[0], "message")
    if message is None:
        return {"content": "", "reasoning": "", "text": ""}
    return _message_fields_from(message)


def _message_content(response: Any) -> str:
    """The text of a chat response, whatever shape the provider used."""
    return _message_fields(response)["text"]


def _finish_reason(response: Any) -> str:
    """Why a provider stopped generating, when it says."""
    choices = getattr(response, "choices", None)
    if choices is None and isinstance(response, dict):
        choices = response.get("choices")
    if choices:
        choice = choices[0]
        reason = getattr(choice, "finish_reason", None)
        if reason is None and isinstance(choice, dict):
            reason = choice.get("finish_reason")
        if reason:
            return str(reason)
    # Anthropic reports stop_reason instead of a choice finish_reason.
    reason = _obj_field(response, "stop_reason")
    if str(reason) == "max_tokens":
        return "length"
    return str(reason or "")


def _response_usage(response: Any) -> dict[str, int]:
    """Token accounting from the provider, when it reports one."""
    usage = getattr(response, "usage", None)
    if usage is None and isinstance(response, dict):
        usage = response.get("usage")
    if usage is None:
        return {}
    if isinstance(usage, dict):
        raw = usage
    else:
        raw = {name: getattr(usage, name, None)
               for name in ("prompt_tokens", "completion_tokens",
                            "total_tokens")}
    out = {}
    for name in ("prompt_tokens", "completion_tokens", "total_tokens"):
        value = raw.get(name)
        if isinstance(value, int):
            out[name] = value
    # Anthropic calls these input_tokens/output_tokens.  Keep the normalized
    # names so debug output and recorded attempts agree across providers.
    for source, target in (("input_tokens", "prompt_tokens"),
                           ("output_tokens", "completion_tokens")):
        if target not in out and isinstance(raw.get(source), int):
            out[target] = raw[source]
    return out


def _clip_text(text: Any, limit: int, label: str) -> str:
    """Keep the beginning and end of a long handoff section."""
    value = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    if limit <= 0 or len(value) <= limit:
        return value
    marker = "\n... [%s: omitted %d chars] ...\n" % (label, len(value) - limit)
    head = max(0, int(limit * 0.6))
    tail = max(0, limit - head - len(marker))
    return value[:head] + marker + (value[-tail:] if tail else "")


def _render_handoff(handoff: Optional[dict], max_chars: int) -> str:
    """Render a compact handoff: scores and shape tags only.

    The old renderer pasted the previous model's reasoning, full C++ response
    and raw outcome JSON into the next prompt.  That repeated the same asm and
    code the model had just produced, and the prompt explicitly told it not to
    copy that prose.  Keep only the measured facts that help avoid a repeat.
    """
    if not handoff or not isinstance(handoff, dict):
        return ""
    outcome = handoff.get("outcome") or {}
    if not isinstance(outcome, dict):
        return ""
    tested = outcome.get("tested") or []
    rows: list[str] = []
    for item in tested[:6]:
        if not isinstance(item, dict):
            continue
        tags = ",".join(str(tag) for tag in (item.get("shapes") or [])[:4])
        rows.append("- alt %s: score %s%s%s" % (
            item.get("number", "?"), item.get("score", "?"),
            " shapes=%s" % tags if tags else "",
            " error=%s" % str(item.get("error", ""))[:80]
            if item.get("error") else ""))
    if not rows:
        return ""
    return "\n".join([
        "=== PREVIOUS ATTEMPT (measured outcomes only; no code or reasoning) ===",
        "score_before=%s score_after=%s" % (
            outcome.get("score_before", "?"), outcome.get("score_after", "?")),
        *rows,
        "Do not repeat a measured shape unchanged.",
    ])


_TRUNCATION_MARKER = "[TRUNCATED:"


def _normalize_llm_response(text: str) -> str:
    """Normalize a provider response before parsing.

    Reasoning models sometimes prepend analysis before the first
    ALTERNATIVE, repeat an alternative, or leave a truncation marker
    behind.  Parsing raw text let those artifacts become fake candidates.
    Keep only the structured part when a header is present; salvage loose
    code blocks only when the model never produced an ALTERNATIVE header.
    """
    value = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    cut = value.find(_TRUNCATION_MARKER)
    if cut >= 0:
        value = value[:cut]

    alt = re.search(r"(?im)^[ \t]*ALTERNATIVE[ \t]+\d+[ \t]*:", value)
    blocked = re.search(r"(?im)^[ \t]*BLOCKED[ \t]*:", value)
    if blocked and (alt is None or blocked.start() < alt.start()):
        return value[blocked.start():].strip()
    if alt:
        return value[alt.start():].strip()
    return value.strip()


def _looks_complete(code: str) -> bool:
    """Whether a candidate block is whole enough to compile."""
    text = str(code or "").strip()
    if len(text) < 20 or _TRUNCATION_MARKER in text:
        return False
    masked = _mask_comments_and_strings(text)
    return masked.count("{") == masked.count("}")


def _clean_source_for_prompt(source: str) -> str:
    """Remove read-only noise from the source shown to the model.

    Every working source carries a verbatim copy of the target disassembly in
    its header plus a block of instructions aimed at a human editor.  The
    prompt already has a cleaner copy of the same assembly in TARGET ASSEMBLY,
    and repeating the byte listing invites the model to copy bytes instead of
    changing source.  Keep all names, locals, calls, strings and real C++.
    """
    text = str(source or "")
    lines = text.splitlines()
    out: list[str] = []
    index = 0
    in_disasm = False
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if not in_disasm and "--- target disassembly" in stripped \
                and stripped.startswith("//"):
            in_disasm = True
            index += 1
            continue
        if in_disasm:
            if "--- end target disassembly ---" in stripped:
                in_disasm = False
                # Drop the human "write C++ here / run verify" note that
                # follows the byte listing; it is not part of the repair task.
                # Stop on the first real code line and leave index there so
                # the normal loop emits it below.
                index += 1
                while index < len(lines):
                    note = lines[index].strip()
                    if not note or note.startswith("//"):
                        index += 1
                        continue
                    break
                continue
            index += 1
            continue
        out.append(line)
        index += 1
    cleaned = "\n".join(out)
    # Preserve the original trailing newline convention when present.
    if text.endswith("\n") and not cleaned.endswith("\n"):
        cleaned += "\n"
    return cleaned


def _debug_prompt_preview(prompt: str) -> str:
    """Return the full prompt for debug output; no truncation."""
    return str(prompt or "")


def _local_evidence(source: str) -> str:
    """Extract local-variable names recorded in a source header.

    Ghidra/PDB-backed exports write ``// locals: a, b, c`` (sometimes as a
    multi-line block) into the source header.  Pull those names into their own
    prompt section so the model can use the real decompiler names instead of
    inventing stand-ins.  Returns an empty string when nothing was parsed.
    """
    text = str(source or "")
    found: list[str] = []
    lines = text.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("//"):
            continue
        content = stripped.lstrip("/").strip()
        match = re.match(r"locals\s*:\s*(.*)$", content, re.IGNORECASE)
        if not match:
            continue
        value = match.group(1).strip()
        if value and value.lower() not in ("(none)", "(none available)"):
            found.extend(part.strip() for part in value.split(",") if part.strip())
        # Multi-line form: ``// locals:`` followed by ``//   name`` entries.
        for follow in lines[index + 1:]:
            follow_stripped = follow.strip()
            if not follow_stripped.startswith("//"):
                break
            follow_content = follow_stripped.lstrip("/").strip()
            # A new ``label:`` section ends the locals block (allow '/' and
            # spaces in labels such as ``globals/public refs:``).
            if re.match(r"^[\w/][\w/\s-]*\s*:", follow_content):
                break
            if not follow_content or follow_content.startswith("("):
                continue
            found.extend(
                part.strip() for part in follow_content.split(",") if part.strip())
        break
    # Preserve order, drop duplicates.
    seen: set[str] = set()
    unique = [name for name in found if not (name in seen or seen.add(name))]
    return ", ".join(unique)


def _helper_declarations(source: str) -> set[str]:
    """Return the set of ``extern "C"`` helper signatures in ``source``.

    Byte-matching repairs should change statement/type shapes inside the
    function, not silently rename or replace the declared helpers the working
    source already uses.  Comparing these signatures catches full rewrites
    before they waste a compile.
    """
    # Use the raw text: _mask_comments_and_strings would blank out the `"C"`
    # in `extern "C"`, hiding every declaration we want to compare.
    text = str(source or "")
    signatures: set[str] = set()
    for match in re.finditer(
            r'extern\s*"C"[^;{}]*?\b([A-Za-z_]\w*)\s*\(([^)]*)\)\s*;',
            text, re.DOTALL):
        name = match.group(1)
        params = re.sub(r"\s+", " ", match.group(2)).strip()
        signatures.add("%s(%s)" % (name, params))
    return signatures


def _shape_tags(source: str) -> list[str]:
    """Classify a candidate's source shape for handoff and outcome records.

    These are codegen-shape labels, not provenance claims.  They let the next
    prompt say which measured shapes were already tried without handing it a
    fresh copy of the failed code.
    """
    masked = _mask_comments_and_strings(str(source or ""))
    tags: list[str] = []

    if re.search(r"\btry\s*:", masked):
        tags.append("function_try_block")
    if re.search(r"\bcatch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}", masked):
        tags.append("empty_catch")
    if re.search(r"\bnoreturn\b", masked, re.IGNORECASE):
        tags.append("noreturn_catch")
    if re.search(r"\b__assume\s*\(", masked):
        tags.append("assume_zero")
    if re.search(r",\s*(?:void\s*\*|long\s+long)\s*\)", masked) \
            or re.search(r"\bnullptr\s*,\s*-2\s*\)", masked):
        tags.append("helper_dummy_params")
    if re.search(r"~\w+\s*\([^)]*\)\s*\{[^}]*\b\w*release\w*\s*\(",
                 masked, re.DOTALL):
        tags.append("member_destructor_cleanup")

    # Keep a stable order even when regexes overlap.
    order = [
        "member_destructor_cleanup", "empty_catch", "function_try_block",
        "helper_dummy_params", "noreturn_catch", "assume_zero",
    ]
    return [tag for tag in order if tag in tags]


_DYNAMIC_INIT_RE = re.compile(
    r"dynamic\s+initializer\s+for\s+'([^']+)'", re.IGNORECASE)
_GENERATED_FUNCTION_DEF_RE = re.compile(
    r"\bdynamic\s+initializer\s+for\b[^\n;{}]*\(\s*\)[^\n;{}]*\{",
    re.IGNORECASE)


def _defines_generated_symbol_function(source: str) -> bool:
    """Whether source tries to define a compiler-generated symbol by name."""
    return bool(_GENERATED_FUNCTION_DEF_RE.search(
        _mask_comments_and_strings(source)))


def _dynamic_initializer_variable(symbol: str) -> str:
    """Return the variable named by a compiler-generated initializer symbol.

    MSVC demangles a dynamic initializer as ``dynamic initializer for
    'Gui::GuiScale'``.  That is not a C++ function name; the source has to
    define the variable itself instead.
    """
    match = _DYNAMIC_INIT_RE.search(str(symbol or ""))
    return match.group(1).strip() if match else ""


def _defines_dynamic_variable(source: str, qualified_name: str) -> bool:
    """Whether source defines ``qualified_name`` with a runtime initializer."""
    if not qualified_name:
        return False
    leaf = qualified_name.split("::")[-1]
    masked = _mask_comments_and_strings(source)
    pattern = re.compile(
        r"^[ \t]*(?:extern[ \t]+)?[A-Za-z_][^;\n]*\b"
        + re.escape(leaf)
        + r"\s*(?:\[[^\]]*\])?\s*(?:=|\{)",
        re.MULTILINE)
    return bool(pattern.search(masked))


def _target_symbol(client: str, addr: str) -> str:
    """The unqualified symbol the candidate is expected to define.

    The matching database stores the best name it knows.  A real
    (demangled) name such as ``web::http::client::http_client`` is only
    used for the unqualified part, because the candidate usually has to
    define the method inside its class and therefore cannot spell the
    fully qualified name.
    """
    info = get_function_info(client, addr) or {}
    name = str(info.get("name") or "").strip()
    if not name:
        return ""
    # A generated initializer names a variable, not a function.  Keep the
    # qualified variable so validation can look for `Gui::GuiScale = ...`
    # instead of the impossible function name `GuiScale''`.
    dynamic = _dynamic_initializer_variable(name)
    if dynamic:
        return dynamic
    # Strip a parameter list if the stored name carries one.
    name = name.split("(", 1)[0].strip()
    if "::" in name:
        name = name.split("::")[-1]
    return name


@dataclass
class AgentConfig:
    """Configuration for the agent worker."""
    model: str = "gpt-4"
    provider: str = "openai"  # openai, anthropic, ollama
    base_url: str = ""
    api_key: str = ""
    max_tokens: int = 1048576  # Hosted NIM hard ceiling; ~4 MB of text
    temperature: float = 0.6
    max_attempts_per_function: int = 5
    max_spins: int = 3
    request_timeout: float = 300.0  # Seconds per LLM request
    request_retries: int = 1
    min_score_improvement: int = 1
    test_mode: bool = False  # If True, don't submit, just test
    verbose: bool = True
    debug: bool = False  # If True, print full prompts, responses, and compilation details
    use_handoff: bool = False  # Prior reasoning/C++ repeats noise and rarely helps
    handoff_chars: int = 5000  # Bound for that handoff inside the prompt

    @classmethod
    def from_workflow(cls, provider_id: str = None, **overrides) -> "AgentConfig":
        """Create AgentConfig from workflow config."""
        return create_agent_config_from_workflow(provider_id, **overrides)


@dataclass
class AgentResult:
    """Result of agent work on a function."""
    addr: str
    client: str
    initial_score: int
    best_score: int
    final_score: int
    status: str  # "exact", "improved", "parked", "error"
    attempts: int
    spins: int
    best_source_hash: str
    notes: list[str] = field(default_factory=list)
    error: str = ""


class AgentWorker:
    """LLM-powered function matching agent."""
    
    def __init__(self, config: AgentConfig):
        self.config = config
        self.last_usage: dict[str, int] = {}
        self.last_response_payload: dict[str, Any] = {}
        self.active_claim: Optional[tuple[str, str, str]] = None
        if not config.test_mode:
            self._setup_provider()
        else:
            self.client = None

    @property
    def claim_owner(self) -> str:
        """A claim owner tied to this process, not just the model name.

        Two serial runs use the same model.  Without the pid, a killed run
        leaves a claim that looks owned by the new run and the work loop
        silently stops counting that function as remaining.
        """
        return f"{self.config.model}@pid{os.getpid()}"

    def release_active_claim(self, reason: str = "agent exiting") -> bool:
        """Release the function this process currently owns, if any."""
        if not self.active_claim:
            return False
        client, addr, owner = self.active_claim
        release_function(client, addr, owner, reason)
        release_focus(client, addr, self.config.model, reason, force=True)
        self.active_claim = None
        return True

    def _release_claim(self, client: str, addr: str, reason: str) -> bool:
        """Release a claim made by this worker, whether active or already ended."""
        if (self.active_claim and self.active_claim[0] == client
                and self.active_claim[1] == addr):
            return self.release_active_claim(reason)
        release_function(client, addr, self.claim_owner, reason)
        return False

    def _setup_provider(self):
        """Initialize the LLM provider client.

        Provider SDKs are not used: their compiled dependencies cannot be
        installed on Termux.  The portable REST client supports the same three
        request shapes on every platform.
        """
        from .provider_client import create_provider_client

        provider = str(self.config.provider or "")
        env_vars = {
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
            "nvidia-nim": "NVIDIA_NIM_API_KEY",
        }
        api_key = self.config.api_key or os.environ.get(
            env_vars.get(provider, ""), "")
        self.client = create_provider_client(
            provider=provider,
            model=self.config.model,
            base_url=self.config.base_url,
            api_key=api_key,
            timeout=self.config.request_timeout,
            max_retries=self.config.request_retries,
            max_tokens=self.config.max_tokens,
            temperature=self.config.temperature,
        )
    
    def _debug_dump(self, client: str, addr: str, attempt: int,
                    name: str, text: str) -> Optional[Path]:
        """Persist the full prompt/response/verification for post-run tuning."""
        if not self.config.debug:
            return None
        root = out_dir(client) / "agent-memory" / "debug"
        root.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        path = root / f"{addr}_{stamp}_attempt{attempt:02d}_{name}.txt"
        path.write_text(str(text), encoding="utf-8")
        return path

    def _call_llm(self, prompt: str) -> str:
        """Call the LLM with the prompt."""
        self.last_usage = {}
        self.last_response_payload = {}
        started = time.monotonic()
        if self.config.debug:
            print(f"\n{'='*60}")
            print(f"DEBUG: Sending prompt to {self.config.provider}/{self.config.model}")
            print(f"Prompt length: {len(prompt)} chars (~{len(prompt)//4} tokens)")
            print(f"{'='*60}")
            print(_debug_prompt_preview(prompt))
            print(f"{'='*60}\n")
        
        if self.config.test_mode:
            # Mock response for testing
            mock = self._mock_llm_response(prompt)
            self.last_response_payload = {
                "content": mock,
                "reasoning": "",
                "text": mock,
                "finish_reason": "mock",
                "usage": {},
            }
            return mock
        
        if not self.config.test_mode:
            # A synchronous reasoning-model call can take minutes.  Say what
            # the run is waiting on instead of appearing hung after the token
            # estimate line.
            print("Waiting for %s/%s response (timeout %gs, retries %d)..."
                  % (self.config.provider, self.config.model,
                     self.config.request_timeout, self.config.request_retries),
                  flush=True)

        try:
            # One portable call for OpenAI-compatible, Anthropic, and Ollama
            # transports.  The provider settings were captured in _setup_provider.
            response = self.client.complete(prompt)
            result = _message_content(response)

            if self.config.verbose:
                print("Provider answered in %.1fs" % (time.monotonic() - started),
                      flush=True)

            self.last_usage = _response_usage(response)
            self.last_response_payload = dict(_message_fields(response))
            self.last_response_payload.update({
                "finish_reason": _finish_reason(response),
                "usage": self.last_usage,
            })
            if self.config.debug and self.last_usage:
                print("DEBUG: token usage " + ", ".join(
                    "%s=%d" % (name, value)
                    for name, value in self.last_usage.items()))
            
            if not result or not str(result).strip():
                raise RuntimeError(
                    "the model returned an empty response (finish_reason=%s)"
                    % _finish_reason(response))
            
            reason = _finish_reason(response)
            if reason == "length":
                # The answer was cut off by the token budget.  Say so,
                # because a truncated response usually parses into a
                # half-written candidate that looks like a real one.
                if self.config.verbose:
                    print("WARNING: the model's answer was truncated "
                          "(token budget exhausted).")
                marker = "\n\n[TRUNCATED: the model ran out of tokens]"
                result = result + marker
                self.last_response_payload["text"] = result
                if self.last_response_payload.get("content"):
                    self.last_response_payload["content"] += marker
                elif self.last_response_payload.get("reasoning"):
                    self.last_response_payload["reasoning"] += marker
            
            if self.config.debug:
                print(f"\n{'='*60}")
                print(f"DEBUG: LLM Response ({len(result)} chars)")
                print(f"{'='*60}")
                print(result[:3000] + ("..." if len(result) > 3000 else ""))
                print(f"{'='*60}\n")
            
            return result
        except Exception as e:
            print("Provider call failed after %.1fs: %s: %s"
                  % (time.monotonic() - started, type(e).__name__, e),
                  flush=True)
            if self.config.debug:
                print(f"\nDEBUG: LLM call failed: {e}")
                import traceback
                traceback.print_exc()
            raise
    
    def _mock_llm_response(self, prompt: str) -> str:
        """Generate a mock LLM response for testing.

        The mock never touches the real working source; it only produces
        candidates for the focus variants directory.
        """
        if self.config.debug:
            print(f"\n{'='*60}")
            print(f"DEBUG: Mock LLM response (test mode)")
            print(f"Prompt length: {len(prompt)} chars (~{len(prompt)//4} tokens)")
            print(f"{'='*60}")
            print(_debug_prompt_preview(prompt))
            print(f"{'='*60}\n")
        
        # Use the symbol the packet asked for, so the mock exercises the
        # same code path as a real model.
        symbol = "func_00000000"
        match = re.search(r"Expected symbol:\s*(\S+)", prompt)
        if match and match.group(1) != "the":
            symbol = match.group(1).strip()
        else:
            match = re.search(r"Address:\s*([0-9a-fA-F]+)", prompt)
            if match:
                symbol = "func_%s" % match.group(1).lower()
        
        # Return a simple valid alternative for testing
        return f"""ALTERNATIVE 1:
Fix the function signature to match the target prototype.
```cpp
void {symbol}() {{
    // Mock implementation for testing
}}
```

ALTERNATIVE 2:
Add proper member cleanup based on disassembly.
```cpp
void {symbol}() {{
    // Mock: cleanup member variables
}}
```"""
    
    def _build_prompt(self, client: str, addr: str, packet: dict,
                      handoff: Optional[dict] = None) -> str:
        """Build an evidence-first repair prompt from the diagnosis packet."""
        target = packet.get("target") or {}
        source = packet.get("source") or {}
        diff = packet.get("diff") or {}
        diagnosis = diff.get("diagnosis") or {}
        facts = target.get("facts") or {}
        asm_lines = target.get("asm") or []
        score = source.get("score") or 0

        prompt: list[str] = [
            "You are repairing C++ for byte-exact matching with a historical compiler.",
            "Goal: fix this ONE mismatch without changing unrelated behavior or declarations.",
            "No inline asm, emitted bytes, fake offsets, unsupported C++ features, or full rewrites.",
            "The verifier has no standard-library include paths: do not use <string>,",
            "<vector>, or other headers.  Define minimal stand-in types in the",
            "candidate itself when a call needs a pointer or object layout.",
            "",
            "=== TARGET FUNCTION ===",
            f"Client: {client}",
            f"Address: {addr}",
            f"Size: {target.get('size', '?')} bytes",
            f"Unit: {target.get('unit', '?')}",
            f"Current Score: {score}%",
            f"Expected symbol: {target.get('symbol', 'the function below')}",
            "",
            "=== COMPILER & ENVIRONMENT ===",
            f"{facts.get('calling_convention', 'unknown')} calling convention",
            f"Branch count: {facts.get('branch_count', '?')}",
            f"Direct calls: {len(facts.get('calls', []))}",
            f"Imports: {len(facts.get('imports', []))}",
            "",
            "=== TARGET ASSEMBLY (read-only evidence; never copy it into the answer) ===",
            "\n".join(asm_lines[:80]) if asm_lines else "(none)",
            "",
            "=== CURRENT SOURCE ===",
            _clean_source_for_prompt(source.get("text") or "") or "(no source available)",
            "",
        ]
        local_evidence = _local_evidence(source.get("text") or "")
        if local_evidence:
            prompt += [
                "=== LOCAL VARIABLE EVIDENCE (decompiler/PDB names, hypothesis only) ===",
                local_evidence,
                "Use these names for named locals where they clarify the source shape;",
                "they are not proven to be the original names.",
                "",
            ]
        prompt += [
            "=== PROBLEM (assembly diff '-' target, '+' yours) ===",
            diff.get("first_hunk") or "(no diff available)",
        ]

        dynamic_symbol = _dynamic_initializer_variable(target.get("symbol", ""))
        if dynamic_symbol:
            prompt += [
                "",
                "=== GENERATED DYNAMIC INITIALIZER ===",
                "The expected symbol is compiler-generated for the variable",
                "%s; C++ cannot define that symbol by name." % dynamic_symbol,
                "Define the namespace-scope variable itself with a runtime",
                "initializer, for example `float Gui::GuiScale = numerator / denominator;`.",
                "For a namespace variable, declare it `extern` inside the",
                "namespace (for example `namespace Gui { extern float GuiScale; }`);",
                "a bare `float GuiScale;` there is itself a definition and causes C2086.",
                "",
                "For a static data member, declare a scalar stand-in inside the class",
                "(`static int %s;`) and define it at file scope with an" %
                dynamic_symbol.split("::")[-1],
                "immediately invoked void lambda in a comma expression, for example",
                "`int Options::Option::SENSITIVITY = ([]() -> void { ... }(), 0);`.",
                "A lambda returning the class object emits a hidden return pointer",
                "and a larger stack frame; a void lambda is inlined into the generated",
                "initializer and does not.",
                "",
                "Do NOT emit a placeholder function like func_%s, and do not" % addr,
                "define a function whose name contains `dynamic initializer`.",
                "Keep the initializer non-constant.",
                "",
            ]
            if dynamic_symbol.startswith("Options::Option::"):
                prompt += [
                    "Measured Option-initializer shape (codegen hint, not provenance):",
                    "the map operations are three-argument calls.  A fourth argument",
                    "makes MSVC use r9 and changes stack refs.  Pass the stack",
                    "temporary as the first argument (`rcx`), not a global pointer",
                    "loaded with `mov rcx, [rip]`; global storage addressed with",
                    "`lea rcx, [rip]` needs `&global_object`, not a `void*` value.",
                    "Use plain stand-in fields such as `char _buf[32];`; `override`",
                    "is invalid unless the member actually overrides a virtual.",
                    "",
                ]

        if diff.get("diagnosis_note"):
            prompt.append(diff["diagnosis_note"].strip())
        if diagnosis:
            prompt.append("mismatch class: %s; similarity %s; instructions target=%s yours=%s"
                          % (diagnosis.get("mismatch_class") or "unknown",
                             diagnosis.get("similarity", 0),
                             diagnosis.get("target_insns", "?"),
                             diagnosis.get("candidate_insns", "?")))
            if diagnosis.get("frame_size"):
                prompt.append("stack frame: target=%s yours=%s"
                              % (diagnosis["frame_size"].get("target"),
                                 diagnosis["frame_size"].get("candidate")))
            for row in diagnosis.get("classifications", [])[:4]:
                evidence = "; ".join(row.get("evidence", [])[:2])
                prompt.append("- %s (%s): %s" % (row.get("category"),
                                                  row.get("confidence"), evidence))
            if diagnosis.get("byte_diffs"):
                prompt.append("same-length byte diffs target>yours: " + ", ".join(
                    "+%x:%02x>%02x" % (row["offset"], row["target"], row["candidate"])
                    for row in diagnosis["byte_diffs"][:6]))
        if diff.get("hints"):
            prompt.append("repair hints:")
            prompt += ["- " + hint for hint in diff["hints"][:4]]

        eh_residue = any(
            ("EH coupling" in str(hint) or "funclet tail" in str(hint))
            for hint in (diff.get("hints") or []))
        if not eh_residue:
            eh_residue = any(
                "EH funclet" in str(row.get("category", ""))
                for row in (diagnosis.get("classifications") or []))
        if eh_residue:
            prompt += [
                "",
                "=== HIGH-PRIORITY RESIDUE: EH FUNCLET TAIL ===",
                "The candidate-only `jmp; mov reg, [rsp+N]` tail is an EH funclet,",
                "not a catch statement to tune. Change the MEMBER CLEANUP SHAPE first:",
                "replace a raw pointer member with a minimal non-trivial owner whose",
                "destructor calls an opaque noinline helper, and keep the constructor",
                "body plain. Do not use an empty catch, function-try-block, extra",
                "helper parameters, noreturn catch, `__assume(0)`, or SEH as the",
                "primary change for this residue; those shapes were measured at",
                "72-92% and are not the final shape. Treat this as a codegen lever,",
                "not a claim about the original source type.",
                "",
            ]

        prompt += [
            "",
            "=== DIFF TABLE (residue -> first thing to try) ===",
            "- Wrong immediate / allocation size / stack offset -> change only that constant or type.",
            "- call qword ptr [rip+sym] (IAT) vs direct call sym -> declare that API with __declspec(dllimport).",
            "- /O2 NO-OPS: hoisting a global address into a named local, `(void)x` or a",
            "  dead zero local, renaming locals, and reordering independent global stores",
            "  compile to IDENTICAL bytes. Do not spend an alternative on these alone.",
            "- Different register for a value -> change the VALUE's type or how it is",
            "  observed (real argument, member, or return of an out-of-line helper).",
            "- Extra/missing instruction -> align statement count and local lifetime with",
            "  an observable use, not a dead local.",
            "- Code exact at a high score but referenced data wrong -> fix proven string/data bytes, not code.",
            "- Compiler flags are fixed; no #pragma optimize/#pragma comment.",
            "",
        ]

        if score >= 90:
            prompt += [
                "NEAR-REPAIR MODE: this source already matches 90%+. Preserve every correct",
                "declaration, call, constant, branch and field offset. Make ONE minimal source-shape",
                "change supported by the diff (ABI/type/lifetime/order). Do not rewrite the function",
                "or add speculative logic.",
                "",
            ]

        prompt.append("=== EXACT SIBLINGS (already matched, same shape) ===")
        for sib in packet.get("similar", [])[:3]:
            prompt.append("- %s: shape_ratio=%.3f, source=%s" % (
                sib["addr"], sib["shape_ratio"],
                "yes" if sib["source_available"] else "no"))

        recent = get_recent_measurements(client, addr)
        failed = packet.get("failed_hypotheses", [])[:3]
        if failed or recent:
            prompt.append("")
            prompt.append("=== MEASURED ATTEMPTS (DO NOT REPEAT UNCHANGED) ===")
            for hyp in failed:
                detail = hyp.get("error") or hyp.get("result") or hyp.get("score")
                detail = str(detail or "").replace("\r", " ").replace("\n", " ")
                detail = re.sub(r"[A-Za-z]:\\\\[^ ]+", "PATH", detail)
                prompt.append("- %s -> %s" % (
                    str(hyp.get("hypothesis", "?"))[:70], detail[:70]))
            for row in recent[:4]:
                prompt.append("- score %s: %s%s" % (
                    row["score"], str(row["hypothesis"])[:70],
                    " | compile error" if row["error"] else ""))
            scored = [int(row["score"]) for row in recent
                      if row["score"] and not row["error"]
                      and str(row["score"]).isdigit()]
            if len(set(scored)) == 1:
                prompt.append(
                    "All %d measured candidates scored %s%% with identical compiled"
                    % (len(scored), scored[0]))
                prompt.append(
                    "bytes. Local-only and statement-order edits do not change /O2 output.")
            prompt.append("Change an observable type, argument, member, or call to differ.")
        prompt.append("")
        prompt.append("=== LESSONS FROM RESEARCH ===")
        for lesson in packet.get("lessons", [])[:3]:
            prompt.append("- %s: %s" % (lesson.get("title", ""),
                                        lesson.get("lesson", "")[:300]))

        if self.config.use_handoff:
            handoff_text = _render_handoff(handoff, self.config.handoff_chars)
            if handoff_text:
                prompt.append("")
                prompt.append(handoff_text)

        prompt.append("""
=== INSTRUCTIONS ===
Emit up to THREE independent minimal alternatives, each changing ONE thing.
Start immediately with `ALTERNATIVE 1:`; no analysis or restated diff.
One sentence, then ONE complete C++ block per alternative; no combining.
Preserve existing declarations and correct bytes; change only what the diff proves.
No #pragma, no inline asm, no full rewrite. Every change must survive /O2.
Define the target out of line at file scope so it emits code.
For `dynamic initializer for 'X'`, define variable X at file scope with a
non-constant initializer; never define a function with that name.

Output exactly:
ALTERNATIVE 1:
<one sentence>
```cpp
<candidate>
```

ALTERNATIVE 2:
<one sentence>
```cpp
<candidate>
```

ALTERNATIVE 3:
<one sentence>
```cpp
<candidate>
```

Or: BLOCKED: <missing fact>
""")
        return "\n".join(prompt)
    
    def _parse_llm_response(self, response: str) -> list[dict]:
        """Parse LLM response into complete, distinct alternatives."""
        text = _normalize_llm_response(response)
        if self.config.debug and text != str(response or ""):
            print("DEBUG: normalized response %d -> %d chars before parsing"
                  % (len(str(response or "")), len(text)))

        alternatives: list[dict] = []
        alt_header = re.search(r"(?im)^[ \t]*ALTERNATIVE[ \t]+\d+[ \t]*:", text)
        blocked_header = re.search(r"(?im)^[ \t]*BLOCKED[ \t]*:", text)
        if blocked_header and (alt_header is None
                               or blocked_header.start() < alt_header.start()):
            reason = text[blocked_header.end():].strip().split("\n")[0]
            return [{"blocked": True, "reason": reason[:300]}]

        pattern = r"ALTERNATIVE\s+(\d+):\s*(.*?)```cpp\s*(.*?)\s*```"
        matches = re.findall(pattern, text, re.DOTALL | re.IGNORECASE)
        seen: set[str] = set()

        for num, explanation, code in matches:
            code = normalize_cxx_special_members(code.strip())
            if not _looks_complete(code):
                continue
            key = hashlib.sha256(re.sub(r"\s+", " ", code).encode()).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            alternatives.append({
                "number": int(num),
                "explanation": explanation.strip(),
                "code": code,
            })

        # Fallback only when the model never emitted an ALTERNATIVE header.
        # Parsing analysis text as alternatives was how long reasoning answers
        # produced fake candidates and misleading attempt records.
        if not alternatives and alt_header is None:
            for i, code in enumerate(re.findall(
                    r"```cpp\s*(.*?)\s*```", text, re.DOTALL)[:3]):
                code = normalize_cxx_special_members(code.strip())
                if not _looks_complete(code):
                    continue
                key = hashlib.sha256(re.sub(r"\s+", " ", code).encode()).hexdigest()
                if key in seen:
                    continue
                seen.add(key)
                alternatives.append({
                    "number": i + 1,
                    "explanation": f"Alternative {i+1}",
                    "code": code,
                })

        return alternatives
    
    def _function_span(self, source: str) -> Optional[tuple[int, int]]:
        """Find the span of the first function definition in ``source``.

        Returns the ``(start, end)`` offsets of the definition text or
        ``None`` when no function definition can be located.
        """
        if not source:
            return None
        
        # Ignore comments and string literals while looking for the
        # definition, but keep the original offsets.
        masked = _mask_comments_and_strings(source)
        
        # A function definition is an identifier, an argument list and
        # then a brace, possibly after a constructor initialiser list.
        # The initialiser list may itself contain braces and parentheses,
        # so the search is done by scanning rather than by one regex.
        for open_index in range(len(masked)):
            if masked[open_index] != "(":
                continue
            # The argument list must be preceded by a name.
            name_end = open_index
            while name_end > 0 and masked[name_end - 1] in " \t":
                name_end -= 1
            if name_end == 0:
                continue
            name_start = name_end - 1
            while name_start > 0 and (masked[name_start - 1].isalnum()
                                      or masked[name_start - 1] in "_~:"):
                name_start -= 1
            name = masked[name_start:name_end]
            if not name or not (name[0].isalpha() or name[0] in "_~"):
                continue
            # The name must not be a keyword such as ``if`` or ``while``.
            if name.split("::")[-1] in _CXX_KEYWORDS:
                continue
            # A function definition is not a call: the name must be
            # followed by an argument list and then a body.
            if name.startswith("~") and name.endswith("::"):
                continue
            # The argument list must balance.
            depth = 0
            close_index = -1
            for pos in range(open_index, len(masked)):
                char = masked[pos]
                if char == "(":
                    depth += 1
                elif char == ")":
                    depth -= 1
                    if depth == 0:
                        close_index = pos
                        break
            if close_index < 0:
                continue
            # After the argument list comes an optional initialiser
            # list and then the opening brace of the body.
            pos = close_index + 1
            while pos < len(masked) and masked[pos] in " \t\r\n":
                pos += 1
            # A constructor function-try-block places ``try`` between the
            # argument list and the initializer list.  Without this skip the
            # last initializer call (``m_p2(nullptr)``) is mistaken for the
            # function definition, so validation rejects valid C++.
            if (masked.startswith("try", pos)
                    and (pos + 3 >= len(masked)
                         or not (masked[pos + 3].isalnum()
                                 or masked[pos + 3] == "_"))):
                pos += 3
                while pos < len(masked) and masked[pos] in " \t\r\n":
                    pos += 1
            if pos < len(masked) and masked[pos] == ":":
                pos += 1
                paren_depth = 0
                while pos < len(masked):
                    char = masked[pos]
                    if char == "(":
                        paren_depth += 1
                    elif char == ")":
                        paren_depth -= 1
                    elif char == "{" and paren_depth == 0:
                        break
                    elif char == ";" and paren_depth == 0:
                        break
                    pos += 1
            else:
                while pos < len(masked) and masked[pos] in " \t\r\n":
                    pos += 1
            if pos >= len(masked) or masked[pos] != "{":
                continue
            
            # Find the end of the body.
            depth = 0
            end = None
            for pos2 in range(pos, len(masked)):
                char = masked[pos2]
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        end = pos2 + 1
                        break
            if end is not None:
                return name_start, end
        return None

    def _definition_spans(self, source: str) -> list[tuple[int, int]]:
        """Every function definition in ``source``, in order."""
        spans: list[tuple[int, int]] = []
        position = 0
        while position < len(source):
            span = self._function_span(source[position:])
            if span is None:
                break
            start, end = position + span[0], position + span[1]
            spans.append((start, end))
            position = end
        return spans
    
    def _apply_patch(self, original_source: str, patch_code: str) -> str:
        """Apply an LLM alternative to the original source.

        The alternative may be a complete replacement for the target
        function or a patch that only contains the changed lines.  A
        complete replacement is used as-is (it still carries the target's
        metadata comments unless the model supplied its own).  A partial
        patch is merged into the matching function body of the original
        source using a line-level diff, so unrelated declarations and
        metadata survive.
        """
        original = original_source or ""
        patch = _strip_constructor_return((patch_code or "").strip())
        if not patch:
            return original
        
        original_span = self._function_span(original)
        patch_span = self._function_span(patch)
        # ``_function_span`` begins at the name, so slicing there would
        # leave the return type (``void ``) of the original definition
        # behind.  Replace whole lines instead.
        original_start = (original.rfind("\n", 0, original_span[0]) + 1
                          if original_span else 0)

        # A self-contained candidate is a complete source file, not a patch.
        # The prompt asks models for the full candidate; appending it to the
        # original redefines every namespace/class/function and fails to
        # compile.  Replace the whole source instead, keeping only rcr's
        # metadata header when the candidate omitted it.
        patch_masked = _mask_comments_and_strings(patch)
        # Declarations before the first definition (for example an
        # `extern "C"` block or `void* global;` lines) mean the candidate is
        # a whole translation unit even without a namespace or a class.
        # Splicing only its function body into the original would silently
        # drop those declarations and leave the identifiers undefined.
        prefix_masked = (patch_masked[:patch_span[0]]
                         if patch_span is not None else "")
        declares_symbols = bool(
            re.search(r';', prefix_masked)
            or re.search(r'extern\s*"C"', prefix_masked))
        self_contained = bool(re.search(
            r"\b(namespace|class|struct|union|enum|typedef|using)\b"
            r"|^\s*#\s*include", patch_masked, re.MULTILINE)
            or declares_symbols)
        # A generated dynamic initializer is a global variable definition,
        # not a function body.  It still has to replace the placeholder
        # function wholesale rather than be appended after it.
        variable_definition = bool(re.search(
            r"^[ \t]*[A-Za-z_][^;\n]*=[^;\n]*[;{]",
            patch_masked, re.MULTILINE))
        has_definition = (patch_span is not None or variable_definition
                          or bool(re.search(
                              r"^\s*#\s*include", patch_masked, re.MULTILINE)))
        if self_contained and has_definition:
            if not re.search(r"//\s*(?:addr|roc-flags|roc-cl)\s*:", patch):
                header = []
                for line in original.splitlines(keepends=True):
                    stripped = line.strip()
                    if (not stripped or stripped.startswith("//")
                            or stripped.startswith("/*")
                            or stripped.startswith("*")):
                        header.append(line)
                    else:
                        break
                if header:
                    patch = "".join(header).rstrip() + "\n\n" + patch
            return patch.rstrip() + "\n"

        if patch_span is None:
            # Not a function definition: treat it as a unified diff or a
            # replacement fragment and try to merge it line-wise.
            return self._merge_lines(original, patch)
        
        patch_text = patch[patch_span[0]:patch_span[1]]
        # ``_function_span`` starts at the function name, which drops the
        # return type of a complete replacement.  Recover the whole head of
        # the definition (not only for `Class::method`) so an unqualified
        # `void f()` does not become a C4430 default-int declaration.
        statement_start = max(
            patch.rfind(";", 0, patch_span[0]),
            patch.rfind("{", 0, patch_span[0]),
            patch.rfind("}", 0, patch_span[0]),
        ) + 1
        prefix = patch[statement_start:patch_span[0]]
        prefix = re.sub(
            r"^\s*(?:(?:public|private|protected)\s*:\s*)+", "", prefix)
        patch_text = prefix + patch_text
        if original_span is None:
            # There is no original function to merge into; append the
            # candidate so the compiler still sees it.
            return original.rstrip() + "\n\n" + patch + "\n"
        
        # A qualified definition such as ``Class::method(...) { ... }``
        # is out of line and cannot sit inside the class body.  When the
        # original was an inline member definition, leave a declaration
        # in the class and append the real definition at file scope so
        # the compiler actually emits code for it.
        patch_head = patch_text.split("(", 1)[0]
        if "::" in patch_head and _in_class_body(original, original_span[0]):
            declaration = _declaration(
                original[original_start:original_span[1]])
            merged = (original[:original_start] + declaration
                      + original[original_span[1]:])
            if patch_text.strip() not in merged:
                merged = merged.rstrip() + "\n\n" + patch_text + "\n"
            return merged

        # If the candidate defines the same symbol as the original, it
        # is a complete replacement for that definition.
        original_name = _defined_name(original[original_span[0]:original_span[1]])
        patch_name = _defined_name(patch_text)
        if original_name and patch_name and original_name == patch_name:
            merged = original[:original_start] + patch_text + original[original_span[1]:]
            return merged
        
        if original_name and patch_name and original_name != patch_name:
            # The candidate renamed the function (for example from the
            # ``func_<addr>`` placeholder to the real symbol).  It is a
            # replacement for the whole definition, not a body patch.
            merged = original[:original_start] + patch_text + original[original_span[1]:]
            return merged
        
        # Otherwise merge the bodies line by line, keeping the original
        # signature.
        return self._merge_function(original, original_span, patch_text)
    
    def _merge_lines(self, original: str, patch: str) -> str:
        """Merge a line-level patch into the original source."""
        patch_lines = patch.splitlines()
        if any(line.startswith(("---", "+++", "@@")) for line in patch_lines):
            try:
                import difflib
                result = list(difflib.unified_diff(
                    original.splitlines(), patch_lines, lineterm=""))
                # The LLM usually sends only the hunk, so the result
                # still has to be interpreted below.
                if result:
                    added = [line[1:] for line in result
                             if line.startswith("+") and not line.startswith("+++")]
                    removed = [line[1:] for line in result
                               if line.startswith("-") and not line.startswith("---")]
                    if added and removed:
                        return _replace_lines(original, removed, added)
            except Exception:
                pass
        # Fall back to replacing the first matching body if the patch
        # looks like one.
        span = self._function_span(original)
        patch_span = self._function_span(patch)
        if span and patch_span:
            return (original[:span[0]] + patch[patch_span[0]:patch_span[1]]
                    + original[span[1]:])
        return original.rstrip() + "\n\n" + patch + "\n"
    
    def _merge_function(self, original: str, span: tuple[int, int],
                        patch_text: str) -> str:
        """Merge a candidate body into the original function definition."""
        original_function = original[span[0]:span[1]]
        original_body = _body_span(original_function)
        patch_body = _body_span(patch_text)
        if original_body is None or patch_body is None:
            return original[:span[0]] + patch_text + original[span[1]:]
        old_body = original_function[original_body[0]:original_body[1]]
        new_body = patch_text[patch_body[0]:patch_body[1]]
        merged_function = (original_function[:original_body[0]] + new_body
                           + original_function[original_body[1]:])
        return original[:span[0]] + merged_function + original[span[1]:]
    
    def _validate_source(self, source: str, expected_symbol: str = "") -> tuple[bool, str]:
        """Basic validation of generated source.

        The candidate must define a function (any legal C++ name) and
        must not use the shortcuts that let a model fake a byte match.
        The old check only accepted names containing ``func_`` or an
        ``extern`` declaration, which rejected valid candidates such as
        ``http_client::http_client``.
        """
        # Check for forbidden patterns
        forbidden = [
            r"_emit\b",
            r"__asm\b",
            r"\b_asm\b",
            r"inline\s+asm",
            r"#pragma\s+optimize",
            r"\bnaked\b",
            r"#\s*pragma\s+code_seg",
        ]
        for pattern in forbidden:
            if re.search(pattern, source, re.IGNORECASE):
                return False, f"Forbidden pattern: {pattern}"
        
        if not source or not source.strip():
            return False, "Empty source"

        if re.search(
                r"(?m)^[ \t]*[^;{}()]*\boverride\s*;",
                _mask_comments_and_strings(source)):
            return False, (
                "`override` is only valid on virtual function declarations. "
                "Declare stand-in data members as plain fields such as "
                "`char _buf[32];`.")

        if _defines_generated_symbol_function(source):
            leaf = (expected_symbol or "the variable").split("::")[-1]
            return False, (
                "A backtick-quoted `dynamic initializer for ...` symbol is "
                "compiler-generated and cannot be defined in C++.  Define the "
                "variable itself.  For a static data member use `static int %s;` "
                "in the class and `int Class::%s = ([]() -> void { ... }(), 0);` "
                "at file scope; do not use a function named after the symbol."
                % (leaf, leaf))

        wanted = (expected_symbol or "").strip()
        dynamic = _dynamic_initializer_variable(wanted)
        if not dynamic and "::" in wanted and "(" not in wanted:
            # _target_symbol already reduced a generated initializer to its
            # qualified variable name, so the descriptor regex cannot see it.
            dynamic = wanted
        if dynamic and _defines_dynamic_variable(source, dynamic):
            return True, ""

        # A candidate has to contain a function definition, not merely a
        # declaration or a comment.  Helper definitions may come before
        # the target, so inspect every definition rather than just the
        # first one.
        spans = self._definition_spans(source)
        if not spans:
            return False, "No function definition found"

        usable: list[tuple[str, int, int]] = []
        for start, end in spans:
            defined = _defined_name(source[start:end])
            if defined and not _in_class_body(source, start):
                usable.append((defined, start, end))
        if not usable:
            return False, ("Function is defined inside a class body; an "
                           "uncalled inline member emits no code. Define it "
                           "out of line at file scope instead.")

        if wanted:
            leaf = (dynamic or wanted).split("::")[-1]
            if not any(name in (wanted, leaf) for name, _, _ in usable):
                names = ", ".join(sorted({name for name, _, _ in usable}))
                if dynamic:
                    return False, (
                        "No dynamic initializer or definition for %r found "
                        "(define `%s = ...;` at file scope; defines: %s)"
                        % (wanted, dynamic, names))
                return False, ("No definition of %r found (defines: %s)"
                               % (wanted, names))

        return True, ""
    
    def work_on_function(
        self,
        client: str,
        addr: str,
        initial_score: Optional[int] = None,
    ) -> AgentResult:
        """Main work loop for one function."""
        addr = addr.lower().replace("0x", "").zfill(8)
        
        # The starting score is the score the verifier last recorded for
        # this function.  It used to be hard-coded to zero, which made
        # every candidate look like an improvement and hid the fact that
        # nothing had actually improved.
        if initial_score is None:
            info = get_function_info(client, addr) or {}
            initial_score = int(info.get("score") or 0)
        else:
            initial_score = int(initial_score)
        
        if self.config.verbose:
            print(f"\n{'='*60}")
            print(f"Agent working on {client} {addr}")
            print(f"Initial score: {initial_score}%")
            print(f"{'='*60}")
        
        # Lock focus
        try:
            lock_focus(client, addr, self.config.model)
        except ValueError as e:
            return AgentResult(
                addr=addr, client=client, initial_score=initial_score,
                best_score=initial_score, final_score=initial_score,
                status="error", attempts=0, spins=0,
                best_source_hash="", error=str(e)
            )
        
        # Always claim the function in the matching database, even when
        # the starter source already exists.  Skipping the claim left
        # the function unowned and the agent's work unprotected.
        try:
            src_file = claim_function(client, addr, self.claim_owner)
            self.active_claim = (client, addr, self.claim_owner)
        except Exception as e:
            error = f"Could not claim {addr}: {e}"
            if self.config.verbose:
                print(f"ERROR: {error}")
            release_focus(client, addr, self.config.model,
                          error, force=True)
            return AgentResult(
                addr=addr, client=client, initial_score=initial_score,
                best_score=initial_score, final_score=initial_score,
                status="error", attempts=0, spins=0,
                best_source_hash="", error=error
            )
        
        original_source = src_file.read_text(encoding="utf-8")
        best_source = original_source
        best_score = initial_score
        best_hash = hashlib.sha256(original_source.encode()).hexdigest()
        
        # The target's expected symbol, used to reject candidates that
        # define a different function.
        target_symbol = _target_symbol(client, addr)

        # Carry the previous model's thought process/response across attempts
        # and across separate agent runs on this same function.
        handoff = (get_last_model_response(client, addr)
                   if self.config.use_handoff else None)
        if handoff and self.config.verbose:
            print(f"Loaded previous model handoff ({handoff.get('timestamp', 'unknown')})")

        spins = 0
        attempts = 0
        notes = []
        improved_this_run = False
        
        for attempt_num in range(self.config.max_attempts_per_function):
            if self.config.verbose:
                print(f"\n--- Attempt {attempt_num + 1}/{self.config.max_attempts_per_function} ---")
            
            # Build evidence packet.  The source text is the repair target, so
            # keep it complete; _fit_packet only trims lower-value sections.
            packet = build_packet(client, addr, max_tokens=100000)
            
            # Build prompt
            prompt = self._build_prompt(client, addr, packet, handoff)
            
            if self.config.verbose:
                print(f"Prompt tokens (est): {len(prompt) // 4}")
            if self.config.debug:
                prompt_path = self._debug_dump(
                    client, addr, attempt_num + 1, "prompt", prompt)
                print(f"DEBUG: full prompt saved to {prompt_path}")
            
            # Call LLM
            current_handoff: dict[str, Any] = {}
            response_outcome: dict[str, Any] = {
                "status": "pending",
                "score_before": best_score,
                "tested": [],
            }
            try:
                response = self._call_llm(prompt)
                current_handoff = dict(self.last_response_payload)
                current_handoff.update({
                    "model": self.config.model,
                    "prompt_score": best_score,
                })
                # Persist immediately: a crash while compiling a candidate must
                # not lose the reasoning that produced it.
                record_model_response(client, addr, current_handoff,
                                      response_outcome)
                if self.config.debug:
                    response_path = self._debug_dump(
                        client, addr, attempt_num + 1, "response", response)
                    print(f"DEBUG: full response saved to {response_path}")
                    fields_path = self._debug_dump(
                        client, addr, attempt_num + 1, "response-fields",
                        json.dumps(self.last_response_payload, indent=2,
                                   default=str, sort_keys=True))
                    print(f"DEBUG: response fields saved to {fields_path}")
                    if self.last_usage:
                        usage_path = self._debug_dump(
                            client, addr, attempt_num + 1, "usage",
                            json.dumps(self.last_usage, indent=2, sort_keys=True))
                        print(f"DEBUG: token usage saved to {usage_path}")
            except Exception as e:
                error = f"LLM call failed: {e}"
                if self.config.verbose:
                    print(f"ERROR: {error}")
                notes.append(f"Attempt {attempt_num+1}: {error}")
                continue
            
            # Parse response
            alternatives = self._parse_llm_response(response)
            
            if alternatives and alternatives[0].get("blocked"):
                reason = alternatives[0]["reason"]
                if self.config.verbose:
                    print(f"BLOCKED: {reason}")
                notes.append(f"BLOCKED: {reason}")
                add_note(client, addr, f"BLOCKED: {reason}", self.config.model)
                response_outcome.update({"status": "blocked", "reason": reason})
                record_model_response(client, addr, current_handoff,
                                      response_outcome)
                handoff = dict(current_handoff)
                handoff["outcome"] = response_outcome
                break
            
            if not alternatives:
                error = "No valid alternatives parsed from LLM response"
                if self.config.verbose:
                    print(f"ERROR: {error}")
                notes.append(f"Attempt {attempt_num+1}: {error}")
                response_outcome.update({
                    "status": "no_alternatives",
                    "reason": error,
                })
                record_model_response(client, addr, current_handoff,
                                      response_outcome)
                handoff = dict(current_handoff)
                handoff["outcome"] = response_outcome
                continue
            
            # Test each alternative
            for alt in alternatives:
                attempts += 1
                score = 0
                reason = ""
                error_text = ""
                result: dict[str, Any] = {}
                
                if self.config.verbose:
                    print(f"\n  Testing alternative {alt['number']}: {alt['explanation'][:80]}...")
                
                # Apply patch
                new_source = self._apply_patch(best_source, alt['code'])
                
                # Validate
                valid, error = self._validate_source(new_source, target_symbol)
                if not valid:
                    if self.config.verbose:
                        print(f"  Validation failed: {error}")
                    notes.append(f"Alt {alt['number']} invalid: {error}")
                    error_text = error
                    record_attempt(client, addr, None, 0, self.config.model,
                                 alt['explanation'], "", error)
                    response_outcome["tested"].append({
                        "number": alt["number"],
                        "explanation": alt["explanation"][:200],
                        "score": 0,
                        "shapes": _shape_tags(new_source),
                        "error": error[:200],
                    })
                    continue

                # Reject full rewrites that rename or drop the helper
                # declarations the working source depends on.  Debug runs
                # showed the model replacing string_op2/register_option with
                # invented map_* helpers, which always dropped the score.
                base_helpers = _helper_declarations(best_source)
                new_helpers = _helper_declarations(new_source)
                missing_helpers = sorted(base_helpers - new_helpers)
                if base_helpers and missing_helpers:
                    error = (
                        "Full rewrite: candidate dropped or renamed helper "
                        "declarations: %s. Preserve the existing declarations "
                        "and change only the function body or types."
                        % ", ".join(missing_helpers[:6]))
                    if self.config.verbose:
                        print("  Validation failed: %s" % error[:160])
                    notes.append(f"Alt {alt['number']} invalid: {error}")
                    error_text = error
                    record_attempt(client, addr, None, 0, self.config.model,
                                   alt['explanation'], "", error)
                    response_outcome["tested"].append({
                        "number": alt["number"],
                        "explanation": alt["explanation"][:200],
                        "score": 0,
                        "shapes": _shape_tags(new_source),
                        "error": error[:200],
                    })
                    continue

                # An alternative that leaves the working source unchanged
                # cannot improve it, so do not even compile it.
                if new_source == best_source:
                    message = ("Alt %d: identical to current source; skipping"
                               % alt["number"])
                    if self.config.verbose:
                        print("  " + message)
                    notes.append(message)
                    response_outcome["tested"].append({
                        "number": alt["number"],
                        "explanation": alt["explanation"][:200],
                        "score": best_score,
                        "spin": True,
                        "shapes": _shape_tags(new_source),
                        "error": "identical to current source",
                    })
                    continue

                # Skip source we already measured before spending a compiler
                # run on it.  A duplicate cannot improve the score, and the
                # exact same merged source used to be re-scored once per
                # attempt because the spin check happened only afterwards.
                source_hash = hashlib.sha256(new_source.encode()).hexdigest()
                previous = find_attempt_by_hash(client, addr, source_hash)
                if previous is not None:
                    result = record_attempt(
                        client, addr, None, 0, self.config.model,
                        alt['explanation'], "",
                        "duplicate source; skipped before compile",
                        source_hash=source_hash)
                    spins += 1
                    previous_score = result.get(
                        "previous_score", previous.get("score"))
                    message = ("SPIN %d: source already measured at %s%%; "
                               "skipping before compile"
                               % (spins, previous_score))
                    if self.config.verbose:
                        print("  " + message)
                    notes.append(message)
                    response_outcome["tested"].append({
                        "number": alt["number"],
                        "explanation": alt["explanation"][:200],
                        "score": 0,
                        "spin": True,
                        "shapes": _shape_tags(new_source),
                        "error": "duplicate source; skipped before compile",
                    })
                    continue

                # Save variant
                variant_file = save_variant(client, addr, f"v{attempts}_alt{alt['number']}", new_source)
                
                # Compile and check
                if self.config.debug:
                    print(f"  Compiling variant {alt['number']}...")
                    print(f"  Source length: {len(new_source)} chars")
                
                error_text = ""
                try:
                    # A candidate is only being evaluated here, so the
                    # score is not written to the matching database.  The
                    # database keeps the score of the function that is
                    # actually in the working source.
                    detailed = check_function_detailed(
                        client, addr, variant_file, persist=False)
                    score = detailed.get("score", 0)
                    reason = detailed.get("reason", "")
                    asm_diff = detailed.get("asm_diff", "")
                    wrong = detailed.get("whats_wrong") or {}
                    wrong_diag = wrong.get("diagnosis") \
                        if isinstance(wrong.get("diagnosis"), dict) else wrong
                    error_text = (detailed.get("error") or
                                  detailed.get("hint") or "")
                    compiler_output = (detailed.get("compiler_output") or "").strip()
                    if reason == "compile_failed" and compiler_output:
                        error_text = (error_text + "\n"
                                      + compiler_output[:600]).strip()
                        if self.config.verbose:
                            print("  Compiler says: "
                                  + " | ".join(compiler_output.split())[:500])
                    if self.config.debug:
                        print(f"  Verified score={score}%, reason={reason}")
                        if detailed.get("error"):
                            print(f"  Compiler error: {detailed['error']}")
                            print((detailed.get("compiler_output") or "")[:1200])
                        if detailed.get("hint"):
                            print(f"  Hint: {detailed['hint']}")
                            print(f"  Sections: {detailed.get('sections')}")
                            print(f"  Symbols: {detailed.get('symbols')}")
                        if wrong or wrong_diag:
                            print(f"  Mismatch class: {wrong_diag.get('mismatch_class')}")
                            if wrong.get("note"):
                                print(f"  Diagnosis: {wrong['note'].strip()}")
                            for row in (wrong_diag.get("classifications") or [])[:4]:
                                print(f"  - {row.get('category')} ({row.get('confidence')}): "
                                      f"{'; '.join(str(x) for x in row.get('evidence', [])[:2])}")
                            for hint in (detailed.get("asm_hints") or [])[:4]:
                                print(f"  -> {hint}")
                        if asm_diff:
                            print(f"  ASM diff (first 1200 chars):")
                            print(f"  {asm_diff[:1200]}")
                        verification_path = self._debug_dump(
                            client, addr, attempts, "verification",
                            json.dumps(detailed, indent=2, default=str,
                                       sort_keys=True))
                        print(f"DEBUG: verification details saved to {verification_path}")
                except Exception as e:
                    score, reason, asm_diff = 0, "", str(e)
                    error_text = str(e)
                    if self.config.debug:
                        print(f"  Verification FAILED: {e}")
                
                result = record_attempt(client, addr, variant_file, score,
                                        self.config.model, alt['explanation'],
                                        asm_diff, error_text,
                                        source_hash=source_hash)
                response_outcome["tested"].append({
                    "number": alt["number"],
                    "explanation": alt["explanation"][:200],
                    "score": score,
                    "spin": bool(result.get("spin")),
                    "shapes": _shape_tags(new_source),
                    "error": error_text[:200],
                })
                
                if result.get("spin"):
                    spins += 1
                    previous_error = str(result.get("previous_error") or "")
                    first_error = previous_error.splitlines()[0][:160] \
                        if previous_error else ""
                    message = ("SPIN %d: same source hash, previous score %s%%; "
                               "skipping this alternative%s"
                               % (spins, result.get("previous_score"),
                                  ("; " + first_error) if first_error else ""))
                    if self.config.verbose:
                        print("  " + message)
                    notes.append(message)
                    # A repeated candidate carries no new information.  Skip
                    # it, but still test the model's other alternatives in
                    # this response; aborting here used to discard distinct
                    # candidates purely because an earlier one was a duplicate.
                    continue
                
                if self.config.verbose:
                    print(f"  Score: {score}% (reason: {reason})")
                
                if score > best_score:
                    improvement = score - best_score
                    if improvement < max(1, self.config.min_score_improvement):
                        notes.append(
                            f"Alt {alt['number']}: +{improvement}% is below "
                            "min_score_improvement; not written")
                        continue
                    if self.config.verbose:
                        print(f"  *** IMPROVEMENT: +{improvement}% ({best_score}% -> {score}%) ***")
                    best_score = score
                    best_source = new_source
                    best_hash = source_hash
                    improved_this_run = True
                    notes.append(f"Alt {alt['number']}: +{improvement}% ({score}%) - {alt['explanation']}")

                    # Only a strictly better source is copied to the working
                    # file.  Equal or lower scores are never written back.
                    # Test mode still tracks the best candidate in memory,
                    # but leaves the real working source untouched.
                    if not self.config.test_mode:
                        src_file.write_text(new_source, encoding="utf-8")
                        # The working source changed, so the recorded
                        # score has to change with it.
                        try:
                            check_function(client, addr, src_file,
                                           persist=True)
                        except Exception as e:
                            if self.config.debug:
                                print(f"  Could not record the score: {e}")

                    if score == 100:
                        if self.config.verbose:
                            print(f"  *** EXACT MATCH! ***")
                        # Submit before cleaning up so the verified
                        # source is the one that was compiled.
                        if not self.config.test_mode:
                            src_file.write_text(new_source, encoding="utf-8")
                            submit_result = submit_function(
                                client, addr, src_file, self.config.model,
                                f"Agent: {alt['explanation']}")
                            if self.config.debug:
                                print(f"  Submit result: {submit_result}")
                            self._release_claim(client, addr,
                                             "exact match submitted")
                        cleanup_focus(client, addr)
                        return AgentResult(
                            addr=addr, client=client, initial_score=initial_score,
                            best_score=100, final_score=100,
                            status="exact", attempts=attempts, spins=spins,
                            best_source_hash=best_hash, notes=notes
                        )
                    # Stop after the first accepted improvement.  The old
                    # check below never fired because best_score had already
                    # been raised to this score before the comparison.
                    break
                else:
                    notes.append(f"Alt {alt['number']}: {score}% (no improvement)")

            response_outcome.update({
                "status": "evaluated",
                "score_after": best_score,
                "improvement": best_score - response_outcome["score_before"],
                "shapes": sorted({tag
                                  for row in response_outcome.get("tested", [])
                                  for tag in row.get("shapes", [])}),
            })
            record_model_response(client, addr, current_handoff,
                                  response_outcome)
            handoff = dict(current_handoff)
            handoff["outcome"] = response_outcome

            # One accepted improvement per run.  The break above only leaves
            # the alternatives loop; without this the worker kept burning
            # 5-10 minute LLM calls after the gain was already banked.
            if improved_this_run:
                break
        
        # Spins are now counted per duplicate, but they no longer abort the
        # current response.  Only park here if none of the alternatives in
        # this run improved the score; an improvement still wins.
        if spins >= self.config.max_spins and best_score == initial_score:
            reason = f"parked at {best_score}% after max spins ({spins})"
            if self.config.verbose:
                print(f"  Max spins ({self.config.max_spins}) reached, parking")
            # Keep the function in the remaining count, but do not pick it
            # again immediately on the next restart.  The focus dossier holds
            # the measured failures, so a cooldown is enough to break the loop.
            park_focus(client, addr, 600.0, reason)
            release_focus(client, addr, self.config.model,
                          reason, force=True)
            self._release_claim(client, addr, reason)
            set_match_status(
                client, addr,
                matching.STATUS_PARTIAL if best_score >= 50
                else matching.STATUS_UNMATCHED,
                reason)
            return AgentResult(
                addr=addr, client=client, initial_score=initial_score,
                best_score=best_score, final_score=best_score,
                status="parked", attempts=attempts, spins=spins,
                best_source_hash=best_hash, notes=notes
            )
        
        # Final status
        if best_score == 100:
            status = "exact"
        elif best_score > initial_score:
            status = "improved"
            # An improvement still has to give up the lock and the claim,
            # otherwise the function stays owned forever and nobody else
            # can continue from the better source.
            release_focus(client, addr, self.config.model,
                          f"improved to {best_score}%", force=True)
            self._release_claim(client, addr,
                             f"improved to {best_score}%")
            set_match_status(
                client, addr,
                matching.STATUS_PARTIAL if best_score >= 50
                else matching.STATUS_UNMATCHED,
                f"agent improved to {best_score}%")
        else:
            status = "parked"
            release_focus(client, addr, self.config.model, 
                        f"no improvement after {attempts} attempts", force=True)
            self._release_claim(client, addr,
                             f"no improvement after {attempts} attempts")
            set_match_status(
                client, addr,
                matching.STATUS_PARTIAL if best_score >= 50
                else matching.STATUS_UNMATCHED,
                f"parked at {best_score}%")
        
        if self.config.verbose:
            print(f"\n{'='*60}")
            print(f"Function {addr}: {status.upper()}")
            print(f"Initial: {initial_score}% -> Best: {best_score}% -> Final: {best_score}%")
            print(f"Attempts: {attempts}, Spins: {spins}")
            print(f"{'='*60}")
        
        return AgentResult(
            addr=addr, client=client, initial_score=initial_score,
            best_score=best_score, final_score=best_score,
            status=status, attempts=attempts, spins=spins,
            best_source_hash=best_hash, notes=notes
        )


def run_agent_on_function(
    client: str,
    addr: str,
    config: Optional[AgentConfig] = None,
) -> AgentResult:
    """Convenience function to run agent on one function."""
    if config is None:
        config = AgentConfig()
    worker = AgentWorker(config)
    return worker.work_on_function(client, addr)


def test_prompt_improvement(
    client: str,
    addr: str,
    prompt_variations: list[str],
    config: Optional[AgentConfig] = None,
    num_trials: int = 3,
) -> dict:
    """Test different prompt variations to see which yields better results.
    
    Args:
        client: Client name
        addr: Function address
        prompt_variations: List of prompt templates to test
        config: Agent config (model, provider, etc.)
        num_trials: Number of trials per variation
    
    Returns:
        Dictionary with results for each variation
    """
    if config is None:
        config = AgentConfig(test_mode=True)
    
    results = {}
    
    for i, prompt_template in enumerate(prompt_variations):
        print(f"\nTesting prompt variation {i+1}/{len(prompt_variations)}")
        variation_results = []
        
        for trial in range(num_trials):
            print(f"  Trial {trial+1}/{num_trials}")
            # Create a modified config with custom prompt
            worker = AgentWorker(config)
            # Monkey-patch the prompt builder
            original_build = worker._build_prompt
            worker._build_prompt = lambda c, a, p, handoff=None: prompt_template.format(
                client=c, addr=a, packet=render_packet(p),
                handoff=_render_handoff(handoff, worker.config.handoff_chars)
            )
            
            result = worker.work_on_function(client, addr)
            variation_results.append({
                "score": result.best_score,
                "attempts": result.attempts,
                "spins": result.spins,
                "status": result.status,
            })
            
            worker._build_prompt = original_build
        
        avg_score = sum(r["score"] for r in variation_results) / len(variation_results)
        max_score = max(r["score"] for r in variation_results)
        
        results[f"variation_{i+1}"] = {
            "prompt_template": prompt_template[:200] + "...",
            "trials": variation_results,
            "avg_score": avg_score,
            "max_score": max_score,
            "exact_rate": sum(1 for r in variation_results if r["status"] == "exact") / len(variation_results),
        }
    
    return results


# CLI integration functions for rcr command
def _pid_alive(pid: int) -> bool:
    """Whether a process id is still alive."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFO
        if not handle:
            return False
        kernel32.CloseHandle(handle)
        return True
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _recover_stale_claims(client: str, model: str) -> int:
    """Release claims left behind by a killed or closed previous run."""
    conn = matching._connect(matching._match_db_path(client))
    recovered = 0
    try:
        rows = conn.execute("SELECT addr, worker FROM match_claims").fetchall()
        for row in rows:
            owner = str(row["worker"] or "")
            pid_match = re.search(r"@pid(\d+)$", owner)
            if pid_match:
                if _pid_alive(pid_match.group(1)):
                    continue
            elif owner != model:
                # An old-format claim by a different model is not ours.
                continue
            matching.release_claim(conn, row["addr"], owner)
            release_focus(client, row["addr"], model,
                          "recovered stale claim after previous process exited",
                          force=True)
            recovered += 1
    finally:
        conn.close()
    return recovered


def _remaining_function_count(client: str) -> int:
    """Count every function the server still does not consider matched.

    Claims are work in progress, not finished functions.  Counting them here
    keeps the displayed total stable when a worker is closed mid-function.
    """
    count = 0
    for status in (matching.STATUS_PARTIAL, matching.STATUS_CLAIMED,
                   matching.STATUS_UNMATCHED):
        count += len(list_candidates(client, status=status, limit=100000,
                                     include_claimed=True))
    return count


def _next_work_address(client: str, skip: set[str]) -> Optional[str]:
    """Pick a remaining function, preferring the closest matches first."""
    searches = (
        {"status": matching.STATUS_PARTIAL},
        {"status": matching.STATUS_UNMATCHED, "min_score": 50},
        {"status": matching.STATUS_UNMATCHED},
    )
    now = time.time()
    for kwargs in searches:
        for row in list_candidates(client, limit=1000, **kwargs):
            addr = str(row.get("addr") or "").lower()
            if not addr or addr in skip:
                continue
            state = get_focus_state(client, addr)
            if state and float(state.get("parked_until") or 0) > now:
                continue
            return addr
    return None


def _work_one(worker: AgentWorker, client: str, addr: str) -> AgentResult:
    result = worker.work_on_function(client, addr)
    print(f"\nResult: {result.status.upper()} @ {addr}")
    print(f"Score: {result.initial_score}% -> {result.final_score}%")
    print(f"Attempts: {result.attempts}, Spins: {result.spins}")
    return result


def cmd_agent_work(args) -> int:
    """Agent work command: rcr workflow agent work <client> [addr]"""
    from ..util import client_dir
    
    # Build config from workflow config + CLI overrides
    overrides = {}
    if args.model:
        overrides["model"] = args.model
    if args.base_url:
        overrides["base_url"] = args.base_url
    if args.api_key:
        overrides["api_key"] = args.api_key
    if args.max_tokens > 0:
        overrides["max_tokens"] = args.max_tokens
    # A temperature of zero is a valid value, so it is passed through
    # instead of being treated as "not set".
    if getattr(args, "temperature", None) is not None:
        overrides["temperature"] = args.temperature
    if args.max_attempts > 0:
        overrides["max_attempts"] = args.max_attempts
    if args.max_spins > 0:
        overrides["max_spins"] = args.max_spins
    if getattr(args, "request_timeout", None) is not None:
        overrides["request_timeout"] = args.request_timeout
    if getattr(args, "request_retries", None) is not None:
        overrides["request_retries"] = args.request_retries
    overrides["test_mode"] = getattr(args, "test", False)
    overrides["verbose"] = not getattr(args, "quiet", False)
    overrides["debug"] = getattr(args, "debug", False)
    if getattr(args, "no_handoff", False):
        overrides["use_handoff"] = False
    if getattr(args, "handoff_chars", 0):
        overrides["handoff_chars"] = args.handoff_chars
    
    try:
        config = AgentConfig.from_workflow(
            provider_id=args.provider or None,
            **overrides
        )
    except ValueError as e:
        print(f"Configuration error: {e}")
        print("Run 'rcr workflow config' to set up providers.")
        return 1
    
    saved_client = str(load_config().last_client or "").strip()
    client = str(getattr(args, "client", "") or "").strip()
    addr = str(getattr(args, "addr", "") or "").strip().lower()

    # With two optional positionals, a lone 8-hex value is an address for
    # the remembered client; anything else is the client name.
    if client and not addr and re.fullmatch(r"[0-9a-f]{8}", client):
        addr, client = client, ""

    if not client:
        client = saved_client
    if not client:
        print("No client given and no last client saved. Run once with a client name.")
        return 1

    set_last_client(client)

    recovered = _recover_stale_claims(client, config.model)
    if recovered and not getattr(args, "quiet", False):
        print(f"Recovered {recovered} stale claim(s) from previous run(s).")

    max_functions = int(getattr(args, "max_functions", 0) or 0)
    max_functions = max(0, max_functions)
    once = bool(getattr(args, "once", False))
    idle_sleep = max(0.0, float(getattr(args, "idle_sleep", 30.0) or 0.0))

    worker = AgentWorker(config)

    if addr or once:
        if not addr:
            addr = _next_work_address(client, set())
        if not addr:
            print(f"No candidates for {client}")
            return 1
        try:
            result = _work_one(worker, client, addr)
        finally:
            worker.release_active_claim("single-function command exited")
        return 0 if result.status in ("exact", "improved") else 1

    # Default: keep working until the server has no partial/unmatched rows.
    processed = 0
    attempted: set[str] = set()
    try:
        while True:
            remaining = _remaining_function_count(client)
            if remaining == 0:
                print(f"\nAll functions for {client} are matched. Stopping.")
                return 0
            if max_functions and processed >= max_functions:
                print(f"\nStopped after {processed} function(s) (--max-functions).")
                return 0

            target = _next_work_address(client, attempted)
            if not target:
                if attempted:
                    print("\nAll remaining functions were attempted in this pass; "
                          f"rechecking in {idle_sleep:g}s.")
                    time.sleep(idle_sleep)
                    attempted.clear()
                    continue
                print(f"\nNo workable candidates for {client}; "
                      f"rechecking in {idle_sleep:g}s.")
                time.sleep(idle_sleep)
                continue

            attempted.add(target)
            processed += 1
            print(f"\n=== Function {processed}: {target} "
                  f"({remaining} remaining) ===")
            _work_one(worker, client, target)
    except KeyboardInterrupt:
        print("\nInterrupted. Last client remains saved for the next run.")
        return 130
    finally:
        if worker.release_active_claim("agent work command exited"):
            print("Released the in-progress claim.")


def cmd_agent_test_prompt(args) -> int:
    """Test prompt variations: rcr workflow agent test-prompt <client> <addr>"""
    import json
    
    overrides = {}
    if args.model:
        overrides["model"] = args.model
    if args.base_url:
        overrides["base_url"] = args.base_url
    if args.api_key:
        overrides["api_key"] = args.api_key
    overrides["test_mode"] = True
    overrides["verbose"] = True
    
    try:
        config = AgentConfig.from_workflow(
            provider_id=args.provider or None,
            **overrides
        )
    except ValueError as e:
        print(f"Configuration error: {e}")
        print("Run 'rcr workflow config' to set up providers.")
        return 1
    
    prompt_file = args.prompt_file
    if not prompt_file or not Path(prompt_file).exists():
        print(f"Prompt file not found: {prompt_file}")
        return 1
    
    with open(prompt_file) as f:
        prompt_variations = json.load(f)
    
    if not isinstance(prompt_variations, list):
        prompt_variations = [prompt_variations]
    
    results = test_prompt_improvement(
        args.client, args.addr, prompt_variations, config,
        num_trials=getattr(args, "trials", 3)
    )
    
    print("\n=== PROMPT TEST RESULTS ===")
    for name, data in results.items():
        print(f"\n{name}:")
        print(f"  Avg Score: {data['avg_score']:.1f}%")
        print(f"  Max Score: {data['max_score']}%")
        print(f"  Exact Rate: {data['exact_rate']*100:.0f}%")
    
    return 0