"""Compact, token-bounded evidence packet for LLM-assisted function matching.

A packet reads the target's binary facts, any stored source, the local/served diff,
similar matched siblings, research lessons and recent failed hypotheses.
It never forces heavy lifting; every field states its evidence level.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Optional

from .. import matching
from ..store import connect as store_connect
from ..platform.pe import PEImage
from ..util import fmt_address, as_int_address, client_dir, out_dir

# Evidence confidence levels
PROVEN = "proven_binary"           # Read directly from verified binary or exact stored source
OBSERVED = "observed_compiler_diff"  # Measured by compiling this checkout; reproducible
HYPOTHESIS = "hypothesis"          # Research note or model guess; must be proven against bytes
UNKNOWN = "unknown"                # No measurement; do not present as confirmed


# Measured codegen levers from this checkout.  They are included as lessons so
# both the evidence packet and the repair prompt carry the same reproducible
# knowledge; they are not claims about the original source.
BUILTIN_LESSONS = [
    {
        "title": "MSVC x64 member-cleanup lever for 4043dbd0",
        "addr": "4043dbd0",
        "unit": "cpprest",
        "confidence": OBSERVED,
        "lesson": ("A minimal member with a non-trivial destructor that calls "
                   "an opaque noinline release helper reproduced the target's "
                   "home-save, 0x30 frame, EH state and plain epilogue exactly "
                   "(46 bytes). Keep the constructor body plain. This is a "
                   "measured codegen analog, not a claim about the original type."),
    },
    {
        "title": "Superseded intermediate levers for 4043dbd0",
        "addr": "4043dbd0",
        "unit": "cpprest",
        "confidence": OBSERVED,
        "lesson": ("An empty `try`/`catch`, a constructor function-try-block, "
                   "extra helper parameters (`void*, long long`), or a noreturn "
                   "catch measured 72-92% under the fixed verifier. They are "
                   "intermediate failures only: do not reproduce them unchanged "
                   "when the diff shows an EH funclet tail."),
    },
]


def _norm(addr: str) -> str:
    """Normalize address to 8-hex format."""
    return str(addr).lower().replace("0x", "").zfill(8)


def _strip_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source or "", flags=re.S)


def _get_best_source(client: str, addr: str, root: Optional[Path] = None) -> tuple[str, str, int, Path | None]:
    """Get best available source with provenance.

    Returns ``(text, origin, score, path)``.  The path is returned
    separately because the verifier needs a file path, not the source
    text: passing the text where a path was expected silently made the
    diff section of the evidence packet unavailable.
    """
    root = Path(root or out_dir(client))
    # Local src file
    path = root / "match" / "src" / f"{addr}.cpp"
    if path.is_file():
        return (path.read_text(encoding="utf-8", errors="replace"),
                f"local src/{addr}.cpp", 0, path)
    
    # Try server via matching DB
    # This would need a server connection - for now just return local
    return "", "none", 0, None


def _get_similar_functions(client: str, addr: str, row: dict, root: Optional[Path] = None, limit: int = 5) -> list[dict]:
    """Find exact matched siblings with similar shape."""
    root = Path(root or out_dir(client))
    functions_path = root / "match" / "manifest.json"
    scores_path = root / "match" / "scores.json"  # If we maintain one
    
    if not functions_path.exists():
        return []
    
    # Read manifest for function metadata
    try:
        manifest = json.loads(functions_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    
    scores = {}
    if scores_path.exists():
        try:
            scores = json.loads(scores_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    
    want_shape = row.get("shape", "").split(" ; ")
    out = []
    
    for func in manifest.get("functions", []):
        other_addr = func.get("addr")
        if other_addr in (None, addr):
            continue
        if scores.get(other_addr) != 100:
            continue
        if row.get("size") and abs(func.get("size", 0) - row["size"]) > row["size"] * 0.25:
            continue
        ratio = difflib.SequenceMatcher(None, want_shape, func.get("shape", "").split(" ; "), autojunk=False).ratio()
        src_path = root / "match" / "src" / f"{other_addr}.cpp"
        out.append({
            "addr": other_addr,
            "size": func.get("size"),
            "shape_ratio": round(ratio, 3),
            "source_available": src_path.exists(),
            "source_path": str(src_path.relative_to(root)) if src_path.exists() else None,
            "confidence": PROVEN,
        })
    
    out.sort(key=lambda item: (-item["shape_ratio"], item["addr"]))
    return out[:limit]


def _get_research_lessons(client: str, unit: Optional[str], addr: str,
                          root: Optional[Path] = None, limit: int = 3) -> list[dict]:
    """Get relevant research lessons, including measured local levers."""
    root = Path(root or out_dir(client))
    lessons_path = root / "research" / "lessons.json"
    try:
        data = json.loads(lessons_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = []
    
    rows = list(BUILTIN_LESSONS)
    rows += data if isinstance(data, list) else list(data.values()) if isinstance(data, dict) else []
    terms = [term.lower() for term in re.findall(r"[A-Za-z_][A-Za-z0-9_:]{3,}", unit or "")][:6]
    scored = []
    
    for row in rows:
        text = json.dumps(row, ensure_ascii=True).lower()
        score = sum(1 for term in terms if term in text)
        if addr and addr.lower() in text:
            score += 5
        if score:
            scored.append((score, row))
    
    scored.sort(key=lambda pair: -pair[0])
    out = []
    for _score, row in scored[:limit]:
        if not isinstance(row, dict):
            out.append({"title": str(row)[:80], "lesson": str(row)[:600], "confidence": HYPOTHESIS})
            continue
        out.append({
            "title": row.get("title") or row.get("id") or row.get("name"),
            "lesson": (row.get("lesson") or row.get("text") or row.get("hypothesis") or row.get("change") or "")[:600],
            "confidence": row.get("confidence") or (PROVEN if row.get("receipt") else HYPOTHESIS),
        })
    return out


def _get_failed_hypotheses(client: str, addr: str, root: Optional[Path] = None, limit: int = 5) -> list[dict]:
    """Get recent failed hypotheses from agent memory."""
    root = Path(root or out_dir(client))
    attempts_path = root / "agent-memory" / "attempts.jsonl"
    try:
        lines = attempts_path.read_text(encoding="utf-8", errors="replace").splitlines()[-20000:]
    except OSError:
        return []
    
    out = []
    for line in reversed(lines):
        try:
            row = json.loads(line)
        except ValueError:
            continue
        addrs = row.get("addresses") or ([row.get("addr")] if row.get("addr") else [])
        if row.get("client") not in (None, client) or addr not in {_norm(a) for a in addrs}:
            continue
        if row.get("after") == 100:
            continue
        hypothesis = (row.get("hypothesis") or row.get("change") or row.get("summary") or "")[:300]
        if any(seen["hypothesis"] == hypothesis for seen in out):
            continue
        out.append({
            "kind": row.get("kind"),
            "hypothesis": hypothesis,
            "score": row.get("after"),
            "result": row.get("outcome") or row.get("result"),
            "error": str(row.get("error") or "")[:300],
            "source_hash": row.get("source_hash"),
            "model": row.get("model"),
            "confidence": OBSERVED,
        })
        if len(out) >= limit:
            break
    return out


def _first_hunk(diff: str, max_lines: int = 24) -> str:
    """The leading hunks up to max_lines."""
    lines = (diff or "").splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("@@")), None)
    if start is None:
        return "\n".join(lines[:max_lines])
    out = []
    for line in lines[start:]:
        if len(out) >= max_lines:
            break
        out.append(line)
    return "\n".join(out)


def _residue(diff: str, context: int = 2, max_lines: int = 40) -> str:
    """Changed lines with context unchanged lines around each."""
    lines = [line for line in (diff or "").splitlines() if not line.startswith(("---", "+++", "@@"))]
    changed = [i for i, line in enumerate(lines) if line[:1] in "+-"]
    keep = sorted({j for i in changed for j in range(i - context, i + context + 1) if 0 <= j < len(lines)})
    out, last = [], None
    for j in keep:
        if last is not None and j != last + 1:
            out.append("@@")
        out.append(lines[j])
        last = j
    if len(out) > max_lines:
        out = out[:max_lines] + [f"... {len(out) - max_lines} more residue lines"]
    return "\n".join(["@@"] + out) if out else ""


def _extract_facts_from_asm(asm_lines: list[str]) -> dict:
    """Extract key facts from assembly."""
    facts = {}
    calls = []
    imports = []
    returns = 0
    branch_count = 0
    
    for line in asm_lines:
        line = line.strip()
        if "call" in line.lower() and not line.startswith(";"):
            calls.append(line)
        if "jmp" in line.lower() or "j" in line.lower()[:2] and any(c in line for c in "ceznsgolp"):
            branch_count += 1
        if "ret" in line.lower()[:4]:
            returns += 1
        if "__imp_" in line or "dword ptr [" in line:
            imports.append(line)
    
    facts["calls"] = calls[:10]
    facts["imports"] = imports[:10]
    facts["branch_count"] = branch_count
    facts["returns"] = returns
    facts["calling_convention"] = "thiscall" if any("ecx" in c.lower() for c in calls[:5]) else "cdecl"
    return facts


def build_packet(
    client: str,
    addr: str,
    max_tokens: int = 4000,
    include_diff: bool = True,
    similar_limit: int = 5,
    check_compilation: bool = True,
) -> dict[str, Any]:
    """Build the evidence packet for a function.
    
    Args:
        client: Client name (e.g., "mcpe0132_ax86")
        addr: Function address (8 hex)
        max_tokens: Maximum tokens for the packet (approx 4 chars per token)
        include_diff: Whether to compile and include diff
        similar_limit: Max similar functions to include
        check_compilation: Whether to run compilation check
    
    Returns:
        Dictionary with packet data
    """
    addr = _norm(addr)
    root = out_dir(client)
    max_chars = max(400, int(max_tokens) * 4)
    
    # Get target info from matching DB
    mconn = matching._connect(matching._match_db_path(client))
    mconn.row_factory = lambda c, r: dict(zip([col[0] for col in c.description], r))
    row = matching.get_function(mconn, addr)
    mconn.close()
    
    if not row:
        raise ValueError(f"Function {addr} not found in matching DB for {client}")
    
    # Get binary code and disassembly
    rcr_conn = store_connect(client)
    rcr_conn.row_factory = lambda c, r: r
    func_row = rcr_conn.execute(
        "SELECT bytes, kind FROM funcs WHERE addr=?", (addr,)
    ).fetchone()
    rcr_conn.close()
    
    code = bytes.fromhex(func_row[0]) if func_row and func_row[0] else b""
    kind = func_row[1] if func_row else "code"
    
    # Disassemble (simplified - use platform PE)
    asm_lines = []
    if code:
        # Basic disassembly - in practice use the disasm module
        from ..disasm import function_asm, disassembler
        try:
            arch = row.get("arch", "x64")
            asm_text = function_asm(code, addr, arch)
            asm_lines = asm_text.strip().split('\n')
        except Exception:
            asm_lines = [f"; Disassembly failed for {addr}"]
    
    facts = _extract_facts_from_asm(asm_lines)
    
    # Target info
    symbol = str(row.get("name") or "").strip()
    target = {
        "address": addr,
        "size": row.get("size", len(code)),
        "unit": row.get("owner", "unknown"),
        "shape": row.get("shape", ""),
        "family": row.get("family", ""),
        "symbol": symbol,
        "code_sha256": hashlib.sha256(code).hexdigest() if code else "",
        "asm": asm_lines,
        "facts": facts,
        "data_facts": {},  # Would need data analysis
        "confidence": PROVEN,
    }
    
    # Source info
    source, origin, source_score, source_path = _get_best_source(client, addr, root)
    score = row.get("score", source_score or 0)
    
    diff = None
    if source and include_diff and check_compilation:
        try:
            from ..verify import pipeline
            rcr_conn = store_connect(client)
            try:
                # Measuring the diff must not rewrite the recorded score
                # of the function; the working source is unchanged here.
                result = pipeline.verify_source(
                    rcr_conn, addr, source, log=None)
            finally:
                rcr_conn.close()
            measured = result.get("score", 0)
            diff = {
                "score": measured,
                "symbol": result.get("reason", ""),
                "first_hunk": _residue(result.get("asm_diff", "")),
                "mismatch_class": result.get("mismatch_class", ""),
                "confidence": OBSERVED,
            }
            # RoConstruct-style diagnosis: the diff says what changed, the
            # classifications say what kind of change it is, and the note is
            # short enough to paste into a repair prompt.
            wrong = result.get("whats_wrong") or {}
            if isinstance(wrong, dict):
                def bounded(mapping, limit=8):
                    return dict(list((mapping or {}).items())[:limit])

                # instruction_diff returns the report and embeds the raw
                # diagnosis under ``diagnosis``; older results may be flat.
                diag = wrong.get("diagnosis")
                diag = diag if isinstance(diag, dict) else wrong
                classifications = []
                for row in diag.get("classifications", [])[:6]:
                    classifications.append({
                        "category": row.get("category", ""),
                        "confidence": row.get("confidence", 0),
                        "evidence": [str(item)[:180]
                                     for item in row.get("evidence", [])[:3]],
                    })
                diff.update({
                    "diagnosis_note": (wrong.get("note") or "").strip(),
                    "summary": result.get("asm_summary", ""),
                    "first_difference": result.get("asm_first_difference"),
                    "hints": [str(item)[:300] for item
                              in (result.get("asm_hints") or [])[:5]],
                    "diagnosis": {
                        "mismatch_class": diag.get("mismatch_class", ""),
                        "similarity": diag.get("similarity", 0),
                        "target_insns": diag.get("target_insns", 0),
                        "candidate_insns": diag.get("candidate_insns", 0),
                        "opcode_delta": bounded(diag.get("opcode_delta")),
                        "register_delta": bounded(diag.get("register_delta")),
                        "branches": diag.get("branches", {}),
                        "frame_size": diag.get("frame_size", {}),
                        "immediate_diffs": diag.get("immediate_diffs", [])[:6],
                        "stack_offset_diffs": diag.get("stack_offset_diffs", [])[:6],
                        "byte_diffs": diag.get("byte_diffs", [])[:8],
                        "classifications": classifications,
                        "alignment": diag.get("alignment", {}),
                    },
                })
            score = measured
        except Exception as error:
            diff = {"score": 0, "compile_error": str(error)[:800], "confidence": OBSERVED}
    
    packet = {
        "format": "rcr-packet-v1",
        "client": client,
        "address": addr,
        "confidence_scale": {
            PROVEN: "read directly from the verified binary or an exact stored source",
            OBSERVED: "measured by compiling this checkout; reproducible, not original source",
            HYPOTHESIS: "research note or model guess; must be proven against bytes",
            UNKNOWN: "no measurement; do not present as confirmed",
        },
        "target": target,
        "source": {
            "origin": origin,
            "text": source,
            "score": score,
            "confidence": OBSERVED if source else UNKNOWN,
            "likely_original": False,
        },
        "diff": diff,
        "similar": _get_similar_functions(client, addr, row, root, similar_limit),
        "lessons": _get_research_lessons(client, row.get("unit"), addr, root),
        "failed_hypotheses": _get_failed_hypotheses(client, addr, root),
        "assumptions": [
            "a matching source is a codegen analog, not the original declaration",
            "offsets/types/member layouts are unproven unless stated by a target fact",
            "lifted IR models instructions, not source",
        ],
        "truncated": False,
        "omitted": [],
    }
    
    return _fit_packet(packet, max_chars)


def _fit_packet(packet: dict, max_chars: int) -> dict:
    """Trim low-priority sections first; code is marked when shortened."""
    def size(value):
        return len(json.dumps(value, ensure_ascii=True))
    
    while size(packet) > max_chars:
        changed = False
        if packet["target"]["asm"] and len(packet["target"]["asm"]) > 8:
            packet["target"]["asm"] = packet["target"]["asm"][:max(8, len(packet["target"]["asm"]) // 2)]
            packet["omitted"].append("target.asm tail")
            changed = True
        elif packet["similar"]:
            packet["similar"].pop()
            packet["omitted"].append("similar tail")
            changed = True
        elif packet["lessons"]:
            packet["lessons"].pop()
            packet["omitted"].append("lessons tail")
            changed = True
        elif packet["diff"] and packet["diff"].get("first_hunk"):
            trimmed = _first_hunk(packet["diff"]["first_hunk"], max_lines=10)
            if trimmed != packet["diff"]["first_hunk"]:
                packet["diff"]["first_hunk"] = trimmed
                packet["omitted"].append("diff hunk tail")
                changed = True
            else:
                break
        else:
            break
        packet["truncated"] = True
    
    packet["chars"] = size(packet)
    packet["estimated_tokens"] = max(1, packet["chars"] // 4)
    return packet


def render_packet(packet: dict) -> str:
    """Render packet as human-readable text."""
    lines = [f'{packet["client"]} {packet["address"]}  {packet.get("target", {}).get("size") or 0} B  {packet.get("target", {}).get("unit") or ""}']
    src = packet.get("source") or {}
    lines.append(f'source: {src.get("origin")}  score {src.get("score")}  [{src.get("confidence")}]')
    if src.get("text"):
        lines.append(f'source text ({len(src["text"])} chars):')
        lines.append(src["text"])
    diff = packet.get("diff")
    if diff:
        lines.append(f'diff: {diff.get("score")}%  {diff.get("mismatch_class") or diff.get("symbol") or "compile failure"}  [{diff.get("confidence")}]')
        if diff.get("diagnosis_note"):
            lines.append(diff["diagnosis_note"].strip())
        if diff.get("first_hunk"):
            lines.append("Problem (assembly diff '-' target, '+' yours):")
            lines.append(diff["first_hunk"])
        diagnosis = diff.get("diagnosis") or {}
        if diagnosis:
            details = [
                f'{diagnosis.get("mismatch_class") or "unknown"}',
                f'similarity {diagnosis.get("similarity", 0)}',
                f'instructions target={diagnosis.get("target_insns", "?")} yours={diagnosis.get("candidate_insns", "?")}',
            ]
            lines.append("diagnosis: " + "; ".join(details))
            if diagnosis.get("frame_size"):
                lines.append(f'frame: target={diagnosis["frame_size"].get("target")} yours={diagnosis["frame_size"].get("candidate")}')
            for row in diagnosis.get("classifications", [])[:4]:
                evidence = "; ".join(row.get("evidence", [])[:2])
                lines.append(f'  - {row.get("category")} ({row.get("confidence")}): {evidence}')
            if diagnosis.get("byte_diffs"):
                lines.append("byte diffs target>yours: " + ", ".join(
                    f'+{row["offset"]:x}:{row["target"]:02x}>{row["candidate"]:02x}'
                    for row in diagnosis["byte_diffs"][:6]))
        if diff.get("hints"):
            lines.append("repair hints:")
            lines += [f'  - {hint}' for hint in diff["hints"][:4]]
    if packet.get("similar"):
        lines.append("exact siblings: " + ", ".join(
            f'{row["addr"]} ({row["shape_ratio"]:.2f})' for row in packet["similar"][:5]))
    if packet.get("lessons"):
        lines.append("lessons:")
        lines += [f'  - {row.get("title")}: {row.get("lesson")}' for row in packet["lessons"]]
    if packet.get("failed_hypotheses"):
        lines.append("recent failed hypotheses:")
        for row in packet["failed_hypotheses"]:
            detail = row.get("error") or row.get("result") or row.get("score")
            lines.append(
                f'  - {row.get("kind")} {(row.get("hypothesis") or "")[:120]} '
                f'-> {detail}')
    lines.append("assumptions: " + "; ".join(packet.get("assumptions", [])))
    if packet.get("truncated"):
        lines.append(f'packet truncated to {packet.get("estimated_tokens")} tokens; omitted: {", ".join(packet.get("omitted", []))}')
    return "\n".join(lines)