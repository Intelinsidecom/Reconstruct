"""Focus lock system - one model, one function at a time.

Prevents circling by persisting memory on disk so every attempt
starts where the last one stopped.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Optional

from ..util import out_dir
from .packet import build_packet, render_packet


def _focus_dir(client: str, addr: str) -> Path:
    return out_dir(client) / "focus" / addr


def _brief_path(client: str, addr: str) -> Path:
    return _focus_dir(client, addr) / "brief.md"


def _notes_path(client: str, addr: str) -> Path:
    return _focus_dir(client, addr) / "notes.md"


def _state_path(client: str, addr: str) -> Path:
    return _focus_dir(client, addr) / "state.json"


def _variants_dir(client: str, addr: str) -> Path:
    return _focus_dir(client, addr) / "variants"


def _last_response_path(client: str, addr: str) -> Path:
    return _focus_dir(client, addr) / "last-response.json"


def lock_focus(
    client: str,
    addr: str,
    model: str,
    force: bool = False,
) -> dict[str, Any]:
    """Lock a function for focused work by one model.
    
    Creates the focus dossier with brief.md, notes.md, state.json.
    
    Args:
        client: Client name
        addr: Function address
        model: Model ID (e.g., "gpt-4", "claude-3.5-sonnet", "local")
        force: Take lock from another model
    
    Returns:
        Focus state dictionary
    """
    addr = addr.lower().replace("0x", "").zfill(8)
    focus_dir = _focus_dir(client, addr)
    focus_dir.mkdir(parents=True, exist_ok=True)
    
    state_file = _state_path(client, addr)
    existing = None
    if state_file.exists():
        existing = json.loads(state_file.read_text(encoding="utf-8"))
        if (existing.get("model") and existing["model"] != model
                and not existing.get("released_at") and not force):
            raise ValueError(
                f"Function {addr} is locked by model '{existing['model']}'. "
                f"Use --force to take over, or pick another target."
            )
        if existing.get("model") != model and force:
            # Add takeover note
            _add_note_internal(client, addr, f"LOCK TAKEN from {existing['model']} by {model}")
    
    # Build evidence packet for the brief
    from .packet import build_packet
    packet = build_packet(client, addr, max_tokens=4000)
    brief_text = render_packet(packet)
    
    # Add focus-specific info
    brief_text += f"\n\n---\nFocus lock acquired by: {model}\n"
    brief_text += f"Lock time: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}\n"
    if existing:
        brief_text += f"Previous model: {existing.get('model', 'unknown')}\n"
        brief_text += f"Previous attempts: {len(existing.get('attempts', []))}\n"
    
    # Write brief
    _brief_path(client, addr).write_text(brief_text, encoding="utf-8")
    
    # Initialize/update state
    state = {
        "client": client,
        "addr": addr,
        "model": model,
        "locked_at": time.time(),
        "locked_by": model,
        "attempts": existing.get("attempts", []) if existing else [],
        "best_score": existing.get("best_score", 0) if existing else 0,
        "best_source_hash": existing.get("best_source_hash", "") if existing else "",
        "notes_count": existing.get("notes_count", 0) if existing else 0,
    }
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
    
    # Initialize notes if new
    notes_file = _notes_path(client, addr)
    if not notes_file.exists():
        notes_file.write_text(f"# Focus Notes for {client} {addr}\n\n", encoding="utf-8")
    
    # Initialize variants dir
    _variants_dir(client, addr).mkdir(parents=True, exist_ok=True)
    
    return state


def add_note(client: str, addr: str, note: str, model: Optional[str] = None) -> None:
    """Add a note to the focus dossier.
    
    Facts only, not theories. Never rewrite another model's note.
    """
    addr = addr.lower().replace("0x", "").zfill(8)
    notes_file = _notes_path(client, addr)
    
    if not notes_file.exists():
        raise ValueError(f"No focus lock for {client} {addr}. Run lock_focus first.")
    
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    model_prefix = f"[{model}] " if model else ""
    
    with open(notes_file, "a", encoding="utf-8") as f:
        f.write(f"\n## {timestamp} {model_prefix}\n{note}\n")
    
    # Update state notes count
    state_file = _state_path(client, addr)
    if state_file.exists():
        state = json.loads(state_file.read_text(encoding="utf-8"))
        state["notes_count"] = state.get("notes_count", 0) + 1
        state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _add_note_internal(client: str, addr: str, note: str) -> None:
    """Internal note addition without model prefix."""
    addr = addr.lower().replace("0x", "").zfill(8)
    notes_file = _notes_path(client, addr)
    
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    with open(notes_file, "a", encoding="utf-8") as f:
        f.write(f"\n## {timestamp} [SYSTEM]\n{note}\n")


def release_focus(
    client: str,
    addr: str,
    model: Optional[str] = None,
    reason: str = "",
    force: bool = False,
) -> bool:
    """Release focus lock.
    
    Args:
        client: Client name
        addr: Function address
        model: Model ID (must match locker unless force=True)
        reason: Reason for release (for next model)
        force: Release even if not the locker
    
    Returns:
        True if released
    """
    addr = addr.lower().replace("0x", "").zfill(8)
    state_file = _state_path(client, addr)
    
    if not state_file.exists():
        return False
    
    state = json.loads(state_file.read_text(encoding="utf-8"))
    
    if state.get("model") and state["model"] != model and not force:
        raise ValueError(
            f"Function {addr} is locked by '{state['model']}', not '{model}'. "
            f"Use --force to override."
        )
    
    # Add release note
    if reason:
        _add_note_internal(client, addr, f"RELEASED: {reason}")
    
    # Keep the dossier.  Notes, variants and failed hypotheses are the
    # point of the focus system; deleting them on release made every
    # later attempt start from scratch.  Only cleanup_focus (after a
    # confirmed exact match) removes the directory.
    state["status"] = "released"
    state["released_at"] = time.time()
    state["release_reason"] = reason
    state["locked_by"] = ""
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    return True


def park_focus(client: str, addr: str, seconds: float = 600.0,
               reason: str = "") -> bool:
    """Cooldown a function that exhausted its spin budget.

    The function stays in the matching DB as partial/unmatched, so it still
    counts as remaining.  It is only skipped by the work selector until the
    cooldown expires; otherwise a parked function is immediately chosen again
    on the next restart and the model repeats the same failed source.
    """
    addr = addr.lower().replace("0x", "").zfill(8)
    state_file = _state_path(client, addr)
    if not state_file.exists():
        return False
    state = json.loads(state_file.read_text(encoding="utf-8"))
    state["parked_until"] = time.time() + max(0.0, float(seconds))
    state["park_reason"] = reason[:500]
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return True


def get_recent_measurements(client: str, addr: str, limit: int = 6) -> list[dict]:
    """Recent measured candidates for the repair prompt.

    These are compact, evidence-level facts from the local verifier.  They let
    the next prompt say "do not repeat this hash" without copying full failed
    source blocks into the prompt again.
    """
    state = get_focus_state(client, addr)
    if not state:
        return []
    out = []
    for attempt in reversed(state.get("attempts") or []):
        if not isinstance(attempt, dict):
            continue
        error = str(attempt.get("error") or "")
        first_error = error.splitlines()[0][:160] if error else ""
        out.append({
            "hash": str(attempt.get("source_hash") or "")[:12],
            "score": attempt.get("score", 0),
            "spins": attempt.get("spin_count", 0),
            "hypothesis": str(attempt.get("hypothesis") or "")[:160],
            "error": first_error,
        })
        if len(out) >= limit:
            break
    return out


def list_focus(client: str) -> list[dict]:
    """List all active focus locks for a client."""
    focus_root = out_dir(client) / "focus"
    if not focus_root.exists():
        return []
    
    locks = []
    for addr_dir in focus_root.iterdir():
        if not addr_dir.is_dir():
            continue
        state_file = addr_dir / "state.json"
        if state_file.exists():
            state = json.loads(state_file.read_text(encoding="utf-8"))
            if state.get("status") == "released" or state.get("released_at"):
                continue
            locks.append({
                "addr": addr_dir.name,
                "model": state.get("model"),
                "locked_at": state.get("locked_at"),
                "attempts": len(state.get("attempts", [])),
                "best_score": state.get("best_score", 0),
            })
    
    return locks


def get_focus_state(client: str, addr: str) -> Optional[dict]:
    """Get focus state for a function."""
    addr = addr.lower().replace("0x", "").zfill(8)
    state_file = _state_path(client, addr)
    if state_file.exists():
        return json.loads(state_file.read_text(encoding="utf-8"))
    return None


def _record_memory_attempt(
    client: str,
    addr: str,
    source_hash: str,
    score: int,
    model: str,
    hypothesis: str,
    asm_diff: str,
    error: str,
    outcome: str,
) -> None:
    """Append a compact tested-alternative record to agent memory."""
    attempts_dir = out_dir(client) / "agent-memory"
    attempts_dir.mkdir(parents=True, exist_ok=True)
    entry = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "client": client,
        "addresses": [addr],
        "kind": "agent_test",
        "after": score,
        "outcome": outcome,
        "source_hash": source_hash,
        "model": model,
        "hypothesis": hypothesis[:300],
        "diff": asm_diff[:500] if asm_diff else "",
        "error": error[:500] if error else "",
    }
    with (attempts_dir / "attempts.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def find_attempt_by_hash(
    client: str, addr: str, source_hash: str,
) -> Optional[dict[str, Any]]:
    """The first recorded attempt with this source hash, if there is one."""
    if not source_hash:
        return None
    state = get_focus_state(client, addr)
    if not state:
        return None
    for attempt in state.get("attempts", []):
        if isinstance(attempt, dict) and attempt.get("source_hash") == source_hash:
            return attempt
    return None


def record_attempt(
    client: str,
    addr: str,
    source_file: Optional[Path],
    score: int,
    model: str,
    hypothesis: str = "",
    asm_diff: str = "",
    error: str = "",
    source_hash: str = "",
) -> dict:
    """Record a compilation attempt in the focus state.

    ``source_file`` may be ``None`` or point at a file that does not
    exist (for example an alternative that failed validation before it
    was ever written).  Such an attempt is still worth remembering, so a
    hash is derived from the hypothesis instead of crashing.
    """
    addr = addr.lower().replace("0x", "").zfill(8)
    state_file = _state_path(client, addr)
    
    if not state_file.exists():
        return {"error": "No focus lock"}
    
    state = json.loads(state_file.read_text(encoding="utf-8"))
    
    if not source_hash and source_file is not None:
        try:
            source_hash = hashlib.sha256(
                Path(source_file).read_bytes()).hexdigest()
        except OSError:
            source_hash = ""
    if not source_hash:
        source_hash = hashlib.sha256(
            ("%s|%s|%s" % (addr, hypothesis, error)).encode("utf-8")).hexdigest()
    
    error = str(error or "")[:500]
    outcome = ("compile_failed" if "error C" in error else
               "validation_failed" if error else
               "exact" if score == 100 else
               "scored" if score > 0 else "zero")

    # Check for spin (re-testing same hash)
    for attempt in state.get("attempts", []):
        if attempt.get("source_hash") == source_hash:
            attempt["spin_count"] = attempt.get("spin_count", 0) + 1
            state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
            _record_memory_attempt(
                client, addr, source_hash, score, model, hypothesis,
                asm_diff, error, "spin")
            return {
                "spin": True,
                "previous_score": attempt.get("score"),
                "spin_count": attempt["spin_count"],
                "previous_error": str(attempt.get("error") or ""),
            }
    
    attempt = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": model,
        "score": score,
        "source_hash": source_hash,
        "hypothesis": hypothesis,
        "asm_diff": asm_diff[:500] if asm_diff else "",
        "error": error,
    }
    
    state.setdefault("attempts", []).append(attempt)
    
    if score > state.get("best_score", 0):
        state["best_score"] = score
        state["best_source_hash"] = source_hash
    
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
    _record_memory_attempt(
        client, addr, source_hash, score, model, hypothesis,
        asm_diff, error, outcome)
    
    return {"spin": False, "attempt": attempt}


def get_brief(client: str, addr: str) -> str:
    """Get the focus brief for a function."""
    addr = addr.lower().replace("0x", "").zfill(8)
    brief_file = _brief_path(client, addr)
    if brief_file.exists():
        return brief_file.read_text(encoding="utf-8")
    return ""


def get_notes(client: str, addr: str) -> str:
    """Get the focus notes for a function."""
    addr = addr.lower().replace("0x", "").zfill(8)
    notes_file = _notes_path(client, addr)
    if notes_file.exists():
        return notes_file.read_text(encoding="utf-8")
    return ""


def record_model_response(
    client: str,
    addr: str,
    payload: dict[str, Any],
    outcome: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Persist the last model response for this function.

    The response is kept verbatim (including provider reasoning when it was
    exposed) so a later model can continue from the same thought process.
    ``outcome`` is overwritten as alternatives are compiled and scored; it
    lets the next prompt distinguish a hypothesis from a measured result.
    """
    addr = addr.lower().replace("0x", "").zfill(8)
    payload = dict(payload or {})
    content = str(payload.get("content") or payload.get("text") or "")
    reasoning = str(payload.get("reasoning") or "")
    usage = payload.get("usage") or {}
    if not isinstance(usage, dict):
        usage = {}

    record = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "unix_time": time.time(),
        "model": str(payload.get("model") or ""),
        "finish_reason": str(payload.get("finish_reason") or ""),
        "usage": usage,
        "prompt_score": payload.get("prompt_score", 0),
        "content": content,
        "reasoning": reasoning,
        "content_chars": len(content),
        "reasoning_chars": len(reasoning),
        "outcome": dict(outcome or {}),
    }
    path = _last_response_path(client, addr)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def get_last_model_response(client: str, addr: str) -> Optional[dict[str, Any]]:
    """Return the last persisted model response, if one exists."""
    addr = addr.lower().replace("0x", "").zfill(8)
    path = _last_response_path(client, addr)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def list_variants(client: str, addr: str) -> list[dict]:
    """List variant files in the focus dossier."""
    addr = addr.lower().replace("0x", "").zfill(8)
    variants_dir = _variants_dir(client, addr)
    if not variants_dir.exists():
        return []
    
    variants = []
    for vfile in sorted(variants_dir.glob("*.cpp")):
        variants.append({
            "name": vfile.stem,
            "path": str(vfile),
            "size": vfile.stat().st_size,
            "modified": vfile.stat().st_mtime,
        })
    return variants


def save_variant(client: str, addr: str, name: str, source: str) -> Path:
    """Save a variant source file."""
    addr = addr.lower().replace("0x", "").zfill(8)
    variants_dir = _variants_dir(client, addr)
    variants_dir.mkdir(parents=True, exist_ok=True)
    
    vfile = variants_dir / f"{name}.cpp"
    vfile.write_text(source, encoding="utf-8")
    return vfile


def cleanup_focus(client: str, addr: str) -> bool:
    """Clean up focus dossier after confirmed match (server 100%)."""
    addr = addr.lower().replace("0x", "").zfill(8)
    focus_dir = _focus_dir(client, addr)
    if focus_dir.exists():
        import shutil
        shutil.rmtree(focus_dir)
        return True
    return False