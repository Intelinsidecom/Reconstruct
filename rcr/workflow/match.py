"""Core matching operations: claim, check, submit, list candidates."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

from .. import matching
from ..store import connect as store_connect
from ..verify import pipeline
from ..verify.classify import (
    TRIVIAL_STUB_SKIP_REASON,
    TRIVIAL_STUB_VERIFY_STATE,
    is_android_x86_trivial_return_stub,
)
from ..util import client_dir, out_dir, fmt_address


def _norm(addr: str) -> str:
    return str(addr).lower().replace("0x", "").zfill(8)


def _src_dir(client: str) -> Path:
    return out_dir(client) / "match" / "src"


def _pseudo_dir(client: str) -> Path:
    return out_dir(client) / "match" / "pseudo"


def _asm_dir(client: str) -> Path:
    return out_dir(client) / "match" / "asm"


def claim_function(client: str, addr: str, worker: str = "local") -> Path:
    """Claim a function for work. Creates starter source file.
    
    Returns:
        Path to the source file to edit
    """
    addr = _norm(addr)
    
    # Claim in matching DB
    mconn = matching._connect(matching._match_db_path(client))
    result = matching.claim_function(mconn, addr, worker, lease_hours=2)
    mconn.close()
    
    # Ensure src directory exists
    src_dir = _src_dir(client)
    src_dir.mkdir(parents=True, exist_ok=True)
    
    src_file = src_dir / f"{addr}.cpp"
    
    # If source doesn't exist, try to get from server or create from pseudo
    if not src_file.exists():
        # Try to get best source from matching DB
        mconn = matching._connect(matching._match_db_path(client))
        func = matching.get_function(mconn, addr)
        mconn.close()
        
        pseudo_file = _pseudo_dir(client) / f"{addr}.cpp"
        if pseudo_file.exists():
            # Copy pseudo as starter
            shutil.copy2(pseudo_file, src_file)
        elif func and func.get("source_path") and Path(func["source_path"]).exists():
            shutil.copy2(func["source_path"], src_file)
        else:
            # Create minimal starter
            src_file.write_text(f"""// Starter source for {addr}
// Function size: {func.get('size', 'unknown') if func else 'unknown'}
// Owner: {func.get('owner', 'unknown') if func else 'unknown'}
// Band: {func.get('band', 'unknown') if func else 'unknown'}

#include <cstdint>

// TODO: Implement function at {addr}
extern "C" void func_{addr}() {{
    // Placeholder
}}
""", encoding="utf-8")
    
    return src_file


def check_function_detailed(
    client: str,
    addr: str,
    source_file: Optional[Path] = None,
    context: int = 99,
    persist: bool = True,
) -> dict:
    """Compile and compare a source, returning the full verifier result.

    ``persist`` controls whether the result is written to the matching
    database.  A candidate that is only being evaluated (an agent
    alternative, a variant in the focus directory) must not overwrite
    the score the function already has, otherwise every failed
    experiment destroys the recorded state of the function.
    """
    addr = _norm(addr)

    if source_file is None:
        source_file = _src_dir(client) / f"{addr}.cpp"

    if not source_file.exists():
        raise FileNotFoundError(f"Source file not found: {source_file}")

    rcr_conn = store_connect(client)
    mconn = matching._connect(matching._match_db_path(client))

    try:
        if persist:
            result = pipeline.verify_and_store(
                rcr_conn, mconn, addr, source_file,
                log=None, client=client,
            )
        else:
            source = source_file.read_text(encoding="utf-8", errors="replace")
            result = pipeline.verify_source(rcr_conn, addr, source, log=None)
    finally:
        rcr_conn.close()
        mconn.close()
    return result


def check_function(
    client: str,
    addr: str,
    source_file: Optional[Path] = None,
    context: int = 99,
    persist: bool = True,
) -> tuple[int, str, str, list]:
    """Check a function by compiling and comparing.

    Returns:
        (score, reason, asm_diff, spans).  Callers that need the compiler
        error or emission diagnostics use :func:`check_function_detailed`.
    """
    result = check_function_detailed(
        client, addr, source_file=source_file, context=context, persist=persist)
    return (result.get("score", 0), result.get("reason", ""),
            result.get("asm_diff", ""), result.get("spans", []))


def classify_trivial_stubs(client: str) -> list[str]:
    """Skip compiler-generated return stubs in the local matching database.

    The server performs the same classification from its own authoritative
    target bytes.  This helper keeps an offline or locally checked-out copy
    of the progress database consistent with that decision.
    """
    rcr_conn = store_connect(client)
    mconn = matching._connect(matching._match_db_path(client))
    try:
        addresses: list[str] = []
        rows = rcr_conn.execute(
            "SELECT addr, bytes FROM funcs WHERE kind='code'").fetchall()
        for row in rows:
            raw = str(row["bytes"] or "")
            if raw and is_android_x86_trivial_return_stub(raw):
                addresses.append(_norm(str(row["addr"])))
        return matching.mark_skipped(
            mconn, addresses, TRIVIAL_STUB_SKIP_REASON,
            TRIVIAL_STUB_VERIFY_STATE, allow_exact=True)
    finally:
        rcr_conn.close()
        mconn.close()


def submit_function(
    client: str,
    addr: str,
    source_file: Optional[Path] = None,
    model: str = "human",
    notes: str = "",
) -> dict:
    """Submit a function for server verification.
    
    Returns:
        Server response with score and status
    """
    addr = _norm(addr)
    
    if source_file is None:
        source_file = _src_dir(client) / f"{addr}.cpp"
    
    if not source_file.exists():
        raise FileNotFoundError(f"Source file not found: {source_file}")
    
    source_code = source_file.read_text(encoding="utf-8")
    
    # For local testing, use the pipeline directly.  The verification
    # pipeline is synchronous; wrapping it in ``asyncio.run`` used to
    # fail with "a coroutine was expected" on every submission.
    rcr_conn = store_connect(client)
    mconn = matching._connect(matching._match_db_path(client))
    
    try:
        result = pipeline.verify_and_store(
            rcr_conn, mconn, addr, source_file,
            log=None, client=client,
        )
        
        # The score is written by the verifier; the status follows from
        # it.  Only a byte-exact result may be called ``matched``.
        score = result.get("score", 0)
        reason = result.get("reason", "")
        exact = score == 100 and reason in ("exact", "exact_reloc")
        if exact:
            status = matching.STATUS_MATCHED
        elif score >= 50:
            status = matching.STATUS_PARTIAL
        else:
            status = matching.STATUS_UNMATCHED
        matching.update_status(mconn, addr, status, None,
                               f"{reason} flags={result.get('flags', '')}")
        result["status"] = status
        result["exact"] = exact
    finally:
        rcr_conn.close()
        mconn.close()
    
    # Add metadata
    result["model"] = model
    result["notes"] = notes
    result["source_hash"] = hashlib.sha256(source_code.encode()).hexdigest()
    
    # Record attempt
    _record_attempt(client, addr, result)
    
    return result


def _record_attempt(client: str, addr: str, result: dict) -> None:
    """Record attempt in agent memory."""
    attempts_dir = out_dir(client) / "agent-memory"
    attempts_dir.mkdir(parents=True, exist_ok=True)
    attempts_file = attempts_dir / "attempts.jsonl"
    
    entry = {
        "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "client": client,
        "addresses": [addr],
        "kind": "submit",
        "after": result.get("score", 0),
        "outcome": result.get("status", "unknown"),
        "source_hash": result.get("source_hash", ""),
        "model": result.get("model", "unknown"),
        "hypothesis": result.get("notes", ""),
        "diff": result.get("asm_diff", ""),
        "error": result.get("error", ""),
    }
    
    with open(attempts_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def list_candidates(
    client: str,
    status: Optional[str] = None,
    owner: Optional[str] = None,
    band: Optional[str] = None,
    min_score: int = 0,
    max_score: int = 100,
    limit: int = 50,
    include_claimed: bool = False,
) -> list[dict]:
    """List function candidates for matching."""
    mconn = matching._connect(matching._match_db_path(client))
    
    query = "SELECT * FROM match_functions WHERE 1=1"
    params = []
    
    if status:
        query += " AND status=?"
        params.append(status)
    if owner:
        query += " AND owner=?"
        params.append(owner)
    if band:
        query += " AND band=?"
        params.append(band)
    if min_score > 0:
        query += " AND score>=?"
        params.append(min_score)
    if max_score < 100:
        query += " AND score<=?"
        params.append(max_score)
    
    query += " ORDER BY score ASC, updated_at DESC LIMIT ?"
    params.append(limit)
    
    mconn.row_factory = lambda c, r: dict(zip([col[0] for col in c.description], r))
    rows = mconn.execute(query, params).fetchall()
    mconn.close()
    
    candidates = []
    for row in rows:
        if not include_claimed and row.get("claimed_by"):
            continue
        candidates.append(row)
    
    return candidates


def get_function_info(client: str, addr: str) -> Optional[dict]:
    """Get detailed function info."""
    addr = _norm(addr)
    mconn = matching._connect(matching._match_db_path(client))
    func = matching.get_function(mconn, addr)
    mconn.close()
    return func


def release_function(client: str, addr: str, worker: str = "local", reason: str = "") -> bool:
    """Release a function claim."""
    addr = _norm(addr)
    mconn = matching._connect(matching._match_db_path(client))
    result = matching.release_claim(mconn, addr, worker)
    mconn.close()
    return result


def set_match_status(client: str, addr: str, status: str, notes: str = "") -> None:
    """Set the public match status without touching the verifier's score."""
    mconn = matching._connect(matching._match_db_path(client))
    try:
        matching.update_status(mconn, _norm(addr), status, None, notes)
    finally:
        mconn.close()


def get_starter_source(client: str, addr: str) -> str:
    """Get starter source for a function (from pseudo or best match)."""
    pseudo_file = _pseudo_dir(client) / f"{addr}.cpp"
    if pseudo_file.exists():
        return pseudo_file.read_text(encoding="utf-8")
    
    # Try to get from matching DB
    mconn = matching._connect(matching._match_db_path(client))
    func = matching.get_function(mconn, addr)
    mconn.close()
    
    if func and func.get("pseudo_path") and Path(func["pseudo_path"]).exists():
        return Path(func["pseudo_path"]).read_text(encoding="utf-8")
    
    return f"""// Starter source for {addr}
// No decompilation available
// Function size: {func.get('size', 'unknown') if func else 'unknown'}
// Owner: {func.get('owner', 'unknown') if func else 'unknown'}

#include <cstdint>

extern "C" void func_{addr}() {{
    // TODO: Implement
}}
"""