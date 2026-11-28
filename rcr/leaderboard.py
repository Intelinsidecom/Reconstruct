"""Persistent contribution leaderboard shared by the server and website.

The matching server owns this state.  It writes one small JSON file atomically
after every verified submission, and the read-only portal renders the same
file.  Username uniqueness is case-insensitive; the display spelling is kept
for the board.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .util import WORKSPACE

LEADERBOARD_FILE = WORKSPACE / "server" / "leaderboard.json"
_LOCK = threading.Lock()


def _empty_state() -> dict[str, Any]:
    return {"version": 1, "users": {}, "best_scores": {}, "solved": {}}


def load_state() -> dict[str, Any]:
    """Load the leaderboard state, tolerating a missing or damaged file."""
    try:
        data = json.loads(LEADERBOARD_FILE.read_text(encoding="utf-8"))
    except Exception:
        return _empty_state()
    if not isinstance(data, dict):
        return _empty_state()
    for key in ("users", "best_scores", "solved"):
        if not isinstance(data.get(key), dict):
            data[key] = {}
    data["version"] = 1
    return data


def _save_state(state: dict[str, Any]) -> None:
    LEADERBOARD_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = LEADERBOARD_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(temporary, LEADERBOARD_FILE)


def record_contribution(
    *,
    username: str,
    worker_id: str,
    client_name: str,
    addr: str,
    candidate_score: float,
    previous_best: float,
    best_score: float,
    candidate_status: str,
    best_status: str,
    exact: bool,
) -> None:
    """Credit one verified submission to a user.

    Points are the amount by which this submission improved the function's
    best verified score.  Repeating an equal or worse attempt cannot farm
    points.  An exact match is counted once per function.
    """
    name = str(username or worker_id or "unknown").strip() or "unknown"
    key = name.casefold()
    function_key = f"{client_name}:{addr}"
    now = time.time()

    with _LOCK:
        state = load_state()
        row = dict(state["users"].get(key) or {})
        row.update({
            "username": name,
            "worker_id": worker_id,
            "submissions": int(row.get("submissions") or 0) + 1,
            "matches": int(row.get("matches") or 0),
            "partials": int(row.get("partials") or 0),
            "points": int(row.get("points") or 0),
            "last_seen": now,
        })

        known_best = float(state["best_scores"].get(function_key) or 0.0)
        prior = max(float(previous_best or 0.0), known_best)
        current = max(float(best_score or 0.0), float(candidate_score or 0.0))
        gain = max(0.0, current - prior)
        if gain > 0:
            row["points"] += int(round(gain))
            state["best_scores"][function_key] = current
            if 50 <= current < 100:
                row["partials"] += 1

        if exact and function_key not in state["solved"]:
            state["solved"][function_key] = name
            row["matches"] += 1

        state["users"][key] = row
        _save_state(state)


def leaderboard_rows(limit: int = 0) -> list[dict[str, Any]]:
    """Return ranked rows, best first."""
    state = load_state()
    rows = []
    for row in state["users"].values():
        if not isinstance(row, dict):
            continue
        rows.append({
            "username": str(row.get("username") or "unknown"),
            "submissions": int(row.get("submissions") or 0),
            "partials": int(row.get("partials") or 0),
            "matches": int(row.get("matches") or 0),
            "points": int(row.get("points") or 0),
            "last_seen": float(row.get("last_seen") or 0.0),
        })
    rows.sort(key=lambda item: (
        -item["points"], -item["matches"], -item["partials"],
        item["username"].casefold(),
    ))
    return rows[:limit] if limit > 0 else rows
