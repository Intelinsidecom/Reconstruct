"""Read-only progress reporting for the RCR portal."""

from __future__ import annotations

import math
import os
import sqlite3
from pathlib import Path
from typing import Any

from ..project_data import progress_snapshot
from .catalog import Project


PUBLIC_FUNCTION_STATUSES = (
    "all",
    "needs_work",
    "not_started",
    "matched",
    "partial",
    "in_progress",
    "skipped",
)


def _public_bucket(status: str, attempts: int) -> str:
    if status == "claimed":
        return "in_progress"
    if status == "unmatched":
        return "needs_work" if attempts > 0 else "not_started"
    return status


def _like_pattern(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def project_functions(
    project: Project,
    *,
    query: str = "",
    status: str = "needs_work",
    page: int = 1,
    per_page: int = 40,
) -> dict[str, Any]:
    """Return a searchable, read-only page of public function progress."""
    selected_status = str(status or "all").strip().lower()
    if selected_status not in PUBLIC_FUNCTION_STATUSES:
        selected_status = "all"
    query = str(query or "").strip()[:120]
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    try:
        per_page = min(100, max(10, int(per_page)))
    except (TypeError, ValueError):
        per_page = 40

    result: dict[str, Any] = {
        "project_id": project.project_id,
        "functions": [],
        "total": 0,
        "page": page,
        "pages": 0,
        "per_page": per_page,
        "status": selected_status,
        "query": query,
        "error": "",
    }
    if not project.matching_db_path.exists():
        result["error"] = "The matching database is not available."
        return result

    try:
        conn = sqlite3.connect(
            project.matching_db_path.resolve().as_uri() + "?mode=ro",
            uri=True,
            timeout=5,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(match_functions)")
        }
        attempts = "COALESCE(attempt_count, 0)" if "attempt_count" in columns else "0"
        verified = "verified_at" if "verified_at" in columns else "NULL"

        clauses: list[str] = []
        parameters: list[Any] = []
        if selected_status == "needs_work":
            clauses.append(f"status='unmatched' AND {attempts}>0")
        elif selected_status == "not_started":
            clauses.append(f"status='unmatched' AND {attempts}=0")
        elif selected_status == "in_progress":
            clauses.append("status='claimed'")
        elif selected_status != "all":
            clauses.append("status=?")
            parameters.append(selected_status)
        if query:
            pattern = _like_pattern(query)
            clauses.append(
                "(addr LIKE ? ESCAPE '\\' OR "
                "COALESCE(name, '') LIKE ? ESCAPE '\\' OR "
                "COALESCE(owner, '') LIKE ? ESCAPE '\\' OR "
                "COALESCE(band, '') LIKE ? ESCAPE '\\')"
            )
            parameters.extend((pattern, pattern, pattern, pattern))

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        total = int(conn.execute(
            f"SELECT COUNT(*) FROM match_functions{where}", parameters
        ).fetchone()[0])
        pages = max(1, math.ceil(total / per_page))
        page = min(page, pages)
        offset = (page - 1) * per_page
        rows = conn.execute(
            "SELECT addr, size, band, owner, name, status, score, "
            f"{attempts} AS attempts, {verified} AS verified_at "
            "FROM match_functions"
            f"{where} "
            "ORDER BY CASE status "
            "WHEN 'claimed' THEN 0 WHEN 'unmatched' THEN 1 "
            "WHEN 'partial' THEN 2 ELSE 3 END, "
            "attempts DESC, addr LIMIT ? OFFSET ?",
            (*parameters, per_page, offset),
        ).fetchall()
    except (OSError, sqlite3.Error):
        result["error"] = "Function progress is temporarily unavailable."
        return result
    finally:
        try:
            conn.close()
        except (NameError, UnboundLocalError):
            pass

    functions = []
    for row in rows:
        raw_status = str(row["status"] or "unmatched")
        attempt_count = int(row["attempts"] or 0)
        functions.append({
            "addr": str(row["addr"] or ""),
            "size": int(row["size"] or 0),
            "band": str(row["band"] or ""),
            "owner": str(row["owner"] or ""),
            "name": str(row["name"] or ""),
            "status": _public_bucket(raw_status, attempt_count),
            "score": float(row["score"] or 0),
            "attempts": attempt_count,
            "verified_at": row["verified_at"],
        })

    result.update({
        "functions": functions,
        "total": total,
        "page": page,
        "pages": pages,
    })
    return result


def project_function(project: Project, address: str) -> dict[str, Any] | None:
    """Return one public function record by canonical address."""
    normalized = str(address or "").strip().lower()
    if (len(normalized) != 8 or
            any(character not in "0123456789abcdef" for character in normalized)):
        return None
    if not project.matching_db_path.exists():
        return None

    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(
            project.matching_db_path.resolve().as_uri() + "?mode=ro",
            uri=True,
            timeout=5,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(match_functions)")
        }
        attempts = "COALESCE(attempt_count, 0)" if "attempt_count" in columns else "0"
        verified = "verified_at" if "verified_at" in columns else "NULL"
        row = conn.execute(
            "SELECT addr, size, band, owner, name, status, score, "
            f"{attempts} AS attempts, {verified} AS verified_at "
            "FROM match_functions WHERE addr=?",
            (normalized,),
        ).fetchone()
    except (OSError, sqlite3.Error):
        return None
    finally:
        if conn is not None:
            conn.close()

    if row is None:
        return None
    raw_status = str(row["status"] or "unmatched")
    attempt_count = int(row["attempts"] or 0)
    return {
        "addr": str(row["addr"] or ""),
        "size": int(row["size"] or 0),
        "band": str(row["band"] or ""),
        "owner": str(row["owner"] or ""),
        "name": str(row["name"] or ""),
        "status": _public_bucket(raw_status, attempt_count),
        "score": float(row["score"] or 0),
        "attempts": attempt_count,
        "verified_at": row["verified_at"],
    }


def _public_warning(warning: Any) -> str:
    """Remove filesystem details from a diagnostic before publishing it."""
    text = str(warning or "")
    if text.startswith("manifest is invalid:"):
        return "project manifest is invalid"
    if text.startswith("matching database is invalid:"):
        return "matching database is invalid"
    return text


def _count_files(directory: Path, suffix: str) -> int:
    """Count matching directory entries without constructing a Path per file."""
    try:
        with os.scandir(directory) as entries:
            return sum(1 for entry in entries if entry.name.endswith(suffix))
    except OSError:
        return 0


def project_progress(project: Project, *, include_files: bool = True) -> dict[str, Any]:
    """Return progress, optionally including export-file diagnostics."""
    snapshot = progress_snapshot(
        project.project_id,
        manifest_path=project.manifest_path,
        matching_db_path=project.matching_db_path,
    )
    snapshot["warnings"] = [
        _public_warning(warning) for warning in snapshot.get("warnings") or []
    ]
    if include_files:
        diagnostics = {
            "pseudo_files": 0,
            "asm_files": 0,
            "src_files": 0,
        }
        match_dir = project.manifest_path.parent
        for kind, suffix in (("pseudo_files", ".cpp"), ("asm_files", ".asm"),
                              ("src_files", ".cpp")):
            directory = match_dir / kind.removesuffix("_files")
            diagnostics[kind] = _count_files(directory, suffix)
        snapshot["files"] = diagnostics
    snapshot["project"] = project.as_dict()
    return snapshot
