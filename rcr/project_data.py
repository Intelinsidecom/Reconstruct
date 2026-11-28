"""Project data contracts used by the portal and matching server.

The export manifest is the worker-visible universe of functions.  The
matching database is mutable state layered on top of that universe.  This
module keeps the two in agreement and provides read-only progress
snapshots without duplicating matching logic.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from . import matching
from .util import client_dir, out_dir


@dataclass(frozen=True)
class ProjectPaths:
    """Filesystem locations belonging to one configured project."""

    project_id: str
    manifest: Path
    matching_db: Path
    analysis_db: Path
    match_dir: Path

    @classmethod
    def for_project(cls, project_id: str) -> "ProjectPaths":
        match_dir = out_dir(project_id) / "match"
        return cls(
            project_id=project_id,
            manifest=match_dir / "manifest.json",
            matching_db=match_dir / "matching.db",
            analysis_db=client_dir(project_id) / "rcr.db",
            match_dir=match_dir,
        )


def load_manifest(path: Path) -> dict[str, Any]:
    """Read and validate an export manifest."""
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    functions = data.get("functions")
    if not isinstance(functions, list):
        raise ValueError(f"manifest has no functions list: {path}")
    addresses = [str(row.get("addr") or "").lower() for row in functions]
    if any(not address for address in addresses):
        raise ValueError(f"manifest contains a function without an address: {path}")
    if len(addresses) != len(set(addresses)):
        raise ValueError(f"manifest contains duplicate addresses: {path}")
    declared = int(data.get("total") or len(functions))
    if declared != len(functions):
        raise ValueError(
            f"manifest total is {declared}, but it contains {len(functions)} functions")
    return data


def _read_old_rows(path: Path) -> dict[str, sqlite3.Row]:
    if not path.exists():
        return {}
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        try:
            rows = conn.execute("SELECT * FROM match_functions").fetchall()
        except sqlite3.Error:
            return {}
        return {str(row["addr"]).lower(): row for row in rows}
    finally:
        conn.close()


def _read_active_claims(path: Path, now: float) -> dict[str, sqlite3.Row]:
    if not path.exists():
        return {}
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        try:
            rows = conn.execute(
                "SELECT * FROM match_claims WHERE expires_at > ?", (now,)
            ).fetchall()
        except sqlite3.Error:
            return {}
        return {str(row["addr"]).lower(): row for row in rows}
    finally:
        conn.close()


def _inferred_attempt_count(row: Optional[sqlite3.Row]) -> int:
    if row is None:
        return 0
    count = int(row["attempt_count"] or 0) if "attempt_count" in row.keys() else 0
    if count:
        return count
    if row["verified_at"] is not None or row["source_path"]:
        return 1
    if row["status"] in (matching.STATUS_MATCHED, matching.STATUS_PARTIAL):
        return 1
    return 0


def _first_attempt_at(row: Optional[sqlite3.Row]) -> Optional[float]:
    if row is None:
        return None
    if "first_attempted_at" in row.keys() and row["first_attempted_at"] is not None:
        return float(row["first_attempted_at"])
    if row["verified_at"] is not None:
        return float(row["verified_at"])
    return None


def reconcile_matching_db(
    project_id: str,
    *,
    manifest_path: Optional[Path] = None,
    matching_db_path: Optional[Path] = None,
    backup: bool = True,
) -> dict[str, Any]:
    """Make ``matching.db`` contain exactly the functions in the manifest.

    Existing scores and evidence are retained only when the address is in
    the current export.  The old database is backed up before an atomic
    replacement, so a failed or unwanted reconciliation is recoverable.
    """
    paths = ProjectPaths.for_project(project_id)
    manifest_path = Path(manifest_path) if manifest_path else paths.manifest
    matching_db_path = Path(matching_db_path) if matching_db_path else paths.matching_db
    manifest = load_manifest(manifest_path)
    functions = manifest["functions"]

    old_rows = _read_old_rows(matching_db_path)
    now = time.time()
    claims = _read_active_claims(matching_db_path, now)

    matching_db_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = matching_db_path.with_name(matching_db_path.name + ".reconcile.tmp")
    if temporary.exists():
        temporary.unlink()

    conn = sqlite3.connect(str(temporary), timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(matching.SCHEMA)
        matching._add_missing_columns(conn)
        rows = []
        preserved = 0
        for function in functions:
            address = str(function.get("addr") or "").lower()
            old = old_rows.get(address)
            if old is not None:
                preserved += 1
            status = str(old["status"] if old is not None else matching.STATUS_UNMATCHED)
            if status not in (
                matching.STATUS_UNMATCHED,
                matching.STATUS_PARTIAL,
                matching.STATUS_MATCHED,
                matching.STATUS_CLAIMED,
                matching.STATUS_SKIPPED,
            ):
                status = matching.STATUS_UNMATCHED
            claim = claims.get(address)
            if claim is not None:
                status = matching.STATUS_CLAIMED
            elif status == matching.STATUS_CLAIMED:
                # A claim without a live lease is not in progress.
                status = matching.STATUS_UNMATCHED

            attempt_count = _inferred_attempt_count(old)
            first_attempted_at = _first_attempt_at(old)
            score = float(old["score"] or 0) if old is not None else 0.0
            verified_at = old["verified_at"] if old is not None else None
            source_path = old["source_path"] if old is not None else None
            if status == matching.STATUS_MATCHED and score < 100:
                status = matching.STATUS_UNMATCHED
            elif status == matching.STATUS_PARTIAL and not (50 <= score < 100):
                status = matching.STATUS_UNMATCHED

            rows.append((
                address,
                int(function.get("size") or (old["size"] if old is not None else 0) or 0),
                str(old["band"] if old is not None and old["band"] else "residual"),
                old["owner"] if old is not None else None,
                str(function.get("name") or (old["name"] if old is not None else "") or ""),
                str(function.get("name") or (old["ghidra_name"] if old is not None else "") or ""),
                status,
                claim["worker"] if claim is not None else None,
                claim["created_at"] if claim is not None else None,
                score,
                old["source_ref"] if old is not None else None,
                old["notes"] if old is not None else None,
                now,
                old["evidence"] if old is not None else None,
                old["verify_state"] if old is not None else None,
                verified_at,
                source_path,
                str(function.get("pseudo") or (old["pseudo_path"] if old is not None else "") or ""),
                str(function.get("asm") or (old["asm_path"] if old is not None else "") or ""),
                attempt_count,
                first_attempted_at,
            ))

        conn.executemany("""
            INSERT INTO match_functions
            (addr, size, band, owner, name, ghidra_name, status,
             claimed_by, claimed_at, score, source_ref, notes, updated_at,
             evidence, verify_state, verified_at, source_path, pseudo_path,
             asm_path, attempt_count, first_attempted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, rows)

        for address, claim in claims.items():
            if address not in {row[0] for row in rows}:
                continue
            conn.execute("""
                INSERT OR REPLACE INTO match_claims
                (addr, worker, lease_token, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                address,
                claim["worker"],
                claim["lease_token"],
                claim["expires_at"],
                claim["created_at"],
            ))
        conn.commit()
    finally:
        conn.close()

    backup_path: Optional[Path] = None
    if backup and matching_db_path.exists():
        backup_path = matching_db_path.with_name(
            matching_db_path.name + f".bak-{int(now)}")
        shutil.copy2(matching_db_path, backup_path)
    os.replace(temporary, matching_db_path)

    snapshot = progress_snapshot(
        project_id,
        manifest_path=manifest_path,
        matching_db_path=matching_db_path,
    )
    snapshot["preserved_rows"] = preserved
    snapshot["archived_rows"] = max(0, len(old_rows) - preserved)
    snapshot["backup"] = str(backup_path) if backup_path is not None else ""
    return snapshot


def _read_only_connection(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def progress_snapshot(
    project_id: str,
    *,
    manifest_path: Optional[Path] = None,
    matching_db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Return a consistent, read-only progress snapshot for one project."""
    paths = ProjectPaths.for_project(project_id)
    manifest_path = Path(manifest_path) if manifest_path else paths.manifest
    matching_db_path = Path(matching_db_path) if matching_db_path else paths.matching_db

    result: dict[str, Any] = {
        "project_id": project_id,
        "total": 0,
        "matched": 0,
        "partial": 0,
        "not_started": 0,
        "needs_work": 0,
        "in_progress": 0,
        "skipped": 0,
        "consistent": False,
        "warnings": [],
        "manifest_total": 0,
        "matching_total": 0,
    }
    if not manifest_path.exists():
        result["warnings"].append("project manifest is missing")
        return result
    if not matching_db_path.exists():
        result["warnings"].append("matching database is missing")
        return result

    try:
        manifest = load_manifest(manifest_path)
    except Exception as exc:
        result["warnings"].append(f"manifest is invalid: {exc}")
        return result
    result["manifest_total"] = len(manifest["functions"])

    conn = _read_only_connection(matching_db_path)
    try:
        stats = matching.stats(conn)
    except Exception as exc:
        result["warnings"].append(f"matching database is invalid: {exc}")
        return result
    finally:
        conn.close()

    result["matching_total"] = int(stats["total"])
    buckets = stats["buckets"]
    result.update({
        "total": result["manifest_total"],
        "matched": buckets["matched"],
        "partial": buckets["partial"],
        "not_started": buckets["not_started"],
        "needs_work": buckets["needs_work"],
        "in_progress": buckets["in_progress"],
        "skipped": buckets["skipped"],
    })
    result["buckets"] = dict(buckets)
    if result["matching_total"] != result["manifest_total"]:
        result["warnings"].append(
            "matching database and export manifest contain different function totals")
    bucket_total = sum(result[name] for name in (
        "matched", "partial", "not_started", "needs_work", "in_progress", "skipped"))
    if bucket_total != result["matching_total"]:
        result["warnings"].append("progress buckets do not reconcile with the matching database")
    result["consistent"] = not result["warnings"]
    return result
