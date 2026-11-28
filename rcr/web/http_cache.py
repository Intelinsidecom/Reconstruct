"""Thread-safe caching helpers for the read-only public portal."""

from __future__ import annotations

import copy
import gzip
import hashlib
import mimetypes
import os
import threading
import time
from dataclasses import dataclass
from email.utils import formatdate
from pathlib import Path
from typing import Any

from .catalog import Project
from .progress import project_progress


def weak_etag(body: bytes) -> str:
    """Return a stable weak validator for one response representation."""
    return 'W/"' + hashlib.sha256(body).hexdigest() + '"'


def etag_matches(header: str, etag: str) -> bool:
    """Compare an If-None-Match header using weak validator semantics."""
    if not header or not etag:
        return False
    expected = etag.removeprefix("W/")

    def opaque(value: str) -> str:
        return value.strip().removeprefix("W/")

    return any(
        candidate.strip() == "*"
        or opaque(candidate) == expected
        for candidate in header.split(",")
    )


def _file_signature(path: Path) -> tuple[int, int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_size


@dataclass(frozen=True)
class _ProgressEntry:
    signature: tuple[Any, ...]
    expires_at: float
    value: dict[str, Any]


class ProjectProgressCache:
    """Cache project progress briefly and invalidate it when inputs change."""

    def __init__(self, ttl_seconds: float = 10.0) -> None:
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self._entries: dict[tuple[str, bool], _ProgressEntry] = {}
        self._lock = threading.Lock()

    def _signature(self, project: Project, include_files: bool) -> tuple[Any, ...]:
        paths = [project.manifest_path, project.matching_db_path]
        if include_files:
            match_dir = project.manifest_path.parent
            paths.extend(match_dir / name for name in ("pseudo", "asm", "src"))
        return tuple(_file_signature(path) for path in paths)

    def get(self, project: Project, *, include_files: bool = False) -> dict[str, Any]:
        """Return one project's cached progress, computing it once if needed."""
        key = (project.project_id, include_files)
        value: dict[str, Any] | None = None

        with self._lock:
            # A signature must be captured only after taking the lock. A waiter
            # that captured it earlier could otherwise return a stale value
            # after another thread refreshed the matching database.
            for _ in range(3):
                now = time.monotonic()
                signature = self._signature(project, include_files)
                entry = self._entries.get(key)
                if (entry is not None
                        and entry.expires_at > now
                        and entry.signature == signature):
                    return copy.deepcopy(entry.value)

                # Keep the lock while computing so concurrent visitors share one
                # manifest parse and one set of database queries.
                value = project_progress(project, include_files=include_files)
                if self._signature(project, include_files) != signature:
                    # The input changed while the snapshot was being computed.
                    # Retry instead of publishing or caching a mixed snapshot.
                    continue

                self._entries[key] = _ProgressEntry(
                    signature=signature,
                    expires_at=time.monotonic() + self.ttl_seconds,
                    value=value,
                )
                return copy.deepcopy(value)

        # Inputs changed on every attempt. Return the latest snapshot without
        # caching it so a later request can try again from a stable state.
        return copy.deepcopy(value or {})


@dataclass(frozen=True)
class StaticAsset:
    """One preloaded static website asset."""

    content_type: str
    body: bytes
    gzip_body: bytes
    etag: str
    last_modified: str


@dataclass(frozen=True)
class _AssetEntry:
    signature: tuple[int, int]
    asset: StaticAsset


class StaticAssetStore:
    """Load static assets once and retain compressed and validated variants."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._assets: dict[str, _AssetEntry] = {}
        self._lock = threading.Lock()

    def get(self, relative: str) -> StaticAsset | None:
        """Return one safe static asset, or ``None`` when it is unavailable."""
        target = (self.root / relative).resolve()
        try:
            canonical = target.relative_to(self.root)
        except ValueError:
            return None

        # Key by the canonical target rather than the request alias. Otherwise
        # paths such as app.js, ./app.js, and x/../app.js each retain a full
        # compressed copy in an attacker-controlled and unbounded cache.
        key = os.path.normcase(str(canonical))

        with self._lock:
            signature = _file_signature(target)
            if signature is None or not target.is_file():
                return None

            entry = self._assets.get(key)
            if entry is not None and entry.signature == signature:
                return entry.asset

            with target.open("rb") as handle:
                body = handle.read()
                stat = os.fstat(handle.fileno())
            signature = (stat.st_mtime_ns, stat.st_size)
            content_type = mimetypes.guess_type(target.name)[0] or (
                "application/octet-stream")
            asset = StaticAsset(
                content_type=content_type,
                body=body,
                gzip_body=gzip.compress(body, compresslevel=6, mtime=0),
                etag=weak_etag(body),
                last_modified=formatdate(stat.st_mtime, usegmt=True),
            )
            self._assets[key] = _AssetEntry(signature, asset)
            return asset
