"""Work selection for the manual editor.

The desktop editor prefers the matching server's queue: "next" and "random"
both claim a function through the same authenticated worker API the remote
worker uses.  When no server is reachable, the local matching database is
used so manual work still works offline.  In either case the editor opens a
file that is already claimed; it never claims the same address twice.
"""
from __future__ import annotations

import random
import socket
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional

from .. import matching
from ..util import out_dir
from . import match


@dataclass
class WorkItem:
    """One claimed address and where the claim came from."""

    addr: str
    source: str          # "server" or "local"
    worker: str
    lease: dict[str, Any] | None = None
    note: str = ""


def _value(obj: Any, key: str, default: Any = "") -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _address(obj: Any) -> str:
    from ..client.main import normalize_function_address

    return normalize_function_address(_value(obj, "addr"))


def _connect_remote(client_name: str, server: str,
                    verify_ssl: Optional[bool]) -> Any:
    """Create an authenticated client for the matching server."""
    from ..client.main import MatchingClient, valid_public_username

    remote = MatchingClient(server, verify_ssl=verify_ssl, timeout=30)
    loaded = remote.load_config()
    if not loaded or not remote.worker or not remote.heartbeat():
        worker_id = (remote.worker.worker_id if remote.worker and
                     remote.worker.worker_id else
                     "rcr-manual-%s-%s" % (
                         socket.gethostname().split(".")[0], uuid.uuid4().hex[:8]))
        name = valid_public_username(
            (getattr(remote.worker, "username", "")
             or getattr(remote.worker, "name", ""))
            if remote.worker else "")
        token = getattr(remote.worker, "token", "") if remote.worker else ""
        chosen = (bool(getattr(remote.worker, "username_chosen", False))
                  if remote.worker else False)
        remote.register_worker(
            worker_id, name, ["manual"], token=token, username=name,
            chosen=chosen)
    remote.set_client(client_name)
    return remote


class ManualWorkQueue:
    """Select, claim and prepare functions for the manual window."""

    def __init__(self, client: str, server: str = "", worker: str = "human",
                 verify_ssl: Optional[bool] = None, local_only: bool = False,
                 remote: Any = None) -> None:
        self.client = client
        self.worker = worker
        self.remote_error = ""
        self.remote = remote
        if remote is not None:
            remote.set_client(client)
        elif not local_only:
            try:
                self.remote = _connect_remote(client, server, verify_ssl)
            except Exception as exc:
                self.remote_error = str(exc)
                self.remote = None

    # -- local fallback ----------------------------------------------------

    def _local_next(self, statuses: Iterable[str],
                    attempted: set[str]) -> Optional[WorkItem]:
        for status in statuses:
            for row in match.list_candidates(
                    self.client, status=status, limit=500):
                addr = _address(row)
                if not addr or addr in attempted:
                    continue
                try:
                    match.claim_function(self.client, addr, self.worker)
                except ValueError:
                    continue
                return WorkItem(addr, "local", self.worker)
        return None

    # -- remote queue ------------------------------------------------------

    def _prepare_files(self, addr: str, detail: Any) -> None:
        """Download a function's files only when they are missing locally."""
        root = out_dir(self.client) / "match"
        for key, folder, name in (
                ("pseudo", "pseudo", "%s.cpp" % addr),
                ("asm", "asm", "%s.asm" % addr)):
            path = root / folder / name
            if path.is_file():
                continue
            text = str(_value(detail, key, "") or "")
            if not text:
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        src = root / "src" / ("%s.cpp" % addr)
        if not src.is_file():
            text = str(_value(detail, "src", "") or "")
            if not text:
                text = match.get_starter_source(self.client, addr)
            if text:
                src.parent.mkdir(parents=True, exist_ok=True)
                src.write_text(text, encoding="utf-8")

    def _record_local_claim(self, addr: str, worker: str, function: Any) -> None:
        """Mirror the server claim in the local matching database."""
        conn = matching._connect(matching._match_db_path(self.client))
        try:
            size = _value(function, "size", 0) or 0
            band = str(_value(function, "band", "") or "")
            conn.execute(
                "INSERT OR IGNORE INTO match_functions "
                "(addr, size, band, status) VALUES(?,?,?,?)",
                (addr, int(size), band, matching.STATUS_UNMATCHED))
            now = time.time()
            conn.execute(
                "UPDATE match_functions SET status=?, claimed_by=?, "
                "claimed_at=?, updated_at=? WHERE addr=?",
                (matching.STATUS_CLAIMED, worker, now, now, addr))
            conn.commit()
        finally:
            conn.close()

    def _server_work(self, function: Any, lease: dict[str, Any],
                     detail: Any = None) -> WorkItem:
        addr = _address(function)
        if detail is None:
            detail = self.remote.get_function(addr)
        self._prepare_files(addr, detail)
        worker = str(self.remote.worker.worker_id)
        self._record_local_claim(addr, worker, function)
        return WorkItem(addr, "server", worker, lease=lease)

    def _remote_next(self, attempted: set[str]) -> Optional[WorkItem]:
        for status in ("partial", "unmatched"):
            functions = self.remote.list_functions(status=status, limit=500)
            for function in functions:
                addr = _address(function)
                if not addr or addr in attempted:
                    continue
                try:
                    lease = self.remote.claim(addr)
                except Exception:
                    continue
                return self._server_work(function, lease)
        return None

    def _remote_random(self, attempted: set[str]) -> Optional[WorkItem]:
        functions: list[Any] = []
        seen: set[str] = set()
        for status in ("unmatched", "partial"):
            for function in self.remote.list_functions(status=status, limit=500):
                addr = _address(function)
                if addr and addr not in seen and addr not in attempted:
                    seen.add(addr)
                    functions.append(function)
        random.shuffle(functions)
        for function in functions[:50]:
            try:
                lease = self.remote.claim(_address(function))
            except Exception:
                continue
            return self._server_work(function, lease)
        return None

    def _remote_open(self, addr: str) -> WorkItem:
        lease = self.remote.claim(addr)
        detail = self.remote.get_function(addr)
        function = detail.get("function") if isinstance(detail, dict) else None
        return self._server_work(function or {"addr": addr}, lease, detail)

    # -- public API --------------------------------------------------------

    def next(self, attempted: set[str] | None = None) -> WorkItem:
        """Claim the next available function, preferring the server."""
        seen = set(attempted or ())
        if self.remote is not None:
            try:
                item = self._remote_next(seen)
                if item is not None:
                    return item
            except Exception as exc:
                self.remote_error = str(exc)
        item = self._local_next(("partial", "unmatched"), seen)
        if item is None:
            raise RuntimeError("no available function to work on")
        if self.remote_error:
            item.note = "server unavailable: %s" % self.remote_error
        return item

    def random(self, attempted: set[str] | None = None) -> WorkItem:
        """Claim a random available function, preferring the server."""
        seen = set(attempted or ())
        if self.remote is not None:
            try:
                item = self._remote_random(seen)
                if item is not None:
                    return item
            except Exception as exc:
                self.remote_error = str(exc)
        rows: list[dict[str, Any]] = []
        for status in ("unmatched", "partial"):
            rows.extend(match.list_candidates(self.client, status=status,
                                              limit=500))
        random.shuffle(rows)
        for row in rows:
            addr = _address(row)
            if not addr or addr in seen:
                continue
            try:
                match.claim_function(self.client, addr, self.worker)
            except ValueError:
                continue
            item = WorkItem(addr, "local", self.worker,
                            note=self.remote_error and
                            "server unavailable: %s" % self.remote_error or "")
            return item
        raise RuntimeError("no available function to work on")

    def open(self, addr: str) -> WorkItem:
        """Claim one specific address, preferring the server."""
        from ..client.main import normalize_function_address

        normalized = normalize_function_address(addr)
        if not normalized:
            raise ValueError(
                "invalid function address %r; expected eight hexadecimal "
                "digits" % str(addr))
        if self.remote is not None:
            try:
                return self._remote_open(normalized)
            except Exception as exc:
                self.remote_error = str(exc)
        try:
            match.claim_function(self.client, normalized, self.worker)
        except ValueError as exc:
            raise RuntimeError(str(exc)) from exc
        return WorkItem(normalized, "local", self.worker,
                        note=self.remote_error and
                        "server unavailable: %s" % self.remote_error or "")

    def release(self, item: WorkItem) -> bool:
        """Give up a claim when the editor moves to another function."""
        if item.source == "server" and self.remote is not None:
            try:
                self.remote.release(item.addr, reason="manual GUI switch")
                return True
            except Exception:
                return False
        return match.release_function(self.client, item.addr, item.worker,
                                      "manual GUI switch")
