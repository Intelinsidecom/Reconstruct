"""Tests for persistent worker tokens and unique public usernames."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from rcr.server import main as server_main
from rcr.server.main import WorkerRegister


class ServerUsernameTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.file = Path(self.temporary.name) / "workers.json"
        self.patch = mock.patch.object(server_main, "WORKER_FILE", self.file)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.temporary.cleanup)
        server_main.workers.clear()
        server_main.usernames.clear()

    def _register(self, worker_id: str, username: str, token: str = ""):
        return asyncio.run(server_main.register_worker(WorkerRegister(
            worker_id=worker_id, name=username, username=username, token=token)))

    def test_saved_token_and_username_are_preserved(self) -> None:
        first = self._register("worker-one", "Alice")
        second = self._register("worker-one", "Alice", first["token"])

        self.assertEqual(second["token"], first["token"])
        self.assertEqual(second["username"], "Alice")
        self.assertEqual(list(server_main.workers), ["worker-one"])
        self.assertIn("alice", server_main.usernames)

    def test_renaming_a_worker_releases_its_old_username(self) -> None:
        first = self._register("worker-one", "Integration")
        renamed = self._register("worker-one", "reserved", first["token"])

        self.assertEqual(renamed["token"], first["token"])
        self.assertNotIn("integration", server_main.usernames)
        self.assertEqual(server_main.usernames["reserved"], "worker-one")
        self._register("worker-two", "Integration")

    def test_username_is_unique_ignoring_case(self) -> None:
        self._register("worker-one", "Alice")
        with self.assertRaises(HTTPException) as caught:
            self._register("worker-two", "alice")
        self.assertEqual(caught.exception.status_code, 409)

    def test_existing_worker_requires_its_saved_token(self) -> None:
        self._register("worker-one", "Alice")
        with self.assertRaises(HTTPException) as caught:
            self._register("worker-one", "Alice", "wrong-token")
        self.assertEqual(caught.exception.status_code, 403)

    def test_invalid_username_is_rejected(self) -> None:
        with self.assertRaises(HTTPException) as caught:
            self._register("worker-one", "x")
        self.assertEqual(caught.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
