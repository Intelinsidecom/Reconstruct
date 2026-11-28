"""The manual editor takes its next/random work from the matching server."""

from __future__ import annotations

import unittest
from types import SimpleNamespace

from rcr.client.main import FunctionInfo
from rcr.workflow.manual_queue import ManualWorkQueue, WorkItem


class FakeRemote:
    def __init__(self) -> None:
        self.worker = SimpleNamespace(worker_id="manual-worker", name="manual")
        self.client = ""
        self.unmatched = [
            FunctionInfo(addr="001fb8c0", size=12, band="residual"),
            FunctionInfo(addr="001fb8d0", size=10, band="residual"),
        ]
        self.partial: list[FunctionInfo] = []
        self.claimed: list[str] = []
        self.released: list[str] = []

    def set_client(self, client: str) -> None:
        self.client = client

    def list_functions(self, status=None, owner=None, band=None, limit=50):
        if status == "partial":
            return list(self.partial)
        return list(self.unmatched)

    def claim(self, addr: str) -> dict:
        self.claimed.append(addr)
        return {"addr": addr, "worker": self.worker.worker_id}

    def get_function(self, addr: str) -> dict:
        return {"function": {"addr": addr, "size": 12},
                "pseudo": "", "asm": "", "src": ""}

    def release(self, addr: str, reason: str = "") -> dict:
        self.released.append(addr)
        return {"ok": True}


class OfflineQueue(ManualWorkQueue):
    """Test the selection logic without touching the project's files."""

    def _prepare_files(self, addr: str, detail) -> None:
        return None

    def _record_local_claim(self, addr: str, worker: str, function) -> None:
        return None


class ManualQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.remote = FakeRemote()
        self.queue = OfflineQueue("test-client", remote=self.remote)

    def test_next_prefers_partial_then_skips_attempted_addresses(self) -> None:
        self.remote.partial = [FunctionInfo(addr="00200000", size=8)]
        item = self.queue.next({"00200000"})
        self.assertEqual(item.addr, "001fb8c0")
        self.assertEqual(item.source, "server")
        self.assertEqual(self.remote.claimed, ["001fb8c0"])

    def test_random_picks_only_available_addresses(self) -> None:
        item = self.queue.random({"001fb8c0"})
        self.assertEqual(item.addr, "001fb8d0")
        self.assertEqual(self.remote.claimed, ["001fb8d0"])

    def test_open_normalizes_the_address_textbox_value(self) -> None:
        item = self.queue.open(" 0x001FB8D0 ")
        self.assertEqual(item.addr, "001fb8d0")
        self.assertEqual(self.remote.claimed, ["001fb8d0"])

    def test_open_rejects_a_bad_address(self) -> None:
        with self.assertRaises(ValueError):
            self.queue.open("abc")
        self.assertEqual(self.remote.claimed, [])

    def test_release_hands_the_function_back_to_the_server(self) -> None:
        item = WorkItem("001fb8c0", "server", "manual-worker")
        self.assertTrue(self.queue.release(item))
        self.assertEqual(self.remote.released, ["001fb8c0"])


if __name__ == "__main__":
    unittest.main()
