"""Tests for authoritative linker-generated target classification."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rcr import matching
from rcr.verify.classify import (
    PLT_SKIP_REASON,
    TRIVIAL_STUB_SKIP_REASON,
    TRIVIAL_STUB_VERIFY_STATE,
    classify_skip,
    is_android_x86_pic_plt_thunk,
    is_android_x86_trivial_return_stub,
)


class LinkerGeneratedClassificationTests(unittest.TestCase):
    def test_identifies_complete_pic_plt_forms(self) -> None:
        self.assertTrue(is_android_x86_pic_plt_thunk(
            bytes.fromhex("ffb304000000ffa308000000")))
        self.assertTrue(is_android_x86_pic_plt_thunk(
            "ffa30c000000"))
        self.assertFalse(is_android_x86_pic_plt_thunk(
            bytes.fromhex("55c3")))
        self.assertFalse(is_android_x86_pic_plt_thunk(
            bytes.fromhex("ffa30c00000090")))

    def test_server_skip_releases_the_claim(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            conn = matching._connect(Path(temporary) / "matching.db")
            conn.execute(
                "INSERT INTO match_functions "
                "(addr, size, band, status, score, claimed_by) "
                "VALUES ('001fb8d0', 6, 'residual', 'claimed', 0, 'worker')")
            conn.execute(
                "INSERT INTO match_claims "
                "(addr, worker, lease_token, expires_at, created_at) "
                "VALUES ('001fb8d0', 'worker', 'lease', ?, ?)",
                (matching._now() + 3600, matching._now()),
            )
            conn.commit()

            changed = matching.mark_skipped(
                conn, ["001fb8d0"], PLT_SKIP_REASON,
                "linker_generated_plt")
            row = conn.execute(
                "SELECT status, notes, verify_state, claimed_by "
                "FROM match_functions WHERE addr='001fb8d0'").fetchone()
            claims = conn.execute(
                "SELECT COUNT(*) FROM match_claims").fetchone()[0]
            conn.close()

            self.assertEqual(changed, ["001fb8d0"])
            self.assertEqual(row["status"], matching.STATUS_SKIPPED)
            self.assertEqual(row["notes"], PLT_SKIP_REASON)
            self.assertEqual(row["verify_state"], "linker_generated_plt")
            self.assertIsNone(row["claimed_by"])
            self.assertEqual(claims, 0)

    def test_byte_exact_result_is_never_reclassified(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            conn = matching._connect(Path(temporary) / "matching.db")
            conn.execute(
                "INSERT INTO match_functions "
                "(addr, size, band, status, score) "
                "VALUES ('001fb8d0', 6, 'residual', 'matched', 100)")
            conn.commit()

            changed = matching.mark_skipped(
                conn, ["001fb8d0"], PLT_SKIP_REASON,
                "linker_generated_plt")
            row = conn.execute(
                "SELECT status, score FROM match_functions "
                "WHERE addr='001fb8d0'").fetchone()
            conn.close()

            self.assertEqual(changed, [])
            self.assertEqual(row["status"], matching.STATUS_MATCHED)
            self.assertEqual(row["score"], 100)

    def test_identifies_only_complete_trivial_return_stubs(self) -> None:
        for raw in ("c3", "31c0c3", "b801000000c3", "f3c3"):
            with self.subTest(raw=raw):
                self.assertTrue(is_android_x86_trivial_return_stub(raw))
        for raw in ("8b44240483c040c3", "c390", "55c3", ""):
            with self.subTest(raw=raw):
                self.assertFalse(is_android_x86_trivial_return_stub(raw))

    def test_classify_skip_distinguishes_linker_and_compiler_stubs(self) -> None:
        self.assertEqual(
            classify_skip("ffa30c000000"),
            (PLT_SKIP_REASON, "linker_generated_plt"))
        self.assertEqual(
            classify_skip("c3"),
            (TRIVIAL_STUB_SKIP_REASON, TRIVIAL_STUB_VERIFY_STATE))
        self.assertIsNone(classify_skip("8b44240483c040c3"))

    def test_exact_score_can_be_explicitly_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            conn = matching._connect(Path(temporary) / "matching.db")
            conn.execute(
                "INSERT INTO match_functions "
                "(addr, size, band, status, score, claimed_by) "
                "VALUES ('0020fc30', 1, 'residual', 'matched', 100, 'worker')")
            conn.execute(
                "INSERT INTO match_claims "
                "(addr, worker, lease_token, expires_at, created_at) "
                "VALUES ('0020fc30', 'worker', 'lease', ?, ?)",
                (matching._now() + 3600, matching._now()),
            )
            conn.commit()

            changed = matching.mark_skipped(
                conn, ["0020fc30"], TRIVIAL_STUB_SKIP_REASON,
                TRIVIAL_STUB_VERIFY_STATE, allow_exact=True)
            row = conn.execute(
                "SELECT status, score, notes, verify_state, claimed_by "
                "FROM match_functions WHERE addr='0020fc30'").fetchone()
            claims = conn.execute(
                "SELECT COUNT(*) FROM match_claims").fetchone()[0]
            conn.close()

            self.assertEqual(changed, ["0020fc30"])
            self.assertEqual(row["status"], matching.STATUS_SKIPPED)
            self.assertEqual(row["score"], 100)
            self.assertEqual(row["notes"], TRIVIAL_STUB_SKIP_REASON)
            self.assertEqual(row["verify_state"], TRIVIAL_STUB_VERIFY_STATE)
            self.assertIsNone(row["claimed_by"])
            self.assertEqual(claims, 0)


if __name__ == "__main__":
    unittest.main()
