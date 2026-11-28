"""Tests for monotonic authoritative verification results."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rcr import matching
from rcr.verify.pipeline import function_name_from_source, store_result


class VerificationResultTests(unittest.TestCase):
    def test_function_name_ignores_a_leading_gcc_attribute(self) -> None:
        source = (
            "void __attribute__((regparm(3))) sub_001fd4cb("
            "const char *name, int error) { (void)name; (void)error; }\n"
        )
        self.assertEqual(function_name_from_source(source), "sub_001fd4cb")

    def test_worse_candidate_does_not_erase_the_best_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            conn = matching._connect(Path(temporary) / "matching.db")
            conn.execute(
                "INSERT INTO match_functions "
                "(addr, size, band, status, score, notes, source_path, "
                "verify_state, verified_at) "
                "VALUES ('001fd4cb', 70, 'residual', 'partial', 71, "
                "'best reason', 'best.cpp', 'best reason', 100)")
            conn.commit()

            store_result(
                conn,
                {
                    "addr": "001fd4cb",
                    "score": 59,
                    "reason": "worse reason",
                },
                "worse.cpp",
            )
            row = conn.execute(
                "SELECT score, notes, source_path, verify_state, verified_at, "
                "attempt_count, first_attempted_at FROM match_functions "
                "WHERE addr='001fd4cb'").fetchone()
            conn.close()

            self.assertEqual(row["score"], 71)
            self.assertEqual(row["notes"], "best reason")
            self.assertEqual(row["source_path"], "best.cpp")
            self.assertEqual(row["verify_state"], "best reason")
            self.assertEqual(row["verified_at"], 100)
            self.assertEqual(row["attempt_count"], 1)
            self.assertIsNotNone(row["first_attempted_at"])

    def test_better_candidate_replaces_the_best_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            conn = matching._connect(Path(temporary) / "matching.db")
            conn.execute(
                "INSERT INTO match_functions "
                "(addr, size, band, status, score, notes, source_path, "
                "verify_state) "
                "VALUES ('001fd4cb', 70, 'residual', 'partial', 71, "
                "'old reason', 'old.cpp', 'old reason')")
            conn.commit()

            store_result(
                conn,
                {
                    "addr": "001fd4cb",
                    "score": 80,
                    "reason": "new reason",
                },
                "new.cpp",
            )
            row = conn.execute(
                "SELECT score, notes, source_path, verify_state, attempt_count "
                "FROM match_functions WHERE addr='001fd4cb'").fetchone()
            conn.close()

            self.assertEqual(row["score"], 80)
            self.assertEqual(row["notes"], "new reason")
            self.assertEqual(row["source_path"], "new.cpp")
            self.assertEqual(row["verify_state"], "new reason")
            self.assertEqual(row["attempt_count"], 1)


if __name__ == "__main__":
    unittest.main()
