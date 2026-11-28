"""Tests for exact project progress bucket accounting."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rcr import matching
from rcr.project_data import progress_snapshot, reconcile_matching_db


class ProjectProgressTests(unittest.TestCase):
    def test_releasing_a_claim_preserves_skipped_status(self) -> None:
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
            matching.update_status(
                conn, "001fb8d0", matching.STATUS_SKIPPED,
                notes="linker-generated PLT thunk")
            matching.release_claim(conn, "001fb8d0", "worker")
            row = conn.execute(
                "SELECT status, claimed_by FROM match_functions "
                "WHERE addr='001fb8d0'").fetchone()
            claims = conn.execute(
                "SELECT COUNT(*) FROM match_claims").fetchone()[0]
            conn.close()
            self.assertEqual(row["status"], matching.STATUS_SKIPPED)
            self.assertIsNone(row["claimed_by"])
            self.assertEqual(claims, 0)

    def test_buckets_reconcile_to_manifest_total(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "manifest.json"
            database = root / "matching.db"
            rows = [
                ("00000001", "matched", 100, 1),
                ("00000002", "partial", 75, 1),
                ("00000003", "claimed", 0, 0),
                ("00000004", "unmatched", 0, 2),
                ("00000005", "unmatched", 0, 0),
            ]
            manifest.write_text(json.dumps({
                "version": 3,
                "total": len(rows),
                "functions": [
                    {"addr": addr, "name": addr, "size": 1}
                    for addr, _status, _score, _attempts in rows
                ],
            }), encoding="utf-8")

            conn = matching._connect(database)
            for addr, status, score, attempts in rows:
                conn.execute(
                    "INSERT INTO match_functions "
                    "(addr, size, band, status, score, attempt_count) "
                    "VALUES (?, 1, 'residual', ?, ?, ?)",
                    (addr, status, score, attempts),
                )
            conn.commit()
            conn.close()

            snapshot = progress_snapshot(
                "test-project",
                manifest_path=manifest,
                matching_db_path=database,
            )
            self.assertTrue(snapshot["consistent"])
            self.assertEqual(snapshot["total"], 5)
            self.assertEqual(snapshot["matched"], 1)
            self.assertEqual(snapshot["partial"], 1)
            self.assertEqual(snapshot["not_started"], 1)
            self.assertEqual(snapshot["needs_work"], 1)
            self.assertEqual(snapshot["in_progress"], 1)
            self.assertEqual(sum(snapshot["buckets"].values()), 5)

    def test_reconcile_removes_rows_outside_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "manifest.json"
            database = root / "matching.db"
            manifest.write_text(json.dumps({
                "total": 1,
                "functions": [{"addr": "00000001", "name": "one", "size": 1}],
            }), encoding="utf-8")
            conn = matching._connect(database)
            conn.execute(
                "INSERT INTO match_functions "
                "(addr, size, band, status) VALUES "
                "('00000001', 1, 'residual', 'unmatched'), "
                "('00000002', 1, 'residual', 'matched')")
            conn.commit()
            conn.close()

            snapshot = reconcile_matching_db(
                "test-project",
                manifest_path=manifest,
                matching_db_path=database,
                backup=False,
            )
            self.assertTrue(snapshot["consistent"])
            self.assertEqual(snapshot["total"], 1)
            self.assertEqual(snapshot["archived_rows"], 1)

            conn = matching._connect(database)
            addresses = [row[0] for row in conn.execute(
                "SELECT addr FROM match_functions")]
            conn.close()
            self.assertEqual(addresses, ["00000001"])


if __name__ == "__main__":
    unittest.main()
