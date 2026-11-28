"""Tests for the persistent contribution leaderboard."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rcr import leaderboard


class LeaderboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.file = Path(self.temporary.name) / "server" / "leaderboard.json"
        self.patch = mock.patch.object(leaderboard, "LEADERBOARD_FILE", self.file)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.addCleanup(self.temporary.cleanup)

    def _record(self, **kwargs) -> None:
        defaults = dict(
            username="Alice", worker_id="worker-1", client_name="demo",
            addr="001fb8c0", candidate_score=0, previous_best=0,
            best_score=0, candidate_status="unmatched",
            best_status="unmatched", exact=False,
        )
        defaults.update(kwargs)
        leaderboard.record_contribution(**defaults)

    def test_points_follow_best_score_improvements(self) -> None:
        self._record(candidate_score=80, best_score=80,
                     candidate_status="partial", best_status="partial")
        self._record(candidate_score=90, previous_best=80, best_score=90,
                     candidate_status="partial", best_status="partial")
        self._record(candidate_score=90, previous_best=90, best_score=90,
                     candidate_status="partial", best_status="partial")

        rows = leaderboard.leaderboard_rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["username"], "Alice")
        self.assertEqual(rows[0]["points"], 90)
        self.assertEqual(rows[0]["partials"], 2)
        self.assertEqual(rows[0]["submissions"], 3)
        self.assertEqual(rows[0]["matches"], 0)

    def test_exact_match_is_credited_only_once_per_function(self) -> None:
        self._record(username="Bob", worker_id="worker-2",
                     candidate_score=100, previous_best=90, best_score=100,
                     candidate_status="matched", best_status="matched",
                     exact=True)
        self._record(username="Alice", candidate_score=100, previous_best=100,
                     best_score=100, candidate_status="matched",
                     best_status="matched", exact=True)

        rows = {row["username"]: row for row in leaderboard.leaderboard_rows()}
        self.assertEqual(rows["Bob"]["matches"], 1)
        self.assertEqual(rows["Bob"]["points"], 10)
        self.assertEqual(rows["Alice"]["matches"], 0)
        self.assertEqual(rows["Alice"]["points"], 0)

    def test_rows_are_ranked_by_points_then_matches(self) -> None:
        self._record(username="Zoe", candidate_score=40, best_score=40)
        self._record(username="Amy", candidate_score=40, best_score=40)
        self._record(username="Zoe", candidate_score=60, previous_best=40,
                     best_score=60)

        rows = leaderboard.leaderboard_rows()
        self.assertEqual([row["username"] for row in rows], ["Zoe", "Amy"])


if __name__ == "__main__":
    unittest.main()
