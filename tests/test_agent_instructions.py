"""Regression tests for the repository's AI-agent operating instructions."""

from __future__ import annotations

import unittest
from pathlib import Path


class AgentInstructionsTests(unittest.TestCase):
    def test_agent_guide_requires_project_selection_and_specific_claim(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        guide = (repository / "AGENTS.md").read_text(encoding="utf-8")

        self.assertIn("curl -fsSL https://rcr.freblx.com/api/projects", guide)
        self.assertIn("Invoke-RestMethod https://rcr.freblx.com/api/projects", guide)
        self.assertIn("python scripts/fetch_projects.py", guide)
        self.assertIn("Which project should I work on?", guide)
        self.assertIn("Wait for the user's answer.", guide)
        self.assertIn("rcr-client claim <project> <address>", guide)
        self.assertIn("rcr-client next <project>", guide)
        self.assertIn("The same worker must keep the", guide)

    def test_agent_guide_preserves_safety_boundaries(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        guide = (repository / "AGENTS.md").read_text(encoding="utf-8")

        normalized = " ".join(guide.split())
        self.assertIn("The portal is read-only.", guide)
        self.assertIn("Never generate, randomize, guess", normalized)
        self.assertIn("Do not expose secrets.", guide)
        self.assertIn("android-ndk-r10e-x86-4.8", guide)
        self.assertIn("Do not push unless explicitly asked.", guide)


if __name__ == "__main__":
    unittest.main()
