"""Tests for the guides bundled with native client archives."""

from __future__ import annotations

import unittest
from pathlib import Path

from scripts import build_client


class ClientPackageReadmeTests(unittest.TestCase):
    def test_readme_documents_every_packaged_command(self) -> None:
        readme = build_client.client_readme()
        commands = {
            "setup",
            "register-protocol",
            "work",
            "register",
            "login",
            "client",
            "list",
            "get",
            "next",
            "claim",
            "release",
            "pull",
            "push",
            "verify",
            "submit",
            "export",
        }
        for command in commands:
            with self.subTest(command=command):
                self.assertIn(f"\n{command}\n", readme)

        self.assertIn("./rcr-client pull PROJECT", readme)
        self.assertIn("./rcr-client verify PROJECT ADDRESS", readme)
        self.assertIn("./rcr-client submit PROJECT ADDRESS", readme)
        self.assertIn('The manual GUI calls this action "Check".', readme)
        self.assertIn("./rcr-client COMMAND --help", readme)
        self.assertIn("and AGENTS.md for AI coding agents", readme)
        self.assertIn('the executable name is "rcr-client.exe"', readme)
        self.assertNotIn(r".\rcr-client.exe", readme)
        self.assertIn(
            "Missing destination folders are created automatically.",
            readme,
        )
        self.assertIn(
            "The same worker must\n    hold an active claim",
            readme,
        )
        self.assertIn(
            "The standalone archive does not include these prerequisites",
            readme,
        )
        self.assertIn(
            "automated worker does not create the local\n"
            "    analysis or matching databases",
            readme,
        )
        self.assertIn(
            "reads source code from standard input",
            readme,
        )
        self.assertIn(
            "The path is interpreted on the server",
            readme,
        )
        self.assertIn(
            "After it claims a function, it pulls that function's pseudocode",
            readme,
        )

    def test_build_uses_the_shared_readme_template(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        template = repository / "scripts" / "client_README.txt"
        self.assertTrue(template.is_file())
        self.assertEqual(
            build_client.client_readme(),
            template.read_text(encoding="utf-8"),
        )

        source = (repository / "scripts" / "build_client.py").read_text(
            encoding="utf-8")
        self.assertIn('"README.txt"', source)
        self.assertIn("write_text(client_readme()", source)

    def test_build_uses_the_shared_agent_guide(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        guide = repository / "AGENTS.md"
        self.assertTrue(guide.is_file())
        self.assertEqual(
            build_client.agent_guide(),
            guide.read_text(encoding="utf-8"),
        )

        source = (repository / "scripts" / "build_client.py").read_text(
            encoding="utf-8")
        self.assertIn('"AGENTS.md"', source)
        self.assertIn("write_text(agent_guide()", source)


if __name__ == "__main__":
    unittest.main()
