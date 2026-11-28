"""Regression tests for commands used from standalone client packages."""

from __future__ import annotations

import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

from rcr.client.main import cmd_pull


class _PullClient:
    def set_client(self, _client_name: str) -> None:
        pass

    def sync_pull_all(self, **_kwargs: object) -> dict:
        return {
            "counts": {"pseudo": 1, "asm": 1, "src": 1},
            "pseudo_files": {"001ff100.cpp": "pseudo\n"},
            "asm_files": {"001ff100.asm": "asm\n"},
            "src_files": {"001ff100.cpp": "source\n"},
        }


class ClientPackageCommandTests(unittest.TestCase):
    def test_pull_creates_destination_folders_in_a_fresh_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project_out = Path(temporary) / "out" / "demo"
            args = Namespace(
                client="demo",
                server=None,
                verify_ssl=None,
            )

            with mock.patch(
                "rcr.client.main.load_or_create_client",
                return_value=_PullClient(),
            ), mock.patch(
                "rcr.client.main.out_dir",
                return_value=project_out,
            ):
                cmd_pull(args)

            match_out = project_out / "match"
            self.assertEqual(
                (match_out / "pseudo" / "001ff100.cpp").read_text(
                    encoding="utf-8"
                ),
                "pseudo\n",
            )
            self.assertEqual(
                (match_out / "asm" / "001ff100.asm").read_text(
                    encoding="utf-8"
                ),
                "asm\n",
            )
            self.assertEqual(
                (match_out / "src" / "001ff100.cpp").read_text(
                    encoding="utf-8"
                ),
                "source\n",
            )


if __name__ == "__main__":
    unittest.main()
