"""Tests for the portal's server-backed worker launcher."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rcr.web.launcher import JobManager


class _Catalog:
    def __init__(self) -> None:
        self.project = SimpleNamespace(project_id="mcpe0132_ax86")

    def require(self, project_id: str):
        if project_id != self.project.project_id:
            raise KeyError(project_id)
        return self.project


class WebLauncherTests(unittest.TestCase):
    def _start(self):
        manager = JobManager(_Catalog())
        process = mock.Mock(stdout=None)
        with mock.patch(
            "rcr.web.launcher.subprocess.Popen", return_value=process
        ) as popen, mock.patch("rcr.web.launcher.threading.Thread"):
            manager.start("mcpe0132_ax86")
        return popen.call_args.args[0]

    def test_start_uses_server_backed_matching_client(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "RCR_SERVER": "https://matching.example:9443",
                "RCR_VERIFY_SSL": "true",
            },
            clear=False,
        ):
            command = self._start()
        self.assertEqual(
            command,
            [
                sys.executable,
                "-m",
                "rcr.client",
                "--server",
                "https://matching.example:9443",
                "--verify-ssl",
                "work",
                "mcpe0132_ax86",
            ],
        )
        self.assertNotIn("workflow", command)
        self.assertNotIn("agent", command)

    def test_saved_client_settings_select_server_and_tls_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "client_config.json"
            config.write_text(json.dumps({
                "server_url": "https://saved.example:8443",
                "verify_ssl": False,
            }), encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
                "rcr.web.preflight._client_config_path", return_value=config
            ):
                command = self._start()
        self.assertIn("https://saved.example:8443", command)
        self.assertIn("--no-verify-ssl", command)


if __name__ == "__main__":
    unittest.main()
