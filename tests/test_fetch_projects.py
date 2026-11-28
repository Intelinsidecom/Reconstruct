"""Tests for the read-only project fetcher used by AGENTS.md."""

from __future__ import annotations

import contextlib
import io
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from scripts import fetch_projects


class _ProjectCatalogHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        payload = {
            "site": {"name": "Test RCR portal"},
            "projects": [
                {
                    "id": "demo_x86",
                    "title": "Demo x86",
                    "platform": "Android",
                    "architecture": "x86",
                },
                {
                    "id": "other_x86",
                    "title": "Other x86",
                    "platform": "Android",
                    "architecture": "x86",
                },
            ],
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *args: object) -> None:
        pass


class FetchProjectsTests(unittest.TestCase):
    def test_fetch_projects_uses_the_portal_catalog(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ProjectCatalogHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            portal = f"http://127.0.0.1:{server.server_port}"
            projects = fetch_projects.fetch_projects(portal)
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(
            [project["id"] for project in projects],
            ["demo_x86", "other_x86"],
        )
        self.assertEqual(projects[0]["title"], "Demo x86")

    def test_environment_override_selects_the_portal(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ProjectCatalogHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            portal = f"http://127.0.0.1:{server.server_port}"
            with mock.patch.dict(
                os.environ,
                {"RCR_PORTAL_URL": portal},
                clear=False,
            ):
                projects = fetch_projects.fetch_projects()
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(len(projects), 2)

    def test_remote_plain_http_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "must use HTTPS"):
            fetch_projects.portal_base_url("http://example.invalid")

    def test_cli_prints_the_available_projects(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _ProjectCatalogHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        output = io.StringIO()
        try:
            portal = f"http://127.0.0.1:{server.server_port}"
            with contextlib.redirect_stdout(output):
                result = fetch_projects.main(["--portal", portal])
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(result, 0)
        self.assertIn("demo_x86", output.getvalue())
        self.assertIn("Demo x86", output.getvalue())


if __name__ == "__main__":
    unittest.main()
