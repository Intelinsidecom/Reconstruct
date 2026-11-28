"""Tests for the read-only public RCR project website."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from rcr import leaderboard
from rcr import matching
from rcr.web.app import (
    PortalApplication, PortalHandler, published_leaderboard_rows,
)
from rcr.web.catalog import Catalog, CatalogError, SiteConfig
from rcr.web.progress import project_function, project_functions


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class PublicPortalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        match_dir = self.root / "out" / "demo" / "match"
        match_dir.mkdir(parents=True)
        self.manifest_path = match_dir / "manifest.json"
        self.database_path = match_dir / "matching.db"
        addresses = [
            "001fd4cb", "001fd550", "001fd600", "001fd700", "001fd800",
            "001fd900", "001fda00", "001fdb00", "001fdc00", "001fdd00",
            "001fde00", "001fdf00", "001fe000", "001fe100", "001fe200",
            "001fe300", "001fe400",
        ]
        self.manifest_path.write_text(json.dumps({
            "total": len(addresses),
            "functions": [{"addr": address} for address in addresses],
        }), encoding="utf-8")

        conn = matching._connect(self.database_path)
        try:
            conn.executemany(
                "INSERT INTO match_functions "
                "(addr, size, band, owner, name, status, score, attempt_count) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    ("001fd4cb", 120, "residual", "engine", "verify_target", "matched", 100, 1),
                    ("001fd550", 200, "residual", "", "retry_target", "unmatched", 42, 2),
                    ("001fd600", 80, "residual", "", "fresh_target", "unmatched", 0, 0),
                    ("001fd700", 64, "residual", "", "active_target", "claimed", 0, 0),
                    ("001fd800", 32, "residual", "", "skip_target", "skipped", 0, 0),
                ],
            )
            conn.executemany(
                "INSERT INTO match_functions "
                "(addr, size, band, owner, name, status, score, attempt_count) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (address, 16, "residual", "", "", "unmatched", 0, 0)
                    for address in addresses[5:]
                ],
            )
            conn.commit()
        finally:
            conn.close()

        self.config_path = self.root / "projects.json"
        self.config_path.write_text(json.dumps({
            "site": {
                "name": "RCR Test",
                "tagline": "Test reconstruction effort.",
                "description": "Public portal test fixture.",
                "matching_server_url": "https://matching.example.test",
                "download_base_url": "https://download.example.test",
                "repository_url": "https://git.example.test/rcr",
                "issues_url": "https://git.example.test/rcr/issues",
                "community_url": "https://chat.example.test/rcr",
            },
            "projects": [{
                "id": "demo",
                "title": "Demo Client",
                "subtitle": "Test target",
                "platform": "Android",
                "architecture": "x86",
                "manifest_path": "out/demo/match/manifest.json",
                "matching_db_path": "out/demo/match/matching.db",
                "analysis_db_path": "work/demo/rcr.db",
                "toolchain": "android-ndk-r10e-x86-4.8",
                "downloads": [],
            }],
            "downloads": [],
        }), encoding="utf-8")
        self.catalog = Catalog.load(self.config_path, workspace=self.root)
        self.project = self.catalog.require("demo")
        application = PortalApplication(self.catalog, self.root / "downloads")
        handler = type("TestPortalHandler", (PortalHandler,), {"application": application})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temporary.cleanup()

    def _get(self, path: str) -> tuple[int, str, dict[str, str]]:
        with urllib.request.urlopen(self.base_url + path, timeout=5) as response:
            return response.status, response.read().decode("utf-8"), dict(response.headers)

    def _get_json(self, path: str) -> dict:
        status, body, _ = self._get(path)
        self.assertEqual(status, 200)
        return json.loads(body)

    def test_homepage_is_public_and_has_no_worker_controls(self) -> None:
        status, body, _ = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("Recover the code", body)
        self.assertIn("Start contributing", body)
        self.assertIn("Browse functions", body)
        self.assertNotIn("Start working", body)
        self.assertNotIn("/setup", body)
        self.assertNotIn("start-button", body)

    def test_contribution_guide_uses_public_server_configuration(self) -> None:
        status, body, _ = self._get("/contribute?project=demo")
        self.assertEqual(status, 200)
        self.assertIn("https://matching.example.test", body)
        self.assertIn("work demo", body)
        self.assertIn("https://git.example.test/rcr", body)
        self.assertIn("Run the worker on your machine", body)
        self.assertIn(
            "The website is read-only. Your browser never starts a process on "
            "the portal host. Download a native client for the AI-assisted "
            "worker, or use the source-checkout manual decompilation GUI on "
            "your own computer.",
            body,
        )
        self.assertIn("The matching server recompiles, scores, and records the final result.", body)
        self.assertIn(
            "API keys are never sent to or displayed by this website.",
            body,
        )
        self.assertIn("Set up an AI provider and choose a model", body)
        self.assertIn("No AI provider or model is required", body)
        self.assertIn("Work manually in the GUI", body)
        self.assertIn('name="addr" value=""', body)
        self.assertIn("The whole project is the target", body)
        self.assertNotIn("Random", body)
        self.assertNotIn("Start working", body)

    def test_contribution_guide_mentions_coding_apps(self) -> None:
        status, body, _ = self._get("/contribute?project=demo")
        self.assertEqual(status, 200)
        self.assertIn("Already using OpenCode, Codex, or Claude Code?", body)
        self.assertIn(
            "You can use them alongside the worker or manual GUI",
            body,
        )
        self.assertIn("match more functions faster", body)
        self.assertNotIn("Run the full decompilation loop", body)

    def test_public_installer_uses_published_urls(self) -> None:
        status, body, headers = self._get("/install.sh")
        self.assertEqual(status, 200)
        self.assertIn("text/x-shellscript", headers["Content-Type"])
        self.assertIn('RCR_DOWNLOAD_BASE_URL="https://download.example.test"', body)
        self.assertIn("${RCR_DOWNLOAD_BASE_URL}/downloads/file/rcr-source.tar.gz", body)
        self.assertIn('RCR_SERVER_URL="https://matching.example.test"', body)
        self.assertNotIn("__RCR_DOWNLOAD_BASE_URL__", body)
        self.assertNotIn("__RCR_SERVER_URL__", body)
        self.assertIn("apt-get install", body)
        self.assertIn("pkg install", body)
        self.assertIn('pip install "$SOURCE_DIR[providers]"', body)
        self.assertIn("with_cache_bust", body)
        self.assertIn("RCR_INSTALLER_VERSION", body)
        self.assertIn('download "$ARCHIVE_URL" "$ARCHIVE"', body)
        # Termux must never try to build a Rust-backed provider wheel.
        self.assertNotIn("jiter", body)
        self.assertNotIn("maturin", body)
        self.assertNotIn("anthropic", body)
        self.assertNotIn("openai", body)

    def test_explicit_function_address_opens_page_before_protocol_launch(self) -> None:
        status, body, headers = self._get(
            "/contribute?project=demo&addr=001fd4cb")
        self.assertEqual(status, 200)
        self.assertIsNone(headers.get("Location"))
        self.assertIn("Run the worker on your machine", body)
        self.assertIn('name="addr" value="001fd4cb"', body)
        self.assertIn("The whole project is the target", body)

    def test_protocol_launch_script_keeps_the_contribution_page_open(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        script = (repository / "rcr" / "web" / "static" / "app.js").read_text(
            encoding="utf-8")
        self.assertIn("rcr://work?", script)
        self.assertIn("data-protocol-launch", script)
        self.assertIn("window.requestAnimationFrame", script)
        self.assertIn("window.location.href = protocolUrl", script)

    def test_invalid_function_address_is_not_replaced_or_launched(self) -> None:
        status, body, _ = self._get(
            "/contribute?project=demo&addr=not-random")
        self.assertEqual(status, 200)
        self.assertIn("Invalid function address", body)
        self.assertIn('name="addr" value=""', body)
        self.assertNotIn("not-random", body)

    def test_unknown_explicit_project_does_not_redirect(self) -> None:
        opener = urllib.request.build_opener(_NoRedirect())
        with self.assertRaises(urllib.error.HTTPError) as caught:
            opener.open(
                self.base_url + "/contribute?project=typo&addr=001fd4cb",
                timeout=5,
            )
        self.assertEqual(caught.exception.code, 404)
        self.assertIsNone(caught.exception.headers.get("Location"))

    def test_project_form_opens_page_before_whole_project_launch(self) -> None:
        status, body, headers = self._get(
            "/contribute?project=demo&launch=1")
        self.assertEqual(status, 200)
        self.assertIsNone(headers.get("Location"))
        self.assertIn("Run the worker on your machine", body)
        self.assertIn('name="launch" value="1"', body)
        self.assertIn('name="addr" value=""', body)

    def test_function_explorer_filters_and_paginates(self) -> None:
        status, body, _ = self._get(
            "/projects/demo/functions?status=needs_work&q=retry")
        self.assertEqual(status, 200)
        self.assertIn("001fd550", body)
        self.assertNotIn("001fd600", body)
        self.assertIn("function in this view", body)

    def test_public_function_json_apis(self) -> None:
        index = self._get_json(
            "/api/projects/demo/functions?status=needs_work&q=retry")
        self.assertEqual(index["total"], 1)
        self.assertEqual(index["functions"][0]["addr"], "001fd550")
        self.assertEqual(index["functions"][0]["status"], "needs_work")
        self.assertEqual(index["functions"][0]["attempts"], 2)

        detail = self._get_json("/api/projects/demo/functions/001fd4cb")
        self.assertEqual(detail["function"]["addr"], "001fd4cb")
        self.assertEqual(detail["function"]["status"], "matched")
        self.assertEqual(detail["function"]["score"], 100)

    def test_public_function_api_paginates_large_indexes(self) -> None:
        first = self._get_json(
            "/api/projects/demo/functions?status=all&per_page=10&page=1")
        second = self._get_json(
            "/api/projects/demo/functions?status=all&per_page=10&page=2")
        self.assertEqual(first["total"], 17)
        self.assertEqual(first["pages"], 2)
        self.assertEqual(len(first["functions"]), 10)
        self.assertEqual(second["page"], 2)
        self.assertEqual(len(second["functions"]), 7)

    def test_legacy_setup_redirects_to_contribution_guide(self) -> None:
        opener = urllib.request.build_opener(_NoRedirect())
        with self.assertRaises(urllib.error.HTTPError) as caught:
            opener.open(self.base_url + "/setup", timeout=5)
        self.assertEqual(caught.exception.code, 301)
        self.assertEqual(caught.exception.headers["Location"], "/contribute")

    def test_robots_is_served_from_the_standard_root_path(self) -> None:
        with urllib.request.urlopen(self.base_url + "/robots.txt", timeout=5) as response:
            self.assertEqual(response.status, 200)
            body = response.read().decode("utf-8")
        self.assertIn("User-agent: *", body)
        self.assertIn("Allow: /", body)

    def test_public_portal_rejects_mutating_requests(self) -> None:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method):
                request = urllib.request.Request(
                    self.base_url + "/api/projects/demo/start",
                    data=b"",
                    method=method,
                )
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(request, timeout=5)
                self.assertEqual(caught.exception.code, 405)
                self.assertEqual(caught.exception.headers["Allow"], "GET, HEAD")

    def test_project_function_mapping_hides_internal_claimed_status(self) -> None:
        function = project_function(self.project, "001fd700")
        self.assertIsNotNone(function)
        self.assertEqual(function["status"], "in_progress")
        self.assertNotIn("raw_status", function)
        self.assertIsNone(project_function(self.project, "not-an-address"))

    def test_function_search_maps_attempts_to_public_buckets(self) -> None:
        needs_work = project_functions(self.project, status="needs_work")
        not_started = project_functions(self.project, status="not_started")
        in_progress = project_functions(self.project, status="in_progress")
        self.assertEqual([item["addr"] for item in needs_work["functions"]], ["001fd550"])
        self.assertIn("001fd600", [item["addr"] for item in not_started["functions"]])
        self.assertEqual(len(not_started["functions"]), 13)
        self.assertEqual([item["addr"] for item in in_progress["functions"]], ["001fd700"])

    def test_bundled_site_publishes_public_matching_server(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        catalog = Catalog.load(repository / "rcr" / "web" / "projects.json",
                               workspace=repository)
        self.assertEqual(catalog.site.matching_server_url,
                         "https://rcrserver.freblx.com:443")
        self.assertEqual(catalog.site.download_base_url,
                         "https://rcr.freblx.com")

    def test_catalog_rejects_remote_plain_http_matching_server(self) -> None:
        data = json.loads(self.config_path.read_text(encoding="utf-8"))
        data["site"]["matching_server_url"] = "http://matching.example.test"
        invalid = self.root / "invalid.json"
        invalid.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(CatalogError):
            Catalog.load(invalid, workspace=self.root)

    def test_published_leaderboard_reads_configured_matching_server(self) -> None:
        class _Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self) -> bytes:
                return json.dumps({
                    "rows": [{"username": "Remote", "points": 7}],
                }).encode("utf-8")

        catalog = Catalog([], site=SiteConfig(
            matching_server_url="https://matching.example.test/"))
        with mock.patch("rcr.web.app.urllib.request.urlopen",
                        return_value=_Response()) as urlopen:
            rows = published_leaderboard_rows(catalog)
        urlopen.assert_called_once_with(
            "https://matching.example.test/api/leaderboard", timeout=5)
        self.assertEqual(rows, [{"username": "Remote", "points": 7}])

    def test_leaderboard_page_and_api_render_verified_rows(self) -> None:
        state_file = self.root / "server" / "leaderboard.json"
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(json.dumps({
            "version": 1,
            "users": {
                "alice": {
                    "username": "Alice", "worker_id": "worker-one",
                    "submissions": 2, "matches": 1, "partials": 1,
                    "points": 90, "last_seen": 100.0,
                },
                "bob": {
                    "username": "Bob", "worker_id": "worker-two",
                    "submissions": 1, "matches": 0, "partials": 1,
                    "points": 40, "last_seen": 99.0,
                },
            },
            "best_scores": {},
            "solved": {},
        }), encoding="utf-8")

        with mock.patch.object(leaderboard, "LEADERBOARD_FILE", state_file), \
                mock.patch(
                    "rcr.web.app.published_leaderboard_rows",
                    side_effect=lambda catalog: leaderboard.leaderboard_rows()):
            status, body, _ = self._get("/leaderboard")
            self.assertEqual(status, 200)
            self.assertIn("Leaderboard", body)
            self.assertIn("Alice", body)
            self.assertIn("90", body)
            self.assertIn("Bob", body)
            payload = self._get_json("/api/leaderboard")

        rows = payload["rows"]
        self.assertEqual([row["username"] for row in rows], ["Alice", "Bob"])
        self.assertEqual(rows[0]["points"], 90)
        self.assertEqual(rows[0]["matches"], 1)


if __name__ == "__main__":
    unittest.main()
