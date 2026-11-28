"""Performance and HTTP regressions for the public RCR portal."""

from __future__ import annotations

import gzip
import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rcr import matching
from rcr.web.app import PortalApplication, PortalHandler, PortalHTTPServer
from rcr.web.catalog import Catalog, Download, Project, SiteConfig
from rcr.web.http_cache import ProjectProgressCache, StaticAssetStore
from rcr.web.progress import project_progress


class ProjectProgressPerformanceTests(unittest.TestCase):
    def test_file_diagnostics_are_opt_in(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            match_dir = root / "out" / "demo" / "match"
            match_dir.mkdir(parents=True)
            manifest = match_dir / "manifest.json"
            manifest.write_text(json.dumps({
                "total": 1,
                "functions": [{"addr": "001fd4cb"}],
            }), encoding="utf-8")
            project = Project(
                project_id="demo",
                title="Demo",
                subtitle="Test",
                platform="Android",
                architecture="x86",
                manifest_path=manifest,
                matching_db_path=match_dir / "matching.db",
                analysis_db_path=root / "work" / "demo" / "rcr.db",
                toolchain="android-ndk-r10e-x86-4.8",
            )

            with mock.patch(
                "rcr.web.progress.progress_snapshot",
                return_value={"warnings": []},
            ), mock.patch(
                "rcr.web.progress.os.scandir",
                side_effect=AssertionError("front page scanned export files"),
            ):
                progress = project_progress(project, include_files=False)
            self.assertNotIn("files", progress)

            for directory, name in (
                ("pseudo", "001fd4cb.cpp"),
                ("asm", "001fd4cb.asm"),
                ("src", "001fd4cb.cpp"),
            ):
                path = match_dir / directory / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("content\n", encoding="utf-8")
            progress = project_progress(project, include_files=True)
            self.assertEqual(progress["files"], {
                "pseudo_files": 1,
                "asm_files": 1,
                "src_files": 1,
            })

    def test_progress_cache_reuses_unchanged_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "manifest.json"
            manifest.write_text("{}\n", encoding="utf-8")
            project = Project(
                project_id="demo",
                title="Demo",
                subtitle="Test",
                platform="Android",
                architecture="x86",
                manifest_path=manifest,
                matching_db_path=root / "matching.db",
                analysis_db_path=root / "rcr.db",
                toolchain="android-ndk-r10e-x86-4.8",
            )
            cache = ProjectProgressCache(ttl_seconds=60)
            with mock.patch(
                "rcr.web.http_cache.project_progress",
                return_value={"total": 1},
            ) as compute:
                first = cache.get(project)
                second = cache.get(project)
            self.assertEqual(first, second)
            compute.assert_called_once_with(project, include_files=False)

    def test_progress_cache_captures_signature_only_after_locking(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "manifest.json"
            manifest.write_text("old", encoding="utf-8")
            project = Project(
                project_id="demo",
                title="Demo",
                subtitle="Test",
                platform="Android",
                architecture="x86",
                manifest_path=manifest,
                matching_db_path=root / "matching.db",
                analysis_db_path=root / "rcr.db",
                toolchain="android-ndk-r10e-x86-4.8",
            )
            cache = ProjectProgressCache(ttl_seconds=60)
            signature_seen = threading.Event()
            started = threading.Event()
            original_signature = cache._signature

            def observed_signature(project_value, include_files):
                signature_seen.set()
                return original_signature(project_value, include_files)

            cache._signature = observed_signature
            cache._lock.acquire()
            try:
                def worker() -> None:
                    started.set()
                    cache.get(project)

                thread = threading.Thread(target=worker)
                thread.start()
                self.assertTrue(started.wait(timeout=1))
                self.assertFalse(
                    signature_seen.wait(timeout=0.1),
                    "progress signature was captured before the cache lock",
                )
            finally:
                cache._lock.release()
            thread.join(timeout=2)
            self.assertTrue(signature_seen.is_set())

    def test_progress_cache_retries_if_an_input_changes_during_computation(
            self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "manifest.json"
            manifest.write_text("old", encoding="utf-8")
            project = Project(
                project_id="demo",
                title="Demo",
                subtitle="Test",
                platform="Android",
                architecture="x86",
                manifest_path=manifest,
                matching_db_path=root / "matching.db",
                analysis_db_path=root / "rcr.db",
                toolchain="android-ndk-r10e-x86-4.8",
            )
            cache = ProjectProgressCache(ttl_seconds=60)
            calls = 0

            def compute(project_value, include_files=False):
                nonlocal calls
                calls += 1
                if calls == 1:
                    manifest.write_text("new-and-longer", encoding="utf-8")
                    return {"version": "stale"}
                return {"version": "current"}

            with mock.patch(
                "rcr.web.http_cache.project_progress",
                side_effect=compute,
            ):
                value = cache.get(project)

            self.assertEqual(value, {"version": "current"})
            self.assertEqual(calls, 2)

    def test_static_asset_aliases_share_one_canonical_cache_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "app.js").write_text("asset", encoding="utf-8")
            store = StaticAssetStore(root)

            first = store.get("app.js")
            second = store.get("./app.js")
            third = store.get("nested/../app.js")

            self.assertIsNotNone(first)
            self.assertIs(first, second)
            self.assertIs(first, third)
            self.assertEqual(len(store._assets), 1)


class PortalHTTPPerformanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        match_dir = self.root / "out" / "demo" / "match"
        match_dir.mkdir(parents=True)
        self.manifest_path = match_dir / "manifest.json"
        self.database_path = match_dir / "matching.db"
        address = "001fd4cb"
        self.manifest_path.write_text(json.dumps({
            "total": 1,
            "functions": [{"addr": address}],
        }), encoding="utf-8")
        connection = matching._connect(self.database_path)
        try:
            connection.execute(
                "INSERT INTO match_functions "
                "(addr, size, band, owner, name, status, score, attempt_count) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (address, 120, "residual", "", "target", "unmatched", 0, 0),
            )
            connection.commit()
        finally:
            connection.close()

        project = Project(
            project_id="demo",
            title="Demo Client",
            subtitle="Test target",
            platform="Android",
            architecture="x86",
            manifest_path=self.manifest_path,
            matching_db_path=self.database_path,
            analysis_db_path=self.root / "work" / "demo" / "rcr.db",
            toolchain="android-ndk-r10e-x86-4.8",
            downloads=(Download("project.zip", "Windows", "x86_64"),),
        )
        self.download_dir = self.root / "downloads"
        self.download_dir.mkdir()
        catalog = Catalog(
            [project],
            (Download("archive.zip", "Windows", "x86_64"),),
            SiteConfig(matching_server_url="https://matching.example.test"),
        )
        self.application = PortalApplication(catalog, self.download_dir)
        handler = type(
            "PerformancePortalHandler",
            (PortalHandler,),
            {"application": self.application},
        )
        self.server = PortalHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_port

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temporary.cleanup()

    def _request(self, method: str, path: str,
                 headers: dict[str, str] | None = None,
                 body: bytes | None = None) -> tuple[
                     http.client.HTTPResponse, bytes]:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response, response.read()
        finally:
            connection.close()

    def test_html_uses_cache_validators_and_gzip(self) -> None:
        response, html_body = self._request("GET", "/")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.version, 11)
        self.assertIn("s-maxage=10", response.headers["Cache-Control"])
        etag = response.headers["ETag"]
        self.assertTrue(etag)

        response, body = self._request(
            "GET", "/", {"If-None-Match": etag})
        self.assertEqual(response.status, 304)
        self.assertEqual(body, b"")

        response, compressed = self._request(
            "GET", "/", {"Accept-Encoding": "gzip"})
        self.assertEqual(response.headers["Content-Encoding"], "gzip")
        self.assertIn("Accept-Encoding", response.headers["Vary"])
        self.assertEqual(gzip.decompress(compressed), html_body)

    def test_static_assets_are_cached_and_revalidated(self) -> None:
        response, body = self._request(
            "GET", "/static/app.js", {"Accept-Encoding": "gzip"})
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["Cache-Control"], "public, max-age=14400")
        self.assertEqual(response.headers["Content-Encoding"], "gzip")
        self.assertTrue(gzip.decompress(body).startswith(b"(function () {"))
        etag = response.headers["ETag"]

        response, body = self._request(
            "GET", "/static/app.js", {"If-None-Match": etag})
        self.assertEqual(response.status, 304)
        self.assertEqual(body, b"")

    def test_keep_alive_connection_serves_multiple_requests(self) -> None:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10)
        try:
            connection.request("GET", "/")
            first = connection.getresponse()
            first_body = first.read()
            connection.request("GET", "/contribute")
            second = connection.getresponse()
            second_body = second.read()
        finally:
            connection.close()
        self.assertEqual(first.status, 200)
        self.assertEqual(second.status, 200)
        self.assertTrue(first_body)
        self.assertTrue(second_body)

    def test_head_matches_get_route_status_and_representation_headers(
            self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"archive-content")
        paths = (
            "/",
            "/setup",
            "/downloads",
            "/robots.txt",
            "/contribute?project=demo",
            "/api/site",
            "/api/projects",
            "/api/projects/demo",
            "/api/projects/demo/functions",
            "/api/projects/demo/functions/001fd4cb",
            "/api/projects/demo/functions/not-an-address",
            "/projects/demo",
            "/projects/demo/functions",
            "/projects/demo/extra",
            "/static/app.js",
            "/downloads/file/archive.zip",
        )
        compared_headers = (
            "Cache-Control",
            "Content-Disposition",
            "Content-Length",
            "Content-Type",
            "ETag",
            "Last-Modified",
        )
        for path in paths:
            with self.subTest(path=path):
                get_response, get_body = self._request("GET", path)
                head_response, head_body = self._request("HEAD", path)
                self.assertEqual(head_response.status, get_response.status)
                self.assertEqual(head_body, b"")
                for header in compared_headers:
                    self.assertEqual(
                        head_response.headers.get(header),
                        get_response.headers.get(header),
                        header,
                    )

    def test_get_and_head_reject_request_bodies(self) -> None:
        for method in ("GET", "HEAD"):
            with self.subTest(method=method):
                response, body = self._request(
                    method, "/", body=b"unexpected")
                self.assertEqual(response.status, 400)
                self.assertEqual(response.headers.get("Connection"), "close")
                if method == "GET":
                    self.assertIn("request bodies are not supported", body.decode())
                else:
                    self.assertEqual(body, b"")

    def test_mutations_close_the_keep_alive_connection(self) -> None:
        response, body = self._request(
            "POST", "/api/projects/demo/start", body=b'{"action":"start"}')
        self.assertEqual(response.status, 405)
        self.assertEqual(response.headers["Connection"], "close")
        self.assertIn("read-only", body.decode("utf-8"))

    def test_download_is_streamed_without_buffering_the_archive(self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"archive-content")
        with mock.patch.object(
            Path,
            "read_bytes",
            side_effect=AssertionError("download was buffered in memory"),
        ):
            response, body = self._request("GET", "/downloads/file/archive.zip")
        self.assertEqual(response.status, 200)
        self.assertEqual(body, b"archive-content")
        self.assertEqual(response.headers["Content-Length"], "15")

    def test_download_length_comes_from_the_open_descriptor(self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"new-content")
        old_descriptor = tempfile.TemporaryFile()
        try:
            old_descriptor.write(b"old")
            old_descriptor.seek(0)
            with mock.patch.object(Path, "open", return_value=old_descriptor):
                response, body = self._request(
                    "GET", "/downloads/file/archive.zip")
        finally:
            if not old_descriptor.closed:
                old_descriptor.close()

        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["Content-Length"], "3")
        self.assertEqual(body, b"old")

    def test_download_open_failure_returns_not_found(self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"archive-content")
        with mock.patch.object(Path, "open", side_effect=FileNotFoundError):
            response, body = self._request(
                "GET", "/downloads/file/archive.zip")
        self.assertEqual(response.status, 404)
        self.assertIn("download not built", body.decode())

    def test_post_header_download_failure_does_not_send_a_second_response(
            self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"archive-content")
        with mock.patch(
            "rcr.web.app.os.fstat",
            return_value=SimpleNamespace(st_size=100),
        ):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.port, timeout=10)
            try:
                connection.request("GET", "/downloads/file/archive.zip")
                response = connection.getresponse()
                try:
                    body = response.read()
                except http.client.IncompleteRead as exc:
                    body = exc.partial
            finally:
                connection.close()

        self.assertEqual(response.status, 200)
        self.assertEqual(body, b"archive-content")
        self.assertNotIn(b"internal server error", body)

    def test_download_metadata_failure_returns_json_before_headers(self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"archive-content")
        with mock.patch(
            "rcr.web.app.os.fstat",
            side_effect=OSError("simulated metadata failure"),
        ):
            response, body = self._request(
                "GET", "/downloads/file/archive.zip")
        self.assertEqual(response.status, 500)
        self.assertIn("download unavailable", body.decode())

    def test_download_stream_is_bounded_to_the_advertised_length(self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"archive-content")
        with mock.patch(
            "rcr.web.app.os.fstat",
            return_value=SimpleNamespace(st_size=7),
        ):
            response, body = self._request(
                "GET", "/downloads/file/archive.zip")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["Content-Length"], "7")
        self.assertEqual(body, b"archive")

    def test_project_scoped_download_is_served(self) -> None:
        project_archive = self.download_dir / "project.zip"
        project_archive.write_bytes(b"project-content")
        response, body = self._request(
            "GET", "/downloads/file/project.zip")
        self.assertEqual(response.status, 200)
        self.assertEqual(body, b"project-content")

    def test_duplicate_transfer_encoding_headers_are_rejected(self) -> None:
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=10)
        try:
            connection.putrequest("GET", "/")
            connection.putheader("Transfer-Encoding", "")
            connection.putheader("Transfer-Encoding", "chunked")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read()
        finally:
            connection.close()
        self.assertEqual(response.status, 400)
        self.assertIn("request bodies are not supported", body.decode())

    def test_download_endpoint_serves_only_catalogued_safe_files(self) -> None:
        archive = self.download_dir / "archive.zip"
        archive.write_bytes(b"archive-content")
        (self.download_dir / "unlisted.zip").write_bytes(b"secret")

        for path in (
            "/downloads/file/unlisted.zip",
            "/downloads/file/archive.zip:secret",
            "/downloads/file/CON",
        ):
            with self.subTest(path=path):
                response, body = self._request("GET", path)
                self.assertEqual(response.status, 404)
                self.assertIn("not found", body.decode())

    def test_unhandled_route_error_returns_json_without_invalid_logging(
            self) -> None:
        with mock.patch.object(
            self.application.progress_cache,
            "get",
            side_effect=RuntimeError("simulated failure"),
        ):
            response, body = self._request("GET", "/")
        self.assertEqual(response.status, 500)
        self.assertIn("internal server error", body.decode())

    def test_persistent_connections_have_an_idle_timeout(self) -> None:
        self.assertEqual(self.server.RequestHandlerClass.timeout, 30)


if __name__ == "__main__":
    unittest.main()
