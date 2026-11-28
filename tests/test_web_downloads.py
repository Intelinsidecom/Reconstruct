"""Tests for public portal download recommendations."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rcr.web.app import _downloads_page
from rcr.web.catalog import Catalog, Download, SiteConfig


class WebDownloadTests(unittest.TestCase):
    def test_download_page_does_not_infer_host_recommendation(self) -> None:
        catalog = Catalog([], (
            Download("rcr-client-macos-arm64.zip", "macOS", "arm64"),
        ))
        with tempfile.TemporaryDirectory() as temporary:
            page = _downloads_page(catalog, Path(temporary))
        self.assertNotIn("mini-badge", page)
        self.assertNotIn("preferred release", page)
        self.assertIn("Release pending", page)

    def test_download_page_honors_catalog_recommendation(self) -> None:
        catalog = Catalog([], (
            Download("rcr-client-windows-x64.zip", "Windows", "x86_64", recommended=True),
        ))
        with tempfile.TemporaryDirectory() as temporary:
            page = _downloads_page(catalog, Path(temporary))
        self.assertIn("mini-badge", page)
        self.assertIn("preferred release", page)

    def test_download_link_is_versioned_by_checksum(self) -> None:
        catalog = Catalog([], (
            Download("rcr-source.tar.gz", "POSIX", "source",
                     sha256="43e40d8a62ac17b47c995bd2c42debcd3d0c55c887799193718a276589f62fa5"),
        ))
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "rcr-source.tar.gz").write_bytes(b"bundle")
            page = _downloads_page(catalog, Path(temporary))
        self.assertIn(
            'href="/downloads/file/rcr-source.tar.gz'
            '?v=43e40d8a62ac17b47c995bd2c42debcd3d0c55c887799193718a276589f62fa5"',
            page,
        )

    def test_download_page_publishes_copyable_installer_command(self) -> None:
        catalog = Catalog([], (), SiteConfig(
            matching_server_url="https://matching.example.test",
            download_base_url="https://downloads.example.test",
        ))
        with tempfile.TemporaryDirectory() as temporary:
            page = _downloads_page(catalog, Path(temporary))
        self.assertIn("One-line installer", page)
        self.assertIn(
            "curl -fsSL https://downloads.example.test/install.sh | sh", page)
        self.assertIn(
            "wget -qO- https://downloads.example.test/install.sh | sh", page)
        self.assertIn('data-copy-target="install-curl"', page)
        self.assertIn('data-copy-target="install-wget"', page)


if __name__ == "__main__":
    unittest.main()
