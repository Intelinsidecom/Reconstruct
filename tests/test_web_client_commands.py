"""Tests for native-client commands displayed by the public website."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rcr.web.app import _contribute_page, _downloads_page
from rcr.web.catalog import Catalog, SiteConfig


class WebsiteClientCommandTests(unittest.TestCase):
    def test_windows_commands_show_the_plain_executable_name(self) -> None:
        catalog = Catalog([], site=SiteConfig(
            matching_server_url="https://matching.example.test",
        ))
        with tempfile.TemporaryDirectory() as temporary:
            pages = (
                _downloads_page(catalog, Path(temporary)),
                _contribute_page(catalog),
            )

        for page in pages:
            with self.subTest(page=page[:40]):
                self.assertNotIn(r".\rcr-client.exe", page)
                self.assertIn("rcr-client.exe --server", page)


if __name__ == "__main__":
    unittest.main()
