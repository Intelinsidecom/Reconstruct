"""Regressions for source-tree and manifest path confinement."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rcr.verify import pipeline


class SourceConfinementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.output = self.root / "out"
        self.project = self.output / "demo"
        self.match = self.project / "match"
        (self.match / "src").mkdir(parents=True)

        def out_dir(name: str) -> Path:
            return self.output / name

        self.out_dir = mock.patch.object(pipeline, "out_dir", side_effect=out_dir)
        self.out_dir.start()

    def tearDown(self) -> None:
        self.out_dir.stop()
        self.temporary.cleanup()

    def _write_manifest(self, source: str) -> None:
        (self.match / "manifest.json").write_text(json.dumps({
            "total": 1,
            "functions": [{"addr": "001fd4cb", "src": source}],
        }), encoding="utf-8")

    def test_finds_a_confined_manifest_source(self) -> None:
        source = self.match / "src" / "001fd4cb.cpp"
        source.write_text("void sub_001fd4cb() {}\n", encoding="utf-8")
        self._write_manifest("src/001fd4cb.cpp")
        self.assertEqual(
            pipeline.find_source_file("001fd4cb", client="demo"),
            source.resolve(),
        )

    def test_rejects_manifest_traversal(self) -> None:
        outside = self.project / "outside.cpp"
        outside.write_text("void sub_001fd4cb() {}\n", encoding="utf-8")
        self._write_manifest("../outside.cpp")
        self.assertIsNone(
            pipeline.find_source_file("001fd4cb", client="demo"))

    def test_rejects_manifest_symlink_escape(self) -> None:
        outside = self.project / "outside.cpp"
        outside.write_text("void sub_001fd4cb() {}\n", encoding="utf-8")
        link = self.match / "src" / "001fd4cb.cpp"
        try:
            os.symlink(outside, link)
        except OSError as exc:
            self.skipTest(f"file symlinks are unavailable: {exc}")
        self._write_manifest("src/001fd4cb.cpp")
        self.assertIsNone(
            pipeline.find_source_file("001fd4cb", client="demo"))

    def test_rejects_source_tree_symlink_escape(self) -> None:
        outside = self.project / "outside"
        outside.mkdir()
        (outside / "001fd4cb.cpp").write_text(
            "void sub_001fd4cb() {}\n", encoding="utf-8")
        source_root = self.match / "src"
        source_root.rmdir()
        try:
            os.symlink(outside, source_root, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"directory symlinks are unavailable: {exc}")
        self.assertIsNone(
            pipeline.find_source_file("001fd4cb", client="demo"))

    def test_rejects_project_name_traversal_and_symlinks(self) -> None:
        outside = self.root / "outside"
        (outside / "match" / "src").mkdir(parents=True)
        (outside / "match" / "src" / "001fd4cb.cpp").write_text(
            "void sub_001fd4cb() {}\n", encoding="utf-8")
        self.assertIsNone(
            pipeline.find_source_file("001fd4cb", client="../outside"))

        linked = self.output / "linked"
        try:
            os.symlink(outside, linked, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"directory symlinks are unavailable: {exc}")
        self.assertIsNone(
            pipeline.find_source_file("001fd4cb", client="linked"))


if __name__ == "__main__":
    unittest.main()
