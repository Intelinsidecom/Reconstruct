"""Tests for strict native-client release collection and platform checks."""

from __future__ import annotations

import hashlib
import json
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts import build_source_installer
from scripts import collect_client_releases as collector
from scripts import deploy_portal_release as deploy


def _pe_x64() -> bytes:
    data = bytearray(0x100)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x8664)
    return bytes(data)


def _elf_x64() -> bytes:
    data = bytearray(64)
    data[:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    struct.pack_into("<H", data, 18, 62)
    return bytes(data)


def _mach_x64() -> bytes:
    data = bytearray(32)
    data[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", data, 4, 0x01000007)
    return bytes(data)


def _mach_arm64() -> bytes:
    data = bytearray(32)
    data[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", data, 4, 0x0100000C)
    return bytes(data)


def _mach_fat(cpu_types: tuple[int, ...], *, bits64: bool = False,
             byte_swapped: bool = False) -> bytes:
    entry_size = 32 if bits64 else 20
    endian = "<" if byte_swapped else ">"
    if bits64:
        magic = (b"\xbf\xba\xfe\xca" if byte_swapped else b"\xca\xfe\xba\xbf")
    else:
        magic = (b"\xbe\xba\xfe\xca" if byte_swapped else b"\xca\xfe\xba\xbe")
    data = bytearray(8 + len(cpu_types) * entry_size)
    data[:4] = magic
    struct.pack_into(endian + "I", data, 4, len(cpu_types))
    for index, cpu_type in enumerate(cpu_types):
        struct.pack_into(endian + "I", data, 8 + index * entry_size, cpu_type)
    return bytes(data)


class ClientReleaseCollectorTests(unittest.TestCase):
    def _write_release(self, root: Path) -> None:
        payloads = {
            "rcr-client-windows-x64.zip": ("rcr-client.exe", _pe_x64()),
            "rcr-client-linux-x64.zip": ("rcr-client", _elf_x64()),
            "rcr-client-macos-x64.zip": ("rcr-client", _mach_x64()),
            "rcr-client-macos-arm64.zip": ("rcr-client", _mach_arm64()),
        }
        for file_name, (executable_name, payload) in payloads.items():
            archive = root / file_name
            with zipfile.ZipFile(archive, "w") as bundle:
                bundle.writestr(executable_name, payload)
                bundle.writestr(
                    "README.txt",
                    (collector.ROOT / "scripts" / "client_README.txt").read_text(
                        encoding="utf-8"
                    ),
                )
                bundle.writestr(
                    "AGENTS.md",
                    (collector.ROOT / "AGENTS.md").read_text(encoding="utf-8"),
                )
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            archive.with_suffix(".sha256").write_text(
                f"{digest}  {archive.name}\n", encoding="utf-8")
            expected = collector.EXPECTED_CLIENTS[file_name]
            archive.with_suffix(".json").write_text(json.dumps({
                "file": file_name,
                "os": expected["os"],
                "arch": expected["arch"],
                "platform": expected["platform"],
                "sha256": digest,
                "size_bytes": archive.stat().st_size,
            }, indent=2) + "\n", encoding="utf-8")

    def test_collects_exact_four_platform_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write_release(root)
            rows = collector.collect(root)
            self.assertEqual(len(rows), 4)
            self.assertEqual(
                {row["file"] for row in rows},
                set(collector.EXPECTED_CLIENTS),
            )
            self.assertEqual(
                {row["arch"] for row in rows},
                {"x86_64", "arm64"},
            )

    def test_rejects_archive_without_the_agent_guide(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write_release(root)
            archive = root / "rcr-client-windows-x64.zip"
            replacement = root / "without-agents.zip"
            with zipfile.ZipFile(archive) as source:
                with zipfile.ZipFile(replacement, "w") as target:
                    for info in source.infolist():
                        if info.filename != "AGENTS.md":
                            target.writestr(info, source.read(info.filename))
            with self.assertRaisesRegex(ValueError, "unexpected members"):
                collector.inspect_client_archive(
                    replacement,
                    collector.EXPECTED_CLIENTS["rcr-client-windows-x64.zip"],
                )

    def test_rejects_archive_with_a_modified_agent_guide(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write_release(root)
            archive = root / "rcr-client-windows-x64.zip"
            replacement = root / "modified-agents.zip"
            with zipfile.ZipFile(archive) as source:
                with zipfile.ZipFile(replacement, "w") as target:
                    for info in source.infolist():
                        data = source.read(info.filename)
                        if info.filename == "AGENTS.md":
                            data = b"modified guide\n"
                        target.writestr(info, data)
            with self.assertRaisesRegex(ValueError, "AGENTS.md does not match"):
                collector.inspect_client_archive(
                    replacement,
                    collector.EXPECTED_CLIENTS["rcr-client-windows-x64.zip"],
                )

    def test_parses_fat_macho_architecture_counts_and_byte_orders(self) -> None:
        x64 = 0x01000007
        arm64 = 0x0100000C
        self.assertEqual(
            collector._mach_architectures(_mach_fat((x64,))),
            {"x86_64"},
        )
        self.assertEqual(
            collector._mach_architectures(_mach_fat((x64,), bits64=True)),
            {"x86_64"},
        )
        self.assertEqual(
            collector._mach_architectures(
                _mach_fat((x64, arm64), byte_swapped=True)),
            {"x86_64", "arm64"},
        )

    def test_rejects_a_universal_macho_for_a_platform_specific_release(self) -> None:
        universal = _mach_fat((0x01000007, 0x0100000C))
        with self.assertRaisesRegex(ValueError, "exactly one architecture"):
            collector.executable_architecture(universal, "mach-o")

    def test_rejects_a_truncated_fat_macho_architecture_table(self) -> None:
        payload = _mach_fat((0x01000007, 0x0100000C))
        with self.assertRaisesRegex(ValueError, "truncated universal"):
            collector._mach_architectures(payload[:-1])

    def test_deploys_verified_portal_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            destination = root / "destination"
            source.mkdir()
            self._write_release(source)
            rows = collector.collect(source)
            (source / "projects.json").write_text(json.dumps({
                "projects": [],
                "downloads": rows,
            }, indent=2) + "\n", encoding="utf-8")
            (source / "client-release-catalog.json").write_text(json.dumps({
                "version": 1,
                "downloads": rows,
            }, indent=2) + "\n", encoding="utf-8")
            catalog = root / "installed-projects.json"
            installed = deploy.deploy(source, destination, catalog)
            self.assertEqual(len(list(destination.iterdir())), 14)
            self.assertEqual(len(installed), 15)
            self.assertTrue((destination / "projects.json").is_file())
            self.assertTrue(catalog.is_file())

    def test_builds_and_deploys_the_source_installer_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "source"
            output.mkdir()
            self._write_release(output)
            paths = build_source_installer.build(output)
            rows = collector.collect(output)
            (output / "projects.json").write_text(json.dumps({
                "projects": [],
                "downloads": rows,
            }), encoding="utf-8")
            archive = output / build_source_installer.ARCHIVE_NAME
            metadata = json.loads((output / "rcr-source.json").read_text())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            self.assertEqual(metadata["sha256"], digest)
            self.assertTrue(
                (output / (build_source_installer.ARCHIVE_NAME + ".sha256"))
                .read_text().startswith(digest))
            source_row = collector.source_installer_row(output)
            self.assertIsNotNone(source_row)
            self.assertEqual(source_row["sha256"], digest)
            with tarfile.open(archive, "r:gz") as bundle:
                self.assertIn("rcr-source/pyproject.toml", bundle.getnames())
                self.assertIn("rcr-source/rcr/client/worker.py", bundle.getnames())

            destination = root / "destination"
            installed = deploy.deploy(output, destination, root / "projects.json")
            self.assertIn(destination / archive.name, installed)
            self.assertIn(destination / "rcr-source.json", installed)

    def test_rejects_incomplete_release_set(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write_release(root)
            metadata = root / "rcr-client-macos-arm64.json"
            metadata.unlink()
            with self.assertRaisesRegex(ValueError, "incomplete"):
                collector.collect(root)

    def test_rejects_runner_platform_label_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._write_release(root)
            metadata_path = root / "rcr-client-linux-x64.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["arch"] = "arm64"
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "arch mismatch"):
                collector.collect(root)


if __name__ == "__main__":
    unittest.main()
