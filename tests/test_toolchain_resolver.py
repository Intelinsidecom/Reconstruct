"""Tests for the portable Android NDK r10e metadata resolver."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rcr.verify.toolchain_resolver import (
    ToolchainMetadataError,
    UnsafeRelativePathError,
    UnsupportedHostError,
    compiler_smoke_test,
    load_toolchain_metadata,
    resolve_toolchain,
    validate_safe_relative_path,
)


def _variant() -> dict[str, str]:
    return {
        "compiler_path": "toolchains/x86-4.8/prebuilt/host/bin/i686-linux-android-g++",
        "linker_path": "toolchains/x86-4.8/prebuilt/host/bin/i686-linux-android-ld",
        "ar_path": "toolchains/x86-4.8/prebuilt/host/bin/i686-linux-android-ar",
        "strip_path": "toolchains/x86-4.8/prebuilt/host/bin/i686-linux-android-strip",
        "sysroot_path": "platforms/android-9/arch-x86",
        "gcc_lib_path": "toolchains/x86-4.8/prebuilt/host/lib/gcc/i686-linux-android/4.8",
        "gnustl_include_path": "sources/cxx-stl/gnu-libstdc++/4.8/include",
        "gnustl_lib_path": "sources/cxx-stl/gnu-libstdc++/4.8/libs/x86",
    }


class ToolchainResolverTests(unittest.TestCase):
    def test_termux_toolchain_pull_is_a_no_op(self) -> None:
        from rcr.tools import pull_toolchain

        host = mock.Mock(server_side_verification=True, exact_legacy_ndk=False)
        with mock.patch.object(pull_toolchain, "detect_host", return_value=host), \
                mock.patch("builtins.print") as printed:
            status = pull_toolchain.cmd_pull(mock.Mock())
        self.assertEqual(status, 0)
        self.assertIn("server-side verification", printed.call_args.args[0])

    def test_resolves_platform_variant_and_executable_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            metadata = {
                "schema_version": 2,
                "name": "android-ndk-r10e-x86-4.8",
                "version": "4.8",
                "default_c_flags": "-O2",
                "default_cxx_flags": "-O2 -std=gnu++11",
                "default_link_flags": "-Wl,--no-undefined",
                "variants": {
                    "windows-x86_64": _variant(),
                    "linux-x86_64": _variant(),
                },
            }
            (root / "toolchain.json").write_text(json.dumps(metadata), encoding="utf-8")

            windows = resolve_toolchain(root, host_key="windows-x86_64")
            linux = resolve_toolchain(root, host_key="linux-x86_64")

            self.assertTrue(windows.compiler.name.endswith(".exe"))
            self.assertFalse(linux.compiler.name.endswith(".exe"))
            self.assertEqual(len(windows.required_paths), 8)
            self.assertIn("--sysroot=", windows.flags.cxx)
            self.assertIn(f"-I{windows.paths.gnustl_include}", windows.flags.cxx)
            self.assertIn(f"-L{windows.paths.gnustl_lib}", windows.flags.link)
            self.assertIn("-lgnustl_shared", windows.flags.link)

    def test_apple_silicon_selects_rosetta_variant(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            metadata = {
                "schema_version": 2,
                "variants": {
                    "darwin-x86_64": _variant(),
                },
            }
            (root / "toolchain.json").write_text(json.dumps(metadata), encoding="utf-8")

            resolved = resolve_toolchain(root, host_key="darwin-arm64")
            self.assertEqual(resolved.variant_key, "darwin-x86_64")
            self.assertEqual(resolved.support.mode, "rosetta")

    def test_flat_windows_registry_record_is_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = {
                "name": "android-ndk-r10e-x86-4.8",
                "default_cxx_flags": "-std=gnu++11",
                **_variant(),
            }
            registry = root / "registry.json"
            registry.write_text(json.dumps({"packages": {
                "android-ndk-r10e-x86-4.8": record,
            }}), encoding="utf-8")

            metadata = load_toolchain_metadata(registry)
            self.assertIn("windows-x86_64", metadata.variants)
            resolved = resolve_toolchain(
                root,
                metadata_path=registry,
                host_key="windows-x86_64",
            )
            self.assertTrue(resolved.compiler.name.endswith(".exe"))

    def test_rejects_unsafe_relative_paths(self) -> None:
        for value in ("/absolute/path", r"C:\absolute\path", "../outside", "safe/../../outside"):
            with self.subTest(value=value):
                with self.assertRaises(UnsafeRelativePathError):
                    validate_safe_relative_path(value)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            variant = _variant()
            variant["compiler_path"] = "../outside/compiler"
            (root / "toolchain.json").write_text(json.dumps({
                "variants": {"linux-x86_64": variant},
            }), encoding="utf-8")
            with self.assertRaises(UnsafeRelativePathError):
                load_toolchain_metadata(root / "toolchain.json")

    def test_linux_arm64_rejects_exact_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "toolchain.json").write_text(json.dumps({
                "variants": {"linux-x86_64": _variant()},
            }), encoding="utf-8")
            with self.assertRaises(UnsupportedHostError):
                resolve_toolchain(root, host_key="linux-arm64")

    def test_missing_variant_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "toolchain.json").write_text(json.dumps({
                "variants": {"windows-x86_64": _variant()},
            }), encoding="utf-8")
            with self.assertRaises(ToolchainMetadataError):
                load_toolchain_metadata(root / "toolchain.json", package_name="missing")


if __name__ == "__main__":
    unittest.main()
