"""Tests for normalized host and legacy NDK r10e support detection."""

from __future__ import annotations

import os
import unittest
from unittest import mock

from rcr.platform_info import (
    HOST_DARWIN_ARM64,
    HOST_DARWIN_X86_64,
    HOST_LINUX_ARM64,
    HOST_LINUX_X86_64,
    HOST_TERMUX,
    HOST_TERMUX_ARM64,
    HOST_TERMUX_X86_64,
    HOST_UNKNOWN,
    HOST_WINDOWS_ARM64,
    HOST_WINDOWS_X86_64,
    detect_host_key,
    executable_suffix,
    legacy_ndk_support,
    ndk_r10e_prebuilt_directory,
    running_in_termux,
    supports_exact_legacy_ndk,
    uses_server_side_verification,
)


class PlatformInfoTests(unittest.TestCase):
    def test_detects_supported_host_keys(self) -> None:
        cases = (
            ("Windows", "AMD64", HOST_WINDOWS_X86_64),
            ("Linux", "x86_64", HOST_LINUX_X86_64),
            ("Darwin", "x86_64", HOST_DARWIN_X86_64),
            ("Darwin", "arm64", HOST_DARWIN_ARM64),
            ("Linux", "aarch64", HOST_LINUX_ARM64),
            ("Windows", "ARM64", HOST_WINDOWS_ARM64),
            ("Plan9", "x86_64", HOST_UNKNOWN),
        )
        for system, machine, expected in cases:
            with self.subTest(system=system, machine=machine):
                self.assertEqual(
                    detect_host_key(system, machine, termux=False), expected)

    def test_termux_is_detected_from_its_environment(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch("rcr.platform_info.Path.is_dir", return_value=False):
            self.assertFalse(running_in_termux())
        with mock.patch.dict(
                os.environ,
                {"PREFIX": "/data/data/com.termux/files/usr"},
                clear=True):
            self.assertTrue(running_in_termux())
        with mock.patch.dict(os.environ, {"TERMUX_VERSION": "0.118"},
                             clear=True):
            self.assertTrue(running_in_termux())

    def test_termux_hosts_use_server_side_verification(self) -> None:
        cases = (
            ("Linux", "aarch64", HOST_TERMUX_ARM64),
            ("Linux", "x86_64", HOST_TERMUX_X86_64),
            ("Linux", "unknown", HOST_TERMUX),
        )
        for system, machine, expected in cases:
            with self.subTest(machine=machine):
                host = detect_host_key(system, machine, termux=True)
                self.assertEqual(host, expected)
                self.assertTrue(uses_server_side_verification(host))
                self.assertFalse(supports_exact_legacy_ndk(host))
                support = legacy_ndk_support(host)
                self.assertEqual(support.mode, "server_side")
                self.assertIsNone(support.prebuilt_directory)

    def test_executable_suffix_is_host_specific(self) -> None:
        self.assertEqual(executable_suffix(HOST_WINDOWS_X86_64), ".exe")
        self.assertEqual(executable_suffix(HOST_WINDOWS_ARM64), ".exe")
        self.assertEqual(executable_suffix(HOST_LINUX_X86_64), "")
        self.assertEqual(executable_suffix(HOST_DARWIN_X86_64), "")

    def test_legacy_ndk_exact_support_is_explicit(self) -> None:
        for host in (HOST_WINDOWS_X86_64, HOST_LINUX_X86_64, HOST_DARWIN_X86_64):
            with self.subTest(host=host):
                support = legacy_ndk_support(host)
                self.assertTrue(support.supported)
                self.assertEqual(support.mode, "native")

        apple_silicon = legacy_ndk_support(HOST_DARWIN_ARM64)
        self.assertTrue(apple_silicon.supported)
        self.assertEqual(apple_silicon.mode, "rosetta")
        self.assertEqual(apple_silicon.prebuilt_directory, "darwin-x86_64")

        self.assertFalse(supports_exact_legacy_ndk(HOST_LINUX_ARM64))
        self.assertFalse(supports_exact_legacy_ndk(HOST_WINDOWS_ARM64))
        self.assertIsNone(ndk_r10e_prebuilt_directory(HOST_LINUX_ARM64))


if __name__ == "__main__":
    unittest.main()
