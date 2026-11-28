"""Host platform detection for portable RCR clients.

The matching client has one important constraint: exact matching for the
MCPE Android x86 build requires the *legacy* Android NDK r10e GCC 4.8
compiler.  Newer host toolchains are not byte-compatible substitutes.
This module therefore keeps host detection and legacy-NDK support as
separate concepts.

Only the Python standard library is used so this module can be bundled
into the native client without adding another dependency.
"""

from __future__ import annotations

import os
import platform
import sys
from dataclasses import dataclass
from pathlib import Path


HOST_WINDOWS_X86_64 = "windows-x86_64"
HOST_LINUX_X86_64 = "linux-x86_64"
HOST_DARWIN_X86_64 = "darwin-x86_64"
HOST_DARWIN_ARM64 = "darwin-arm64"
HOST_LINUX_ARM64 = "linux-arm64"
HOST_WINDOWS_ARM64 = "windows-arm64"
HOST_TERMUX = "termux"
HOST_TERMUX_ARM64 = "termux-arm64"
HOST_TERMUX_X86_64 = "termux-x86_64"
HOST_UNKNOWN = "unknown"


@dataclass(frozen=True)
class LegacyNDKSupport:
    """How a host can run the exact legacy Android NDK r10e toolchain."""

    supported: bool
    mode: str
    prebuilt_directory: str | None
    notes: str = ""


@dataclass(frozen=True)
class HostPlatform:
    """Normalized host operating-system and CPU information."""

    system: str
    machine: str
    key: str
    executable_suffix: str
    ndk_prebuilt: str = ""
    exact_legacy_ndk: bool = False
    rosetta_required: bool = False
    notes: str = ""
    legacy_support: LegacyNDKSupport | None = None
    is_termux: bool = False
    server_side_verification: bool = False


def normalize_machine(machine: str) -> str:
    """Normalize common CPU names to ``x86_64`` or ``arm64``."""
    value = str(machine or "").strip().lower()
    if value in {"amd64", "x86_64", "x64", "em64t"}:
        return "x86_64"
    if value in {"aarch64", "arm64", "armv8", "armv8l"}:
        return "arm64"
    return value or "unknown"


def running_in_termux() -> bool:
    """Detect Termux from its environment rather than from ``uname`` alone.

    Termux reports a Linux kernel, so architecture detection by itself would
    misclassify it as an ordinary Linux host that must run the exact legacy
    NDK locally.  Termux clients use server-side verification instead.
    """
    prefix = str(os.environ.get("PREFIX") or "")
    if "com.termux" in prefix:
        return True
    if str(os.environ.get("TERMUX_VERSION") or "").strip():
        return True
    return Path("/data/data/com.termux/files/usr").is_dir()


def uses_server_side_verification(host_key: str) -> bool:
    """Whether this host verifies candidates only on the matching server."""
    return str(host_key or "").startswith("termux")


def detect_host_key(system: str, machine: str,
                    *, termux: bool | None = None) -> str:
    """Return a normalized, known host key.

    Unsupported operating systems deliberately collapse to ``unknown`` so
    callers never mistake an arbitrary platform string for a supported
    NDK host.
    """
    selected_system = str(system or "").strip().lower()
    selected_machine = normalize_machine(machine)
    selected_termux = running_in_termux() if termux is None else bool(termux)
    if selected_termux:
        if selected_machine == "arm64":
            return HOST_TERMUX_ARM64
        if selected_machine == "x86_64":
            return HOST_TERMUX_X86_64
        return HOST_TERMUX
    if selected_system == "windows":
        if selected_machine == "x86_64":
            return HOST_WINDOWS_X86_64
        if selected_machine == "arm64":
            return HOST_WINDOWS_ARM64
    elif selected_system == "linux":
        if selected_machine == "x86_64":
            return HOST_LINUX_X86_64
        if selected_machine == "arm64":
            return HOST_LINUX_ARM64
    elif selected_system == "darwin":
        if selected_machine == "x86_64":
            return HOST_DARWIN_X86_64
        if selected_machine == "arm64":
            return HOST_DARWIN_ARM64
    return HOST_UNKNOWN


def executable_suffix(host_key: str) -> str:
    """Return the executable suffix for a normalized host key."""
    return ".exe" if str(host_key or "").startswith("windows-") else ""


def ndk_r10e_prebuilt_directory(host_key: str) -> str | None:
    """Return the NDK r10e prebuilt directory usable by a host.

    Apple Silicon uses the Intel macOS package through Rosetta 2.
    """
    if host_key in {
        HOST_WINDOWS_X86_64,
        HOST_LINUX_X86_64,
        HOST_DARWIN_X86_64,
        HOST_DARWIN_ARM64,
    }:
        return {
            HOST_WINDOWS_X86_64: "windows-x86_64",
            HOST_LINUX_X86_64: "linux-x86_64",
            HOST_DARWIN_X86_64: "darwin-x86_64",
            HOST_DARWIN_ARM64: "darwin-x86_64",
        }[host_key]
    return None


def legacy_ndk_support(host_key: str) -> LegacyNDKSupport:
    """Describe exact legacy-NDK support for a normalized host key."""
    prebuilt = ndk_r10e_prebuilt_directory(host_key)
    if host_key in {
        HOST_WINDOWS_X86_64,
        HOST_LINUX_X86_64,
        HOST_DARWIN_X86_64,
    }:
        return LegacyNDKSupport(
            supported=True,
            mode="native",
            prebuilt_directory=prebuilt,
            notes="The legacy NDK r10e compiler runs natively on this host.",
        )
    if host_key == HOST_DARWIN_ARM64:
        return LegacyNDKSupport(
            supported=True,
            mode="rosetta",
            prebuilt_directory=prebuilt,
            notes="Install Rosetta 2 to run the x86_64 NDK r10e compiler.",
        )
    if uses_server_side_verification(host_key):
        return LegacyNDKSupport(
            supported=False,
            mode="server_side",
            prebuilt_directory=None,
            notes=(
                "Termux does not run the local legacy NDK. Candidates are "
                "compiled and scored only by the matching server."
            ),
        )
    return LegacyNDKSupport(
        supported=False,
        mode="unsupported",
        prebuilt_directory=None,
        notes=(
            "Exact matching requires an x86_64 Windows/Linux host, or an "
            "Intel/Apple Silicon macOS host with Rosetta 2."
        ),
    )


def supports_exact_legacy_ndk(host_key: str) -> bool:
    """Whether the host can run the exact legacy NDK r10e compiler."""
    return legacy_ndk_support(host_key).supported


def detect_host() -> HostPlatform:
    """Detect the current host without relying on a shell or external tools."""
    system = platform.system().strip().lower() or "unknown"
    machine = normalize_machine(platform.machine() or "")
    termux = running_in_termux()
    key = detect_host_key(system, machine, termux=termux)
    support = legacy_ndk_support(key)

    if key == HOST_WINDOWS_X86_64:
        notes = ""
    elif key == HOST_DARWIN_ARM64:
        notes = support.notes
    elif key in {HOST_LINUX_X86_64, HOST_DARWIN_X86_64}:
        notes = ""
    elif key == HOST_LINUX_ARM64:
        notes = (
            "Exact legacy NDK matching requires an x86_64 Linux host, VM, "
            "or container."
        )
    elif key == HOST_WINDOWS_ARM64:
        notes = "The legacy NDK r10e package is available for Windows x86_64."
    elif uses_server_side_verification(key):
        notes = (
            "Termux client: candidates are compiled and scored by the "
            "matching server. No local toolchain download is needed."
        )
    else:
        notes = "This operating system is not supported by the RCR matching client."

    return HostPlatform(
        system=system,
        machine=machine,
        key=key,
        executable_suffix=executable_suffix(key),
        ndk_prebuilt=support.prebuilt_directory or "",
        exact_legacy_ndk=support.supported,
        rosetta_required=support.mode == "rosetta",
        notes=notes,
        legacy_support=support,
        is_termux=termux,
        server_side_verification=uses_server_side_verification(key),
    )


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    """Return a normalized platform key, optionally for supplied values."""
    if system is None and machine is None:
        return detect_host().key
    selected_system = str(system or detect_host().system).strip().lower()
    selected_machine = normalize_machine(machine or detect_host().machine)
    return detect_host_key(selected_system, selected_machine)


def executable_name(name: str, *, system: str | None = None) -> str:
    """Add ``.exe`` to a compiler name only on Windows."""
    selected_system = str(system or detect_host().system).strip().lower()
    if selected_system == "windows" and not name.lower().endswith(".exe"):
        return name + ".exe"
    return name


def is_windows() -> bool:
    """Whether the current interpreter is running on Windows."""
    return sys.platform.startswith("win")
