"""Resolve host-specific legacy Android NDK toolchain metadata.

The NDK compiler is part of a downloaded package.  Nothing in this
module is allowed to depend on a developer's checkout, a shell activation
script, or an absolute path recorded by another machine.

The metadata schema supports one logical package with one or more host
variants.  Older registries containing a single flat Windows record remain
valid and are normalized into the ``windows-x86_64`` variant.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any, Optional

from ..platform_info import detect_host, legacy_ndk_support


class ToolchainError(RuntimeError):
    """The toolchain package is missing or cannot be used."""


class ToolchainMetadataError(ToolchainError):
    """Toolchain metadata is missing, malformed, or incompatible."""


class UnsafeRelativePathError(ToolchainMetadataError):
    """A metadata path is absolute or escapes the package root."""


class UnsupportedHostError(ToolchainError):
    """The requested host cannot run the exact legacy NDK toolchain."""


@dataclass(frozen=True)
class CompilerFlags:
    """Compiler and linker flags for one resolved toolchain.

    The string fields preserve the historical display/API shape.  The
    argument tuples are authoritative for execution so a path containing
    spaces remains one argv element.
    """

    cxx: str
    link: str
    cxx_args: tuple[str, ...] = ()
    link_args: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolchainMetadata:
    """Normalized metadata for a logical toolchain package."""

    package_name: str
    variants: dict[str, dict[str, Any]]
    defaults: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def metadata(self) -> dict[str, Any]:
        """The original metadata object."""
        return self.raw


@dataclass(frozen=True)
class ToolchainPaths:
    """Resolved paths and flags for one host toolchain."""

    package_root: Path
    compiler: Path
    linker: Path
    ar: Path
    strip: Path
    sysroot: Path
    gcc_lib: Path
    gnustl_include: Path
    gnustl_lib: Path
    c_flags: str
    cxx_flags: str
    link_flags: str
    platform: str
    metadata: dict[str, Any]
    variant_key: str = ""
    support: Any = None
    flags: Optional[CompilerFlags] = None

    @property
    def paths(self) -> "ToolchainPaths":
        """Compatibility view used by callers that separate metadata and paths."""
        return self

    @property
    def required_paths(self) -> tuple[Path, ...]:
        """Files and directories that must exist for the toolchain to work."""
        return (
            self.compiler,
            self.linker,
            self.ar,
            self.strip,
            self.sysroot,
            self.gcc_lib,
            self.gnustl_include,
            self.gnustl_lib,
        )

    @property
    def compiler_flags(self) -> str:
        """Flags needed to compile one Android x86 translation unit."""
        if self.flags is not None:
            return self.flags.cxx
        includes = (
            f"--sysroot={self.sysroot} "
            f"-I{self.gnustl_include} "
            f"-I{self.sysroot / 'usr' / 'include'} "
            f"-I{self.gcc_lib / 'include'}"
        )
        return f"{self.cxx_flags} {includes}".strip()

    @property
    def compiler_flag_args(self) -> tuple[str, ...]:
        """Compiler flags as individual argv elements."""
        if self.flags is not None and self.flags.cxx_args:
            return self.flags.cxx_args
        return tuple(token for token in self.compiler_flags.split() if token)


# A backwards-compatible name for callers that prefer the longer spelling.
ResolvedToolchain = ToolchainPaths


def validate_safe_relative_path(value: str, *, field_name: str = "path") -> Path:
    """Validate and return a portable relative path from package metadata.

    Both POSIX and Windows absolute paths are rejected on every host so a
    metadata file cannot be made portable by moving it between systems.
    """
    text = str(value or "").strip().replace("\\", "/")
    if not text:
        raise UnsafeRelativePathError(f"toolchain metadata has an empty {field_name}")
    windows_path = PureWindowsPath(text)
    if (
        Path(text).is_absolute()
        or windows_path.is_absolute()
        or text.startswith("/")
        or re.match(r"^[A-Za-z]:", text)
    ):
        raise UnsafeRelativePathError(
            f"toolchain {field_name} must be relative: {value}")
    path = Path(text)
    if any(part == ".." for part in path.parts):
        raise UnsafeRelativePathError(
            f"toolchain {field_name} escapes its package: {value}")
    return path


def safe_relative_path(value: str, *, field: str = "path") -> Path:
    """Compatibility wrapper for :func:`validate_safe_relative_path`."""
    try:
        return validate_safe_relative_path(value, field_name=field)
    except UnsafeRelativePathError as exc:
        raise ToolchainMetadataError(str(exc)) from exc


def _read_json(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ToolchainMetadataError(
            f"toolchain metadata not found: {path}") from exc
    except Exception as exc:
        raise ToolchainMetadataError(
            f"invalid toolchain metadata: {exc}") from exc
    if not isinstance(raw, dict):
        raise ToolchainMetadataError("toolchain metadata must be a JSON object")
    return raw


def _normalized_variants(
    record: dict[str, Any],
    *,
    package_name: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    defaults = {
        key: record.get(key)
        for key in (
            "default_c_flags",
            "default_cxx_flags",
            "default_link_flags",
            "android_platform",
            "abi",
            "env_script",
        )
        if key in record
    }
    raw_variants = record.get("variants")
    if isinstance(raw_variants, dict) and raw_variants:
        variants: dict[str, dict[str, Any]] = {}
        for key, value in raw_variants.items():
            if not isinstance(value, dict):
                raise ToolchainMetadataError(
                    f"toolchain variant {key!r} must be an object")
            merged = dict(defaults)
            merged.update(value)
            merged.setdefault("platform", key)
            for path_field in (
                "compiler_path",
                "linker_path",
                "ar_path",
                "strip_path",
                "sysroot_path",
                "gcc_lib_path",
                "gnustl_include_path",
                "gnustl_lib_path",
            ):
                if merged.get(path_field):
                    validate_safe_relative_path(
                        str(merged[path_field]), field_name=path_field)
            variants[str(key)] = merged
        return variants, defaults

    # A flat record predates multi-host packages.  The only flat records
    # supported by the original registry are Windows x86_64 records.
    platform = str(record.get("platform") or "windows-x86_64")
    variant = dict(defaults)
    variant.update(record)
    variant["platform"] = platform
    for path_field in (
        "compiler_path",
        "linker_path",
        "ar_path",
        "strip_path",
        "sysroot_path",
        "gcc_lib_path",
        "gnustl_include_path",
        "gnustl_lib_path",
    ):
        if variant.get(path_field):
            validate_safe_relative_path(
                str(variant[path_field]), field_name=path_field)
    return {platform: variant}, defaults


def load_toolchain_metadata(
    source: Path | str,
    package_name: str | None = None,
) -> ToolchainMetadata:
    """Load a package metadata file or a server toolchain registry."""
    path = Path(source).expanduser().resolve()
    if path.is_dir():
        path = path / "toolchain.json"
    raw = _read_json(path)

    if isinstance(raw.get("packages"), dict):
        packages = raw["packages"]
        if not packages:
            raise ToolchainMetadataError("toolchain registry contains no packages")
        selected_name = package_name
        if selected_name is None:
            if len(packages) != 1:
                raise ToolchainMetadataError(
                    "a package name is required for a multi-package registry")
            selected_name = next(iter(packages))
        if selected_name not in packages:
            raise ToolchainMetadataError(
                f"toolchain package not found: {selected_name}")
        record = packages[selected_name]
        if not isinstance(record, dict):
            raise ToolchainMetadataError(
                f"toolchain package {selected_name!r} must be an object")
        selected_name = str(record.get("name") or selected_name)
    else:
        record = raw
        selected_name = str(record.get("name") or path.stem)
        if package_name is not None and package_name != selected_name:
            raise ToolchainMetadataError(
                f"toolchain package not found: {package_name}")

    variants, defaults = _normalized_variants(record, package_name=selected_name)
    return ToolchainMetadata(
        package_name=selected_name,
        variants=variants,
        defaults=defaults,
        raw=raw,
    )


def _variant_path(
    metadata: dict[str, Any],
    root: Path,
    field_name: str,
    *,
    windows: bool,
) -> Path:
    value = str(metadata.get(field_name) or "").strip()
    if not value:
        raise ToolchainMetadataError(f"toolchain metadata is missing {field_name}")
    relative = validate_safe_relative_path(value, field_name=field_name)
    if windows and field_name in {"compiler_path", "linker_path", "ar_path", "strip_path"}:
        if relative.suffix.lower() != ".exe":
            relative = relative.with_name(relative.name + ".exe")
    return root / relative


def resolve_toolchain(
    package_root: Path | str,
    *,
    metadata_path: Path | str | None = None,
    host_key: str | None = None,
    package_name: str | None = None,
) -> ToolchainPaths:
    """Resolve one logical package for a host into concrete local paths."""
    root = Path(package_root).expanduser().resolve()
    selected_host = str(host_key or detect_host().key)
    support = legacy_ndk_support(selected_host)
    if not support.supported:
        raise UnsupportedHostError(
            f"host {selected_host} cannot run the exact legacy NDK r10e toolchain: "
            f"{support.notes}")

    source = Path(metadata_path) if metadata_path else root / "toolchain.json"
    metadata = load_toolchain_metadata(source, package_name=package_name)
    variant_key = support.prebuilt_directory or selected_host
    variant = metadata.variants.get(variant_key)
    if variant is None:
        raise ToolchainMetadataError(
            f"toolchain package {metadata.package_name!r} has no variant for "
            f"{variant_key}")

    windows = variant_key.startswith("windows-")
    compiler = _variant_path(variant, root, "compiler_path", windows=windows)
    linker = _variant_path(variant, root, "linker_path", windows=windows)
    ar = _variant_path(variant, root, "ar_path", windows=windows)
    strip = _variant_path(variant, root, "strip_path", windows=windows)
    sysroot = _variant_path(variant, root, "sysroot_path", windows=windows)
    gcc_lib = _variant_path(variant, root, "gcc_lib_path", windows=windows)
    gnustl_include = _variant_path(
        variant, root, "gnustl_include_path", windows=windows)
    gnustl_lib = _variant_path(variant, root, "gnustl_lib_path", windows=windows)

    c_flags = str(variant.get("default_c_flags") or "")
    cxx_flags = str(variant.get("default_cxx_flags") or c_flags)
    link_flags = str(variant.get("default_link_flags") or "")
    cxx_args = tuple(
        token for token in cxx_flags.split() if token) + (
        f"--sysroot={sysroot}",
        f"-I{gnustl_include}",
        f"-I{sysroot / 'usr' / 'include'}",
        f"-I{gcc_lib / 'include'}",
    )
    link_args = tuple(
        token for token in link_flags.split() if token) + (
        f"-L{gnustl_lib}",
        f"-L{sysroot / 'usr' / 'lib'}",
        f"-L{gcc_lib}",
        "-lgnustl_shared",
    )
    cxx = " ".join(cxx_args).strip()
    link = " ".join(link_args).strip()

    merged_metadata = dict(metadata.defaults)
    merged_metadata.update(variant)
    merged_metadata["platform"] = variant_key
    return ToolchainPaths(
        package_root=root,
        compiler=compiler,
        linker=linker,
        ar=ar,
        strip=strip,
        sysroot=sysroot,
        gcc_lib=gcc_lib,
        gnustl_include=gnustl_include,
        gnustl_lib=gnustl_lib,
        c_flags=c_flags,
        cxx_flags=cxx_flags,
        link_flags=link_flags,
        platform=variant_key,
        metadata=merged_metadata,
        variant_key=variant_key,
        support=support,
        flags=CompilerFlags(
            cxx=cxx,
            link=link,
            cxx_args=cxx_args,
            link_args=link_args,
        ),
    )


def load_toolchain(package_root: Path, *, platform: Optional[str] = None) -> ToolchainPaths:
    """Load and resolve a toolchain package's metadata.

    ``platform`` is the package platform (for example
    ``windows-x86_64``), not the physical CPU architecture.
    """
    host_key = str(platform or detect_host().key)
    return resolve_toolchain(package_root, host_key=host_key)


def missing_paths(toolchain: ToolchainPaths) -> list[Path]:
    """Return required files that are not present in the package."""
    return [path for path in toolchain.required_paths if not path.exists()]


def _run_smoke_test(toolchain: ToolchainPaths, timeout: int) -> dict[str, Any]:
    missing = missing_paths(toolchain)
    if missing:
        return {
            "ok": False,
            "error": "missing toolchain files: " + ", ".join(
                str(path) for path in missing),
            "compiler": str(toolchain.compiler),
        }
    scratch = Path(tempfile.mkdtemp(prefix="rcr-toolchain-"))
    try:
        source = scratch / "smoke.cpp"
        output = scratch / "smoke.o"
        source.write_text("int rcr_smoke() { return 0; }\n", encoding="utf-8")
        command = [str(toolchain.compiler), "-c"]
        command.extend(toolchain.compiler_flag_args)
        command.extend(["-o", str(output), str(source)])
        completed = subprocess.run(
            command,
            cwd=str(scratch),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "ok": completed.returncode == 0 and output.exists(),
            "error": (completed.stderr or completed.stdout or "").strip(),
            "command": command,
            "compiler": str(toolchain.compiler),
            "platform": toolchain.platform,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "error": f"compiler did not finish in {timeout} seconds",
            "compiler": str(toolchain.compiler),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc),
                "compiler": str(toolchain.compiler)}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def smoke_test(toolchain: ToolchainPaths, *, timeout: int = 30) -> dict[str, Any]:
    """Compile a tiny translation unit with the resolved compiler."""
    return _run_smoke_test(toolchain, timeout)


def compiler_smoke_test(
    toolchain: ToolchainPaths,
    *,
    timeout: int = 30,
) -> dict[str, Any]:
    """Compatibility name for :func:`smoke_test`."""
    return _run_smoke_test(toolchain, timeout)
