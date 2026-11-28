"""Trusted compiler profiles and scoped verification candidates.

A compiler version is not enough to make an authoritative comparison: the
matching flags and their provenance are part of the result.  This module
therefore keeps three concepts separate:

* a downloadable toolchain package;
* one immutable compiler/flag profile; and
* a scoped candidate that may use that package and profile for a function.

Only candidates present in the trusted catalog and installed locally are
considered.  The r10e GCC 4.8 candidate is mandatory.  Optional candidates
must name the exact client/address scope in which they are eligible.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from ..platform_info import detect_host, legacy_ndk_support
from ..util import TOOLCHAIN_ROOT, as_int_address, fmt_address
from .toolchain_resolver import validate_safe_relative_path


DEFAULT_CATALOG_PATH = (
    Path(__file__).resolve().parents[2]
    / "server"
    / "toolchains"
    / "registry.json"
)
DEFAULT_CACHE_PATH = TOOLCHAIN_ROOT / ".toolchain_cache.json"

R10E_PACKAGE = "android-ndk-r10e-x86-4.8"
R10E_PROFILE = "gcc48-release"
R14B_PACKAGE = "android-ndk-r14b-x86-4.9"
R14B_PROFILE = "gcc49-release"

# The first list is the x86 GCC 4.8 release profile recorded from NDK r10e
# setup.mk and the shipped-binary audit in out/android_toolchain_findings.json.
# C++-only switches are deliberately not inherited by the C profile.
R10E_C_FLAGS: tuple[str, ...] = (
    "-ffunction-sections",
    "-funwind-tables",
    "-no-canonical-prefixes",
    "-fstack-protector",
    "-O2",
    "-g",
    "-DNDEBUG",
    "-fomit-frame-pointer",
    "-fstrict-aliasing",
    "-funswitch-loops",
    "-finline-limit=300",
    "-Wno-psabi",
    "-fPIC",
    "-march=i686",
    "-mtune=intel",
    "-mfpmath=sse",
)
R10E_CXX_FLAGS: tuple[str, ...] = R10E_C_FLAGS + (
    "-fno-exceptions",
    "-fno-rtti",
)
R10E_GNU11_OVERLAY: tuple[str, ...] = ("-std=gnu++11",)

# NDK r14b has its own x86 GCC 4.9 profile.  It is not a variant of the
# r10e profile and is never a general replacement for it.
R14B_C_FLAGS: tuple[str, ...] = (
    "-ffunction-sections",
    "-funwind-tables",
    "-no-canonical-prefixes",
    "-g",
    "-fstack-protector-strong",
    "-O2",
    "-DNDEBUG",
)
R14B_CXX_FLAGS: tuple[str, ...] = R14B_C_FLAGS + (
    "-fno-exceptions",
    "-fno-rtti",
)
R14B_GNU11_OVERLAY: tuple[str, ...] = ("-std=gnu++11",)


class CompilerCatalogError(RuntimeError):
    """The trusted compiler catalog is malformed."""


class CompilerMatrixError(RuntimeError):
    """A mandatory compiler candidate cannot be used."""

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


@dataclass(frozen=True)
class CompilerProfile:
    """One compiler version and one explicit flag profile."""

    id: str
    compiler_version: str
    flags: Mapping[str, tuple[str, ...]]
    language_overlays: Mapping[str, tuple[str, ...]]
    compiler_provenance: Mapping[str, Any]
    flag_provenance: Mapping[str, Any]

    def flags_for(self, lang: str = "cpp") -> tuple[str, ...]:
        """Return the fixed target flags for one source language."""
        language = "c" if str(lang).lower() == "c" else "cxx"
        values = tuple(self.flags.get(language) or ())
        if language == "cxx":
            values += tuple(self.language_overlays.get("gnu++11") or ())
        return values


@dataclass(frozen=True)
class CompilerCandidateSpec:
    """A scoped, prioritized reference to a package and profile."""

    id: str
    package: str
    profile: str
    priority: int
    enabled: bool
    baseline: bool
    scopes: tuple[Mapping[str, Any], ...]
    order: int

    def matches(self, client_name: str, addr: str) -> bool:
        """Whether this candidate is eligible for one function.

        Scopes are validated when the catalog is loaded.  In particular,
        an optional candidate can never use an empty client, a wildcard
        client, or a wildcard address to broaden its eligibility.
        """
        client = str(client_name or "").strip().lower()
        normalized = _normalize_address(addr)
        for scope in self.scopes:
            scope_client = str(scope.get("client") or "").strip().lower()
            if not scope_client or scope_client == "*" or scope_client != client:
                continue
            addresses = scope.get("addresses") or []
            if not addresses:
                if self.baseline:
                    return True
                continue
            if any(str(value).strip() == "*" for value in addresses):
                if self.baseline:
                    return True
                continue
            for value in addresses:
                if _normalize_address(value) == normalized:
                    return True
        return False


@dataclass(frozen=True)
class CompilerCatalog:
    """Validated trusted package/profile/candidate records."""

    packages: Mapping[str, Mapping[str, Any]]
    profiles: Mapping[tuple[str, str], CompilerProfile]
    candidates: tuple[CompilerCandidateSpec, ...]
    raw: Mapping[str, Any]

    def candidate(self, candidate_id: str) -> CompilerCandidateSpec:
        for candidate in self.candidates:
            if candidate.id == candidate_id:
                return candidate
        raise CompilerCatalogError(
            f"compiler candidate not found: {candidate_id}")


@dataclass(frozen=True)
class ResolvedCompilerCandidate:
    """A trusted candidate resolved to an installed local compiler."""

    id: str
    package: str
    profile: str
    compiler_version: str
    compiler: Path
    flags: tuple[str, ...]
    priority: int
    baseline: bool
    order: int
    platform: str
    package_root: Path
    compiler_provenance: Mapping[str, Any]
    flag_provenance: Mapping[str, Any]

    @property
    def flag_string(self) -> str:
        """The fixed target flags in the legacy string representation."""
        return " ".join(self.flags)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "package": self.package,
            "profile": self.profile,
            "compiler_version": self.compiler_version,
            "priority": self.priority,
            "baseline": self.baseline,
            "platform": self.platform,
            "compiler_provenance": dict(self.compiler_provenance),
            "flag_provenance": dict(self.flag_provenance),
        }


def _normalize_address(value: Any) -> str:
    try:
        return fmt_address(as_int_address(value))
    except (TypeError, ValueError):
        return str(value or "").strip().lower()


def _safe_id(value: Any, kind: str) -> str:
    text = str(value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", text):
        raise CompilerCatalogError(f"invalid {kind} identifier: {text!r}")
    return text


def _strict_bool(value: Any, field: str) -> bool:
    """Accept only a real JSON boolean, never a truthy string."""
    if not isinstance(value, bool):
        raise CompilerCatalogError(f"{field} must be a boolean")
    return value


def _sha256_value(value: Any, field: str) -> str:
    text = str(value or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise CompilerCatalogError(f"{field} must be a SHA-256 digest")
    return text


def _package_filename(value: Any, field: str) -> str:
    text = str(value or "").strip()
    if not text or Path(text).name != text or text in {".", ".."}:
        raise CompilerCatalogError(f"{field} must be a safe package basename")
    if "\\" in text or re.match(r"^[A-Za-z]:", text):
        raise CompilerCatalogError(f"{field} must be a safe package basename")
    return text


def _validate_package_identity(
    record: Mapping[str, Any],
    field: str,
) -> None:
    """Require the immutable identity of one installed package variant."""
    _package_filename(record.get("package_file"), f"{field}.package_file")
    _sha256_value(record.get("sha256"), f"{field}.sha256")
    _sha256_value(record.get("compiler_sha256"), f"{field}.compiler_sha256")
    try:
        size = int(record.get("size_bytes") or 0)
    except (TypeError, ValueError) as exc:
        raise CompilerCatalogError(f"{field}.size_bytes must be an integer") from exc
    if size <= 0:
        raise CompilerCatalogError(f"{field}.size_bytes must be positive")

    runtime = record.get("runtime_files")
    if not isinstance(runtime, Mapping) or not runtime:
        raise CompilerCatalogError(
            f"{field} must contain a trusted runtime-file manifest")
    for relative, digest in runtime.items():
        try:
            validate_safe_relative_path(
                str(relative), field_name=f"{field}.runtime_files")
        except Exception as exc:
            raise CompilerCatalogError(
                f"{field}.runtime_files contains an unsafe path: "
                f"{relative!r}") from exc
        _sha256_value(digest, f"{field}.runtime_files.{relative}")
    compiler_path = str(record.get("compiler_path") or "")
    if compiler_path not in runtime:
        raise CompilerCatalogError(
            f"{field}.runtime_files must include the compiler driver")


def _validate_scope(
    candidate_id: str,
    scope: Mapping[str, Any],
    *,
    baseline: bool,
) -> dict[str, Any]:
    """Validate one candidate scope without allowing wildcard broadening."""
    client = str(scope.get("client") or "").strip()
    if not client or client == "*":
        raise CompilerCatalogError(
            f"compiler candidate {candidate_id} must use an exact client scope")
    _safe_id(client, "scope client")

    raw_addresses = scope.get("addresses")
    if not isinstance(raw_addresses, list) or not raw_addresses:
        raise CompilerCatalogError(
            f"compiler candidate {candidate_id} must have explicit addresses")
    addresses: list[str] = []
    for raw in raw_addresses:
        text = str(raw or "").strip()
        if text == "*":
            if not baseline:
                raise CompilerCatalogError(
                    f"optional compiler candidate {candidate_id} may not use "
                    "a wildcard address")
            addresses.append("*")
            continue
        if not re.fullmatch(r"[0-9A-Fa-f]{1,8}", text):
            raise CompilerCatalogError(
                f"compiler candidate {candidate_id} has an invalid scope "
                f"address: {text!r}")
        addresses.append(_normalize_address(text))
    return dict(scope, client=client, addresses=addresses)


def _flag_tokens(value: Any, field: str) -> tuple[str, ...]:
    if isinstance(value, str):
        tokens = tuple(value.split())
    elif isinstance(value, (list, tuple)):
        tokens = tuple(str(item).strip() for item in value if str(item).strip())
    else:
        raise CompilerCatalogError(f"{field} must be an array of flags")
    if not tokens:
        raise CompilerCatalogError(f"{field} must not be empty")

    lowered = {token.lower() for token in tokens}
    if "-fstrict-aliasing" in lowered and "-fno-strict-aliasing" in lowered:
        raise CompilerCatalogError(
            f"{field} contains contradictory strict-aliasing flags")
    inline_limits = [token for token in tokens
                     if token.lower().startswith("-finline-limit=")]
    if len(inline_limits) > 1:
        raise CompilerCatalogError(f"{field} contains multiple inline limits")

    # The catalog is trusted, but malformed metadata must not turn into an
    # option-injection primitive when handed to the compiler driver.
    for token in tokens:
        lower = token.lower()
        if (
            token.startswith("@")
            or lower.startswith("-specs=")
            or lower.startswith("-fplugin=")
            or lower in {
                "-b", "-wrapper", "-xlinker", "-xassembler", "-save-temps",
            }
        ):
            raise CompilerCatalogError(
                f"{field} contains an unsafe compiler option: {token}")
    return tokens


def _profile_from_record(
    package: str,
    record: Mapping[str, Any],
) -> CompilerProfile:
    profile_id = _safe_id(record.get("id"), "compiler profile")
    raw_flags = record.get("flags")
    if not isinstance(raw_flags, Mapping):
        raise CompilerCatalogError(
            f"compiler profile {package}/{profile_id} has no flags object")
    flags = {
        "c": _flag_tokens(raw_flags.get("c"), f"{package}/{profile_id}.flags.c"),
        "cxx": _flag_tokens(raw_flags.get("cxx"), f"{package}/{profile_id}.flags.cxx"),
    }
    overlays_raw = record.get("language_overlays") or {}
    if not isinstance(overlays_raw, Mapping):
        raise CompilerCatalogError(
            f"compiler profile {package}/{profile_id} has invalid overlays")
    overlays = {
        str(language): _flag_tokens(values, f"{package}/{profile_id}.overlay")
        for language, values in overlays_raw.items()
    }
    return CompilerProfile(
        id=profile_id,
        compiler_version=str(record.get("compiler_version") or "").strip(),
        flags=flags,
        language_overlays=overlays,
        compiler_provenance=dict(record.get("compiler_provenance") or {}),
        flag_provenance=dict(record.get("flag_provenance") or {}),
    )


def load_compiler_catalog(path: Path | str = DEFAULT_CATALOG_PATH) -> CompilerCatalog:
    """Load and validate the trusted compiler catalog."""
    source = Path(path).expanduser().resolve()
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CompilerCatalogError(
            f"compiler catalog not found: {source}") from exc
    except Exception as exc:
        raise CompilerCatalogError(
            f"invalid compiler catalog {source}: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise CompilerCatalogError("compiler catalog must be a JSON object")

    packages_raw = raw.get("packages")
    if not isinstance(packages_raw, Mapping) or not packages_raw:
        raise CompilerCatalogError("compiler catalog contains no packages")

    packages: dict[str, Mapping[str, Any]] = {}
    profiles: dict[tuple[str, str], CompilerProfile] = {}
    for package_name, package_record in packages_raw.items():
        name = _safe_id(package_name, "package")
        if not isinstance(package_record, Mapping):
            raise CompilerCatalogError(f"toolchain package {name} must be an object")
        _validate_package_identity(package_record, f"package {name}")
        variants = package_record.get("variants")
        if variants is not None:
            if not isinstance(variants, Mapping) or not variants:
                raise CompilerCatalogError(
                    f"toolchain package {name} has invalid variants")
            for platform, variant in variants.items():
                if not isinstance(variant, Mapping):
                    raise CompilerCatalogError(
                        f"toolchain package {name}/{platform} must be an object")
                _validate_package_identity(
                    variant, f"package {name}/{platform}")
        packages[name] = package_record
        profile_records = package_record.get("compiler_profiles") or []
        if not isinstance(profile_records, list):
            raise CompilerCatalogError(
                f"toolchain package {name} has invalid compiler_profiles")
        for profile_record in profile_records:
            if not isinstance(profile_record, Mapping):
                raise CompilerCatalogError(
                    f"toolchain package {name} has an invalid compiler profile")
            profile = _profile_from_record(name, profile_record)
            profiles[(name, profile.id)] = profile

    candidates_raw = raw.get("compiler_candidates")
    if not isinstance(candidates_raw, list) or not candidates_raw:
        raise CompilerCatalogError("compiler catalog contains no candidates")

    candidates: list[CompilerCandidateSpec] = []
    seen: set[str] = set()
    for order, candidate_record in enumerate(candidates_raw):
        if not isinstance(candidate_record, Mapping):
            raise CompilerCatalogError("compiler candidate must be an object")
        candidate_id = _safe_id(candidate_record.get("id"), "compiler candidate")
        if candidate_id in seen:
            raise CompilerCatalogError(
                f"duplicate compiler candidate: {candidate_id}")
        seen.add(candidate_id)
        package = _safe_id(candidate_record.get("package"), "package")
        profile_id = _safe_id(candidate_record.get("profile"), "compiler profile")
        if package not in packages:
            raise CompilerCatalogError(
                f"compiler candidate {candidate_id} names unknown package {package}")
        if (package, profile_id) not in profiles:
            raise CompilerCatalogError(
                f"compiler candidate {candidate_id} names unknown profile "
                f"{package}/{profile_id}")
        scopes_raw = candidate_record.get("scopes")
        if not isinstance(scopes_raw, list) or not scopes_raw:
            raise CompilerCatalogError(
                f"compiler candidate {candidate_id} must have explicit scopes")
        baseline = _strict_bool(
            candidate_record.get("baseline", False),
            f"compiler candidate {candidate_id}.baseline")
        enabled = _strict_bool(
            candidate_record.get("enabled", True),
            f"compiler candidate {candidate_id}.enabled")
        scopes: list[Mapping[str, Any]] = []
        for scope in scopes_raw:
            if not isinstance(scope, Mapping):
                raise CompilerCatalogError(
                    f"compiler candidate {candidate_id} has an invalid scope")
            scopes.append(_validate_scope(
                candidate_id, scope, baseline=baseline))
        try:
            priority = int(candidate_record.get("priority") or 0)
        except (TypeError, ValueError) as exc:
            raise CompilerCatalogError(
                f"compiler candidate {candidate_id} has an invalid priority") from exc
        candidates.append(CompilerCandidateSpec(
            id=candidate_id,
            package=package,
            profile=profile_id,
            priority=priority,
            enabled=enabled,
            baseline=baseline,
            scopes=tuple(scopes),
            order=order,
        ))

    baselines = [candidate for candidate in candidates
                 if candidate.baseline and candidate.enabled]
    if len(baselines) != 1:
        raise CompilerCatalogError(
            "compiler catalog must have exactly one enabled mandatory baseline "
            "candidate")
    return CompilerCatalog(
        packages=packages,
        profiles=profiles,
        candidates=tuple(candidates),
        raw=raw,
    )


def trusted_profile_records() -> dict[str, list[dict[str, Any]]]:
    """Return the trusted compiler profiles embedded in the registry."""
    return {
        R10E_PACKAGE: [{
            "id": R10E_PROFILE,
            "compiler_version": "4.8",
            "flags": {
                "c": list(R10E_C_FLAGS),
                "cxx": list(R10E_CXX_FLAGS),
            },
            "language_overlays": {"gnu++11": list(R10E_GNU11_OVERLAY)},
            "compiler_provenance": {
                "kind": "elf_comment_and_stl_match",
                "confidence": "authoritative",
            },
            "flag_provenance": {
                "kind": "ndk_r10e_release_setup_mk",
                "source": "out/android_toolchain_findings.json",
                "confidence": "authoritative",
            },
        }],
        R14B_PACKAGE: [{
            "id": R14B_PROFILE,
            "compiler_version": "4.9",
            "flags": {
                "c": list(R14B_C_FLAGS),
                "cxx": list(R14B_CXX_FLAGS),
            },
            "language_overlays": {"gnu++11": list(R14B_GNU11_OVERLAY)},
            "compiler_provenance": {
                "kind": "ndk_r14b_gcc49",
                "confidence": "candidate",
            },
            "flag_provenance": {
                "kind": "empirical_scoped_candidate",
                "source": (
                    "locally verified GCC 4.9 candidate profile for "
                    "mcpe0132_ax86/001fd4cb"
                ),
                "confidence": "empirical",
            },
        }],
    }


def trusted_candidate_records() -> list[dict[str, Any]]:
    """Return the trusted, explicitly scoped candidate records."""
    return [
        {
            "id": "r10e-gcc48-release",
            "package": R10E_PACKAGE,
            "profile": R10E_PROFILE,
            "priority": 100,
            "enabled": True,
            "baseline": True,
            "scopes": [{
                "client": "mcpe012_ax86",
                "addresses": ["*"],
                "reason": "mandatory project baseline",
            }, {
                "client": "mcpe0132_ax86",
                "addresses": ["*"],
                "reason": "mandatory project baseline",
            }],
        },
        {
            "id": "r14b-gcc49-release",
            "package": R14B_PACKAGE,
            "profile": R14B_PROFILE,
            "priority": 90,
            "enabled": True,
            "baseline": False,
            "scopes": [{
                "client": "mcpe0132_ax86",
                "addresses": ["001fd4cb"],
                "reason": (
                    "LevelDB pthread-error helper; r14b GCC 4.9 reproduces "
                    "the target instruction sequence exactly"
                ),
            }],
        },
    ]


def _select_variant(
    package: Mapping[str, Any],
    platform: str,
) -> Optional[Mapping[str, Any]]:
    variants = package.get("variants")
    if isinstance(variants, Mapping):
        selected = variants.get(platform)
        if isinstance(selected, Mapping):
            merged = dict(package)
            merged.update(selected)
            merged["platform"] = platform
            return merged
    if str(package.get("platform") or "") == platform:
        selected = dict(package)
        selected["platform"] = platform
        return selected
    return None


def _read_cache(path: Path) -> Mapping[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except Exception as exc:
        raise CompilerMatrixError(
            "compiler_cache_invalid", f"invalid toolchain cache: {exc}") from exc
    return raw if isinstance(raw, Mapping) else {}


def _package_root(
    package_name: str,
    cache_record: Mapping[str, Any],
    toolchain_root: Path,
) -> Path:
    cache_text = str(cache_record.get("cache_path") or "").strip()
    if not cache_text:
        raise CompilerMatrixError(
            "package_not_installed",
            f"toolchain package {package_name} is not installed")

    cache_root = Path(toolchain_root).expanduser()
    expected = cache_root / package_name
    recorded = Path(cache_text).expanduser()
    if not recorded.is_absolute():
        raise CompilerMatrixError(
            "unsafe_package_path",
            f"toolchain package {package_name} has a non-absolute cache path")
    if os.path.normcase(str(recorded.absolute())) != os.path.normcase(
            str(expected.absolute())):
        raise CompilerMatrixError(
            "unsafe_package_path",
            f"toolchain package {package_name} is outside the cache root")
    if expected.is_symlink():
        raise CompilerMatrixError(
            "unsafe_package_path",
            f"toolchain package {package_name} is a symbolic link")

    root = expected.resolve()
    trusted_root = cache_root.resolve()
    try:
        root.relative_to(trusted_root)
    except ValueError as exc:
        raise CompilerMatrixError(
            "unsafe_package_path",
            f"toolchain package {package_name} is outside the cache root") from exc
    if root != expected.resolve() or not root.is_dir():
        raise CompilerMatrixError(
            "package_not_installed",
            f"toolchain package {package_name} is not installed")
    return root


def _package_path(root: Path, record: Mapping[str, Any], field: str) -> Path:
    value = str(record.get(field) or "")
    relative = validate_safe_relative_path(value, field_name=field)
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise CompilerMatrixError(
            "unsafe_package_path",
            f"toolchain {field} escapes its package") from exc
    return path


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_candidate(
    spec: CompilerCandidateSpec,
    profile: CompilerProfile,
    package: Mapping[str, Any],
    cache_record: Mapping[str, Any],
    *,
    platform: str,
    lang: str,
    toolchain_root: Path,
) -> ResolvedCompilerCandidate:
    variant = _select_variant(package, platform)
    if variant is None:
        raise CompilerMatrixError(
            "package_variant_unavailable",
            f"toolchain package {spec.package} has no {platform} variant")

    expected_sha = _sha256_value(
        variant.get("sha256"), f"package {spec.package}.sha256")
    try:
        cached_sha = _sha256_value(
            cache_record.get("sha256"),
            f"cached package {spec.package}.sha256")
    except CompilerCatalogError as exc:
        raise CompilerMatrixError(
            "package_digest_mismatch",
            f"cached toolchain {spec.package} has invalid package metadata") from exc
    if cached_sha != expected_sha:
        raise CompilerMatrixError(
            "package_digest_mismatch",
            f"cached toolchain {spec.package} does not match the trusted package")
    expected_file = _package_filename(
        variant.get("package_file"), f"package {spec.package}.package_file")
    try:
        cached_file = _package_filename(
            cache_record.get("package_file"),
            f"cached package {spec.package}.package_file")
    except CompilerCatalogError as exc:
        raise CompilerMatrixError(
            "package_identity_mismatch",
            f"cached toolchain {spec.package} has invalid package metadata") from exc
    if cached_file != expected_file:
        raise CompilerMatrixError(
            "package_identity_mismatch",
            f"cached toolchain {spec.package} has a different package identity")
    if cache_record.get("tested") is not True:
        raise CompilerMatrixError(
            "package_not_tested",
            f"cached toolchain {spec.package} has not passed its smoke test")
    cached_platform = str(cache_record.get("platform") or "").strip()
    if cached_platform and cached_platform != platform:
        raise CompilerMatrixError(
            "package_identity_mismatch",
            f"cached toolchain {spec.package} is for a different host platform")

    root = _package_root(spec.package, cache_record, toolchain_root)
    compiler = _package_path(root, variant, "compiler_path")
    required_paths = {
        field: _package_path(root, variant, field)
        for field in (
            "sysroot_path", "gcc_lib_path", "gnustl_include_path",
            "gnustl_lib_path",
        )
    }
    if not compiler.is_file():
        raise CompilerMatrixError(
            "compiler_not_installed",
            f"compiler for {spec.package} is not installed")
    expected_compiler_sha = _sha256_value(
        variant.get("compiler_sha256"),
        f"package {spec.package}.compiler_sha256")
    try:
        cached_compiler_sha = _sha256_value(
            cache_record.get("compiler_sha256"),
            f"cached package {spec.package}.compiler_sha256")
    except CompilerCatalogError as exc:
        raise CompilerMatrixError(
            "compiler_identity_mismatch",
            f"cached toolchain {spec.package} has invalid compiler metadata") from exc
    if cached_compiler_sha != expected_compiler_sha:
        raise CompilerMatrixError(
            "compiler_identity_mismatch",
            f"cached toolchain {spec.package} has a different compiler identity")
    actual_compiler_sha = _file_sha256(compiler)
    if actual_compiler_sha != expected_compiler_sha:
        raise CompilerMatrixError(
            "compiler_digest_mismatch",
            f"installed compiler for {spec.package} does not match the "
            "trusted package bytes")

    runtime_files = variant.get("runtime_files")
    if not isinstance(runtime_files, Mapping) or not runtime_files:
        raise CompilerMatrixError(
            "runtime_manifest_missing",
            f"toolchain {spec.package} has no trusted runtime-file manifest")
    for relative, expected_digest in runtime_files.items():
        try:
            relative_path = validate_safe_relative_path(
                str(relative), field_name="runtime_files")
        except Exception as exc:
            raise CompilerMatrixError(
                "unsafe_package_path",
                f"toolchain {spec.package} has an unsafe runtime path") from exc
        runtime_path = (root / relative_path).resolve()
        try:
            runtime_path.relative_to(root.resolve())
        except ValueError as exc:
            raise CompilerMatrixError(
                "unsafe_package_path",
                f"toolchain {spec.package} runtime path escapes its package"
            ) from exc
        if not runtime_path.is_file():
            raise CompilerMatrixError(
                "runtime_file_missing",
                f"toolchain {spec.package} is missing runtime file {relative}")
        try:
            wanted_digest = _sha256_value(
                expected_digest,
                f"package {spec.package}.runtime_files.{relative}")
        except CompilerCatalogError as exc:
            raise CompilerMatrixError(
                "runtime_manifest_invalid",
                f"toolchain {spec.package} has invalid runtime metadata"
            ) from exc
        if _file_sha256(runtime_path) != wanted_digest:
            raise CompilerMatrixError(
                "runtime_digest_mismatch",
                f"toolchain {spec.package} runtime file {relative} does not "
                "match the trusted package")

    for field, path in required_paths.items():
        if not path.exists():
            raise CompilerMatrixError(
                "compiler_not_installed",
                f"toolchain {spec.package} is missing {field}")

    target_flags = profile.flags_for(lang)
    sysroot = required_paths["sysroot_path"]
    gcc_lib = required_paths["gcc_lib_path"]
    gnustl_include = required_paths["gnustl_include_path"]
    include_flags = (
        f"--sysroot={sysroot}",
        f"-I{gnustl_include}",
        f"-I{sysroot / 'usr' / 'include'}",
        f"-I{gcc_lib / 'include'}",
    )
    return ResolvedCompilerCandidate(
        id=spec.id,
        package=spec.package,
        profile=spec.profile,
        compiler_version=profile.compiler_version,
        compiler=compiler,
        flags=target_flags + include_flags,
        priority=spec.priority,
        baseline=spec.baseline,
        order=spec.order,
        platform=platform,
        package_root=root,
        compiler_provenance=profile.compiler_provenance,
        flag_provenance=profile.flag_provenance,
    )


def resolve_compiler_candidates(
    client_name: str,
    addr: str,
    *,
    lang: str = "cpp",
    catalog_path: Path | str = DEFAULT_CATALOG_PATH,
    cache_path: Path | str = DEFAULT_CACHE_PATH,
    platform: str | None = None,
    toolchain_root: Path | str = TOOLCHAIN_ROOT,
    installed_packages: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> list[ResolvedCompilerCandidate]:
    """Resolve eligible trusted candidates against installed packages.

    The mandatory baseline is fail-closed.  Optional candidates that are
    not installed for this host are simply unavailable; they never replace
    the baseline and never broaden their scope.
    """
    catalog = load_compiler_catalog(catalog_path)
    cache_raw = _read_cache(Path(cache_path).expanduser().resolve())
    cache_packages = cache_raw.get("packages")
    if not isinstance(cache_packages, Mapping):
        cache_packages = {}
    if installed_packages is not None:
        cache_packages = installed_packages
    host_platform = str(platform or detect_host().key)
    support = legacy_ndk_support(host_platform)
    if not support.supported:
        raise CompilerMatrixError(
            "unsupported_host",
            f"host {host_platform} cannot run the exact legacy NDK r10e "
            f"toolchain: {support.notes}")
    package_platform = support.prebuilt_directory or host_platform
    root = Path(toolchain_root).expanduser().resolve()

    eligible = [candidate for candidate in catalog.candidates
                if candidate.enabled and candidate.matches(client_name, addr)]
    eligible.sort(key=lambda candidate: (
        0 if candidate.baseline else 1,
        -candidate.priority,
        candidate.order,
    ))

    resolved: list[ResolvedCompilerCandidate] = []
    baseline_resolved = False
    for spec in eligible:
        profile = catalog.profiles[(spec.package, spec.profile)]
        package = catalog.packages[spec.package]
        cache_record = cache_packages.get(spec.package)
        if not isinstance(cache_record, Mapping):
            cache_record = {}
        try:
            candidate = _resolve_candidate(
                spec,
                profile,
                package,
                cache_record,
                platform=package_platform,
                lang=lang,
                toolchain_root=root,
            )
        except CompilerMatrixError:
            if spec.baseline:
                raise
            continue
        resolved.append(candidate)
        if spec.baseline:
            baseline_resolved = True

    if not baseline_resolved:
        raise CompilerMatrixError(
            "baseline_toolchain_unavailable",
            "the mandatory r10e GCC 4.8 compiler candidate is unavailable")
    return resolved


def candidate_public_records(
    catalog_path: Path | str = DEFAULT_CATALOG_PATH,
) -> list[dict[str, Any]]:
    """Return candidate metadata safe to expose through the server API."""
    catalog = load_compiler_catalog(catalog_path)
    out: list[dict[str, Any]] = []
    for candidate in catalog.candidates:
        out.append({
            "id": candidate.id,
            "package": candidate.package,
            "profile": candidate.profile,
            "priority": candidate.priority,
            "enabled": candidate.enabled,
            "baseline": candidate.baseline,
            "scopes": [dict(scope) for scope in candidate.scopes],
        })
    return out
