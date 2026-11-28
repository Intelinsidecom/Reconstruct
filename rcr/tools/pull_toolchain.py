"""Pull toolchain package from RCR server.

Usage:
    rcr pull toolchain <project_name>           # Auto-detect from project binary
    rcr pull toolchain --package <name>         # Pull specific package
    rcr pull toolchain --list                   # List available packages
    rcr pull toolchain --local                  # Show local cache
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Optional

import requests

from ..util import CONFIG_HOME, DEFAULT_SERVER_URL, TOOLCHAIN_ROOT, env_bool
from ..platform_info import detect_host
from ..verify.toolchain_resolver import (
    load_toolchain,
    smoke_test,
    validate_safe_relative_path,
)

# ──────────────────────────────────────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────────────────────────────────────

SERVER_URL = os.environ.get("RCR_SERVER", DEFAULT_SERVER_URL)
TOOLCHAIN_CACHE_DIR = TOOLCHAIN_ROOT
LOCAL_REGISTRY = TOOLCHAIN_CACHE_DIR / ".toolchain_cache.json"
CONFIG_DIR = Path(os.environ.get("RCR_CONFIG_DIR", CONFIG_HOME)).expanduser().resolve()

# Certificate verification is disabled only for the local self-signed server
# unless the user explicitly opts in with RCR_VERIFY_SSL=true.
VERIFY_SSL = env_bool("RCR_VERIFY_SSL", False)


# ──────────────────────────────────────────────────────────────────────────────
# Local Cache Management
# ──────────────────────────────────────────────────────────────────────────────

def load_local_registry() -> dict:
    if LOCAL_REGISTRY.exists():
        return json.loads(LOCAL_REGISTRY.read_text(encoding="utf-8"))
    return {"packages": {}}


def save_local_registry(data: dict) -> None:
    TOOLCHAIN_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    data["updated_at"] = time.time()
    temporary = LOCAL_REGISTRY.with_suffix(LOCAL_REGISTRY.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(temporary, LOCAL_REGISTRY)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _validate_package_name(name: str) -> str:
    """Validate a server-provided package identifier before any I/O."""
    value = str(name or "").strip()
    if not _PACKAGE_NAME_RE.fullmatch(value) or value in {".", ".."}:
        raise ValueError(f"unsafe toolchain package name: {name!r}")
    return value


def _safe_package_root(name: str, record: dict) -> Path | None:
    """Return the exact installed package root, or None if it is unsafe."""
    try:
        name = _validate_package_name(name)
    except ValueError:
        return None
    expected = TOOLCHAIN_CACHE_DIR / name
    recorded = Path(str(record.get("cache_path") or "")).expanduser()
    if not recorded.is_absolute():
        return None
    if os.path.normcase(str(recorded.absolute())) != os.path.normcase(
            str(expected.absolute())):
        return None
    if expected.is_symlink() or not expected.is_dir():
        return None
    return expected.resolve()


def _expected_package_path(root: Path, record: dict, field: str) -> Path:
    relative = validate_safe_relative_path(
        str(record.get(field) or ""), field_name=field)
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError(f"toolchain {field} escapes its package") from exc
    return path


def validate_installed_package(pkg_dir: Path, pkg_info: dict,
                              platform: str | None = None):
    """Validate and return the exact toolchain that may be executed.

    The package's own ``toolchain.json`` is useful metadata, but it is not
    a trust anchor: a modified file could redirect the compiler.  This
    function resolves the package, then requires the executable and every
    runtime path to equal the trusted server catalog.  Critical runtime
    files are also checked against the trusted digest manifest.
    """
    name = _validate_package_name(str(pkg_info.get("name") or ""))
    root = Path(pkg_dir).expanduser().resolve()
    cache_root = TOOLCHAIN_CACHE_DIR.resolve()
    if root.parent != cache_root or root.name != name:
        raise ValueError(f"toolchain package root is unsafe: {pkg_dir}")
    if Path(pkg_dir).is_symlink():
        raise ValueError(f"toolchain package root is a symbolic link: {pkg_dir}")

    resolved = load_toolchain(root, platform=platform)
    path_fields = {
        "compiler_path": resolved.compiler,
        "linker_path": resolved.linker,
        "ar_path": resolved.ar,
        "strip_path": resolved.strip,
        "sysroot_path": resolved.sysroot,
        "gcc_lib_path": resolved.gcc_lib,
        "gnustl_include_path": resolved.gnustl_include,
        "gnustl_lib_path": resolved.gnustl_lib,
    }
    for field, actual in path_fields.items():
        expected = _expected_package_path(root, pkg_info, field)
        if os.path.normcase(str(expected)) != os.path.normcase(str(actual.resolve())):
            raise ValueError(
                f"toolchain {field} does not match the trusted package")

    compiler_sha = str(pkg_info.get("compiler_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", compiler_sha):
        raise ValueError("toolchain package has no trusted compiler digest")
    if _sha256_file(resolved.compiler) != compiler_sha:
        raise ValueError("toolchain compiler digest does not match the catalog")

    runtime_files = pkg_info.get("runtime_files")
    if not isinstance(runtime_files, dict) or not runtime_files:
        raise ValueError("toolchain package has no trusted runtime manifest")
    for relative, expected_digest in runtime_files.items():
        relative_path = validate_safe_relative_path(
            str(relative), field_name="runtime_files")
        path = (root / relative_path).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError as exc:
            raise ValueError(
                f"toolchain runtime path escapes its package: {relative}"
            ) from exc
        wanted = str(expected_digest or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", wanted):
            raise ValueError(
                f"toolchain runtime digest is invalid: {relative}")
        if not path.is_file() or _sha256_file(path) != wanted:
            raise ValueError(
                f"toolchain runtime digest does not match: {relative}")
    return resolved


def is_package_cached(
    name: str,
    platform: str | None = None,
    expected: dict | None = None,
) -> bool:
    """Check if the exact trusted package for this host is cached.

    A compiler left on disk is not enough: its cached package identity,
    digest, profile metadata, and smoke-test state must all agree with
    the server catalog.
    """
    try:
        name = _validate_package_name(name)
    except ValueError:
        return False
    registry = load_local_registry()
    pkg = registry.get("packages", {}).get(name)
    if not isinstance(pkg, dict):
        return False
    if pkg.get("tested") is not True:
        return False
    trusted = expected if isinstance(expected, dict) else pkg
    for field in ("sha256", "compiler_sha256"):
        actual = str(pkg.get(field) or "").strip().lower()
        wanted = str(trusted.get(field) or "").strip().lower()
        if not wanted or actual != wanted:
            return False
    if str(pkg.get("package_file") or "") != str(
            trusted.get("package_file") or ""):
        return False
    if pkg.get("compiler_profiles") != trusted.get("compiler_profiles"):
        return False
    # Older local cache records predate the runtime manifest.  The trusted
    # server metadata is the source of that manifest; the installed bytes
    # are checked below rather than trusting a cached copy of the manifest.
    for field in (
            "compiler_path", "linker_path", "ar_path", "strip_path",
            "sysroot_path", "gcc_lib_path", "gnustl_include_path",
            "gnustl_lib_path"):
        if str(pkg.get(field) or "") != str(trusted.get(field) or ""):
            return False

    pkg_dir = _safe_package_root(name, pkg)
    if pkg_dir is None:
        return False
    if platform and pkg.get("platform") and pkg.get("platform") != platform:
        return False

    try:
        validate_installed_package(pkg_dir, trusted, platform=platform)
    except Exception:
        return False
    return True


# ──────────────────────────────────────────────────────────────────────────────
# Server Communication
# ──────────────────────────────────────────────────────────────────────────────

def _get_auth_headers() -> dict:
    """Get authorization headers, auto-register if needed."""
    # The interactive client setup stores its worker token in the normal
    # client configuration.  Reuse it instead of creating a second worker
    # merely to download the toolchain.
    client_config = CONFIG_DIR / "client_config.json"
    if client_config.exists():
        try:
            data = json.loads(client_config.read_text(encoding="utf-8"))
            token = str(data.get("token") or "").strip()
            configured_server = str(data.get("server_url") or "").rstrip("/")
            if token and configured_server == SERVER_URL.rstrip("/"):
                return {"Authorization": f"Bearer {token}"}
        except Exception:
            pass

    token_file = CONFIG_DIR / "client_token"
    if token_file.exists():
        token = token_file.read_text().strip()
        return {"Authorization": f"Bearer {token}"}
    
    # Auto-register a worker
    import uuid
    worker_id = f"pull-client-{uuid.uuid4().hex[:8]}"
    url = f"{SERVER_URL}/api/worker/register"
    resp = requests.post(url, json={"worker_id": worker_id, "name": "Pull Toolchain Client"}, 
                         verify=VERIFY_SSL, timeout=30)
    resp.raise_for_status()
    token = resp.json()["token"]
    
    # Save token
    token_file.parent.mkdir(parents=True, exist_ok=True)
    token_file.write_text(token, encoding="utf-8")
    return {"Authorization": f"Bearer {token}"}


def get_server_packages(platform: str | None = None) -> list[dict]:
    """Fetch package list from server, optionally for one host."""
    url = f"{SERVER_URL}/api/toolchains"
    headers = _get_auth_headers()
    params = {"platform": platform} if platform else None

    resp = requests.get(url, headers=headers, params=params,
                        verify=VERIFY_SSL, timeout=30)
    resp.raise_for_status()
    return resp.json().get("packages", [])


def detect_required_packages(client_name: str,
                             platform: str | None = None) -> list[str]:
    """Ask server to detect required toolchain for a client."""
    url = f"{SERVER_URL}/api/toolchains/detect"
    headers = _get_auth_headers()
    payload = {"client_name": client_name}
    if platform:
        payload["platform"] = platform

    resp = requests.post(url, json=payload,
                         headers=headers, verify=VERIFY_SSL, timeout=30)
    resp.raise_for_status()
    return resp.json().get("required_packages", [])


def download_package(name: str, pkg_info: dict,
                     platform: str | None = None) -> Path:
    """Download and verify a toolchain package."""
    # The identifier is server-controlled.  Validate it before making the
    # request or constructing any path that could later be removed or
    # overwritten.
    name = _validate_package_name(name)
    expected_sha256 = str(pkg_info.get("sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("toolchain package has no valid SHA-256 digest")
    try:
        expected_size = int(pkg_info.get("size_bytes") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("toolchain package has an invalid size") from exc
    if expected_size <= 0:
        raise ValueError("toolchain package has an invalid size")
    url = f"{SERVER_URL}/api/toolchains/{name}/download"
    headers = _get_auth_headers()
    
    print(f"Downloading {name} ({expected_size / 1024 / 1024:.1f} MB)...")
    
    resp = requests.get(url, headers=headers,
                        params={"platform": platform} if platform else None,
                        verify=VERIFY_SSL, stream=True, timeout=300)
    resp.raise_for_status()
    
    # Stream to temp file while computing hash
    tmp_path = TOOLCHAIN_CACHE_DIR / f".{name}.tmp"
    TOOLCHAIN_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    
    h = hashlib.sha256()
    downloaded = 0
    with open(tmp_path, "wb") as f:
        for chunk in resp.iter_content(chunk_size=8192):
            if chunk:
                f.write(chunk)
                h.update(chunk)
                downloaded += len(chunk)
                if expected_size > 0:
                    pct = downloaded * 100 / expected_size
                    print(f"\r  {downloaded / 1024 / 1024:.1f} / {expected_size / 1024 / 1024:.1f} MB ({pct:.1f}%)", end="", flush=True)
    
    print()  # newline
    
    actual_sha256 = h.hexdigest()
    if actual_sha256.lower() != expected_sha256.lower():
        tmp_path.unlink(missing_ok=True)
        raise ValueError(f"SHA256 mismatch: expected {expected_sha256}, got {actual_sha256}")
    
    print(f"  SHA256 verified: {actual_sha256}")
    
    # Move to final location
    final_path = TOOLCHAIN_CACHE_DIR / f"{name}.zip"
    if final_path.exists():
        final_path.unlink()
    tmp_path.rename(final_path)
    
    return final_path


def extract_package(zip_path: Path, name: str) -> Path:
    """Extract package zip to cache directory."""
    name = _validate_package_name(name)
    cache_root = TOOLCHAIN_CACHE_DIR.resolve()
    pkg_dir = cache_root / name
    if pkg_dir.is_symlink() or pkg_dir.resolve().parent != cache_root:
        raise ValueError(f"unsafe toolchain package root: {name}")
    archive = Path(zip_path).expanduser().resolve()
    if archive.parent != cache_root or archive.name != f"{name}.zip":
        raise ValueError(f"unsafe toolchain archive path: {zip_path}")
    
    # Remove existing
    if pkg_dir.exists():
        print(f"Removing existing {name}...")
        shutil.rmtree(pkg_dir)
    
    print(f"Extracting to {pkg_dir}...")
    pkg_dir.mkdir(parents=True)
    
    with zipfile.ZipFile(zip_path, "r") as zf:
        root = pkg_dir.resolve()
        for member in zf.infolist():
            target = (root / member.filename).resolve()
            try:
                target.relative_to(root)
            except ValueError as exc:
                raise ValueError(
                    f"unsafe path in toolchain archive: {member.filename}") from exc
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as incoming, target.open("wb") as outgoing:
                shutil.copyfileobj(incoming, outgoing)
            mode = (member.external_attr >> 16) & 0o777
            if mode:
                os.chmod(target, mode)
    
    # Verify extraction
    activate_py = pkg_dir / "activate.py"
    if not activate_py.exists():
        raise ValueError(f"Package missing activate.py: {pkg_dir}")
    
    print(f"  Extracted successfully")
    return pkg_dir


def test_toolchain(pkg_dir: Path, pkg_info: dict) -> bool:
    """Test the toolchain by compiling a tiny translation unit."""
    print("Testing toolchain...")
    try:
        resolved = validate_installed_package(
            pkg_dir,
            pkg_info,
            platform=pkg_info.get("platform") or pkg_info.get("ndk_prebuilt"),
        )
        result = smoke_test(resolved)
    except Exception as exc:
        print(f"  Toolchain test error: {exc}")
        return False
    if result.get("ok"):
        print("  Compiler test passed")
        return True
    print(f"  Compiler test failed: {result.get('error', 'unknown error')}")
    return False


# ──────────────────────────────────────────────────────────────────────────────
# Commands
# ──────────────────────────────────────────────────────────────────────────────

def cmd_pull(args) -> int:
    """Pull toolchain package(s) for this host."""
    host = detect_host()
    if getattr(host, "server_side_verification", False):
        print("This client uses server-side verification; no local toolchain "
              "is required.")
        return 0
    if not host.exact_legacy_ndk:
        support = host.legacy_support
        raise ValueError(
            (support.notes if support is not None else
             "this host cannot run the exact legacy Android NDK toolchain")
            + ". Supported hosts are x86_64 Windows/Linux and Intel or "
              "Apple Silicon macOS with Rosetta 2.")
    package_platform = host.ndk_prebuilt or host.key
    # Get package list from server
    try:
        server_packages = get_server_packages(package_platform)
    except Exception as e:
        print(f"Failed to fetch package list from server: {e}")
        return 1
    
    server_pkg_map = {p["name"]: p for p in server_packages}
    
    # Determine which packages to pull
    packages_to_pull = []
    
    if args.package:
        # Explicit package name
        if args.package not in server_pkg_map:
            print(f"Package not found on server: {args.package}")
            print(f"Available: {', '.join(server_pkg_map.keys())}")
            return 1
        packages_to_pull = [args.package]
    elif args.client:
        # Auto-detect from client
        print(f"Detecting required toolchain for {args.client}...")
        try:
            required = detect_required_packages(args.client, package_platform)
        except Exception as e:
            print(f"Detection failed: {e}")
            return 1
        
        if not required:
            print("No toolchain required (or could not detect)")
            return 0
        
        print(f"Required packages: {', '.join(required)}")
        packages_to_pull = required
    else:
        print("Specify --package <name> or --client <name>")
        return 1
    
    # Pull each package
    for name in packages_to_pull:
        if (is_package_cached(name, package_platform, server_pkg_map.get(name))
                and not args.force):
            print(f"Package {name} already cached (use --force to re-download)")
            continue
        
        pkg_info = server_pkg_map.get(name)
        if not pkg_info:
            print(f"Package {name} not found on server")
            continue
        
        print(f"\n=== Pulling {name} ===")
        
        try:
            # Download
            zip_path = download_package(name, pkg_info, package_platform)
            
            # Extract
            pkg_dir = extract_package(zip_path, name)
            
            # Test
            if test_toolchain(pkg_dir, pkg_info):
                print(f"  Toolchain test PASSED")
                # Update local registry
                registry = load_local_registry()
                registry["packages"][name] = {
                    **pkg_info,
                    "cached_at": time.time(),
                    "cache_path": str(pkg_dir),
                    "platform": package_platform,
                    "tested": True
                }
                save_local_registry(registry)
            else:
                print(f"  Toolchain test FAILED (cached anyway)")
                registry = load_local_registry()
                registry["packages"][name] = {
                    **pkg_info,
                    "cached_at": time.time(),
                    "cache_path": str(pkg_dir),
                    "platform": package_platform,
                    "tested": False
                }
                save_local_registry(registry)
            
            # Clean up zip
            zip_path.unlink(missing_ok=True)
            
        except Exception as e:
            print(f"  FAILED: {e}")
            if not args.continue_on_error:
                return 1
    
    print("\nDone.")
    return 0


def cmd_list(args) -> int:
    """List available packages on server."""
    host = detect_host()
    try:
        server_packages = get_server_packages(host.ndk_prebuilt or host.key)
    except Exception as e:
        print(f"Failed to fetch package list: {e}")
        return 1
    
    if not server_packages:
        print("No packages on server")
        return 0
    
    local = load_local_registry()
    cached = set(local.get("packages", {}).keys())
    
    print(f"{'NAME':<35} {'VERSION':<12} {'FAMILY':<8} {'SIZE':>8} {'DESCRIPTION'}")
    print("-" * 100)
    for pkg in server_packages:
        status = "OK" if pkg["name"] in cached else "  "
        size_mb = pkg["size_bytes"] / 1024 / 1024
        print(f"{status} {pkg['name']:<33} {pkg['version']:<12} {pkg['family']:<8} {size_mb:>7.1f} MB  {pkg['description']}")
    
    return 0


def cmd_local(args) -> int:
    """Show locally cached packages."""
    local = load_local_registry()
    packages = local.get("packages", {})
    
    if not packages:
        print("No packages cached locally")
        return 0
    
    print(f"{'NAME':<35} {'VERSION':<12} {'TESTED':<8} {'CACHED'}")
    print("-" * 80)
    for name, info in packages.items():
        tested = "OK" if info.get("tested") else "FAIL"
        cached_at = info.get("cached_at", 0)
        from datetime import datetime
        cached_str = datetime.fromtimestamp(cached_at).strftime("%Y-%m-%d %H:%M") if cached_at else "unknown"
        print(f"{name:<35} {info.get('version', ''):<12} {tested:<8} {cached_str}")
    
    return 0


def cmd_activate(args) -> int:
    """Print activation command for a cached package."""
    local = load_local_registry()
    pkg = local.get("packages", {}).get(args.name)
    if not pkg:
        print(f"Package not cached: {args.name}")
        print("Run 'rcr pull toolchain --package {args.name}' first")
        return 1
    
    pkg_dir = _safe_package_root(args.name, pkg)
    if pkg_dir is None:
        print(f"Package cache path is missing or unsafe: {args.name}")
        return 1
    script_name = "activate.cmd" if sys.platform == "win32" else "activate.sh"
    script = (pkg_dir / script_name).resolve()
    try:
        script.relative_to(pkg_dir)
    except ValueError:
        print(f"Package activation path is unsafe: {args.name}")
        return 1
    if not script.is_file() or script.is_symlink():
        print(f"Package activation script is missing: {script_name}")
        return 1

    if sys.platform == "win32":
        if '"' in str(script):
            print("Package activation path is unsafe")
            return 1
        print(f'call "{script}"')
    else:
        # Single-quote the path and escape embedded single quotes so the
        # printed command cannot escape into a second shell statement.
        quoted = "'" + str(script).replace("'", "'\\''") + "'"
        print(f"source {quoted}")
    
    return 0


def add_pull_toolchain_subparser(subparsers):
    """Add pull toolchain command to CLI."""
    pull = subparsers.add_parser("toolchain", help="Pull portable toolchain from server")
    pull_sub = pull.add_subparsers(dest="toolchain_command")
    
    # pull
    pull_cmd = pull_sub.add_parser("pull", help="Download and cache toolchain")
    pull_cmd.add_argument("--package", help="Specific package name")
    pull_cmd.add_argument("--client", help="Auto-detect from client binary")
    pull_cmd.add_argument("--force", action="store_true", help="Re-download even if cached")
    pull_cmd.add_argument("--continue-on-error", action="store_true", help="Continue on failure")
    pull_cmd.set_defaults(func=cmd_pull)
    
    # list
    list_cmd = pull_sub.add_parser("list", help="List available packages on server")
    list_cmd.set_defaults(func=cmd_list)
    
    # local
    local_cmd = pull_sub.add_parser("local", help="Show locally cached packages")
    local_cmd.set_defaults(func=cmd_local)
    
    # activate
    act_cmd = pull_sub.add_parser("activate", help="Print activation command for package")
    act_cmd.add_argument("name", help="Package name")
    act_cmd.set_defaults(func=cmd_activate)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(prog="rcr pull toolchain")
    subparsers = parser.add_subparsers()
    add_pull_toolchain_subparser(subparsers)
    args = parser.parse_args()
    if hasattr(args, "func"):
        sys.exit(args.func(args))
    else:
        parser.print_help()