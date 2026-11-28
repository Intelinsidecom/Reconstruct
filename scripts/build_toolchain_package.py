"""Build a normalized host-specific Android NDK r10e package.

The official legacy NDK archives are large.  This script downloads one
host archive, verifies its published SHA-1, extracts only the GCC 4.8
compiler, Android 9 x86 sysroot, and gnustl runtime, then writes a small
portable package with relative metadata.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rcr.verify.compiler_candidates import (  # noqa: E402
    R10E_C_FLAGS,
    R10E_CXX_FLAGS,
    R10E_GNU11_OVERLAY,
    R10E_PACKAGE,
    R10E_PROFILE,
    trusted_profile_records,
)


SOURCES = {
    "windows-x86_64": {
        "url": "https://dl.google.com/android/repository/android-ndk-r10e-windows-x86_64.zip",
        "sha1": "a29f3ae41fb02b64ca8ad2b0903f74356f953d9f",
        "prebuilt": "windows-x86_64",
        "exe": ".exe",
    },
    "linux-x86_64": {
        "url": "https://dl.google.com/android/repository/android-ndk-r10e-linux-x86_64.zip",
        "sha1": "f692681b007071103277f6edc6f91cb5c5494a32",
        "prebuilt": "linux-x86_64",
        "exe": "",
    },
    "darwin-x86_64": {
        "url": "https://dl.google.com/android/repository/android-ndk-r10e-darwin-x86_64.zip",
        "sha1": "6be8598e4ed3d9dd42998c8cb666f0ee502b1294",
        "prebuilt": "darwin-x86_64",
        "exe": "",
    },
}

PACKAGE_NAME = R10E_PACKAGE
C_FLAGS = " ".join(R10E_C_FLAGS)
CXX_FLAGS = " ".join((*R10E_CXX_FLAGS, *R10E_GNU11_OVERLAY))
LINK_FLAGS = "-Wl,--no-undefined -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now"


def digest(path: Path, algorithm: str) -> str:
    value = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def download(url: str, target: Path) -> None:
    print(f"Downloading {url}", flush=True)
    temporary = target.with_suffix(target.suffix + ".part")
    with urllib.request.urlopen(url, timeout=60) as response, temporary.open("wb") as output:
        total = int(response.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            output.write(chunk)
            done += len(chunk)
            if total:
                print(f"\r  {done / 1024 / 1024:.0f} / {total / 1024 / 1024:.0f} MiB",
                      end="", flush=True)
    print()
    os.replace(temporary, target)


def selected_prefixes(prebuilt: str, platform_name: str) -> tuple[str, ...]:
    # The historical Windows archive places the x86 gnustl library directly
    # in ``libs``.  The Linux and macOS archives place it in ``libs/x86``.
    # Keep the exact x86 runtime only in every host package.
    if platform_name.startswith("windows"):
        gnustl_prefix = "sources/cxx-stl/gnu-libstdc++/4.8/libs/"
    else:
        gnustl_prefix = "sources/cxx-stl/gnu-libstdc++/4.8/libs/x86/"
    return (
        f"toolchains/x86-4.8/prebuilt/{prebuilt}/",
        "platforms/android-9/arch-x86/",
        "sources/cxx-stl/gnu-libstdc++/4.8/include/",
        gnustl_prefix,
    )


def extract_trimmed(source: Path, destination: Path, prebuilt: str,
                    platform_name: str) -> dict[str, int]:
    prefixes = selected_prefixes(prebuilt, platform_name)
    destination.mkdir(parents=True, exist_ok=True)
    modes: dict[str, int] = {}
    with zipfile.ZipFile(source, "r") as archive:
        names = archive.namelist()
        roots = {name.split("/", 1)[0] for name in names if "/" in name}
        top = next(iter(roots)) if len(roots) == 1 else ""
        for member in archive.infolist():
            name = member.filename.replace("\\", "/")
            if top and name.startswith(top + "/"):
                name = name[len(top) + 1:]
            if not any(name.startswith(prefix) for prefix in prefixes):
                continue
            if not member.is_dir() and not name:
                continue
            target = destination / name
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member, "r") as incoming, target.open("wb") as outgoing:
                shutil.copyfileobj(incoming, outgoing, length=1024 * 1024)
            # Official archives carry Unix executable bits.  Preserve them
            # even when the packaging job itself runs on Windows.
            mode = (member.external_attr >> 16) & 0o777
            if not mode:
                mode = 0o755 if "/bin/" in "/" + name else 0o644
            modes[name] = mode
            os.chmod(target, mode)
    return modes


def metadata_for(platform_name: str) -> dict[str, Any]:
    source = SOURCES[platform_name]
    prebuilt = source["prebuilt"]
    suffix = source["exe"]
    base = f"toolchains/x86-4.8/prebuilt/{prebuilt}"
    return {
        "name": PACKAGE_NAME,
        "version": "4.8",
        "family": "gnu",
        "description": "Android NDK r10e x86 GCC 4.8 for MCPE 0.13.2",
        "platform": platform_name,
        "package_file": f"{PACKAGE_NAME}-{platform_name}.zip",
        "compiler_profiles": trusted_profile_records()[PACKAGE_NAME],
        "compiler_path": f"{base}/bin/i686-linux-android-g++{suffix}",
        "linker_path": f"{base}/bin/i686-linux-android-ld{suffix}",
        "ar_path": f"{base}/bin/i686-linux-android-ar{suffix}",
        "strip_path": f"{base}/bin/i686-linux-android-strip{suffix}",
        "sysroot_path": "platforms/android-9/arch-x86",
        "gcc_lib_path": f"{base}/lib/gcc/i686-linux-android/4.8",
        "gnustl_include_path": "sources/cxx-stl/gnu-libstdc++/4.8/include",
        "gnustl_lib_path": (
            "sources/cxx-stl/gnu-libstdc++/4.8/libs"
            if platform_name.startswith("windows")
            else "sources/cxx-stl/gnu-libstdc++/4.8/libs/x86"
        ),
        "android_platform": "android-9",
        "abi": "x86",
        "default_c_flags": C_FLAGS,
        "default_cxx_flags": CXX_FLAGS,
        "default_link_flags": LINK_FLAGS,
        "env_script": "activate.sh" if platform_name.startswith("linux") or
                      platform_name.startswith("darwin") else "activate.cmd",
    }


def runtime_manifest(root: Path, metadata: dict[str, Any]) -> dict[str, str]:
    """Return digests for the compiler runtime files that can execute code.

    The compiler driver delegates to cc1/cc1plus, the assembler, and (for
    some operations) collect2.  Trusting only the driver would leave those
    executables replaceable in an installed cache.  The manifest is kept in
    the trusted registry, not in the package's mutable toolchain.json.
    """
    compiler = Path(str(metadata["compiler_path"]))
    prebuilt = compiler.parents[1]
    gcc_lib = Path(str(metadata["gcc_lib_path"]))
    gcc_version = gcc_lib.name
    suffix = ".exe" if metadata["platform"].startswith("windows") else ""
    relatives = (
        compiler,
        prebuilt / "libexec" / "gcc" / "i686-linux-android" / gcc_version /
        f"cc1{suffix}",
        prebuilt / "libexec" / "gcc" / "i686-linux-android" / gcc_version /
        f"cc1plus{suffix}",
        prebuilt / "libexec" / "gcc" / "i686-linux-android" / gcc_version /
        f"collect2{suffix}",
        prebuilt / "i686-linux-android" / "bin" / f"as{suffix}",
        Path(str(metadata["linker_path"])),
    )
    out: dict[str, str] = {}
    for relative in relatives:
        path = root / relative
        if not path.is_file():
            raise SystemExit(f"toolchain package is missing runtime file: {relative}")
        out[relative.as_posix()] = digest(path, "sha256")
    return out


def validate_package(root: Path, metadata: dict[str, Any],
                     modes: dict[str, int]) -> None:
    """Validate every path the runtime resolver and linker require."""
    required = (
        "compiler_path",
        "linker_path",
        "ar_path",
        "strip_path",
        "sysroot_path",
        "gcc_lib_path",
        "gnustl_include_path",
        "gnustl_lib_path",
    )
    for field in required:
        target = root / metadata[field]
        if not target.exists():
            raise SystemExit(f"toolchain package is missing {field}: {target}")

    sysroot = root / metadata["sysroot_path"]
    if not (sysroot / "usr" / "include").is_dir():
        raise SystemExit("toolchain package is missing the Android sysroot headers")
    if not (sysroot / "usr" / "lib").is_dir():
        raise SystemExit("toolchain package is missing the Android sysroot libraries")

    gnustl = root / metadata["gnustl_lib_path"] / "libgnustl_shared.so"
    if not gnustl.is_file():
        raise SystemExit(f"toolchain package is missing gnustl_shared: {gnustl}")

    for field in ("compiler_path", "linker_path", "ar_path", "strip_path"):
        relative = metadata[field]
        mode = modes.get(relative, 0)
        if not mode & 0o111:
            raise SystemExit(f"toolchain executable is not executable: {relative}")

    compiler = root / metadata["compiler_path"]
    magic = compiler.read_bytes()[:4]
    expected = {
        "windows-x86_64": b"MZ\x90\x00",
        "linux-x86_64": b"\x7fELF",
        "darwin-x86_64": b"\xcf\xfa\xed\xfe",
    }[metadata["platform"]]
    if magic != expected:
        raise SystemExit(
            f"unexpected compiler format for {metadata['platform']}: {magic.hex()}")


def write_activation(root: Path, metadata: dict[str, Any]) -> None:
    (root / "activate.py").write_text(
        '"""Print the resolved environment for this portable toolchain."""\n'
        'import json\n'
        'from pathlib import Path\n'
        'ROOT = Path(__file__).resolve().parent\n'
        'META = json.loads((ROOT / "toolchain.json").read_text(encoding="utf-8"))\n'
        'for key in ("compiler_path", "linker_path", "ar_path", "strip_path"):\n'
        '    print(f"{key.upper()}={ROOT / META[key]}")\n',
        encoding="utf-8")
    compiler = metadata["compiler_path"]
    linker = metadata["linker_path"]
    if metadata["platform"].startswith("windows"):
        (root / "activate.cmd").write_text(
            "@echo off\n"
            f'set "TOOLCHAIN_ROOT=%~dp0"\n'
            f'set "CC=%TOOLCHAIN_ROOT%{compiler}"\n'
            f'set "CXX=%TOOLCHAIN_ROOT%{compiler}"\n'
            f'set "LD=%TOOLCHAIN_ROOT%{linker}"\n',
            encoding="utf-8")
    else:
        (root / "activate.sh").write_text(
            "#!/bin/sh\n"
            'TOOLCHAIN_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"\n'
            f'export CC="$TOOLCHAIN_ROOT/{compiler}"\n'
            f'export CXX="$TOOLCHAIN_ROOT/{compiler}"\n'
            f'export LD="$TOOLCHAIN_ROOT/{linker}"\n',
            encoding="utf-8")
        os.chmod(root / "activate.sh", 0o755)


def write_zip(root: Path, target: Path,
              modes: dict[str, int] | None = None) -> None:
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=6) as archive:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            name = path.relative_to(root).as_posix()
            info = zipfile.ZipInfo(name)
            mode = (modes or {}).get(name)
            if not mode:
                mode = 0o755 if (
                    name.endswith(".sh") or "/bin/" in "/" + name
                ) else 0o644
            info.external_attr = (mode & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes())


def update_registry(path: Path, metadata: dict[str, Any], package: Path) -> None:
    if not path.exists():
        data: dict[str, Any] = {"packages": {}}
    else:
        data = json.loads(path.read_text(encoding="utf-8"))
    data.setdefault("schema_version", 3)
    packages = data.setdefault("packages", {})
    base = packages.setdefault(PACKAGE_NAME, {})
    base["name"] = PACKAGE_NAME
    base["version"] = "4.8"
    base["family"] = "gnu"
    base["description"] = metadata["description"]
    base.setdefault("created_at", 0)
    # These are release-profile values, not defaults that a stale package
    # may silently override.
    base["default_c_flags"] = C_FLAGS
    base["default_cxx_flags"] = CXX_FLAGS
    base["default_link_flags"] = LINK_FLAGS
    # The flat record is the Windows compatibility record.  A later Linux
    # or macOS build must not replace its activation script with a POSIX
    # one while leaving the Windows compiler paths in place.
    base["env_script"] = "activate.cmd"
    base["compiler_profiles"] = trusted_profile_records()[PACKAGE_NAME]
    variants = base.setdefault("variants", {})
    variants[metadata["platform"]] = {
        "platform": metadata["platform"],
        "package_file": package.name,
        "sha256": digest(package, "sha256"),
        "size_bytes": package.stat().st_size,
        "compiler_sha256": metadata["compiler_sha256"],
        "runtime_files": metadata["runtime_files"],
        "compiler_path": metadata["compiler_path"],
        "linker_path": metadata["linker_path"],
        "ar_path": metadata["ar_path"],
        "strip_path": metadata["strip_path"],
        "sysroot_path": metadata["sysroot_path"],
        "gcc_lib_path": metadata["gcc_lib_path"],
        "gnustl_include_path": metadata["gnustl_include_path"],
        "gnustl_lib_path": metadata["gnustl_lib_path"],
        "env_script": metadata["env_script"],
    }
    # Keep the flat compatibility record aligned with the Windows package.
    # Other host builds must not accidentally turn it into a Linux/macOS
    # record merely because they were built later.
    if metadata["platform"] == "windows-x86_64":
        for field in (
            "platform", "compiler_path", "linker_path", "ar_path",
            "strip_path", "sysroot_path", "gcc_lib_path",
            "gnustl_include_path", "gnustl_lib_path",
        ):
            base[field] = metadata[field]
        base["package_file"] = package.name
        base["sha256"] = digest(package, "sha256")
        base["size_bytes"] = package.stat().st_size
        base["compiler_sha256"] = metadata["compiler_sha256"]
        base["runtime_files"] = metadata["runtime_files"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=sorted(SOURCES), required=True)
    parser.add_argument("--source-archive", help="use an already downloaded official zip")
    parser.add_argument("--output-dir", default="server/toolchains")
    parser.add_argument("--registry", default="server/toolchains/registry.json")
    parser.add_argument("--keep-source", action="store_true")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    output = (root / args.output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    source = Path(args.source_archive).resolve() if args.source_archive else None
    temporary_source: Path | None = None
    if source is None:
        source = output / Path(SOURCES[args.platform]["url"]).name
        if not source.exists():
            download(SOURCES[args.platform]["url"], source)
        temporary_source = source
    actual_sha1 = digest(source, "sha1")
    expected_sha1 = SOURCES[args.platform]["sha1"]
    if actual_sha1.lower() != expected_sha1.lower():
        raise SystemExit(
            f"SHA-1 mismatch for {source}: expected {expected_sha1}, got {actual_sha1}")

    with tempfile.TemporaryDirectory(prefix="rcr-ndk-") as temporary:
        package_root = Path(temporary) / PACKAGE_NAME
        modes = extract_trimmed(
            source, package_root, SOURCES[args.platform]["prebuilt"],
            args.platform)
        metadata = metadata_for(args.platform)
        metadata["compiler_sha256"] = digest(
            package_root / metadata["compiler_path"], "sha256")
        metadata["runtime_files"] = runtime_manifest(package_root, metadata)
        (package_root / "toolchain.json").write_text(
            json.dumps(metadata, indent=2), encoding="utf-8")
        write_activation(package_root, metadata)
        validate_package(package_root, metadata, modes)
        package = output / f"{PACKAGE_NAME}-{args.platform}.zip"
        write_zip(package_root, package, modes)

    registry = (root / args.registry).resolve()
    update_registry(registry, metadata, package)
    if temporary_source is not None and not args.keep_source:
        temporary_source.unlink(missing_ok=True)
    print(f"Built {package}")
    print(f"SHA256 {digest(package, 'sha256')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
