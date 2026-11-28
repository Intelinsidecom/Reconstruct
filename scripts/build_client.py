"""Build a standalone native RCR matching client.

Run this script on each target operating system.  PyInstaller cannot
cross-compile native executables, so the release workflow uses an OS
matrix and publishes the resulting archives.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "scripts" / "rcr_client_entry.py"
# Provider APIs are called with the standard library, so no provider SDK is
# collected into the standalone client.
README_PATH = ROOT / "scripts" / "client_README.txt"
AGENTS_PATH = ROOT / "AGENTS.md"


def client_readme() -> str:
    """Return the command guide bundled beside every native client."""
    return README_PATH.read_text(encoding="utf-8")


def agent_guide() -> str:
    """Return the AI-agent operating guide bundled beside every client."""
    return AGENTS_PATH.read_text(encoding="utf-8")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalized_platform() -> tuple[str, str, str]:
    """Return the display OS, normalized architecture, and archive slug."""
    system = platform.system().strip().lower()
    display_system = {
        "darwin": "macOS",
        "linux": "Linux",
        "windows": "Windows",
    }.get(system, platform.system().strip() or "Unknown")
    machine = platform.machine().strip().lower()
    if machine in {"amd64", "x86_64", "x64"}:
        machine = "x86_64"
    elif machine in {"aarch64", "arm64"}:
        machine = "arm64"
    else:
        machine = machine or "unknown"
    slug_system = "macos" if system == "darwin" else system
    slug_arch = "x64" if machine == "x86_64" else machine
    return display_system, machine, f"{slug_system}-{slug_arch}"


def platform_slug() -> str:
    """Return the portable archive suffix for the current runner."""
    return normalized_platform()[2]


def update_download_catalog(archive: Path, digest: str,
                            metadata: dict | None = None) -> None:
    """Publish the built archive's checksum in the portal catalog."""
    catalog_path = ROOT / "rcr" / "web" / "projects.json"
    if not catalog_path.exists():
        return
    data = json.loads(catalog_path.read_text(encoding="utf-8"))
    changed = False
    for row in data.get("downloads", []):
        if isinstance(row, dict) and row.get("file") == archive.name:
            row["sha256"] = digest
            row["size_bytes"] = archive.stat().st_size
            if metadata:
                if metadata.get("os"):
                    row["os"] = str(metadata["os"])
                if metadata.get("arch"):
                    row["arch"] = str(metadata["arch"])
            changed = True
    if changed:
        catalog_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=str(ROOT / "dist" / "downloads"))
    parser.add_argument("--name", default="rcr-client")
    parser.add_argument("--no-archive", action="store_true")
    args = parser.parse_args()

    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller is required: pip install -e .[build]", file=sys.stderr)
        return 2

    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    build_dir = ROOT / "build" / "client"
    work_dir = ROOT / "build" / "client-work"
    for path in (build_dir, work_dir):
        shutil.rmtree(path, ignore_errors=True)

    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        args.name,
        "--paths",
        str(ROOT),
        "--collect-submodules",
        "rcr.client",
        "--collect-submodules",
        "rcr.workflow",
        "--collect-submodules",
        "rcr.verify",
        "--hidden-import",
        "rcr.agent.worker",
        "--collect-all",
        "requests",
    ]
    if platform.system().lower() != "windows":
        command.append("--strip")
    command.extend([
        "--distpath",
        str(build_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(work_dir),
        str(ENTRY),
    ])

    print("Building:", " ".join(command), flush=True)
    completed = subprocess.run(command, cwd=str(ROOT), check=False)
    if completed.returncode:
        return completed.returncode

    executable = build_dir / (args.name + (".exe" if sys.platform == "win32" else ""))
    if not executable.exists():
        print(f"Build did not produce {executable}", file=sys.stderr)
        return 1
    shutil.copy2(executable, output / executable.name)
    (output / "README.txt").write_text(client_readme(), encoding="utf-8")
    (output / "AGENTS.md").write_text(agent_guide(), encoding="utf-8")

    archive = output / f"{args.name}-{platform_slug()}.zip"
    archive.unlink(missing_ok=True)
    if not args.no_archive:
        with zipfile.ZipFile(
            archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
        ) as bundle:
            for name in (executable.name, "README.txt", "AGENTS.md"):
                path = output / name
                info = zipfile.ZipInfo(name)
                mode = 0o755 if name == executable.name else 0o644
                info.external_attr = (mode & 0xFFFF) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                bundle.writestr(info, path.read_bytes())
    digest = sha256(archive) if archive.exists() else sha256(output / executable.name)
    if archive.exists():
        archive.with_suffix(".sha256").write_text(
            f"{digest}  {archive.name}\n", encoding="utf-8")
        display_system, normalized_arch, slug = normalized_platform()
        metadata = {
            "file": archive.name,
            "os": display_system,
            "arch": normalized_arch,
            "platform": slug,
            "sha256": digest,
            "size_bytes": archive.stat().st_size,
        }
        archive.with_suffix(".json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        update_download_catalog(archive, digest, metadata)
    print(f"Built {archive if archive.exists() else executable}")
    print(f"SHA256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
