"""Build the verified source bundle used by the public one-line installer.

The portal hosts this archive next to the native client releases.  The shell
installer downloads the archive and its checksum, verifies the digest, and
installs RCR into an isolated Python environment on the contributor's machine.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tarfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "dist" / "downloads"
ARCHIVE_NAME = "rcr-source.tar.gz"
SOURCES = ("pyproject.toml", "README.md", "rcr")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _exclude(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    parts = Path(info.name).parts
    if "__pycache__" in parts or any(name.endswith(".pyc") for name in parts):
        return None
    return info


def build(output_dir: Path) -> list[Path]:
    """Create the archive, checksum sidecar, and portal metadata sidecar."""
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    temporary = output_dir / (ARCHIVE_NAME + ".tmp")
    source_root = ROOT.resolve()

    with tarfile.open(temporary, "w:gz") as archive:
        for name in SOURCES:
            source = source_root / name
            if not source.exists():
                raise ValueError(f"source installer input is missing: {source}")
            archive.add(source, arcname=f"rcr-source/{name}", filter=_exclude)

    digest = sha256(temporary)
    size = temporary.stat().st_size
    archive_path = output_dir / ARCHIVE_NAME
    checksum_path = output_dir / (ARCHIVE_NAME + ".sha256")
    metadata_path = output_dir / "rcr-source.json"

    checksum_path.write_text(
        f"{digest}  {ARCHIVE_NAME}\n", encoding="utf-8")
    metadata_path.write_text(json.dumps({
        "file": ARCHIVE_NAME,
        "os": "POSIX",
        "arch": "source",
        "sha256": digest,
        "size_bytes": size,
        "recommended": False,
    }, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, archive_path)
    return [archive_path, checksum_path, metadata_path]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT),
        help="portal download directory for the verified source bundle",
    )
    args = parser.parse_args()
    paths = build(Path(args.output_dir))
    for path in paths:
        print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
