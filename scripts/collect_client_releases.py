"""Collect native client build metadata into a verified release catalog.

The CI matrix builds each native client on its own runner.  This script
joins the resulting archives and checksum sidecars, verifies every digest,
checks the executable architecture, and updates the portal's download
catalog without trusting runner-provided platform labels blindly.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import time
import zipfile
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CATALOG = ROOT / "rcr" / "web" / "projects.json"

SOURCE_ARCHIVE = "rcr-source.tar.gz"

EXPECTED_CLIENTS = {
    "rcr-client-windows-x64.zip": {
        "os": "Windows",
        "arch": "x86_64",
        "platform": "windows-x64",
        "format": "pe",
    },
    "rcr-client-linux-x64.zip": {
        "os": "Linux",
        "arch": "x86_64",
        "platform": "linux-x64",
        "format": "elf",
    },
    "rcr-client-macos-x64.zip": {
        "os": "macOS",
        "arch": "x86_64",
        "platform": "macos-x64",
        "format": "mach-o",
    },
    "rcr-client-macos-arm64.zip": {
        "os": "macOS",
        "arch": "arm64",
        "platform": "macos-arm64",
        "format": "mach-o",
    },
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_checksum(path: Path) -> str:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"checksum file is empty: {path}")
    return text.split()[0].lower()


def _pe_architecture(data: bytes) -> str:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("executable is not a PE image")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ValueError("executable has an invalid PE header")
    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    return {
        0x014C: "x86",
        0x8664: "x86_64",
        0xAA64: "arm64",
    }.get(machine, f"machine-0x{machine:04x}")


def _elf_architecture(data: bytes) -> str:
    if len(data) < 20 or data[:4] != b"\x7fELF":
        raise ValueError("executable is not an ELF image")
    if data[4] != 2:
        raise ValueError("executable is not a 64-bit ELF image")
    endian = "<" if data[5] == 1 else ">"
    machine = struct.unpack_from(endian + "H", data, 18)[0]
    return {
        3: "x86",
        62: "x86_64",
        183: "arm64",
    }.get(machine, f"machine-{machine}")


def _mach_architectures(data: bytes) -> set[str]:
    if len(data) < 8:
        raise ValueError("executable is not a Mach-O image")
    magic = data[:4]
    thin_magics = {
        b"\xce\xfa\xed\xfe": ("<", 4),
        b"\xcf\xfa\xed\xfe": ("<", 4),
        b"\xfe\xed\xfa\xce": (">", 4),
        b"\xfe\xed\xfa\xcf": (">", 4),
    }
    if magic in thin_magics:
        endian, offset = thin_magics[magic]
        cpu_type = struct.unpack_from(endian + "I", data, offset)[0]
        architecture = {
            0x01000007: "x86_64",
            0x0100000C: "arm64",
        }.get(cpu_type, f"cpu-{cpu_type}")
        return {architecture}

    # A universal Mach-O stores nfat_arch immediately after its four-byte
    # magic.  FAT_MAGIC/FAT_MAGIC_64 and their byte-swapped counterparts use
    # different field byte orders, while the architecture table follows the
    # eight-byte header.
    fat_magics = {
        b"\xca\xfe\xba\xbe": (">", 20),
        b"\xbe\xba\xfe\xca": ("<", 20),
        b"\xca\xfe\xba\xbf": (">", 32),
        b"\xbf\xba\xfe\xca": ("<", 32),
    }
    if magic in fat_magics:
        endian, entry_size = fat_magics[magic]
        count = struct.unpack_from(endian + "I", data, 4)[0]
        architectures: set[str] = set()
        for index in range(count):
            offset = 8 + index * entry_size
            if offset + entry_size > len(data):
                raise ValueError("executable has a truncated universal Mach-O header")
            cpu_type = struct.unpack_from(endian + "I", data, offset)[0]
            architectures.add({
                0x01000007: "x86_64",
                0x0100000C: "arm64",
            }.get(cpu_type, f"cpu-{cpu_type}"))
        return architectures
    raise ValueError("executable has an unknown Mach-O format")


def executable_architecture(data: bytes, expected_format: str) -> str:
    """Return and validate the architecture of one native client executable."""
    if expected_format == "pe":
        architecture = _pe_architecture(data)
    elif expected_format == "elf":
        architecture = _elf_architecture(data)
    elif expected_format == "mach-o":
        architectures = _mach_architectures(data)
        if len(architectures) != 1:
            raise ValueError(
                "universal Mach-O executable must contain exactly one architecture: "
                + ", ".join(sorted(architectures)))
        architecture = next(iter(architectures))
    else:
        raise ValueError(f"unknown executable format: {expected_format}")
    return architecture


def inspect_client_archive(archive: Path, expected: dict[str, str]) -> str:
    """Inspect the archive members and return the executable architecture."""
    expected_documents = {
        "README.txt": ROOT / "scripts" / "client_README.txt",
        "AGENTS.md": ROOT / "AGENTS.md",
    }
    with zipfile.ZipFile(archive) as bundle:
        if bundle.testzip() is not None:
            raise ValueError(f"client archive has a corrupt member: {archive}")
        members = [info for info in bundle.infolist() if not info.is_dir()]
        names = {info.filename for info in members}
        expected_executable = (
            "rcr-client.exe" if expected["format"] == "pe" else "rcr-client")
        expected_names = {expected_executable, *expected_documents}
        if names != expected_names:
            raise ValueError(
                f"unexpected members in {archive.name}: {sorted(names)}")
        for member, source in expected_documents.items():
            archived = bundle.read(member).replace(b"\r\n", b"\n")
            expected_text = source.read_bytes().replace(b"\r\n", b"\n")
            if archived != expected_text:
                raise ValueError(
                    f"{member} does not match the committed template in "
                    f"{archive.name}")
        data = bundle.read(expected_executable)
    architecture = executable_architecture(data, expected["format"])
    if architecture != expected["arch"]:
        raise ValueError(
            f"architecture mismatch for {archive.name}: expected "
            f"{expected['arch']}, got {architecture}")
    return architecture


def collect(directory: Path, *, allow_partial: bool = False) -> list[dict[str, Any]]:
    """Verify every client metadata sidecar and return catalog rows."""
    directory = directory.resolve()
    archive_names = {path.name for path in directory.glob("rcr-client-*.zip")}
    unknown_archives = archive_names - set(EXPECTED_CLIENTS)
    if unknown_archives:
        raise ValueError(
            "unexpected client archives: " + ", ".join(sorted(unknown_archives)))
    checksum_names = {path.name for path in directory.glob("rcr-client-*.sha256")}
    unknown_checksums = checksum_names - {
        Path(name).stem + ".sha256" for name in EXPECTED_CLIENTS}
    if unknown_checksums:
        raise ValueError(
            "unexpected client checksum files: " + ", ".join(sorted(unknown_checksums)))

    metadata_files = sorted(directory.glob("rcr-client-*.json"))
    if not metadata_files:
        raise ValueError(f"no client metadata sidecars found in {directory}")
    metadata_names = {path.name for path in metadata_files}
    expected_metadata = {
        Path(name).stem + ".json" for name in EXPECTED_CLIENTS}
    unknown_metadata = metadata_names - expected_metadata
    if unknown_metadata:
        raise ValueError(
            "unexpected client metadata files: " + ", ".join(sorted(unknown_metadata)))

    selected_names = {
        Path(path.name).stem + ".zip" for path in metadata_files}
    if not allow_partial and selected_names != set(EXPECTED_CLIENTS):
        missing = sorted(set(EXPECTED_CLIENTS) - selected_names)
        raise ValueError("client release set is incomplete; missing: " + ", ".join(missing))
    if selected_names - set(EXPECTED_CLIENTS):
        raise ValueError("client release set contains unknown archives")

    rows: list[dict[str, Any]] = []
    for file_name, expected in EXPECTED_CLIENTS.items():
        if file_name not in selected_names:
            continue
        metadata_path = directory / (Path(file_name).stem + ".json")
        archive = directory / file_name
        checksum = directory / (Path(file_name).stem + ".sha256")
        if not archive.is_file():
            raise ValueError(f"client archive is missing: {archive}")
        if not checksum.is_file():
            raise ValueError(f"client checksum is missing: {checksum}")

        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if not isinstance(metadata, dict):
            raise ValueError(f"client metadata must be an object: {metadata_path}")
        actual_digest = sha256(archive)
        expected_digest = str(metadata.get("sha256") or "").strip().lower()
        sidecar_digest = read_checksum(checksum)
        if not expected_digest or actual_digest != expected_digest:
            raise ValueError(
                f"SHA-256 mismatch for {archive.name}: expected {expected_digest}, "
                f"got {actual_digest}")
        if sidecar_digest != actual_digest:
            raise ValueError(
                f"SHA-256 mismatch between {checksum.name} and {archive.name}")

        expected_size = int(metadata.get("size_bytes") or 0)
        actual_size = archive.stat().st_size
        if expected_size != actual_size:
            raise ValueError(
                f"size mismatch for {archive.name}: expected {expected_size}, "
                f"got {actual_size}")
        if str(metadata.get("file") or "") != file_name:
            raise ValueError(f"metadata file name mismatch: {metadata_path}")
        for field in ("os", "arch", "platform"):
            if str(metadata.get(field) or "") != expected[field]:
                raise ValueError(
                    f"{field} mismatch for {archive.name}: expected "
                    f"{expected[field]}, got {metadata.get(field)!r}")

        architecture = inspect_client_archive(archive, expected)
        rows.append({
            "file": file_name,
            "os": expected["os"],
            "arch": architecture,
            "sha256": actual_digest,
            "size_bytes": actual_size,
            "recommended": False,
        })
    return rows


def source_installer_row(directory: Path) -> dict[str, Any] | None:
    """Return a verified catalog row for the optional source installer bundle."""
    archive = directory / SOURCE_ARCHIVE
    if not archive.is_file():
        return None
    checksum = archive.with_name(SOURCE_ARCHIVE + ".sha256")
    metadata_path = directory / "rcr-source.json"
    if not checksum.is_file() or not metadata_path.is_file():
        raise ValueError(f"source installer sidecars are missing for {archive}")

    actual_digest = sha256(archive)
    actual_size = archive.stat().st_size
    if read_checksum(checksum) != actual_digest:
        raise ValueError(f"SHA-256 mismatch for {checksum.name}")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if not isinstance(metadata, dict):
        raise ValueError(f"source installer metadata must be an object: {metadata_path}")
    if str(metadata.get("file") or "") != SOURCE_ARCHIVE:
        raise ValueError(f"source installer metadata file name mismatch: {metadata_path}")
    if str(metadata.get("sha256") or "").lower() != actual_digest:
        raise ValueError(f"source installer metadata SHA-256 mismatch: {metadata_path}")
    if int(metadata.get("size_bytes") or 0) != actual_size:
        raise ValueError(f"source installer metadata size mismatch: {metadata_path}")
    return {
        "file": SOURCE_ARCHIVE,
        "os": "POSIX",
        "arch": "source",
        "sha256": actual_digest,
        "size_bytes": actual_size,
        "recommended": False,
    }


def update_catalog(catalog_path: Path, rows: list[dict[str, Any]]) -> None:
    """Update checksum and size fields in the portal download catalog."""
    data = json.loads(catalog_path.read_text(encoding="utf-8"))
    downloads = data.setdefault("downloads", [])
    by_file = {
        str(row.get("file")): row
        for row in downloads
        if isinstance(row, dict) and row.get("file")
    }
    for row in rows:
        current = by_file.get(row["file"])
        if current is None:
            downloads.append(row)
            continue
        current["os"] = row["os"]
        current["arch"] = row["arch"]
        current["sha256"] = row["sha256"]
        current["size_bytes"] = row["size_bytes"]
    catalog_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory",
        default=str(ROOT / "dist" / "downloads"),
        help="directory containing client archives and metadata sidecars",
    )
    parser.add_argument(
        "--catalog",
        default=str(DEFAULT_CATALOG),
        help="portal download catalog to update",
    )
    parser.add_argument(
        "--output",
        default="",
        help="combined release catalog path (default: directory/client-release-catalog.json)",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="allow a subset of the four supported clients (local development only)",
    )
    args = parser.parse_args()

    directory = Path(args.directory).expanduser().resolve()
    catalog = Path(args.catalog).expanduser().resolve()
    output = (
        Path(args.output).expanduser().resolve()
        if args.output
        else directory / "client-release-catalog.json"
    )

    rows = collect(directory, allow_partial=args.allow_partial)
    source_row = source_installer_row(directory)
    if source_row is not None:
        rows.append(source_row)
    update_catalog(catalog, rows)
    release = {
        "version": 1,
        "generated_at": time.time(),
        "downloads": rows,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(release, indent=2) + "\n", encoding="utf-8")
    print(f"Collected {len(rows)} verified client archives")
    print(f"Portal catalog: {catalog}")
    print(f"Release catalog: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
