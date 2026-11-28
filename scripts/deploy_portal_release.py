"""Install a verified native-client release into a portal download directory.

CI produces the four native archives, checksum sidecars, metadata sidecars,
``client-release-catalog.json``, and an updated ``projects.json``.  This
script verifies that bundle and installs it atomically where the portal can
serve it.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
from pathlib import Path
from types import ModuleType


ROOT = Path(__file__).resolve().parents[1]
COLLECTOR_PATH = ROOT / "scripts" / "collect_client_releases.py"


def _load_collector() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "rcr_collect_client_releases", COLLECTOR_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load release collector: {COLLECTOR_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _atomic_copy(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    shutil.copyfile(source, temporary)
    os.replace(temporary, destination)


def _validate_catalog(path: Path, rows: list[dict[str, object]]) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    downloads = {
        str(row.get("file")): row
        for row in data.get("downloads", [])
        if isinstance(row, dict) and row.get("file")
    }
    for row in rows:
        current = downloads.get(str(row["file"]))
        if current is None:
            raise ValueError(f"portal catalog is missing {row['file']}")
        if current.get("sha256") != row["sha256"]:
            raise ValueError(f"portal catalog checksum mismatch for {row['file']}")
        if int(current.get("size_bytes") or 0) != int(row["size_bytes"]):
            raise ValueError(f"portal catalog size mismatch for {row['file']}")


def deploy(source: Path, destination: Path, catalog: Path) -> list[Path]:
    """Verify and deploy a complete client release."""
    collector = _load_collector()
    rows = collector.collect(source, allow_partial=False)
    source_catalog = source / "projects.json"
    if not source_catalog.is_file():
        raise ValueError(f"release catalog is missing: {source_catalog}")
    _validate_catalog(source_catalog, rows)

    destination.mkdir(parents=True, exist_ok=True)
    installed = []
    for file_name in collector.EXPECTED_CLIENTS:
        stem = Path(file_name).stem
        for suffix in (".zip", ".sha256", ".json"):
            source_file = source / (stem + suffix)
            if not source_file.is_file():
                raise ValueError(f"release file is missing: {source_file}")
            destination_file = destination / source_file.name
            _atomic_copy(source_file, destination_file)
            installed.append(destination_file)

    release_catalog = source / "client-release-catalog.json"
    if release_catalog.is_file():
        destination_file = destination / release_catalog.name
        _atomic_copy(release_catalog, destination_file)
        installed.append(destination_file)

    # The one-line installer is hosted beside the native releases.  Older CI
    # bundles do not contain it, so deployment stays backwards compatible.
    for source_file in sorted(source.glob("rcr-source.tar.gz*")) + [
            source / "rcr-source.json"]:
        if source_file.is_file():
            destination_file = destination / source_file.name
            _atomic_copy(source_file, destination_file)
            installed.append(destination_file)

    destination_file = destination / "projects.json"
    _atomic_copy(source_catalog, destination_file)
    installed.append(destination_file)
    _atomic_copy(source_catalog, catalog)
    installed.append(catalog)
    return installed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        default=str(ROOT / "dist" / "downloads"),
        help="verified CI release bundle directory",
    )
    parser.add_argument(
        "--destination",
        default=str(ROOT / "dist" / "downloads"),
        help="portal download directory",
    )
    parser.add_argument(
        "--catalog",
        default=str(ROOT / "rcr" / "web" / "projects.json"),
        help="portal catalog to update",
    )
    args = parser.parse_args()

    source = Path(args.source).expanduser().resolve()
    destination = Path(args.destination).expanduser().resolve()
    catalog = Path(args.catalog).expanduser().resolve()
    installed = deploy(source, destination, catalog)
    print(f"Deployed {len(installed)} verified portal release files")
    print(f"Portal downloads: {destination}")
    print(f"Portal catalog: {catalog}")
    print(f"Start with: rcr web --download-dir {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
