"""Configured project catalog for the RCR portal."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from ..util import WORKSPACE


_PROJECT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


@dataclass(frozen=True)
class SiteConfig:
    """Public-site identity and contribution destinations."""

    name: str = "RCR"
    tagline: str = ""
    description: str = ""
    matching_server_url: str = ""
    download_base_url: str = ""
    repository_url: str = ""
    issues_url: str = ""
    community_url: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "tagline": self.tagline,
            "description": self.description,
            "matching_server_url": self.matching_server_url,
            "download_base_url": self.download_base_url,
            "repository_url": self.repository_url,
            "issues_url": self.issues_url,
            "community_url": self.community_url,
        }


@dataclass(frozen=True)
class Download:
    """One downloadable native client archive."""

    file: str
    os: str
    arch: str
    sha256: str = ""
    size_bytes: int = 0
    recommended: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "os": self.os,
            "arch": self.arch,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "recommended": self.recommended,
        }


@dataclass(frozen=True)
class Project:
    """One allowlisted RCR project."""

    project_id: str
    title: str
    subtitle: str
    platform: str
    architecture: str
    manifest_path: Path
    matching_db_path: Path
    analysis_db_path: Path
    toolchain: str
    downloads: tuple[Download, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.project_id,
            "title": self.title,
            "subtitle": self.subtitle,
            "platform": self.platform,
            "architecture": self.architecture,
            "toolchain": self.toolchain,
            "downloads": [download.as_dict() for download in self.downloads],
        }


class CatalogError(ValueError):
    """The configured project catalog is invalid."""


def _safe_path(root: Path, value: str, field: str) -> Path:
    text = str(value or "").strip().replace("\\", "/")
    if not text:
        raise CatalogError(f"project is missing {field}")
    candidate = Path(text)
    if candidate.is_absolute():
        raise CatalogError(f"project {field} must be relative to the workspace")
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise CatalogError(f"project {field} escapes the workspace") from exc
    return resolved


def _site_url(value: Any, field: str, *, allow_loopback_http: bool = False) -> str:
    """Validate and normalize one URL published by the site configuration."""
    text = str(value or "").strip()
    if not text:
        return ""
    if any(character.isspace() for character in text):
        raise CatalogError(f"site {field} must not contain whitespace")
    if any(character in text for character in ('\\', '"', '<', '>', '`', '$')):
        raise CatalogError(f"site {field} contains an unsafe character")
    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise CatalogError(f"site {field} must be an http or https URL")
    if parsed.username is not None or parsed.password is not None:
        raise CatalogError(f"site {field} must not contain credentials")
    hostname = (parsed.hostname or "").lower()
    loopback = hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme == "http" and not (allow_loopback_http and loopback):
        raise CatalogError(f"site {field} must use HTTPS")
    return text.rstrip("/")


def _downloads(rows: Any, field: str) -> tuple[Download, ...]:
    if rows is None:
        return ()
    if not isinstance(rows, list):
        raise CatalogError(f"{field} must be a list")
    result = []
    for row in rows:
        if not isinstance(row, dict):
            raise CatalogError(f"invalid {field} entry")
        file_name = str(row.get("file") or "").strip()
        if not file_name or "/" in file_name or "\\" in file_name or file_name in {".", ".."}:
            raise CatalogError(f"invalid download file name: {file_name!r}")
        result.append(Download(
            file=file_name,
            os=str(row.get("os") or "Unknown"),
            arch=str(row.get("arch") or "unknown"),
            sha256=str(row.get("sha256") or ""),
            size_bytes=int(row.get("size_bytes") or 0),
            recommended=bool(row.get("recommended", False)),
        ))
    return tuple(result)


class Catalog:
    """An immutable allowlist of projects published by the portal."""

    def __init__(self, projects: list[Project], downloads: tuple[Download, ...] = (),
                 site: Optional[SiteConfig] = None) -> None:
        self._projects = {project.project_id: project for project in projects}
        self._downloads = downloads
        self._site = site or SiteConfig()

    @classmethod
    def load(cls, path: Path | str | None = None,
             *, workspace: Path | str | None = None) -> "Catalog":
        config_path = Path(path) if path else Path(__file__).with_name("projects.json")
        root = Path(workspace or WORKSPACE).expanduser().resolve()
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise CatalogError(f"cannot read project catalog {config_path}: {exc}") from exc
        rows = data.get("projects") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            raise CatalogError("project catalog must contain a projects list")

        projects: list[Project] = []
        seen: set[str] = set()
        for row in rows:
            if not isinstance(row, dict):
                raise CatalogError("project entries must be objects")
            project_id = str(row.get("id") or "").strip()
            if not _PROJECT_ID.fullmatch(project_id) or project_id in seen:
                raise CatalogError(f"invalid or duplicate project id: {project_id!r}")
            seen.add(project_id)
            projects.append(Project(
                project_id=project_id,
                title=str(row.get("title") or project_id),
                subtitle=str(row.get("subtitle") or ""),
                platform=str(row.get("platform") or ""),
                architecture=str(row.get("architecture") or ""),
                manifest_path=_safe_path(root, row.get("manifest_path"), "manifest_path"),
                matching_db_path=_safe_path(root, row.get("matching_db_path"), "matching_db_path"),
                analysis_db_path=_safe_path(root, row.get("analysis_db_path"), "analysis_db_path"),
                toolchain=str(row.get("toolchain") or ""),
                downloads=_downloads(row.get("downloads"), "downloads"),
            ))
        site_raw = data.get("site") if isinstance(data, dict) else {}
        if site_raw is None:
            site_raw = {}
        if not isinstance(site_raw, dict):
            raise CatalogError("site must be an object")
        site = SiteConfig(
            name=str(site_raw.get("name") or "RCR"),
            tagline=str(site_raw.get("tagline") or ""),
            description=str(site_raw.get("description") or ""),
            matching_server_url=_site_url(
                site_raw.get("matching_server_url"),
                "matching_server_url",
                allow_loopback_http=True,
            ),
            download_base_url=_site_url(
                site_raw.get("download_base_url")
                or site_raw.get("matching_server_url"),
                "download_base_url",
                allow_loopback_http=True,
            ),
            repository_url=_site_url(site_raw.get("repository_url"), "repository_url"),
            issues_url=_site_url(site_raw.get("issues_url"), "issues_url"),
            community_url=_site_url(site_raw.get("community_url"), "community_url"),
        )
        return cls(projects, _downloads(data.get("downloads"), "downloads"), site)

    def get(self, project_id: str) -> Optional[Project]:
        return self._projects.get(str(project_id or ""))

    def require(self, project_id: str) -> Project:
        project = self.get(project_id)
        if project is None:
            raise KeyError(f"unknown project: {project_id}")
        return project

    def projects(self) -> list[Project]:
        return list(self._projects.values())

    def downloads(self) -> tuple[Download, ...]:
        return self._downloads

    @property
    def site(self) -> SiteConfig:
        return self._site
