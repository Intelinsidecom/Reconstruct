#!/usr/bin/env python3
"""Fetch the portal's available project catalog for an AI coding agent.

The script is intentionally read-only: it requests the portal's public
``/api/projects`` endpoint and never sends credentials or starts a worker.
Remote portal URLs must use HTTPS; plain HTTP is accepted only for a
loopback development portal.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any
from urllib import error, request
from urllib.parse import urlsplit

DEFAULT_PORTAL_URL = "https://rcr.freblx.com"
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def portal_base_url(explicit: str = "") -> str:
    """Return a validated portal base URL."""
    raw = (
        explicit.strip()
        or os.environ.get("RCR_PORTAL_URL", "").strip()
        or DEFAULT_PORTAL_URL
    ).rstrip("/")
    parsed = urlsplit(raw)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("portal URL must use http or https")
    if not parsed.hostname:
        raise ValueError("portal URL must include a host")
    if parsed.username or parsed.password:
        raise ValueError("portal URL must not contain credentials")
    if parsed.scheme != "https" and parsed.hostname.lower() not in LOOPBACK_HOSTS:
        raise ValueError("remote portal URLs must use HTTPS")
    return raw


def fetch_projects(portal_url: str = "", timeout: float = 30.0) -> list[dict[str, Any]]:
    """Fetch and validate the available project records from a portal."""
    base = portal_base_url(portal_url)
    url = f"{base}/api/projects"
    req = request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "rcr-agent-project-fetcher/1",
        },
    )
    try:
        with request.urlopen(req, timeout=timeout) as response:
            payload = json.load(response)
    except error.HTTPError as exc:
        raise RuntimeError(f"portal returned HTTP {exc.code}: {url}") from exc
    except error.URLError as exc:
        raise RuntimeError(f"could not fetch portal project catalog: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError("portal project catalog is not valid JSON") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("projects"), list):
        raise RuntimeError("portal project catalog has no projects list")

    projects: list[dict[str, Any]] = []
    for item in payload["projects"]:
        if not isinstance(item, dict):
            raise RuntimeError("portal project catalog contains an invalid project")
        project_id = str(item.get("id") or "").strip()
        if not project_id:
            raise RuntimeError("portal project catalog contains a project without an id")
        project = dict(item)
        project["id"] = project_id
        projects.append(project)
    return projects


def format_projects(projects: list[dict[str, Any]]) -> str:
    """Format project records for an agent to present to the user."""
    if not projects:
        return "No projects are currently available."

    id_width = max(4, max(len(str(project["id"])) for project in projects))
    title_width = max(5, max(len(str(project.get("title") or project["id"]))
                              for project in projects))
    lines = [
        f"{'ID'.ljust(id_width)}  {'TITLE'.ljust(title_width)}  PLATFORM  ARCH",
        f"{'-' * id_width}  {'-' * title_width}  --------  ----",
    ]
    for project in projects:
        project_id = str(project["id"])
        title = str(project.get("title") or project_id)
        platform = str(project.get("platform") or "-")
        architecture = str(project.get("architecture") or "-")
        lines.append(
            f"{project_id.ljust(id_width)}  {title.ljust(title_width)}  "
            f"{platform.ljust(8)}  {architecture}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fetch the available RCR projects from a read-only portal."
    )
    parser.add_argument(
        "--portal",
        default="",
        help=(
            "portal base URL (defaults to RCR_PORTAL_URL, then "
            f"{DEFAULT_PORTAL_URL})"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="request timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the project records as JSON instead of a table",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        projects = fetch_projects(args.portal, timeout=args.timeout)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(projects, indent=2, ensure_ascii=False))
    else:
        print(format_projects(projects))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
