"""Portable ``rcr://`` links for launching targeted matching work.

The public portal never executes a worker.  After its contribution page has
loaded, JavaScript can ask the operating system to open the native RCR client
through the custom-URL protocol.  This module defines and validates that small
link format so the portal and the client agree on one strict contract.

The supported form is::

    rcr://work?project=<project>&addr=<eight-hex-digits>&server=<url>

``addr`` is optional (the worker then processes the project's queue), while
``project`` is required.  Portal-generated links omit ``server`` so the native
client stays pinned to its configured matching server.  A server value is
accepted only for strict link validation and never changes that origin.  A
remote server must use HTTPS; plain HTTP is accepted only for a loopback host.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit


PROTOCOL_SCHEME = "rcr"
PROTOCOL_ACTION = "work"

_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ADDRESS_RE = re.compile(r"^[0-9A-Fa-f]{8}$")
_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}


@dataclass(frozen=True)
class WorkLaunch:
    """One validated request to start the native matching worker."""

    project: str
    address: str = ""
    server: str = ""
    verify_ssl: Optional[bool] = None


def normalize_project(value: str) -> str:
    """Return a safe project identifier or raise ``ValueError``."""
    project = str(value or "").strip()
    if not _PROJECT_RE.fullmatch(project):
        raise ValueError(
            "invalid RCR project identifier; use letters, numbers, '.', '_' "
            "or '-'")
    return project


def normalize_address(value: str, *, required: bool = False) -> str:
    """Return a canonical eight-digit function address.

    An empty optional address means that the worker should process the whole
    project queue.  Invalid non-empty values are rejected rather than being
    silently replaced with a generated or random target.
    """
    address = str(value or "").strip().lower()
    if not address:
        if required:
            raise ValueError(
                "a function address must contain exactly eight hexadecimal digits")
        return ""
    if address.startswith("0x"):
        address = address[2:]
    if not _ADDRESS_RE.fullmatch(address):
        raise ValueError(
            "invalid function address; expected exactly eight hexadecimal digits")
    return address


def _is_loopback(hostname: str) -> bool:
    host = str(hostname or "").strip().lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def normalize_server(value: str) -> str:
    """Return a safe HTTP(S) matching-server URL or raise ``ValueError``."""
    server = str(value or "").strip().rstrip("/")
    if not server:
        return ""
    if any(character.isspace() for character in server):
        raise ValueError("matching server URL must not contain whitespace")
    parsed = urlsplit(server)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("matching server URL must use HTTP or HTTPS")
    if not parsed.hostname:
        raise ValueError("matching server URL must include a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("matching server URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("matching server URL must not contain a query or fragment")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("matching server URL has an invalid port") from exc
    if parsed.scheme.lower() == "http" and not _is_loopback(parsed.hostname):
        raise ValueError("remote matching servers must use HTTPS")
    return server


def server_origin(value: str) -> tuple[str, str, int]:
    """Return the credential boundary for one matching-server URL."""
    parsed = urlsplit(normalize_server(value))
    scheme = parsed.scheme.lower()
    default_port = 443 if scheme == "https" else 80
    return (
        scheme,
        str(parsed.hostname or "").lower(),
        parsed.port or default_port,
    )


def server_identity(value: str) -> tuple[str, str, int, str]:
    """Return the canonical origin and base path for one server URL."""
    parsed = urlsplit(normalize_server(value))
    scheme, hostname, port = server_origin(value)
    return (scheme, hostname, port, parsed.path.rstrip("/"))


def is_loopback_server(value: str) -> bool:
    """Return whether *value* names a loopback HTTP(S) server."""
    parsed = urlsplit(normalize_server(value))
    return _is_loopback(str(parsed.hostname or ""))


def build_work_link(
    project: str,
    address: str = "",
    *,
    server: str = "",
    verify_ssl: Optional[bool] = None,
) -> str:
    """Build a validated ``rcr://work`` launch URL."""
    values = {
        "project": normalize_project(project),
    }
    normalized_address = normalize_address(address)
    if normalized_address:
        values["addr"] = normalized_address
    normalized_server = normalize_server(server)
    if normalized_server:
        values["server"] = normalized_server
    if verify_ssl is not None:
        if (normalized_server and not is_loopback_server(normalized_server)
                and not verify_ssl):
            raise ValueError(
                "TLS certificate verification cannot be disabled for a "
                "remote matching server")
        values["verify_ssl"] = "true" if verify_ssl else "false"
    return f"{PROTOCOL_SCHEME}://{PROTOCOL_ACTION}?{urlencode(values)}"


def parse_work_link(value: str) -> WorkLaunch:
    """Parse and validate one ``rcr://work`` launch URL."""
    raw = str(value or "").strip()
    parsed = urlsplit(raw)
    if parsed.scheme.lower() != PROTOCOL_SCHEME:
        raise ValueError("RCR link must use the rcr:// scheme")
    if parsed.netloc.lower() != PROTOCOL_ACTION:
        raise ValueError("RCR link action must be 'work'")
    if parsed.path not in {"", "/"}:
        raise ValueError("RCR work links cannot contain a path")
    if parsed.fragment:
        raise ValueError("RCR work links cannot contain a fragment")

    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    project = query.get("project", "")
    if not project:
        raise ValueError("RCR work link is missing a project")
    address = normalize_address(query.get("addr", ""))
    server = normalize_server(query.get("server", ""))

    verify_ssl: Optional[bool] = None
    raw_verify = str(query.get("verify_ssl", "")).strip().lower()
    if raw_verify:
        if raw_verify in _TRUE_VALUES:
            verify_ssl = True
        elif raw_verify in _FALSE_VALUES:
            verify_ssl = False
        else:
            raise ValueError("RCR link verify_ssl must be true or false")
    if (server and not is_loopback_server(server)
            and verify_ssl is False):
        raise ValueError(
            "TLS certificate verification cannot be disabled for a remote "
            "matching server")

    return WorkLaunch(
        project=normalize_project(project),
        address=address,
        server=server,
        verify_ssl=verify_ssl,
    )
