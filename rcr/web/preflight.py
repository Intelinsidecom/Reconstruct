"""Readiness checks shown before the portal starts a local worker."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from ..platform_info import detect_host
from ..util import (
    CONFIG_HOME, DEFAULT_SERVER_URL, TOOLCHAIN_ROOT, WORKSPACE, env_bool,
)
from ..verify.toolchain_resolver import load_toolchain, smoke_test
from .catalog import Project
from .progress import project_progress


def _workflow_config_path() -> Path:
    directory = Path(os.environ.get("RCR_CONFIG_DIR", CONFIG_HOME)).expanduser()
    return directory / "workflow_config.json"


def _client_config_path() -> Path:
    directory = Path(os.environ.get("RCR_CONFIG_DIR", CONFIG_HOME)).expanduser()
    return directory / "client_config.json"


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def matching_server_settings() -> dict[str, Any]:
    """Return the matching-server URL and TLS policy used by portal workers.

    The same settings are used for readiness checks and for the command that
    the portal starts, so a worker cannot silently connect to a different
    server than the one that passed preflight.
    """
    path = _client_config_path()
    data = _read_json(path)
    url = str(os.environ.get("RCR_SERVER") or data.get("server_url") or
              DEFAULT_SERVER_URL).rstrip("/")
    if "RCR_VERIFY_SSL" in os.environ:
        verify_ssl = env_bool("RCR_VERIFY_SSL", False)
    else:
        verify_ssl = bool(data.get("verify_ssl"))
    return {
        "url": url,
        "verify_ssl": verify_ssl,
        "config_path": str(path),
    }


def _provider_check() -> dict[str, Any]:
    path = _workflow_config_path()
    data = _read_json(path)
    provider_id = str(data.get("default_provider") or "")
    providers = data.get("providers") or {}
    provider = providers.get(provider_id) or {}
    if not isinstance(provider, dict):
        provider = {}
    api_key = str(provider.get("api_key") or "").strip()
    if api_key.lower().startswith("env:"):
        api_key = os.environ.get(api_key[4:], "").strip()
    model = str(provider.get("model") or "").strip()
    kind = str(provider.get("provider") or provider_id)
    configured = bool(provider_id and model)
    if kind == "ollama":
        key_ready = True
    else:
        key_ready = bool(api_key)
    sdk = ""
    if kind == "anthropic":
        sdk = "anthropic"
    elif kind:
        sdk = "openai"
    sdk_ready = True
    if sdk:
        sdk_ready = importlib.util.find_spec(sdk) is not None
    ready = configured and key_ready and sdk_ready
    message = "Provider is configured."
    if not provider_id:
        message = "Choose an LLM provider in Setup."
    elif not model:
        message = "Choose a model for the provider in Setup."
    elif not key_ready:
        message = "Add an API key (or set its environment variable) in Setup."
    elif not sdk_ready:
        message = f"Install the {sdk} Python package for this provider."
    return {
        "id": "provider",
        "label": "LLM provider",
        "ready": ready,
        "message": message,
        "provider": provider_id,
        "model": model,
        "api_key_present": key_ready,
        "sdk": sdk,
        "sdk_ready": sdk_ready,
        "config_path": str(path),
    }


def _server_check() -> dict[str, Any]:
    path = _client_config_path()
    data = _read_json(path)
    settings = matching_server_settings()
    url = str(settings["url"])
    verify_ssl = bool(settings["verify_ssl"])
    ready = False
    message = "Matching server is not reachable."
    try:
        context = (
            ssl.create_default_context()
            if verify_ssl else ssl._create_unverified_context()
        )
        request = urllib.request.Request(url + "/health", method="GET")
        with urllib.request.urlopen(request, timeout=2, context=context) as response:
            ready = 200 <= response.status < 300
        if ready:
            message = "Matching server is reachable."
    except Exception as exc:
        message = f"Matching server is not reachable: {exc}"
    return {
        "id": "matching_server",
        "label": "Matching server",
        "ready": ready,
        "message": message,
        "url": url,
        "tls_verified": verify_ssl,
        "worker_configured": bool(data.get("worker_id") and data.get("token")),
        "config_path": str(path),
    }


def _toolchain_check(project: Project) -> dict[str, Any]:
    host = detect_host()
    root = TOOLCHAIN_ROOT / project.toolchain
    legacy_root = WORKSPACE / "toolchains" / project.toolchain
    if not root.exists() and legacy_root.exists():
        root = legacy_root
    ready = False
    message = f"Toolchain {project.toolchain} is not installed."
    if root.exists():
        try:
            resolved = load_toolchain(root, platform=host.ndk_prebuilt or host.key)
            test = smoke_test(resolved, timeout=15)
            ready = bool(test.get("ok"))
            message = ("Toolchain compiler is ready." if ready else
                       "Toolchain files exist, but the compiler test failed: " +
                       str(test.get("error") or "unknown error"))
            if not ready and host.rosetta_required:
                message += (
                    ". Install Rosetta 2 to run the Intel macOS NDK r10e "
                    "compiler on Apple Silicon")
        except Exception as exc:
            message = f"Toolchain is invalid: {exc}"
    return {
        "id": "toolchain",
        "label": "Compiler toolchain",
        "ready": ready,
        "message": message,
        "platform": host.key,
        "package_platform": host.ndk_prebuilt,
        "package": project.toolchain,
        "path": str(root),
        "rosetta_required": host.rosetta_required,
    }


def _project_check(project: Project) -> dict[str, Any]:
    progress = project_progress(project)
    ready = bool(progress.get("consistent"))
    message = "Project data is consistent."
    if not ready:
        message = "; ".join(progress.get("warnings") or ["Project data needs attention."])
    return {
        "id": "project",
        "label": "Project data",
        "ready": ready,
        "message": message,
        "total": progress.get("total", 0),
        "warnings": progress.get("warnings", []),
    }


def preflight(project: Project) -> dict[str, Any]:
    """Return all readiness checks for one configured project."""
    free = shutil.disk_usage(WORKSPACE).free
    disk_ready = free >= 512 * 1024 * 1024
    checks = [
        _project_check(project),
        _provider_check(),
        _server_check(),
        _toolchain_check(project),
        {
            "id": "disk",
            "label": "Free disk space",
            "ready": disk_ready,
            "message": (f"{free / 1024 / 1024 / 1024:.1f} GiB free" if disk_ready
                        else "At least 512 MiB of free space is required."),
            "free_bytes": free,
        },
    ]
    return {
        "project_id": project.project_id,
        "ready": all(check.get("ready") for check in checks),
        "checks": checks,
    }
