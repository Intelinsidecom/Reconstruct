"""Filesystem layout, paths and small shared helpers."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable, TypeVar

T = TypeVar("T")

# The source-tree root: rcr/rcr/util/__init__.py -> rcr/rcr/util -> rcr/rcr -> rcr
ROOT = Path(__file__).resolve().parent.parent.parent

# Public matching server.  It is an HTTPS API over TCP; local deployments can
# still override it with RCR_SERVER, --server, or a saved client config.
DEFAULT_SERVER_URL = "https://rcrserver.freblx.com:443"


def workspace_root() -> Path:
    """Return the portable workspace root.

    A source checkout keeps its data beside the package.  Installed and
    packaged clients have no meaningful checkout root, so they use
    ``RCR_WORKSPACE`` when it is set and the current directory otherwise.
    """
    configured = os.environ.get("RCR_WORKSPACE", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    if (ROOT / "pyproject.toml").exists():
        return ROOT
    return Path.cwd().resolve()


def rcr_home() -> Path:
    """Return the per-user RCR state directory."""
    configured = os.environ.get("RCR_HOME", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return Path.home() / ".rcr"


def _state_dir(name: str, env_name: str) -> Path:
    configured = os.environ.get(env_name, "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return rcr_home() / name


def env_bool(name: str, default: bool = False) -> bool:
    """Read a boolean environment variable.

    ``true``, ``yes``, ``on``, and ``1`` are true; ``false``, ``no``,
    ``off``, and ``0`` are false.  Unknown or empty values use *default*.
    """
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return bool(default)
    if raw in {"true", "yes", "on", "1"}:
        return True
    if raw in {"false", "no", "off", "0"}:
        return False
    return bool(default)


def toolchain_root() -> Path:
    """Return the one toolchain cache root used by every RCR component.

    ``RCR_TOOLCHAINS`` is the supported variable.  ``RCR_TOOLCHAIN_CACHE``
    remains a fallback alias for older installations, but both the puller
    and worker now resolve against this same root.
    """
    configured = os.environ.get("RCR_TOOLCHAINS", "").strip()
    if not configured:
        configured = os.environ.get("RCR_TOOLCHAIN_CACHE", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return rcr_home() / "toolchains"


WORKSPACE = workspace_root()
WORK = WORKSPACE / "work"
OUT = WORKSPACE / "out"
CLIENTS = WORKSPACE / "clients"
TOOLS = WORKSPACE / "tools"
CONFIG_HOME = rcr_home()
TOOLCHAIN_ROOT = toolchain_root()
SCRATCH_ROOT = _state_dir("scratch", "RCR_SCRATCH")
PROJECT_CACHE = _state_dir("projects", "RCR_PROJECTS")
LOG_ROOT = _state_dir("logs", "RCR_LOGS")


def client_dir(name: str) -> Path:
    """work/<client>/ - analysis products for one client binary."""
    return WORK / name


def out_dir(name: str) -> Path:
    """out/<client>/ - human-facing reports and reconstructed source."""
    return OUT / name


def ensure(*paths: Path) -> None:
    for path in paths:
        path.mkdir(parents=True, exist_ok=True)


def slug(text: str) -> str:
    """A filesystem-safe short name for a path."""
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", str(text).strip())
    return text.strip("._") or "unnamed"


def as_int_address(value: Any) -> int:
    """Accept '00401000', '0x401000', 0x401000, or '' and return an int."""
    if value is None or isinstance(value, bool):
        raise ValueError("not an address: %r" % (value,))
    if isinstance(value, int):
        return value
    text = str(value).strip().lower()
    if text in ("", "-", "0"):
        return 0
    if text.startswith("0x"):
        text = text[2:]
    return int(text, 16)


def fmt_address(value: int) -> str:
    """Canonical 8-digit lowercase hex, the same shape roc used."""
    return "%08x" % (value & 0xFFFFFFFF)


# --- JSON helpers -----------------------------------------------------------------
# Everything rcr writes into work/ is JSON or JSONL so it can be inspected with
# notepad, grep or jq, and so a crash never costs more than one line.


def dumps(obj: Any, **kwargs: Any) -> str:
    kwargs.setdefault("ensure_ascii", False)
    kwargs.setdefault("sort_keys", False)
    kwargs.setdefault("separators", (",", ":"))
    return json.dumps(obj, default=_default, **kwargs)


def _default(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (set, frozenset, tuple)):
        return list(value)
    if hasattr(value, "as_dict"):
        return value.as_dict()
    raise TypeError("not JSON serialisable: %r" % (type(value),))


def loads(text: str) -> Any:
    return json.loads(text)


def read_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def write_json(path: Path, obj: Any, indent: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(dumps(obj, indent=indent), encoding="utf-8")
    os.replace(tmp, path)


def read_jsonl(path: Path) -> Iterable[dict]:
    """One JSON object per line. A missing file is an empty stream."""
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", buffering=1 << 20) as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue


def write_jsonl(path: Path, rows: Iterable[dict]) -> int:
    """Write rows atomically (temp + replace). Returns the row count."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    count = 0
    with tmp.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(dumps(row))
            handle.write("\n")
            count += 1
    os.replace(tmp, path)
    return count


def append_jsonl(path: Path, row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(dumps(row))
        handle.write("\n")


def size_mb(n: int) -> str:
    return "%.1f MB" % (n / (1024 * 1024))


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024.0 or unit == "GB":
            return "%.1f %s" % (n, unit)
        n /= 1024.0
    return "%.1f GB" % n
