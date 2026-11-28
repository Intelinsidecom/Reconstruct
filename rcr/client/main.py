"""RCR Matching Client - Command-line client for the matching server."""

import os
import json
import time
import hashlib
import re
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Optional, List, Dict, Any
from dataclasses import dataclass, fields

import requests

from .. import matching
from .. import verify
from ..store import connect as store_connect
from ..platform.pe import PEImage
from ..util import (
    fmt_address, as_int_address, out_dir, CONFIG_HOME, DEFAULT_SERVER_URL,
    env_bool,
)
from ..verify import find_source_file
from ..work_protocol import (
    is_loopback_server, normalize_server, parse_work_link, server_origin,
)

# ──────────────────────────────────────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────────────────────────────────────

DEFAULT_SERVER = DEFAULT_SERVER_URL
DEFAULT_PROJECT = "mcpe0132_ax86"
CONFIG_DIR = Path(os.environ.get("RCR_CONFIG_DIR", CONFIG_HOME)).expanduser().resolve()
CONFIG_FILE = CONFIG_DIR / "client_config.json"
CERT_FILE = CONFIG_DIR / "server.crt"  # For verifying server cert


def _client_config_data() -> dict:
    """Read the saved client configuration."""
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def resolve_project_name(explicit: Optional[str] = None) -> str:
    """Resolve the project to work on.

    Precedence is the explicit command-line value, ``RCR_PROJECT``, the
    project selected by an earlier run, and finally the initial portal
    project.  This lets ``rcr work`` run without repeating the project name.
    """
    if explicit is not None and str(explicit).strip():
        return str(explicit).strip()
    environment = os.environ.get("RCR_PROJECT", "").strip()
    if environment:
        return environment
    saved = str(_client_config_data().get("client_name") or "").strip()
    if saved and not normalize_function_address(saved):
        return saved
    return DEFAULT_PROJECT


def resolve_server_url(explicit: Optional[str] = None) -> str:
    """Resolve and validate the matching-server URL.

    Precedence is explicit command-line value, ``RCR_SERVER``, the URL saved
    by ``setup``, and finally the local default.  This keeps an explicit
    portal/CLI choice from being replaced by an older saved configuration.
    Plain HTTP is accepted only for a loopback server.
    """
    if explicit is not None and str(explicit).strip():
        return normalize_server(str(explicit))
    environment = os.environ.get("RCR_SERVER", "").strip()
    if environment:
        return normalize_server(environment)
    saved = str(_client_config_data().get("server_url") or "").strip()
    if saved:
        return normalize_server(saved)
    return normalize_server(DEFAULT_SERVER)


_FUNCTION_ADDRESS_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{8})$")
_USERNAME_CHARS_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9 _-]{1,30})[A-Za-z0-9]$")


def valid_public_username(value: str) -> str:
    """Return *value* if the server would accept it, else a safe fallback.

    Older configs stored host-based display names which can be too long or
    contain characters the public leaderboard does not allow.  Those names
    must not prevent an existing token from being reused.
    """
    name = re.sub(r"\s+", " ", str(value or "")).strip()
    if 3 <= len(name) <= 32 and _USERNAME_CHARS_RE.fullmatch(name):
        return name
    return f"anon-{uuid.uuid4().hex[:10]}"


def normalize_function_address(value: Optional[str]) -> str:
    """Return a canonical eight-digit function address, or an empty string.

    RCR's matching database stores Android x86 function addresses as exactly
    eight hexadecimal digits.  A project name is never interpreted as an
    address unless it has that exact shape.
    """
    token = str(value or "").strip()
    match = _FUNCTION_ADDRESS_RE.fullmatch(token)
    return match.group(1).lower() if match else ""


def resolve_work_target(project_or_address: Optional[str] = None,
                        explicit_address: Optional[str] = None) -> tuple[str, str]:
    """Resolve a work command's project and optional target function.

    A positional eight-digit hexadecimal value is a function address.  Its
    project still follows the normal explicit/environment/saved/default
    precedence.  A non-address positional value remains an explicit project
    name.  ``--addr`` can combine an explicit project with one target.
    """
    positional = str(project_or_address or "").strip()
    address = normalize_function_address(explicit_address)
    raw_address = str(explicit_address or "").strip()
    if raw_address and not address:
        raise ValueError(
            f"invalid function address {raw_address!r}; expected eight "
            "hexadecimal digits")

    positional_address = normalize_function_address(positional)
    if positional_address:
        if address and address != positional_address:
            raise ValueError(
                "the positional function address and --addr select different "
                "functions")
        address = positional_address
        positional = ""

    project = positional or resolve_project_name()
    return project, address


def translate_protocol_argv(
        argv: list[str], configured_server: Optional[str] = None,
) -> Optional[list[str]]:
    """Translate an ``rcr://work`` URL into normal client arguments.

    ``None`` means that *argv* is not a protocol launch and should be parsed
    normally.  Protocol launches are converted to the existing ``work``
    command, so they use exactly the same target resolution and verification
    path as a command-line invocation.

    A protocol link can never change the matching-server origin.  The server
    value in the link is validated, but the native client remains pinned to
    its configured server so an untrusted page cannot redirect a saved worker
    token to another origin.  Remote HTTPS servers always use certificate
    verification.
    """
    values = list(argv or [])
    if not values or not values[0].strip().lower().startswith("rcr://"):
        return None
    if len(values) != 1:
        raise ValueError("an RCR protocol launch accepts exactly one URL")
    launch = parse_work_link(values[0])
    effective_server = normalize_server(
        resolve_server_url() if configured_server is None
        else configured_server)
    translated: list[str] = ["--server", effective_server]
    if not is_loopback_server(effective_server):
        translated.append("--verify-ssl")
    elif launch.verify_ssl is not None:
        translated.append(
            "--verify-ssl" if launch.verify_ssl else "--no-verify-ssl")
    translated.extend(["work", launch.project])
    if launch.address:
        translated.extend(["--addr", launch.address])
    return translated

# ──────────────────────────────────────────────────────────────────────────────
# Data Classes
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class WorkerConfig:
    worker_id: str
    token: str
    server_url: str
    name: str = ""
    client_name: str = ""
    verify_ssl: Optional[bool] = None
    username: str = ""
    username_chosen: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> "WorkerConfig":
        """Load a saved identity, tolerating older configs without a username.

        A legacy display name is never treated as a chosen public name: the
        next interactive run must let the client pick one.
        """
        data = dict(data or {})
        data["username"] = str(data.get("username") or "")
        data["username_chosen"] = bool(data.get("username_chosen", False))
        allowed = {field.name for field in fields(cls)}
        return cls(**{key: value for key, value in data.items()
                      if key in allowed})



class FunctionInfo:
    """Flexible function info container that accepts any fields."""
    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)
    
    def __repr__(self):
        return f"FunctionInfo(addr={getattr(self, 'addr', 'N/A')}, name={getattr(self, 'name', 'N/A')}, status={getattr(self, 'status', 'N/A')}, score={getattr(self, 'score', 'N/A')})"


# ──────────────────────────────────────────────────────────────────────────────
# Client Core
# ──────────────────────────────────────────────────────────────────────────────

class MatchingClient:
    """Client for RCR Matching Server."""

    def __init__(self, server_url: Optional[str] = None,
                 verify_ssl: Optional[bool] = None,
                 cert_path: Optional[Path] = None, timeout: int = 30):
        self.server_url = resolve_server_url(server_url)
        self.cert_path = cert_path
        self.timeout = timeout
        self.verify_ssl = (
            env_bool("RCR_VERIFY_SSL", False)
            if verify_ssl is None else bool(verify_ssl)
        )
        self.session = requests.Session()
        self._apply_ssl_setting()
        self.worker: Optional[WorkerConfig] = None
        self.client_name: Optional[str] = None

    def _apply_ssl_setting(self) -> None:
        """Apply the selected certificate policy to the HTTP session."""
        if self.cert_path and self.cert_path.exists():
            self.session.verify = str(self.cert_path)
        else:
            self.session.verify = bool(self.verify_ssl)

    def set_verify_ssl(self, verify_ssl: Optional[bool]) -> None:
        """Set certificate verification, using the environment default if unset."""
        self.verify_ssl = (
            env_bool("RCR_VERIFY_SSL", False)
            if verify_ssl is None else bool(verify_ssl)
        )
        self._apply_ssl_setting()

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.worker and self.worker.token:
            headers["Authorization"] = f"Bearer {self.worker.token}"
        return headers

    def _request(self, method: str, path: str, **kwargs) -> Dict:
        url = f"{self.server_url}{path}"
        headers = self._headers()
        kwargs.setdefault("headers", {}).update(headers)
        kwargs.setdefault("timeout", self.timeout)

        resp = self.session.request(method, url, **kwargs)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise Exception(f"HTTP {resp.status_code}: {detail}")
        return resp.json() if resp.content else {}

    # ──────────────────────────────────────────────────────────────────────────
    # Worker Management
    # ──────────────────────────────────────────────────────────────────────────

    def register_worker(self, worker_id: str, name: str,
                        capabilities: List[str] = None,
                        *, token: str = "", username: str = "",
                        chosen: bool = True) -> WorkerConfig:
        """Register this worker, preserving a saved token when supplied."""
        public_name = username or name
        resp = self._request("POST", "/api/worker/register", json={
            "worker_id": worker_id,
            "name": name,
            "username": public_name,
            "token": token,
            "capabilities": capabilities or [],
        })
        self.worker = WorkerConfig(
            worker_id=worker_id,
            token=resp["token"],
            server_url=self.server_url,
            name=resp.get("username", public_name),
            verify_ssl=self.verify_ssl,
            username=resp.get("username", public_name),
            username_chosen=bool(chosen),
        )
        self._save_config()
        return self.worker

    def load_config(self) -> bool:
        """Load saved worker config only for the current server origin."""
        if CONFIG_FILE.exists():
            data = json.loads(CONFIG_FILE.read_text())
            saved_server = str(data.get("server_url") or "").strip()
            try:
                same_origin = (
                    bool(saved_server)
                    and server_origin(saved_server)
                    == server_origin(self.server_url))
            except ValueError:
                same_origin = False
            if not same_origin:
                self.worker = None
                return False
            self.worker = WorkerConfig.from_dict(data)
            return True
        return False

    def _save_config(self):
        """Save worker config."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        if self.worker:
            CONFIG_FILE.write_text(json.dumps({
                "worker_id": self.worker.worker_id,
                "token": self.worker.token,
                "server_url": self.worker.server_url,
                "name": self.worker.name,
                "client_name": self.worker.client_name,
                "verify_ssl": self.worker.verify_ssl,
                "username": self.worker.username or self.worker.name,
                "username_chosen": bool(self.worker.username_chosen),
            }, indent=2))

    def heartbeat(self) -> bool:
        """Send heartbeat to keep lease alive."""
        if not self.worker:
            return False
        try:
            self._request("POST", "/api/worker/heartbeat")
            return True
        except Exception:
            return False

    # ──────────────────────────────────────────────────────────────────────────
    # Client Selection
    # ──────────────────────────────────────────────────────────────────────────

    def set_client(self, client_name: str):
        """Set the target client for operations."""
        self.client_name = client_name
        if self.worker is not None:
            self.worker.client_name = client_name
            self._save_config()

    def get_stats(self) -> Dict:
        """Get matching statistics."""
        if not self.client_name:
            raise Exception("No client selected. Use set_client() first.")
        return self._request("GET", f"/api/client/{self.client_name}/stats")

    def get_manifest(self) -> Dict:
        """Get the exported project manifest."""
        if not self.client_name:
            raise Exception("No client selected. Use set_client() first.")
        return self._request("GET", f"/api/client/{self.client_name}/manifest")

    def list_functions(self, status: str = None, owner: str = None, band: str = None, limit: int = 50) -> List[FunctionInfo]:
        """List functions with filters."""
        if not self.client_name:
            raise Exception("No client selected.")
        params = {"limit": limit}
        if status: params["status"] = status
        if owner: params["owner"] = owner
        if band: params["band"] = band
        resp = self._request("GET", f"/api/client/{self.client_name}/functions", params=params)
        return [FunctionInfo(**f) for f in resp.get("functions", [])]

    def get_function(self, addr: str) -> Dict:
        """Get full function details including pseudo/asm/src."""
        if not self.client_name:
            raise Exception("No client selected.")
        return self._request("GET", f"/api/client/{self.client_name}/function/{addr}")

    def classify_linker_generated(self) -> Dict:
        """Ask the server to classify unsupported linker-generated targets."""
        if not self.client_name or not self.worker:
            raise Exception("Client and worker must be set.")
        return self._request(
            "POST",
            f"/api/client/{self.client_name}/classify-linker-generated",
            json={"worker_id": self.worker.worker_id},
        )

    def classify_trivial_stubs(self) -> Dict:
        """Ask the server to skip compiler-generated trivial return stubs."""
        if not self.client_name or not self.worker:
            raise Exception("Client and worker must be set.")
        return self._request(
            "POST",
            f"/api/client/{self.client_name}/classify-trivial-stubs",
            json={"worker_id": self.worker.worker_id},
        )

    # ──────────────────────────────────────────────────────────────────────────
    # Function Operations
    # ──────────────────────────────────────────────────────────────────────────

    def claim(self, addr: str, lease_hours: float = 2.0) -> Dict:
        """Claim a function for work."""
        if not self.client_name or not self.worker:
            raise Exception("Client and worker must be set.")
        resp = self._request("POST", f"/api/client/{self.client_name}/claim", json={
            "worker_id": self.worker.worker_id,
            "addr": addr,
            "lease_hours": lease_hours,
        })
        return resp

    def next_function(self, status: str = "unmatched", owner: str = None,
                      band: str = None, lease_hours: float = 2.0,
                      limit: int = 20) -> Optional[Dict]:
        """Claim the next available function and return it with its lease."""
        for function in self.list_functions(status=status, owner=owner,
                                            band=band, limit=limit):
            try:
                lease = self.claim(function.addr, lease_hours)
            except Exception:
                continue
            return {"function": function, "lease": lease}
        return None

    def release(self, addr: str, reason: str = "") -> Dict:
        """Release a function claim."""
        if not self.client_name or not self.worker:
            raise Exception("Client and worker must be set.")
        resp = self._request("POST", f"/api/client/{self.client_name}/release", json={
            "worker_id": self.worker.worker_id,
            "addr": addr,
            "reason": reason,
        })
        return resp

    def find_src_file(self, addr: str) -> Optional[Path]:
        """Find the canonical source file for an address.

        The same resolver is used by the server-side verifier, so a submit
        with no explicit file checks the file the worker actually edits.
        """
        if not self.client_name:
            return None
        return find_source_file(addr, client=self.client_name)

    def resolve_source(self, addr: str, file_arg: str = None) -> tuple[str, Path]:
        """Resolve source code from file argument or auto-detect from src folder.
        
        Args:
            addr: Function address (e.g., "4001ca50")
            file_arg: Optional file path, address, or name hint
            
        Returns:
            Tuple of (source_code, source_file_path)
        """
        src_dir = out_dir(self.client_name or "") / "match" / "src"

        # If file_arg is provided, try to resolve it.  A full path wins;
        # a bare name or name-with-extension is looked up under src/.
        if file_arg:
            path = Path(file_arg)
            if path.exists():
                return path.read_text(encoding="utf-8"), path

            token = str(file_arg).lower().replace("0x", "")
            if token and len(token) <= 16 and all(
                    char in "0123456789abcdef" for char in token):
                src_file = self.find_src_file(token.zfill(8))
                if src_file:
                    return src_file.read_text(encoding="utf-8"), src_file

            if not path.is_absolute() and src_dir.exists():
                bare = path.name
                direct = src_dir / bare
                if direct.exists():
                    return direct.read_text(encoding="utf-8"), direct
                for ext in (".cpp", ".c", ".cc", ".cxx"):
                    test_path = src_dir / (path.stem + ext)
                    if test_path.exists():
                        return test_path.read_text(encoding="utf-8"), test_path

                needle = path.stem.lower()
                candidates = []
                for candidate in src_dir.rglob("*.cpp"):
                    if needle in candidate.stem.lower():
                        candidates.append(candidate)
                for candidate in candidates:
                    if "__%s" % needle in candidate.stem.lower():
                        return candidate.read_text(encoding="utf-8"), candidate
                if candidates:
                    chosen = sorted(candidates, key=lambda item: len(item.name))[0]
                    return chosen.read_text(encoding="utf-8"), chosen

        # Auto-detect from address
        src_file = self.find_src_file(addr)
        if src_file:
            return src_file.read_text(encoding="utf-8"), src_file
        
        # Fallback: read from stdin
        print("Enter source code (end with Ctrl+D / Ctrl+Z):")
        source = sys.stdin.read()
        return source, Path("<stdin>")

    def submit(self, addr: str, source_code: str, score: float = None, notes: str = "") -> Dict:
        """Submit source code for a function."""
        if not self.client_name or not self.worker:
            raise Exception("Client and worker must be set.")
        resp = self._request("POST", f"/api/client/{self.client_name}/submit", json={
            "worker_id": self.worker.worker_id,
            "addr": addr,
            "source_code": source_code,
            "score": score,
            "notes": notes,
        })
        return resp

    def submit_auto(self, addr: str, file_arg: str = None, score: float = None, notes: str = "") -> Dict:
        """Submit source code with auto-resolution of source file."""
        source, src_path = self.resolve_source(addr, file_arg)
        print(f"Using source from: {src_path}")
        return self.submit(addr, source, score, notes)

    def set_status(self, addr: str, status: str,
                   score: Optional[float] = None, notes: str = "") -> Dict:
        """Manually set function status without inventing a score."""
        if not self.client_name:
            raise Exception("Client must be set.")
        resp = self._request("POST", f"/api/client/{self.client_name}/status", json={
            "addr": addr,
            "status": status,
            "score": score,
            "notes": notes,
        })
        return resp

    # ──────────────────────────────────────────────────────────────────────────
    # File Sync
    # ──────────────────────────────────────────────────────────────────────────

    def sync_pull(self, file_type: str = "src", offset: int = 0, limit: int = 100) -> Dict:
        """Pull function files from server with pagination."""
        if not self.client_name:
            raise Exception("Client must be set.")
        params = {"file_type": file_type, "offset": offset, "limit": limit}
        return self._request("GET", f"/api/client/{self.client_name}/sync", params=params)

    def sync_pull_all(self, file_type: str = "src", batch_size: int = 500) -> Dict:
        """Pull all function files in batches."""
        if not self.client_name:
            raise Exception("Client must be set.")
        
        all_pseudo = {}
        all_asm = {}
        all_src = {}
        total_counts = {"pseudo": 0, "asm": 0, "src": 0}
        offset = 0

        while True:
            resp = self.sync_pull(file_type=file_type, offset=offset, limit=batch_size)
            
            if file_type in ("pseudo", "all"):
                all_pseudo.update(resp.get("pseudo_files", {}))
                total_counts["pseudo"] = resp.get("counts", {}).get("pseudo", 0)
            if file_type in ("asm", "all"):
                all_asm.update(resp.get("asm_files", {}))
                total_counts["asm"] = resp.get("counts", {}).get("asm", 0)
            if file_type in ("src", "all"):
                all_src.update(resp.get("src_files", {}))
                total_counts["src"] = resp.get("counts", {}).get("src", 0)

            # Progress
            if file_type == "all":
                print(f"  Progress: pseudo={len(all_pseudo)}/{total_counts['pseudo']}, asm={len(all_asm)}/{total_counts['asm']}, src={len(all_src)}/{total_counts['src']}", flush=True)
            elif file_type == "src":
                print(f"  Progress: src={len(all_src)}/{total_counts['src']}", flush=True)

            # Check if we got all files
            if file_type == "pseudo" and len(all_pseudo) >= total_counts["pseudo"]:
                break
            if file_type == "asm" and len(all_asm) >= total_counts["asm"]:
                break
            if file_type == "src" and len(all_src) >= total_counts["src"]:
                break
            if file_type == "all" and (
                len(all_pseudo) >= total_counts["pseudo"] and
                len(all_asm) >= total_counts["asm"] and
                len(all_src) >= total_counts["src"]
            ):
                break

            offset += batch_size
            if offset > total_counts.get(file_type if file_type != "all" else "src", 10000):
                break

        return {
            "pseudo_files": all_pseudo,
            "asm_files": all_asm,
            "src_files": all_src,
            "counts": total_counts,
        }

    def sync_push(self, files: Dict[str, str]) -> Dict:
        """Push updated files to server."""
        if not self.client_name or not self.worker:
            raise Exception("Client and worker must be set.")
        return self._request("POST", f"/api/client/{self.client_name}/sync", json={
            "worker_id": self.worker.worker_id,
            "client_name": self.client_name,
            "files": files,
        })

    def export_functions(self, pseudo_path: str) -> Dict:
        """Trigger server-side export of all functions."""
        if not self.client_name:
            raise Exception("Client must be set.")
        return self._request("POST", f"/api/client/{self.client_name}/export", json={
            "pseudo_path": pseudo_path,
        })


# ──────────────────────────────────────────────────────────────────────────────
# Local Compilation & Verification (for offline work)
# ──────────────────────────────────────────────────────────────────────────────

class LocalVerifier:
    """Local compilation and verification (mirrors server verify)."""

    def __init__(self, client_name: str):
        self.client_name = client_name
        self.conn = store_connect(client_name)
        self.conn.row_factory = sqlite3.Row

    def verify_source(self, addr: str, source_code: str) -> Dict:
        """Compile source locally and verify against target binary."""
        from ..verify import auto_verify
        from ..matching import _connect as match_connect
        from ..util import out_dir

        mconn = match_connect(out_dir(self.client_name) / "match" / "matching.db")
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".cpp", delete=False) as f:
                f.write(source_code)
                src_file = Path(f.name)
            result = auto_verify(self.conn, mconn, addr, src_file, self.client_name)
            return result
        finally:
            mconn.close()
            if src_file:
                src_file.unlink(missing_ok=True)

    def compile_source(self, source: str) -> Optional[bytes]:
        """Compile C++ source to COFF object."""
        from ..verify import compile_source
        return compile_source(source)

    def get_target_bytes(self, addr: str) -> tuple:
        """Get target function bytes from binary."""
        from ..verify import get_target_bytes
        return get_target_bytes(self.conn, addr, self.client_name)


# ──────────────────────────────────────────────────────────────────────────────
# CLI Interface
# ──────────────────────────────────────────────────────────────────────────────

def load_or_create_client(server: Optional[str] = None, timeout: int = 60,
                          verify_ssl: Optional[bool] = None) -> MatchingClient:
    """Load existing client config or create a new client."""
    client = MatchingClient(server, verify_ssl=verify_ssl, timeout=timeout)
    if client.load_config():
        if verify_ssl is None and client.worker.verify_ssl is not None:
            client.set_verify_ssl(client.worker.verify_ssl)
        print(f"Loaded worker: {client.worker.name} ({client.worker.worker_id})")
    return client


def ensure_client_identity(client: MatchingClient, username: str = "",
                           interactive: bool = True) -> WorkerConfig:
    """Create or complete a saved identity with a chosen public username."""
    worker = getattr(client, "worker", None)
    if worker is not None and bool(getattr(worker, "username_chosen", False)):
        return worker

    import socket
    import uuid
    if worker is None:
        worker_id = f"rcr-{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        token = ""
    else:
        # Legacy configs have an identity and token but no chosen public name.
        # Keep both while assigning the leaderboard username.
        worker_id = worker.worker_id
        token = getattr(worker, "token", "") or ""

    chosen = str(username or "").strip()
    while True:
        candidate = chosen
        if not candidate and interactive:
            candidate = input(
                "Choose a leaderboard username (3-32 letters, numbers, "
                "spaces, hyphens, or underscores): ").strip()
        anonymous = not candidate
        if anonymous:
            candidate = f"anon-{uuid.uuid4().hex[:10]}"
        try:
            return client.register_worker(
                worker_id, candidate, token=token, username=candidate,
                chosen=not anonymous)
        except Exception as exc:
            message = str(exc)
            if "Username is already taken" in message:
                print("  That username is already taken. Choose another.")
            elif "Username must be" in message:
                print(f"  {message}")
            elif "Worker ID already exists" in message and token:
                print("  Saved worker token is no longer accepted; "
                      "using a new identity.")
                worker_id = f"rcr-{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
                token = ""
            else:
                raise
            chosen = ""


def cmd_setup(args):
    """Set up worker authentication and the LLM provider."""
    verify_ssl = getattr(args, "verify_ssl", None)
    client = MatchingClient(args.server, verify_ssl=verify_ssl, timeout=60)
    if client.load_config():
        if verify_ssl is None and client.worker.verify_ssl is not None:
            client.set_verify_ssl(client.worker.verify_ssl)
    interactive = bool(sys.stdin.isatty()
                       and not env_bool("RCR_WORK_NO_PROMPT", False))
    ensure_client_identity(client, interactive=interactive)
    worker = client.worker
    try:
        client.heartbeat()
        print(f"Worker is ready: {worker.username or worker.name} "
              f"({worker.worker_id})")
    except Exception:
        name = valid_public_username(worker.username or worker.name)
        client.register_worker(
            worker.worker_id, name,
            token=worker.token, username=name,
            chosen=bool(getattr(worker, "username_chosen", False)))
    client.worker.verify_ssl = client.verify_ssl
    client._save_config()
    print(f"Matching server: {client.server_url}")
    print(f"TLS certificate verification: {'enabled' if client.verify_ssl else 'disabled'}")
    if getattr(sys, "frozen", False):
        try:
            from .protocol_registration import register_protocol
            registered = register_protocol()
            print(f"Registered rcr:// protocol handler: {registered}")
        except Exception as exc:
            print(
                "Warning: could not register the rcr:// protocol handler: "
                f"{exc}")
    from ..workflow.config import interactive_setup
    interactive_setup()
    return 0


def cmd_register_protocol(args):
    """Register the native client as this user's ``rcr://`` handler."""
    from .protocol_registration import register_protocol

    registered = register_protocol()
    print(f"Registered rcr:// protocol handler: {registered}")
    return 0


def cmd_work(args):
    """Pull project/toolchain data and match functions."""
    from .launch_prompt import (
        choose_launch_overrides, interactive_stdin, prompting_enabled,
    )
    from .worker import RemoteMatchingWorker

    project, target_address = resolve_work_target(
        getattr(args, "client", ""),
        getattr(args, "addr", ""),
    )
    verify_ssl = getattr(args, "verify_ssl", None)
    client = MatchingClient(args.server, verify_ssl=verify_ssl, timeout=300)
    if client.load_config():
        if verify_ssl is None and client.worker.verify_ssl is not None:
            client.set_verify_ssl(client.worker.verify_ssl)

    provider = str(getattr(args, "provider", "") or "").strip()
    model = str(getattr(args, "model", "") or "").strip()
    with interactive_stdin() as console:
        ensure_client_identity(
            client,
            getattr(args, "username", ""),
            interactive=bool(console and prompting_enabled()),
        )
        # An explicit --provider or --model is authoritative.  Website/protocol
        # launches reach this command directly, so they need the same opt-in
        # choice that ``rcr work`` already offers before starting the worker.
        if not provider and not model:
            provider, model = choose_launch_overrides()
            provider = str(provider or "").strip()
            model = str(model or "").strip()

    worker = RemoteMatchingWorker(
        client,
        project,
        provider=provider,
        model=model,
        max_attempts=args.max_attempts,
        max_functions=args.max_functions,
        once=args.once,
        verbose=not args.quiet,
        debug=getattr(args, "debug", False),
        target_address=target_address,
        username=getattr(args, "username", ""),
        server_side_only=bool(getattr(args, "server_side_only", False)),
    )
    result = worker.run()
    print(f"Processed {result.processed}; matched {result.matched}; "
          f"partial {result.partial}; failed {result.failed}; "
          f"skipped {result.skipped}; "
          f"submitted {result.submitted}; "
          f"server-validated {result.server_validated}; "
          f"submit errors {result.submit_errors}")
    return 0 if result.processed or result.stopped else 1


def cmd_register(args):
    """Register a new worker."""
    client = MatchingClient(
        args.server, verify_ssl=getattr(args, "verify_ssl", None), timeout=60)
    name = getattr(args, "username", "") or args.name
    worker = client.register_worker(
        args.worker_id, name,
        args.capabilities.split(",") if args.capabilities else [],
        username=name,
    )
    print(f"Registered: {worker.worker_id}")
    print(f"Username: {worker.username}")
    print(f"Token: {worker.token}")
    print(f"Save this token! Config saved to {CONFIG_FILE}")


def cmd_login(args):
    """Login with existing worker ID and token."""
    client = MatchingClient(
        args.server, verify_ssl=getattr(args, "verify_ssl", None), timeout=60)
    # Manually set worker config
    client.worker = WorkerConfig(
        worker_id=args.worker_id,
        token=args.token,
        server_url=client.server_url,
        name=args.name or args.worker_id,
        verify_ssl=client.verify_ssl,
        username=args.name or args.worker_id,
        username_chosen=True,
    )
    client._save_config()
    print(f"Logged in as {client.worker.name}")


def cmd_client(args):
    """Select target client."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.name)
    stats = client.get_stats()
    print(f"Selected client: {args.name}")
    print(f"  Total functions: {stats['total']}")
    print(f"  Matched: {stats.get('matched', 0)}")
    print(f"  Partial: {stats.get('partial', 0)}")
    print(f"  Unmatched: {stats.get('unmatched', 0)}")


def cmd_classify_trivial_stubs(args):
    """Skip compiler-generated trivial return stubs on the server."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    result = client.classify_trivial_stubs()
    print("Detected %s trivial stub(s); skipped %s" % (
        result.get("detected", 0), result.get("classified", 0)))
    for addr in result.get("addresses", [])[:20]:
        print("  skipped %s" % addr)


def cmd_list(args):
    """List functions."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    funcs = client.list_functions(args.status, args.owner, args.band, args.limit)
    print(f"{'ADDR':<10} {'SIZE':>6} {'BAND':<10} {'OWNER':<16} {'STATUS':<10} {'SCORE':>6} {'NAME'}")
    print("-" * 90)
    for f in funcs:
        name = f.name or "-"
        addr = str(getattr(f, "addr", "") or "-")
        size = getattr(f, "size", None)
        size_text = str(size) if size is not None else "-"
        band = str(getattr(f, "band", "") or "-")
        owner = str(getattr(f, "owner", "") or "-")
        status = str(getattr(f, "status", "") or "-")
        score = getattr(f, "score", None)
        score_text = f"{float(score):>6.1f}" if score is not None else "     -"
        print(f"{addr:<10} {size_text:>6} {band:<10} {owner:<16} "
              f"{status:<10} {score_text} {name}")


def cmd_get(args):
    """Get a function's metadata and files."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    data = client.get_function(args.addr)
    func = data.get("function", {})
    print(f"ADDR:   {func.get('addr', args.addr)}")
    print(f"STATUS: {func.get('status', 'N/A')}  SCORE: {func.get('score', 0)}")
    print(f"NAME:   {func.get('name', '')}")
    for key in ("pseudo", "asm", "src"):
        content = data.get(key) or ""
        print(f"\n--- {key} ({len(content)} bytes) ---")
        print(content[:args.limit] if content else "(none)")


def cmd_next(args):
    """Claim the next available function."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    found = client.next_function(status=args.status, owner=args.owner,
                                 band=args.band, lease_hours=args.hours,
                                 limit=args.limit)
    if not found:
        print("No available function found")
        return
    function = found["function"]
    lease = found["lease"]
    print(f"Claimed {function.addr} by {lease['worker']}")
    print(f"  Name: {getattr(function, 'name', '') or '-'}")
    print(f"  Lease token: {lease['lease_token']}")


def cmd_claim(args):
    """Claim a function."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    result = client.claim(args.addr, args.hours)
    print(f"Claimed {result['addr']} by {result['worker']}")
    print(f"  Lease token: {result['lease_token']}")
    print(f"  Expires: {time.ctime(result['expires_at'])}")


def cmd_release(args):
    """Release a function."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    result = client.release(args.addr, args.reason)
    print(f"Released {result['addr']}: {result['reason']}")


def cmd_submit(args):
    """Submit source code for a function. File arg can be:
    - Full path to source file
    - Just the address (e.g., 4001ca50) - auto-finds from src folder
    - Name pattern (e.g., guard_check_icall) - searches src folder
    - Omitted - reads from stdin
    """
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)

    result = client.submit_auto(args.addr, args.file, args.score, args.notes)
    print(f"Submitted {result['addr']}")
    print(f"  Source file: {result.get('src_file', 'N/A')}")
    if "score" in result:
        exact = " (EXACT)" if result.get("exact") else ""
        print(f"  Score: {result['score']}{exact}")
        print(f"  Reason: {result.get('reason', 'N/A')}")
        print(f"  Status: {result.get('status', 'N/A')}")
        print(f"  Flags:  {result.get('flags', 'N/A')}")
    print(f"  {result.get('message', '')}")


def cmd_pull(args):
    """Pull all function files from server."""
    client = load_or_create_client(
        args.server, timeout=300,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    resp = client.sync_pull_all(file_type="all", batch_size=500)
    print(f"Pulled {resp['counts']['pseudo']} pseudo, {resp['counts']['asm']} asm, {resp['counts']['src']} src files")

    # Save to local match folders.  A standalone package starts in a fresh
    # workspace, so create these directories before writing the first file.
    base_out = out_dir(args.client) / "match"
    pseudo_dir = base_out / "pseudo"
    asm_dir = base_out / "asm"
    src_dir = base_out / "src"
    for directory in (pseudo_dir, asm_dir, src_dir):
        directory.mkdir(parents=True, exist_ok=True)
    for name, content in resp["pseudo_files"].items():
        (pseudo_dir / name).write_text(content, encoding="utf-8")
    for name, content in resp["asm_files"].items():
        (asm_dir / name).write_text(content, encoding="utf-8")
    for name, content in resp["src_files"].items():
        (src_dir / name).write_text(content, encoding="utf-8")
    print(f"Saved to {base_out}")


def cmd_push(args):
    """Push local src changes to server."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)

    base_out = out_dir(args.client) / "match"
    files = {}

    # Only push src changes by default
    src_dir = base_out / "src"
    for f in src_dir.glob("*.cpp"):
        rel_path = f"src/{f.name}"
        files[rel_path] = f.read_text(encoding="utf-8")

    if args.all:
        for d, prefix in [(base_out / "pseudo", "pseudo"), (base_out / "asm", "asm")]:
            for f in d.glob("*.cpp" if d.name == "pseudo" else "*.asm"):
                rel_path = f"{prefix}/{f.name}"
                files[rel_path] = f.read_text(encoding="utf-8")

    if not files:
        print("No files to push")
        return

    result = client.sync_push(files)
    print(f"Pushed {result['updated']} files")


def cmd_verify(args):
    """Locally verify a function (offline)."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)

    if args.file:
        source = Path(args.file).read_text(encoding="utf-8")
    else:
        # Find local src file
        base_out = out_dir(args.client) / "match"
        src_file = base_out / "src" / f"{args.addr}.cpp"
        if not src_file.exists():
            found = sorted((base_out / "src").glob(f"*{args.addr}.cpp"))
            src_file = found[0] if found else None
        if not src_file:
            print(f"No local src file found for {args.addr}")
            return
        source = src_file.read_text(encoding="utf-8")

    verifier = LocalVerifier(args.client)
    result = verifier.verify_source(args.addr, source)
    print(f"addr={result['addr']} score={result['score']} reason={result['reason']} size={result['size']}")


def cmd_export(args):
    """Export all functions (server-side)."""
    client = load_or_create_client(
        args.server, timeout=60,
        verify_ssl=getattr(args, "verify_ssl", None))
    client.set_client(args.client)
    result = client.export_functions(args.pseudo)
    print(f"Export: pseudo={result.get('pseudo_written', 0)}, asm={result.get('asm_written', 0)}, src={result.get('src_written', 0)}")


# ──────────────────────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────────────────────

import sys

def build_parser():
    import argparse
    parser = argparse.ArgumentParser(
        prog="rcr-client",
        description="RCR Matching Client - Distributed function matching"
    )
    parser.add_argument(
        "--server",
        default=None,
        help=(
            "matching server URL (defaults to RCR_SERVER, the URL saved by "
            f"setup, then {DEFAULT_SERVER})"
        ),
    )
    parser.add_argument(
        "--verify-ssl",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "verify the matching server's TLS certificate "
            "(defaults to RCR_VERIFY_SSL, then off for local self-signed servers)"
        ),
    )

    sub = parser.add_subparsers(dest="command", required=True)

    setup = sub.add_parser("setup", help="configure worker and LLM provider")
    setup.set_defaults(func=cmd_setup)

    protocol = sub.add_parser(
        "register-protocol",
        help="register rcr:// links for this user",
    )
    protocol.set_defaults(func=cmd_register_protocol)

    work = sub.add_parser("work", help="pull a project and match functions")
    work.add_argument(
        "client",
        nargs="?",
        default="",
        help=(
            "RCR project name or eight-digit function address (project "
            "defaults to RCR_PROJECT, the saved project, then mcpe0132_ax86)"
        ),
    )
    work.add_argument(
        "--addr",
        default="",
        help="work only on this eight-digit function address",
    )
    work.add_argument("--provider", default="", help="provider override")
    work.add_argument("--model", default="", help="model override")
    work.add_argument(
        "--username", default="",
        help="public leaderboard username; prompted on first interactive run",
    )
    work.add_argument("--max-attempts", type=int, default=3)
    work.add_argument("--max-functions", type=int, default=0,
                      help="stop after N functions; 0 means continue")
    work.add_argument("--once", action="store_true",
                      help="work one function and stop")
    work.add_argument("--quiet", action="store_true")
    work.add_argument(
        "--server-side-only",
        action="store_true",
        help=(
            "skip the local NDK compiler gate and let the matching server "
            "compile and score every submission"
        ),
    )
    work.add_argument(
        "--debug",
        action="store_true",
        help="show the full provider prompt and response",
    )
    work.set_defaults(func=cmd_work)

    # Worker auth
    reg = sub.add_parser("register", help="Register new worker")
    reg.add_argument("worker_id")
    reg.add_argument("name")
    reg.add_argument("--username", default="",
                     help="public leaderboard username (defaults to name)")
    reg.add_argument("--capabilities", default="")
    reg.set_defaults(func=cmd_register)

    login = sub.add_parser("login", help="Login with existing credentials")
    login.add_argument("worker_id")
    login.add_argument("token")
    login.add_argument("--name", default="")
    login.set_defaults(func=cmd_login)

    # Client selection
    client = sub.add_parser("client", help="Select target client")
    client.add_argument("name")
    client.set_defaults(func=cmd_client)

    stubs = sub.add_parser(
        "classify-trivial-stubs",
        help="skip compiler-generated trivial return stubs")
    stubs.add_argument("client")
    stubs.set_defaults(func=cmd_classify_trivial_stubs)

    # Function operations
    list_cmd = sub.add_parser("list", help="List functions")
    list_cmd.add_argument("client")
    list_cmd.add_argument("--status", choices=["unmatched", "partial", "matched", "claimed", "skipped"])
    list_cmd.add_argument("--owner")
    list_cmd.add_argument("--band")
    list_cmd.add_argument("--limit", type=int, default=50)
    list_cmd.set_defaults(func=cmd_list)

    get_cmd = sub.add_parser("get", help="Get a function with its files")
    get_cmd.add_argument("client")
    get_cmd.add_argument("addr")
    get_cmd.add_argument("--limit", type=int, default=8000,
                         help="maximum characters to print per file")
    get_cmd.set_defaults(func=cmd_get)

    next_cmd = sub.add_parser("next", help="Claim the next available function")
    next_cmd.add_argument("client")
    next_cmd.add_argument("--status", default="unmatched")
    next_cmd.add_argument("--owner")
    next_cmd.add_argument("--band")
    next_cmd.add_argument("--hours", type=float, default=2.0)
    next_cmd.add_argument("--limit", type=int, default=20)
    next_cmd.set_defaults(func=cmd_next)

    claim = sub.add_parser("claim", help="Claim a function")
    claim.add_argument("client")
    claim.add_argument("addr")
    claim.add_argument("--hours", type=float, default=2.0)
    claim.set_defaults(func=cmd_claim)

    release = sub.add_parser("release", help="Release a function")
    release.add_argument("client")
    release.add_argument("addr")
    release.add_argument("--reason", default="")
    release.set_defaults(func=cmd_release)

    submit = sub.add_parser("submit", help="Submit source code")
    submit.add_argument("client")
    submit.add_argument("addr")
    submit.add_argument("--file", help="Source file path, address, or name pattern (auto-resolves from src/ folder if omitted)")
    submit.add_argument("--score", type=float)
    submit.add_argument("--notes", default="")
    submit.set_defaults(func=cmd_submit)

    # Sync
    pull = sub.add_parser("pull", help="Pull all function files from server")
    pull.add_argument("client")
    pull.set_defaults(func=cmd_pull)

    push = sub.add_parser("push", help="Push local changes to server")
    push.add_argument("client")
    push.add_argument("--all", action="store_true", help="Push pseudo/asm too")
    push.set_defaults(func=cmd_push)

    # Verify
    verify_cmd = sub.add_parser("verify", help="Locally verify a function")
    verify_cmd.add_argument("client")
    verify_cmd.add_argument("addr")
    verify_cmd.add_argument("--file", help="Source file (default: local src)")
    verify_cmd.set_defaults(func=cmd_verify)

    # Export
    export = sub.add_parser("export", help="Trigger server-side export")
    export.add_argument("client")
    export.add_argument("pseudo", help="Path to pseudo.jsonl export")
    export.set_defaults(func=cmd_export)

    return parser


def main(argv: Optional[list[str]] = None):
    parser = build_parser()
    raw_args = list(sys.argv[1:] if argv is None else argv)
    try:
        protocol_args = translate_protocol_argv(raw_args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    if protocol_args is not None:
        raw_args = protocol_args
    args = parser.parse_args(raw_args)
    try:
        result = args.func(args)
        sys.exit(int(result or 0))
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()