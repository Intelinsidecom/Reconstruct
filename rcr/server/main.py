"""RCR Matching Server - API for distributed function matching."""

import os
import json
import re
import ssl
import time
import sqlite3
import hashlib
import secrets
import subprocess
import tempfile
import threading
from pathlib import Path, PurePosixPath
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta

from fastapi import FastAPI, HTTPException, Depends, Header, BackgroundTasks
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import uvicorn

from .. import matching
from .. import verify
from .. import leaderboard
from ..store import connect as store_connect
from ..verify.classify import (
    PLT_SKIP_REASON,
    TRIVIAL_STUB_SKIP_REASON,
    TRIVIAL_STUB_VERIFY_STATE,
    classify_skip,
    is_android_x86_pic_plt_thunk,
    is_android_x86_trivial_return_stub,
)
from ..verify.compiler_candidates import (
    CompilerMatrixError,
    candidate_public_records,
    resolve_compiler_candidates,
)
from ..platform.elf import ELFImage
from ..platform.pe import PEImage
from ..util import fmt_address, as_int_address, WORK, OUT, WORKSPACE

# ──────────────────────────────────────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────────────────────────────────────

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 8766
SERVER_TLS = False
CERT_FILE = Path("server.crt")
KEY_FILE = Path("server.key")
DB_DIR = WORK
OUT_DIR = OUT
DEFAULT_LEASE_HOURS = 2
MAX_LEASE_HOURS = 24
TOOLCHAIN_DIR = WORKSPACE / "server" / "toolchains"

# ──────────────────────────────────────────────────────────────────────────────
# Models
# ──────────────────────────────────────────────────────────────────────────────

class WorkerRegister(BaseModel):
    worker_id: str
    name: str = ""                 # legacy display name
    username: Optional[str] = None  # public, unique leaderboard name
    token: Optional[str] = None     # saved token, required to reclaim an ID
    capabilities: List[str] = []

class FunctionClaim(BaseModel):
    worker_id: str
    addr: str
    lease_hours: float = DEFAULT_LEASE_HOURS

class FunctionRelease(BaseModel):
    worker_id: str
    addr: str
    reason: str = ""

class FunctionSubmit(BaseModel):
    worker_id: str
    addr: str
    source_code: str
    score: Optional[float] = None
    notes: str = ""

class FunctionStatus(BaseModel):
    addr: str
    status: str
    #: The score is not set through this endpoint.  It says how close
    #: the worker's compiled bytes are to the target's, and only the
    #: verifier can know that, so a score sent here is refused.
    score: Optional[float] = None
    notes: str = ""

class FunctionClassification(BaseModel):
    worker_id: str

class SyncRequest(BaseModel):
    worker_id: str
    client_name: str
    files: Dict[str, str] = {}  # path -> content hash

class SyncResponse(BaseModel):
    functions: List[Dict[str, Any]]
    pseudo_files: Dict[str, str]  # path -> content
    asm_files: Dict[str, str]
    src_files: Dict[str, str]

# ──────────────────────────────────────────────────────────────────────────────
# Toolchain Models
# ──────────────────────────────────────────────────────────────────────────────

class ToolchainPackage(BaseModel):
    name: str
    version: str
    family: str
    description: str
    package_file: str
    sha256: str
    size_bytes: int
    compiler_sha256: Optional[str] = None
    created_at: float
    compiler_path: str
    linker_path: str
    ar_path: Optional[str] = None
    strip_path: Optional[str] = None
    sysroot_path: str
    gcc_lib_path: Optional[str] = None
    gnustl_include_path: Optional[str] = None
    gnustl_lib_path: Optional[str] = None
    android_platform: Optional[str] = None
    abi: Optional[str] = None
    default_c_flags: str
    default_cxx_flags: str
    default_link_flags: str
    env_script: str
    tested: bool = False
    test_score: float = 0.0
    platform: Optional[str] = None
    variants: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    compiler_profiles: List[Dict[str, Any]] = Field(default_factory=list)
    runtime_files: Dict[str, str] = Field(default_factory=dict)
    downloadable: bool = True
    server_only: bool = False

class ToolchainListResponse(BaseModel):
    packages: List[ToolchainPackage]
    count: int

class CompilerCandidateListResponse(BaseModel):
    candidates: List[Dict[str, Any]]
    count: int

class ToolchainDetectRequest(BaseModel):
    client_name: str
    platform: Optional[str] = None

class ToolchainDetectResponse(BaseModel):
    required_packages: List[str]
    details: List[Dict[str, Any]]

# ──────────────────────────────────────────────────────────────────────────────
# Server State
# ──────────────────────────────────────────────────────────────────────────────

app = FastAPI(title="RCR Matching Server", version="1.0.0")
security = HTTPBearer(auto_error=False)

# Worker registry.  Tokens are persisted so a client does not lose its
# identity every time the matching server restarts.
WORKER_FILE = WORKSPACE / "server" / "workers.json"
workers: Dict[str, Dict] = {}
usernames: Dict[str, str] = {}  # casefolded username -> worker_id
worker_lock = threading.Lock()
active_leases: Dict[str, Dict] = {}  # addr -> {worker_id, expires_at, token}


_USERNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9 _-]{1,30})[A-Za-z0-9]$")


def normalize_username(value: str) -> str:
    """Validate and canonicalize a public leaderboard username."""
    name = re.sub(r"\s+", " ", str(value or "")).strip()
    if (len(name) < 3 or len(name) > 32
            or not _USERNAME_RE.fullmatch(name)):
        raise HTTPException(
            status_code=400,
            detail="Username must be 3-32 characters: letters, numbers, "
                   "spaces, hyphens, or underscores, starting and ending "
                   "with a letter or number.",
        )
    return name


def _load_workers() -> None:
    try:
        data = json.loads(WORKER_FILE.read_text(encoding="utf-8"))
    except Exception:
        return
    if isinstance(data, dict):
        workers.update({str(key): dict(value) for key, value in data.items()
                        if isinstance(value, dict)})
    usernames.clear()
    for worker_id, info in workers.items():
        candidate = str(info.get("username") or info.get("name") or "")
        try:
            normalized = normalize_username(candidate)
        except HTTPException:
            continue
        owner = usernames.get(normalized.casefold())
        if owner is None or owner == worker_id:
            info["username"] = normalized
            usernames[normalized.casefold()] = worker_id


def _save_workers() -> None:
    WORKER_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = WORKER_FILE.with_suffix(".tmp")
    temporary.write_text(json.dumps(workers, indent=2), encoding="utf-8")
    os.replace(temporary, WORKER_FILE)


_load_workers()

# Per-client connections
client_connections: Dict[str, sqlite3.Connection] = {}
client_match_dbs: Dict[str, sqlite3.Connection] = {}

_CLIENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_client_name(client_name: str) -> str:
    """Validate a project identifier before it becomes a filesystem path."""
    name = str(client_name or "").strip()
    if not _CLIENT_NAME_RE.fullmatch(name) or name in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid client name")
    return name


def _sync_target_path(base_out: Path, requested: str) -> Path:
    """Resolve one sync path inside a project's source-like directories.

    Sync paths are portable POSIX-style relative paths beneath exactly one
    of ``pseudo/``, ``asm/``, or ``src/``.  Absolute paths, drive letters,
    backslashes, traversal components, and symlink escapes are rejected.
    """
    text = str(requested or "")
    if not text or "\x00" in text or "\\" in text:
        raise HTTPException(status_code=400, detail="Invalid sync file path")
    if text.startswith("/") or re.match(r"^[A-Za-z]:", text) or ":" in text:
        raise HTTPException(status_code=400, detail="Invalid sync file path")

    raw_parts = text.split("/")
    if (not raw_parts or
            any(part in {"", ".", ".."} for part in raw_parts)):
        raise HTTPException(status_code=400, detail="Invalid sync file path")
    pure = PurePosixPath(text)
    if pure.is_absolute() or not pure.parts:
        raise HTTPException(status_code=400, detail="Invalid sync file path")
    prefix = raw_parts[0]
    roots = {
        "pseudo": base_out / "pseudo",
        "asm": base_out / "asm",
        "src": base_out / "src",
    }
    if prefix not in roots:
        raise HTTPException(status_code=400, detail="Invalid sync file path")
    relative_parts = raw_parts[1:]
    if not relative_parts:
        raise HTTPException(status_code=400, detail="Invalid sync file path")
    reserved = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{index}" for index in range(1, 10)),
        *(f"LPT{index}" for index in range(1, 10)),
    }
    for part in relative_parts:
        if (any(ord(character) < 32 for character in part) or
                any(character in part for character in '*?<>|"\'') or
                part.endswith((" ", ".")) or
                part.split(".", 1)[0].upper() in reserved):
            raise HTTPException(status_code=400, detail="Invalid sync file path")

    base = base_out.resolve()
    root = roots[prefix].resolve()
    try:
        root.relative_to(base)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Sync file path escapes the project directory") from exc

    target = (root / Path(*relative_parts)).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Sync file path escapes its project directory") from exc
    return target


def _project_match_root(client_name: str) -> Path:
    """Return a project match root that is inside the server output root."""
    client_name = validate_client_name(client_name)
    base_out = OUT_DIR / client_name / "match"
    # Reject symlinked project components, not only a final path that
    # resolves outside OUT_DIR.  Otherwise one project could be linked to
    # another project inside the same output tree.
    current = base_out
    while current != OUT_DIR and current.parent != current:
        if current.is_symlink():
            raise HTTPException(
                status_code=400,
                detail="Project directory may not be a symbolic link")
        current = current.parent
    try:
        base_out.resolve().relative_to(OUT_DIR.resolve())
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Project directory escapes the server output root") from exc
    return base_out


def _project_manifest_path(client_name: str) -> Path:
    """Return the manifest path confined to one project match root."""
    base_out = _project_match_root(client_name)
    path = (base_out / "manifest.json").resolve()
    try:
        path.relative_to(base_out.resolve())
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Project manifest escapes the project directory") from exc
    return path


def _read_project_file(base_out: Path, relative: str) -> str:
    """Read one project file after validating its confined path."""
    path = _sync_target_path(base_out, relative)
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _canonical_source_path(client_name: str, addr: str) -> Path:
    """Return the confined canonical source path for one function."""
    normalized = normalize_addr(addr)
    return _sync_target_path(
        _project_match_root(client_name), f"src/{normalized}.cpp")


def get_client_db(client_name: str) -> sqlite3.Connection:
    """Get or create rcr database connection for a client."""
    client_name = validate_client_name(client_name)
    if client_name not in client_connections:
        conn = store_connect(client_name)
        conn.row_factory = sqlite3.Row
        client_connections[client_name] = conn
    return client_connections[client_name]


def get_match_db(client_name: str) -> sqlite3.Connection:
    """Get or create matching database connection for a client.

    There is exactly one matching database for a client: the one written
    by ``rcr match init`` at ``out/<client>/match/matching.db``.  Every
    endpoint must use this helper so that a verification writes to the
    same database the status listing reads.
    """
    client_name = validate_client_name(client_name)
    if client_name not in client_match_dbs:
        db_path = matching._match_db_path(client_name)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = matching._connect(db_path)
        client_match_dbs[client_name] = conn
    return client_match_dbs[client_name]


def verify_worker(credentials: HTTPAuthorizationCredentials = Depends(security)) -> str:
    """Verify worker token and return worker_id."""
    if not credentials:
        raise HTTPException(status_code=401, detail="Missing authentication")
    token = credentials.credentials
    for worker_id, info in workers.items():
        if info.get("token") == token:
            # Update last seen
            info["last_seen"] = time.time()
            return worker_id
    raise HTTPException(status_code=401, detail="Invalid worker token")


def normalize_addr(addr: str) -> str:
    """Normalize address to 8-hex format."""
    try:
        return fmt_address(as_int_address(addr))
    except Exception:
        return addr.lower().replace("0x", "").zfill(8)


def _worker_username(worker_id: str) -> str:
    """Return the public username credited for a worker."""
    info = workers.get(worker_id) or {}
    return str(info.get("username") or info.get("name") or worker_id)


def _record_contribution(client_name: str, addr: str, worker_id: str,
                         result: dict) -> None:
    """Credit a verified submission to the worker's leaderboard row."""
    score = float(result.get("score") or 0)
    best = float(result.get("best_score") or 0)
    prior = float(result.get("previous_best_score") or 0)
    status = str(result.get("status") or matching.STATUS_UNMATCHED)
    best_status = str(result.get("best_status") or status)
    exact = status == matching.STATUS_MATCHED and best >= 100
    try:
        leaderboard.record_contribution(
            username=_worker_username(worker_id),
            worker_id=worker_id,
            client_name=client_name,
            addr=addr,
            candidate_score=score,
            previous_best=prior,
            best_score=best,
            candidate_status=status,
            best_status=best_status,
            exact=exact,
        )
    except Exception as exc:
        print(f"[LEADERBOARD] could not credit {addr}: {exc}", flush=True)


def _linker_generated_plt_addresses(client_name: str) -> list[str]:
    """Find target functions whose complete bytes are Android x86 PIC PLT."""
    client_name = validate_client_name(client_name)
    conn = get_client_db(client_name)
    addresses: list[str] = []
    rows = conn.execute(
        "SELECT addr, bytes FROM funcs WHERE kind='code'").fetchall()
    for row in rows:
        raw = str(row["bytes"] or "")
        if not raw:
            continue
        if is_android_x86_pic_plt_thunk(raw):
            addresses.append(normalize_addr(str(row["addr"])))
    return addresses


def _target_is_linker_generated_plt(client_name: str, addr: str) -> bool:
    """Return whether one target address is a linker-generated PLT thunk."""
    client_name = validate_client_name(client_name)
    normalized = normalize_addr(addr)
    conn = get_client_db(client_name)
    row = conn.execute(
        "SELECT bytes FROM funcs WHERE addr=?", (normalized,)).fetchone()
    if not row or not row["bytes"]:
        return False
    return is_android_x86_pic_plt_thunk(str(row["bytes"]))


def _trivial_return_stub_addresses(client_name: str) -> list[str]:
    """Find target functions whose complete bytes are a trivial stub."""
    client_name = validate_client_name(client_name)
    conn = get_client_db(client_name)
    addresses: list[str] = []
    rows = conn.execute(
        "SELECT addr, bytes FROM funcs WHERE kind='code'").fetchall()
    for row in rows:
        raw = str(row["bytes"] or "")
        if not raw:
            continue
        if is_android_x86_trivial_return_stub(raw):
            addresses.append(normalize_addr(str(row["addr"])))
    return addresses


# ──────────────────────────────────────────────────────────────────────────────
# Certificate Management
# ──────────────────────────────────────────────────────────────────────────────

def generate_self_signed_cert(cert_path: Path, key_path: Path):
    """Generate a self-signed certificate for HTTPS."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import datetime

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, u"RCR Matching Server"),
    ])
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(u"localhost")]),
        critical=False,
    ).sign(key, hashes.SHA256())

    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    print(f"Generated self-signed certificate: {cert_path}")


def ensure_certificates():
    """Ensure SSL certificates exist."""
    if not CERT_FILE.exists() or not KEY_FILE.exists():
        try:
            generate_self_signed_cert(CERT_FILE, KEY_FILE)
        except ImportError:
            # Fallback: use openssl command
            import subprocess
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(KEY_FILE), "-out", str(CERT_FILE),
                "-days", "365", "-nodes", "-subj", "/CN=RCR Matching Server"
            ], check=True)
            print(f"Generated certificates via openssl")


# ──────────────────────────────────────────────────────────────────────────────
# API Routes
# ──────────────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok", "timestamp": time.time()}


@app.post("/api/worker/register")
async def register_worker(req: WorkerRegister):
    """Register a worker, preserving its token and unique public username."""
    worker_id = str(req.worker_id or "").strip()
    if not worker_id or len(worker_id) > 128:
        raise HTTPException(status_code=400, detail="Invalid worker ID")
    requested = req.username if req.username is not None else req.name
    username = normalize_username(requested)

    with worker_lock:
        existing = workers.get(worker_id)
        if existing is not None:
            supplied = str(req.token or "").strip()
            if supplied != str(existing.get("token") or ""):
                raise HTTPException(
                    status_code=403,
                    detail="Worker ID already exists; supply its saved token",
                )
            token = str(existing["token"])
            owner = usernames.get(username.casefold())
            if owner is not None and owner != worker_id:
                raise HTTPException(status_code=409,
                                    detail="Username is already taken")
            existing.update({
                "name": username,
                "username": username,
                "capabilities": req.capabilities,
                "last_seen": time.time(),
            })
        else:
            owner = usernames.get(username.casefold())
            if owner is not None and owner != worker_id:
                raise HTTPException(status_code=409,
                                    detail="Username is already taken")
            token = secrets.token_urlsafe(32)
            workers[worker_id] = {
                "name": username,
                "username": username,
                "capabilities": req.capabilities,
                "token": token,
                "registered_at": time.time(),
                "last_seen": time.time(),
            }
        for old_name, owner in list(usernames.items()):
            if owner == worker_id and old_name != username.casefold():
                del usernames[old_name]
        usernames[username.casefold()] = worker_id
        _save_workers()
    return {"worker_id": worker_id, "username": username,
            "token": token, "server_time": time.time()}


@app.get("/api/leaderboard")
async def get_leaderboard():
    """Public contribution ranking."""
    return {"rows": leaderboard.leaderboard_rows()}


@app.post("/api/worker/heartbeat")
async def worker_heartbeat(worker_id: str = Depends(verify_worker)):
    """Worker heartbeat to keep lease alive."""
    if worker_id in workers:
        workers[worker_id]["last_seen"] = time.time()
    return {"ok": True, "server_time": time.time()}


@app.get("/api/client/{client_name}/stats")
async def get_client_stats(client_name: str, worker_id: str = Depends(verify_worker)):
    """Get matching statistics for a client."""
    mconn = get_match_db(client_name)
    stats = matching.stats(mconn)
    return stats


@app.get("/api/client/{client_name}/functions")
async def list_functions(
    client_name: str,
    status: Optional[str] = None,
    owner: Optional[str] = None,
    band: Optional[str] = None,
    limit: int = 50,
    worker_id: str = Depends(verify_worker),
):
    """List functions with optional filters."""
    mconn = get_match_db(client_name)
    funcs = matching.list_functions(mconn, status, owner, band, limit)
    return {"functions": funcs, "count": len(funcs)}


@app.get("/api/client/{client_name}/function/{addr}")
async def get_function(
    client_name: str,
    addr: str,
    worker_id: str = Depends(verify_worker),
):
    """Get detailed function info including pseudocode, asm, and src."""
    addr = normalize_addr(addr)
    mconn = get_match_db(client_name)
    func = matching.get_function(mconn, addr)
    if not func:
        raise HTTPException(status_code=404, detail="Function not found")

    # Read file contents from the confined project tree.
    base_out = _project_match_root(client_name)

    # Find files matching this address.  The flat export names every file
    # after its address.
    def _read(kind: str, ext: str) -> str:
        return _read_project_file(base_out, f"{kind}/{addr}{ext}")

    pseudo_content = _read("pseudo", ".cpp")
    asm_content = _read("asm", ".asm")
    src_content = _read("src", ".cpp")

    if not (pseudo_content or asm_content or src_content):
        # An older tree is still found through its manifest.
        manifest = _project_manifest_path(client_name)
        if manifest.exists():
            try:
                import json
                data = json.loads(manifest.read_text(encoding="utf-8"))
                for row in data.get("functions", []):
                    if row.get("addr") != addr:
                        continue
                    for key in ("pseudo", "asm", "src"):
                        relative = str(row.get(key) or "")
                        if not relative:
                            continue
                        content = _read_project_file(base_out, relative)
                        if not content:
                            continue
                        if key == "pseudo":
                            pseudo_content = content
                        elif key == "asm":
                            asm_content = content
                        else:
                            src_content = content
                    break
            except HTTPException:
                raise
            except Exception:
                pass

    return {
        "function": func,
        "pseudo": pseudo_content,
        "asm": asm_content,
        "src": src_content,
    }


@app.post("/api/client/{client_name}/classify-linker-generated")
async def classify_linker_generated(
    client_name: str,
    req: FunctionClassification,
    worker_id: str = Depends(verify_worker),
):
    """Classify linker-generated targets in one authoritative batch.

    A standalone C++ translation unit cannot reproduce Android x86 PIC PLT
    bytes.  Classifying all of them here avoids one claim/status/release
    round trip per thunk and keeps the decision on the matching server,
    where the authoritative target bytes live.
    """
    if req.worker_id != worker_id:
        raise HTTPException(status_code=403, detail="Worker ID mismatch")

    client_name = validate_client_name(client_name)
    detected = _linker_generated_plt_addresses(client_name)
    mconn = get_match_db(client_name)
    classified = matching.mark_skipped(
        mconn, detected, PLT_SKIP_REASON, "linker_generated_plt")
    for address in classified:
        active_leases.pop(address, None)

    return {
        "client_name": client_name,
        "detected": len(detected),
        "classified": len(classified),
        "addresses": classified,
        "reason": PLT_SKIP_REASON,
    }


@app.post("/api/client/{client_name}/classify-trivial-stubs")
async def classify_trivial_stubs(
    client_name: str,
    req: FunctionClassification,
    worker_id: str = Depends(verify_worker),
):
    """Skip compiler-generated return stubs in one authoritative batch.

    A bare ``ret`` or zero/constant return has no developer-written logic to
    reconstruct, even when a worker already produced byte-exact source for
    it.  The server re-proves the target bytes here, so a client cannot skip
    an ordinary function by claiming it is a stub.
    """
    if req.worker_id != worker_id:
        raise HTTPException(status_code=403, detail="Worker ID mismatch")

    client_name = validate_client_name(client_name)
    detected = _trivial_return_stub_addresses(client_name)
    mconn = get_match_db(client_name)
    classified = matching.mark_skipped(
        mconn, detected, TRIVIAL_STUB_SKIP_REASON,
        TRIVIAL_STUB_VERIFY_STATE, allow_exact=True)
    for address in classified:
        active_leases.pop(address, None)

    return {
        "client_name": client_name,
        "detected": len(detected),
        "classified": len(classified),
        "addresses": classified,
        "reason": TRIVIAL_STUB_SKIP_REASON,
    }


@app.post("/api/client/{client_name}/claim")
async def claim_function(
    client_name: str,
    req: FunctionClaim,
    worker_id: str = Depends(verify_worker),
):
    """Claim a function for work."""
    if req.worker_id != worker_id:
        raise HTTPException(status_code=403, detail="Worker ID mismatch")

    addr = normalize_addr(req.addr)
    mconn = get_match_db(client_name)

    # Check if already claimed
    existing = mconn.execute(
        "SELECT claimed_by FROM match_functions WHERE addr=?", (addr,)
    ).fetchone()
    if existing and existing["claimed_by"] and existing["claimed_by"] != worker_id:
        raise HTTPException(status_code=409, detail=f"Already claimed by {existing['claimed_by']}")

    # Create claim
    lease_hours = min(req.lease_hours, MAX_LEASE_HOURS)
    result = matching.claim_function(mconn, addr, worker_id, lease_hours)

    # Track in memory for quick lease validation
    active_leases[addr] = {
        "worker_id": worker_id,
        "expires_at": result["expires_at"],
        "token": result["lease_token"],
    }

    return result


@app.post("/api/client/{client_name}/release")
async def release_function(
    client_name: str,
    req: FunctionRelease,
    worker_id: str = Depends(verify_worker),
):
    """Release a function claim."""
    if req.worker_id != worker_id:
        raise HTTPException(status_code=403, detail="Worker ID mismatch")

    addr = normalize_addr(req.addr)
    mconn = get_match_db(client_name)

    # Verify ownership
    row = mconn.execute(
        "SELECT claimed_by FROM match_functions WHERE addr=?", (addr,)
    ).fetchone()
    if not row or row["claimed_by"] != worker_id:
        raise HTTPException(status_code=409, detail="Not claimed by this worker")

    matching.release_claim(mconn, addr, worker_id)
    active_leases.pop(addr, None)

    return {"addr": addr, "released": True, "reason": req.reason}


@app.post("/api/client/{client_name}/submit")
async def submit_function(
    client_name: str,
    req: FunctionSubmit,
    background_tasks: BackgroundTasks,
    worker_id: str = Depends(verify_worker),
):
    """Submit a function with source code for verification."""
    if req.worker_id != worker_id:
        raise HTTPException(status_code=403, detail="Worker ID mismatch")

    addr = normalize_addr(req.addr)
    mconn = get_match_db(client_name)
    rcr_conn = get_client_db(client_name)

    # Verify ownership
    row = mconn.execute(
        "SELECT claimed_by, status FROM match_functions WHERE addr=?", (addr,)
    ).fetchone()
    if not row or row["claimed_by"] != worker_id:
        raise HTTPException(status_code=409, detail="Not claimed by this worker")

    # Compile the candidate from a temporary file.  The canonical source is
    # replaced only when this candidate is at least as good as the stored
    # best, so a worse later attempt cannot destroy the best reconstruction.
    canonical_src_file = _canonical_source_path(client_name, addr)
    canonical_src_file.parent.mkdir(parents=True, exist_ok=True)

    descriptor, candidate_name = tempfile.mkstemp(
        prefix=f"rcr-{addr}-", suffix=".cpp")
    os.close(descriptor)
    candidate_file = Path(candidate_name)
    candidate_file.write_text(req.source_code, encoding="utf-8")

    # Verification is synchronous: the submitter gets the authoritative
    # result in this response rather than having to poll for a job.
    try:
        result = await verify_and_update(
            client_name, addr, candidate_file, worker_id)
        score = result.get("score", 0)
        reason = result.get("reason", "")
        status = result.get("status", "unmatched")
        return {
            "addr": addr,
            "submitted": True,
            "src_file": str(canonical_src_file),
            "verified": True,
            "exact": score == 100 and reason in ("exact", "exact_reloc"),
            "score": score,
            "reason": reason,
            "status": status,
            "best_score": result.get("best_score", score),
            "best_status": result.get("best_status", status),
            "flags": result.get("flags", ""),
            "differences": result.get("differences", 0),
            "selected_candidate": result.get("selected_candidate", ""),
            "compiler_version": result.get("compiler_version", ""),
            "candidate_attempts": result.get("candidate_attempts", []),
            "asm_diff": result.get("asm_diff", ""),
            "asm_summary": result.get("asm_summary", ""),
            "asm_hints": result.get("asm_hints", []),
            "message": f"score={score} ({reason}) status={status}",
        }
    except Exception as exc:
        return {
            "addr": addr,
            "submitted": True,
            "src_file": str(canonical_src_file),
            "verified": False,
            "error": str(exc),
            "message": f"Verification failed: {exc}",
        }
    finally:
        candidate_file.unlink(missing_ok=True)


async def verify_and_update(client_name: str, addr: str, src_file: Path,
                            worker_id: str) -> dict:
    """Compile a submission, score it, and record the result.

    The score is written only by the verifier.  A function is ``matched``
    only at 100: a 99% candidate is evidence, not a match.  This is the
    same rule RoConstruct uses -- exact means byte-identical, not close.
    """
    import traceback

    rcr_conn = None
    mconn = None
    previous_best_score = 0.0
    try:
        rcr_conn = store_connect(client_name)
        mconn = matching._connect(matching._match_db_path(client_name))

        source = src_file.read_text(encoding="utf-8", errors="replace")
        compiler_candidates = []
        from ..verify.pipeline import client_is_elf
        if client_is_elf(rcr_conn):
            directives = verify.source_directives(source)
            requested_lang = str(directives.get("lang") or "").lower()
            requested_lang = "c" if requested_lang == "c" else "cpp"
            try:
                compiler_candidates = resolve_compiler_candidates(
                    client_name,
                    addr,
                    lang=requested_lang,
                )
            except CompilerMatrixError as exc:
                result = {
                    "addr": addr,
                    "score": 0,
                    "reason": exc.reason,
                    "error": exc.message,
                    "candidate_attempts": [],
                    "selected_candidate": "",
                }
                score = 0.0
                reason = exc.reason
                exact = False
                candidate_status = matching.STATUS_UNMATCHED
                existing = mconn.execute(
                    "SELECT score, source_path FROM match_functions WHERE addr=?",
                    (addr,)).fetchone()
                existing_score = float(existing["score"] or 0) if existing else 0.0
                previous_best_score = existing_score
                canonical = _canonical_source_path(client_name, addr)
                canonical.parent.mkdir(parents=True, exist_ok=True)
                if existing_score <= 0:
                    canonical.write_text(source, encoding="utf-8")
                    source_path = str(canonical)
                else:
                    source_path = (str(existing["source_path"] or "") if existing else "")
                    if not source_path:
                        source_path = str(canonical)
                verify.store_result(mconn, result, source_path)
                stored = mconn.execute(
                    "SELECT score, notes, source_path FROM match_functions "
                    "WHERE addr=?", (addr,)).fetchone()
                best_score = float(stored["score"] or 0) if stored else 0.0
                best_status = (matching.STATUS_MATCHED if best_score >= 100 else
                               matching.STATUS_PARTIAL if best_score >= 50 else
                               matching.STATUS_UNMATCHED)
                matching.update_status(
                    mconn, addr, best_status, None,
                    str(stored["notes"] or result["reason"]))
                result.update({
                    "status": candidate_status,
                    "best_score": best_score,
                    "best_status": best_status,
                    "source_path": source_path,
                    "worker_id": worker_id,
                    "previous_best_score": previous_best_score,
                })
                _record_contribution(
                    client_name, addr, worker_id, result)
                print(f"[VERIFY] {addr}: score=0 reason={reason} "
                      f"baseline unavailable", flush=True)
                return result

        result = verify.verify_source(
            rcr_conn,
            addr,
            source,
            compiler_candidates=compiler_candidates or None,
        )
        score = float(result.get("score", 0) or 0)
        reason = result.get("reason", "")

        # Only a byte-exact result may set 'matched'.  A high fuzzy score
        # is a partial match and still needs work.
        exact = score == 100 and reason in ("exact", "exact_reloc")
        if exact:
            candidate_status = matching.STATUS_MATCHED
        elif score >= 50:
            candidate_status = matching.STATUS_PARTIAL
        else:
            candidate_status = matching.STATUS_UNMATCHED

        existing = mconn.execute(
            "SELECT score, source_path FROM match_functions WHERE addr=?",
            (addr,)).fetchone()
        existing_score = float(existing["score"] or 0) if existing else 0.0
        previous_best_score = existing_score
        canonical = _canonical_source_path(client_name, addr)
        canonical.parent.mkdir(parents=True, exist_ok=True)
        if score >= existing_score:
            # Promote an equal-or-better candidate into the canonical source
            # tree.  A worse candidate never overwrites the best source.
            canonical.write_text(source, encoding="utf-8")
            source_path = str(canonical)
        else:
            source_path = (str(existing["source_path"] or "") if existing else "")
            if not source_path:
                source_path = str(canonical)

        # store_result is monotonic: a lower score increments the attempt
        # count but retains the stored score, evidence, and best source.
        verify.store_result(mconn, result, source_path)

        stored = mconn.execute(
            "SELECT score, notes, source_path FROM match_functions "
            "WHERE addr=?", (addr,)).fetchone()
        best_score = float(stored["score"] or 0) if stored else 0.0
        if best_score >= 100:
            best_status = matching.STATUS_MATCHED
        elif best_score >= 50:
            best_status = matching.STATUS_PARTIAL
        else:
            best_status = matching.STATUS_UNMATCHED
        stored_notes = (str(stored["notes"] or "") if stored else
                        f"{reason} flags={result.get('flags', '')}")
        matching.update_status(mconn, addr, best_status, None, stored_notes)

        if exact:
            # Free the lease but keep the matched status.  A solved
            # function must not stay locked to one worker.
            mconn.execute("DELETE FROM match_claims WHERE addr=?", (addr,))
            mconn.execute(
                "UPDATE match_functions SET claimed_by=NULL, claimed_at=NULL, "
                "updated_at=? WHERE addr=?", (time.time(), addr))
            mconn.commit()

        result["status"] = candidate_status
        result["best_score"] = best_score
        result["best_status"] = best_status
        result["source_path"] = (str(stored["source_path"] or "")
                                 if stored else source_path)
        result["worker_id"] = worker_id
        result["previous_best_score"] = previous_best_score
        _record_contribution(client_name, addr, worker_id, result)
        print(f"[VERIFY] {addr}: score={score:.0f} reason={reason} "
              f"candidate={candidate_status} best={best_score:.0f} "
              f"status={best_status}", flush=True)
        return result
    except Exception as exc:
        print(f"[VERIFY] failed for {addr}: {exc}", flush=True)
        traceback.print_exc()
        best_score = 0.0
        best_status = matching.STATUS_UNMATCHED
        try:
            if mconn is None:
                mconn = matching._connect(matching._match_db_path(client_name))
            row = mconn.execute(
                "SELECT score, notes FROM match_functions WHERE addr=?",
                (addr,)).fetchone()
            best_score = float(row["score"] or 0) if row else 0.0
            if best_score >= 100:
                best_status = matching.STATUS_MATCHED
            elif best_score >= 50:
                best_status = matching.STATUS_PARTIAL
            notes = (str(row["notes"] or "") if row and best_score >= 50 else
                     f"verify_error: {exc}")
            matching.update_status(mconn, addr, best_status, None, notes)
        except Exception as exc2:
            print(f"[VERIFY] could not record failure: {exc2}", flush=True)
        result = {"addr": addr, "score": 0, "reason": f"verify_error: {exc}",
                  "status": matching.STATUS_UNMATCHED,
                  "best_score": best_score, "best_status": best_status,
                  "previous_best_score": previous_best_score}
        _record_contribution(client_name, addr, worker_id, result)
        return result
    finally:
        if rcr_conn is not None:
            rcr_conn.close()
        if mconn is not None:
            mconn.close()


@app.post("/api/client/{client_name}/status")
async def set_status(
    client_name: str,
    req: FunctionStatus,
    worker_id: str = Depends(verify_worker),
):
    """Record a server-verifiable structural skip.

    Matched and partial are verifier verdicts and can never be written by a
    worker request.  The only status accepted here is ``skipped``, and the
    server independently proves that the complete target bytes are either an
    Android x86 PIC PLT thunk or a trivial compiler-generated return stub.
    """
    if req.score is not None:
        raise HTTPException(
            status_code=400,
            detail="the score is written only by the verifier, after "
                   "compiling the source; submit the source instead")
    if req.status != matching.STATUS_SKIPPED:
        raise HTTPException(
            status_code=400,
            detail="matched and partial are verifier-only verdicts; use "
                   "the classification endpoint for linker-generated skips")

    client_name = validate_client_name(client_name)
    addr = normalize_addr(req.addr)
    conn = get_client_db(client_name)
    row = conn.execute(
        "SELECT bytes FROM funcs WHERE addr=?", (addr,)).fetchone()
    classification = (classify_skip(str(row["bytes"] or ""))
                      if row and row["bytes"] else None)
    if classification is None:
        raise HTTPException(
            status_code=400,
            detail="the target is not a structurally skippable function")
    reason, verify_state = classification

    mconn = get_match_db(client_name)
    matching.mark_skipped(
        mconn, [addr], reason, verify_state,
        allow_exact=verify_state == TRIVIAL_STUB_VERIFY_STATE)
    row = mconn.execute(
        "SELECT status, score FROM match_functions WHERE addr=?",
        (addr,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Function not found")
    return {"addr": addr, "status": row["status"], "score": row["score"]}


@app.get("/api/client/{client_name}/manifest")
async def client_manifest(
    client_name: str,
    worker_id: str = Depends(verify_worker),
):
    """Return the exported project manifest used by workers."""
    client_name = validate_client_name(client_name)
    manifest_path = _project_manifest_path(client_name)
    if not manifest_path.exists():
        raise HTTPException(status_code=404, detail="Project manifest not found")
    return json.loads(manifest_path.read_text(encoding="utf-8"))


@app.get("/api/client/{client_name}/sync")
async def sync_files(
    client_name: str,
    worker_id: str = Depends(verify_worker),
    file_type: str = "src",  # pseudo, asm, src, or all
    offset: int = 0,
    limit: int = 100,
):
    """Sync function files with pagination. file_type: pseudo, asm, src, or all."""
    client_name = validate_client_name(client_name)
    base_out = _project_match_root(client_name)
    pseudo_dir = base_out / "pseudo"
    asm_dir = base_out / "asm"
    src_dir = base_out / "src"

    result = {"pseudo_files": {}, "asm_files": {}, "src_files": {}, "counts": {"pseudo": 0, "asm": 0, "src": 0}}

    if file_type in ("pseudo", "all"):
        files = sorted(pseudo_dir.glob("*.cpp"))
        result["counts"]["pseudo"] = len(files)
        for f in files[offset:offset+limit]:
            result["pseudo_files"][f.name] = _read_project_file(
                base_out, f"pseudo/{f.name}")

    if file_type in ("asm", "all"):
        files = sorted(asm_dir.glob("*.asm"))
        result["counts"]["asm"] = len(files)
        for f in files[offset:offset+limit]:
            result["asm_files"][f.name] = _read_project_file(
                base_out, f"asm/{f.name}")

    if file_type in ("src", "all"):
        files = sorted(src_dir.glob("*.cpp"))
        result["counts"]["src"] = len(files)
        for f in files[offset:offset+limit]:
            result["src_files"][f.name] = _read_project_file(
                base_out, f"src/{f.name}")

    result["offset"] = offset
    result["limit"] = limit
    return result


@app.post("/api/client/{client_name}/sync")
async def push_files(
    client_name: str,
    req: SyncRequest,
    worker_id: str = Depends(verify_worker),
):
    """Push updated files from client (src changes, etc.)."""
    client_name = validate_client_name(client_name)
    base_out = _project_match_root(client_name)
    pseudo_dir = base_out / "pseudo"
    asm_dir = base_out / "asm"
    src_dir = base_out / "src"

    for d in (pseudo_dir, asm_dir, src_dir):
        d.mkdir(parents=True, exist_ok=True)

    updated = 0
    for path, content in req.files.items():
        target = _sync_target_path(base_out, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        updated += 1

    return {"updated": updated, "message": f"Synced {updated} files"}


@app.post("/api/client/{client_name}/export")
async def export_functions(
    client_name: str,
    pseudo_path: str,
    addresses: str = "",
    worker_id: str = Depends(verify_worker),
):
    """Export all functions to pseudo/asm/src folders (re-run export)."""
    from ..matching import export_function_files

    rcr_conn = get_client_db(client_name)
    pseudo_file = Path(pseudo_path)
    if not pseudo_file.exists():
        raise HTTPException(status_code=404, detail="Pseudo export not found")

    wanted = [addr.strip() for addr in addresses.split(",") if addr.strip()]
    stats = export_function_files(client_name, pseudo_file, rcr_conn,
                                  addresses=wanted or None)
    return stats


@app.post("/api/admin/purge-expired")
async def purge_expired_claims(
    client_name: str,
    worker_id: str = Depends(verify_worker),
):
    """Purge expired claims (admin operation)."""
    mconn = get_match_db(client_name)
    n = matching.purge_expired_claims(mconn)
    # Also clean in-memory
    now = time.time()
    expired = [addr for addr, info in active_leases.items() if info["expires_at"] < now]
    for addr in expired:
        active_leases.pop(addr, None)
    return {"purged": n, "memory_cleaned": len(expired)}


# ──────────────────────────────────────────────────────────────────────────────
# Toolchain API Endpoints
# ──────────────────────────────────────────────────────────────────────────────

def _load_registry() -> dict:
    """Load toolchain registry from disk."""
    registry_file = TOOLCHAIN_DIR / "registry.json"
    if registry_file.exists():
        return json.loads(registry_file.read_text(encoding="utf-8"))
    return {"packages": {}}


def _select_toolchain_variant(pkg: dict, platform: Optional[str] = None) -> Optional[dict]:
    """Return the package metadata for one host platform.

    Older registries store one flat Windows package.  Newer registries
    keep that package as the base record and add host-specific records
    under ``variants``.  A request without a platform keeps the legacy
    flat-package behaviour.
    """
    if not platform:
        return dict(pkg)
    variants = pkg.get("variants") or {}
    variant = variants.get(platform)
    if isinstance(variant, dict):
        merged = dict(pkg)
        merged.update(variant)
        merged["platform"] = platform
        merged.setdefault("name", pkg.get("name", ""))
        return merged
    if pkg.get("platform") == platform:
        selected = dict(pkg)
        selected["platform"] = platform
        return selected
    return None


_SUPPORTED_TOOLCHAIN_HOSTS = {
    "windows-x86_64",
    "linux-x86_64",
    "darwin-x86_64",
}


def _validate_toolchain_host_platform(platform: Optional[str]) -> str:
    """Validate the requested worker host before selecting a package."""
    value = str(platform or "").strip().lower()
    if value not in _SUPPORTED_TOOLCHAIN_HOSTS:
        raise HTTPException(
            status_code=400,
            detail={
                "message": (
                    f"unsupported toolchain host platform: {value or '<missing>'}"
                ),
                "supported_platforms": sorted(_SUPPORTED_TOOLCHAIN_HOSTS),
                "apple_silicon": (
                    "use darwin-x86_64 and install Rosetta 2"
                ),
            },
        )
    return value


def _client_downloadable_toolchain(pkg: dict) -> bool:
    """Whether a package may be exposed through client download APIs."""
    return (bool(pkg.get("downloadable", True)) and
            not bool(pkg.get("server_only", False)))


def _save_registry(data: dict) -> None:
    """Save toolchain registry to disk."""
    TOOLCHAIN_DIR.mkdir(parents=True, exist_ok=True)
    registry_file = TOOLCHAIN_DIR / "registry.json"
    data["updated_at"] = time.time()
    registry_file.write_text(json.dumps(data, indent=2), encoding="utf-8")


@app.get("/api/toolchains", response_model=ToolchainListResponse)
async def list_toolchains(
    platform: Optional[str] = None,
    worker_id: str = Depends(verify_worker),
):
    """List available toolchain packages, optionally for one host."""
    registry = _load_registry()
    if platform:
        platform = _validate_toolchain_host_platform(platform)
    packages = []
    for raw in registry.get("packages", {}).values():
        if not _client_downloadable_toolchain(raw):
            continue
        selected = _select_toolchain_variant(raw, platform)
        if selected is None:
            continue
        packages.append(ToolchainPackage(**selected))
    return {"packages": packages, "count": len(packages)}


@app.get("/api/compiler-candidates", response_model=CompilerCandidateListResponse)
async def list_compiler_candidates(
    worker_id: str = Depends(verify_worker),
):
    """List the trusted compiler profiles and their explicit scopes.

    This endpoint exposes catalog identifiers and provenance, never an
    arbitrary compiler path or free-form compiler flags supplied by a
    worker.
    """
    candidates = candidate_public_records()
    return {"candidates": candidates, "count": len(candidates)}


@app.get("/api/toolchains/{name}", response_model=ToolchainPackage)
async def get_toolchain(
    name: str,
    platform: Optional[str] = None,
    worker_id: str = Depends(verify_worker),
):
    """Get toolchain package metadata for a host platform."""
    if platform:
        platform = _validate_toolchain_host_platform(platform)
    registry = _load_registry()
    pkg = registry.get("packages", {}).get(name)
    if not pkg or not _client_downloadable_toolchain(pkg):
        raise HTTPException(status_code=404, detail=f"Toolchain package not found: {name}")
    selected = _select_toolchain_variant(pkg, platform)
    if selected is None:
        raise HTTPException(
            status_code=404,
            detail=f"Toolchain package {name} has no variant for {platform}")
    return ToolchainPackage(**selected)


def _toolchain_package_path(package_file: str) -> Path:
    """Resolve one registry package filename inside the toolchain directory."""
    filename = str(package_file or "").strip()
    if not filename or Path(filename).name != filename or filename in {".", ".."}:
        raise HTTPException(
            status_code=400,
            detail="Toolchain package filename is not a safe basename")
    root = TOOLCHAIN_DIR.resolve()
    path = (root / filename).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Toolchain package filename escapes the package directory") from exc
    return path


@app.get("/api/toolchains/{name}/download")
async def download_toolchain(
    name: str,
    platform: Optional[str] = None,
    worker_id: str = Depends(verify_worker),
):
    """Download a host-specific toolchain package zip file."""
    from fastapi.responses import FileResponse
    if platform:
        platform = _validate_toolchain_host_platform(platform)
    registry = _load_registry()
    pkg = registry.get("packages", {}).get(name)
    if not pkg or not _client_downloadable_toolchain(pkg):
        raise HTTPException(status_code=404, detail=f"Toolchain package not found: {name}")
    selected = _select_toolchain_variant(pkg, platform)
    if selected is None:
        raise HTTPException(
            status_code=404,
            detail=f"Toolchain package {name} has no variant for {platform}")
    pkg = selected
    
    package_file = _toolchain_package_path(pkg["package_file"])
    if not package_file.exists():
        raise HTTPException(status_code=404, detail=f"Package file not found: {pkg['package_file']}")
    
    # Verify SHA256
    import hashlib
    h = hashlib.sha256()
    with open(package_file, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    if h.hexdigest().lower() != pkg["sha256"].lower():
        raise HTTPException(status_code=500, detail="Package file integrity check failed")
    
    return FileResponse(
        path=package_file,
        filename=pkg["package_file"],
        media_type="application/zip",
        headers={"X-SHA256": pkg["sha256"]}
    )


@app.post("/api/toolchains/detect", response_model=ToolchainDetectResponse)
async def detect_toolchain(req: ToolchainDetectRequest, worker_id: str = Depends(verify_worker)):
    """Detect the exact toolchain required by one analyzed client."""
    from ..util import client_dir

    host_platform = _validate_toolchain_host_platform(req.platform)
    client_name = validate_client_name(req.client_name)
    client_path = client_dir(client_name)
    db_path = client_path / "rcr.db"

    if not db_path.exists():
        raise HTTPException(status_code=404, detail=f"Client not found: {client_name}")

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT exe_path, exe FROM clients WHERE name=?",
            (client_name,)).fetchone()
    finally:
        conn.close()

    exe_text = ""
    if row:
        exe_text = str(row["exe_path"] or row["exe"] or "")
    if not exe_text:
        raise HTTPException(status_code=404, detail=f"No binary for client: {client_name}")

    exe_path = Path(exe_text)
    if not exe_path.exists():
        raise HTTPException(status_code=404, detail=f"Binary not found: {exe_path}")

    required: list[str] = []
    details: list[dict[str, Any]] = []
    with exe_path.open("rb") as handle:
        magic = handle.read(4)

    if magic == b"\x7fELF":
        image = ELFImage.load(exe_path)
        if not image.is_elf32_x86():
            details.append({
                "package": "",
                "reason": "The analyzed ELF is not the supported 32-bit x86 ABI",
                "host_platform": host_platform,
            })
        elif client_name in ("mcpe012_ax86", "mcpe0132_ax86"):
            required.append("android-ndk-r10e-x86-4.8")
            details.append({
                "package": "android-ndk-r10e-x86-4.8",
                "reason": (
                    "MCPE Android x86 requires Android NDK r10e "
                    "GCC 4.8"),
                "abi": "x86",
                "target_platform": "android-9",
                "stl": "gnustl_shared",
                "host_platform": host_platform,
            })
        else:
            details.append({
                "package": "",
                "reason": (
                    "No authoritative compiler mapping exists for this ELF "
                    "client"),
                "host_platform": host_platform,
            })
    else:
        # PE (Windows) - use Rich header
        image = PEImage.load(exe_path)
        rich_entries = image.metadata.get("rich", []) or []
        build_to_package = {
            23026: "vs2015-rtm-x64",
            23013: "vs2015-rtm-early-x64",
            22609: "vs2015-beta-x64",
            40116: "vs2015-u3-x64",
            41118: "vs2015-u3-x64",
            30729: "vs2008-sp1-x64",
        }
        for entry in rich_entries:
            build = int(entry.get("build") or 0)
            if build in build_to_package:
                pkg_name = build_to_package[build]
                if pkg_name not in required:
                    required.append(pkg_name)
                    details.append({
                        "package": pkg_name,
                        "reason": f"Rich header build {build}",
                        "build": build,
                        "tool": entry.get("toolset", ""),
                        "count": entry.get("count", 0),
                        "host_platform": host_platform,
                    })

    return {"required_packages": required, "details": details}


# ──────────────────────────────────────────────────────────────────────────────
# Startup/Shutdown
# ──────────────────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    host = getattr(app.state, "server_host", "")
    port = getattr(app.state, "server_port", "")
    tls = bool(getattr(app.state, "server_tls", False))
    if tls:
        ensure_certificates()
    if host and port:
        scheme = "https" if tls else "http"
        print(f"RCR Matching Server starting on {scheme}://{host}:{port}", flush=True)
    else:
        # The app can be hosted by an external ASGI server, which may use
        # a different host and port than this module's defaults.
        print("RCR Matching Server starting", flush=True)


@app.on_event("shutdown")
async def shutdown():
    for conn in client_connections.values():
        conn.close()
    for conn in client_match_dbs.values():
        conn.close()
    print("Server shutdown complete")


# ──────────────────────────────────────────────────────────────────────────────
# Main Entry
# ──────────────────────────────────────────────────────────────────────────────

def main():
    global SERVER_HOST, SERVER_PORT, SERVER_TLS, CERT_FILE, KEY_FILE
    import argparse
    import ipaddress

    parser = argparse.ArgumentParser(description="RCR Matching Server")
    parser.add_argument("--host", default=SERVER_HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument(
        "--http",
        action="store_true",
        help="serve plain HTTP (loopback hosts only; the local default)",
    )
    transport.add_argument(
        "--tls",
        action="store_true",
        help="serve HTTPS using --cert and --key",
    )
    parser.add_argument("--cert", default=str(CERT_FILE))
    parser.add_argument("--key", default=str(KEY_FILE))
    args = parser.parse_args()

    host = str(args.host or "").strip()
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    use_tls = bool(args.tls)
    if not use_tls and not loopback:
        parser.error(
            "plain HTTP is allowed only on a loopback host; use --tls for a "
            "remote or non-loopback server"
        )

    SERVER_HOST = host
    SERVER_PORT = args.port
    SERVER_TLS = use_tls
    CERT_FILE = Path(args.cert)
    KEY_FILE = Path(args.key)
    app.state.server_host = SERVER_HOST
    app.state.server_port = SERVER_PORT
    app.state.server_tls = SERVER_TLS

    options: dict[str, Any] = {
        "host": SERVER_HOST,
        "port": SERVER_PORT,
    }
    if SERVER_TLS:
        ensure_certificates()
        options["ssl_certfile"] = str(CERT_FILE)
        options["ssl_keyfile"] = str(KEY_FILE)
    uvicorn.run(app, **options)


if __name__ == "__main__":
    main()