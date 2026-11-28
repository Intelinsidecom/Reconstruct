"""Distributed matching worker used by the downloadable RCR client.

The worker pulls project data from the matching server, claims functions, asks
the configured model for source, and submits candidates for authoritative
server verification. Native hosts also pull and run the exact legacy NDK as a
local pre-filter; Termux and other server-side-only clients skip that gate.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .main import valid_public_username
from ..platform_info import detect_host
from ..util import PROJECT_CACHE, TOOLCHAIN_ROOT
from ..verify.classify import PLT_SKIP_REASON
from ..verify.toolchain_resolver import ToolchainPaths, smoke_test
from ..workflow.agent import normalize_cxx_special_members


_ASM_INSTRUCTION_RE = re.compile(
    r"(?im)^\s*[0-9a-f]{8}\s+((?:[0-9a-f]{2}\s*)+)\s+"
    r"([a-z].*?)\s*$"
)


def _is_linker_plt_thunk(assembly: str) -> bool:
    """Return whether *assembly* is an Android x86 PIC PLT thunk.

    GCC's ``-fPIC`` PLT entries are linker output rather than translation
    unit output.  They use the forms ``jmp [ebx+disp32]`` and PLT0's
    ``push [ebx+disp32]; jmp [ebx+disp32]``.  No ordinary standalone C++
    function emits those exact object bytes, so sending them to an LLM can
    only produce repeated zero scores.
    """
    instructions: list[tuple[tuple[str, ...], str]] = []
    for match in _ASM_INSTRUCTION_RE.finditer(str(assembly or "")):
        raw_hex = re.sub(r"\s+", "", match.group(1))
        raw_bytes = tuple(
            raw_hex[index:index + 2]
            for index in range(0, len(raw_hex), 2)
        )
        mnemonic = " ".join(match.group(2).lower().split())
        instructions.append((raw_bytes, mnemonic))

    if len(instructions) == 1:
        raw_bytes, mnemonic = instructions[0]
        if (raw_bytes[:2] == ("ff", "a3") and
                mnemonic.startswith("jmp dword ptr [ebx +")):
            return True
    if len(instructions) == 2:
        first_bytes, first_mnemonic = instructions[0]
        second_bytes, second_mnemonic = instructions[1]
        if (first_bytes[:2] == ("ff", "b3") and
                first_mnemonic.startswith("push dword ptr [ebx +") and
                second_bytes[:2] == ("ff", "a3") and
                second_mnemonic.startswith("jmp dword ptr [ebx +")):
            return True
    return False


@dataclass
class WorkerResult:
    """Summary of one worker's run."""

    project: str
    processed: int = 0
    matched: int = 0
    partial: int = 0
    failed: int = 0
    skipped: int = 0
    submitted: int = 0
    server_validated: int = 0
    submit_errors: int = 0
    stopped: bool = False


class RemoteMatchingWorker:
    """Pull project data and perform distributed function matching."""

    def __init__(
        self,
        client: Any,
        project: str,
        *,
        provider: str = "",
        model: str = "",
        max_attempts: int = 3,
        max_functions: int = 0,
        once: bool = False,
        verbose: bool = True,
        debug: bool = False,
        target_address: str = "",
        username: str = "",
        server_side_only: bool = False,
    ) -> None:
        self.client = client
        self.project = project
        self.provider = provider
        self.model = model
        self.max_attempts = max(1, int(max_attempts or 1))
        self.max_functions = max(0, int(max_functions or 0))
        self.once = bool(once)
        self.verbose = bool(verbose)
        self.debug = bool(debug)
        self.target_address = str(target_address or "").strip().lower()
        self.username = str(username or "").strip()
        self.server_side_only = bool(server_side_only)
        self.result = WorkerResult(project=project)
        self._agent: Any = None
        self._toolchain: Optional[ToolchainPaths] = None
        self._attempted: set[str] = set()

    def _say(self, message: str) -> None:
        if self.verbose:
            print(message, flush=True)

    def ensure_authenticated(self) -> None:
        """Restore a saved worker registration or create a new one."""
        if getattr(self.client, "worker", None) is None:
            self.client.load_config()
        worker = getattr(self.client, "worker", None)
        heartbeat_ok = False
        if worker is not None:
            try:
                heartbeat_ok = bool(self.client.heartbeat())
            except Exception:
                heartbeat_ok = False
        if heartbeat_ok:
            self._say(f"Using worker {worker.worker_id}")
            return

        # A restarted or replaced server no longer recognizes the saved
        # token.  Re-register the same worker identity so its configuration
        # remains stable, then persist the newly issued token.
        if worker is not None:
            worker_id = worker.worker_id
            name = valid_public_username(
                getattr(worker, "username", "") or worker.name
                or f"RCR client on {socket.gethostname()}")
            token = getattr(worker, "token", "") or ""
            chosen = bool(getattr(worker, "username_chosen", False))
        else:
            worker_id = f"rcr-{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
            name = valid_public_username(
                self.username or f"anon-{uuid.uuid4().hex[:10]}")
            token = ""
            chosen = bool(self.username)
        self.client.register_worker(
            worker_id, name, token=token, username=name, chosen=chosen)
        self._say(f"Registered worker {worker_id} as {name}")

    def pull_project_manifest(self) -> dict[str, Any]:
        """Pull and cache the project's exported function manifest."""
        self.client.set_client(self.project)
        manifest = self.client.get_manifest()
        target = PROJECT_CACHE / self.project / "manifest.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        self._say(
            f"Pulled project {self.project}: {len(manifest.get('functions', []))} functions")
        return manifest

    def pull_toolchain(self) -> Optional[ToolchainPaths]:
        """Pull and validate the exact legacy compiler for this host.

        Termux and explicitly server-side-only clients skip the local
        compiler gate.  The matching server still compiles every submission
        with its trusted toolchain and is the only authority for scores.
        """
        host = detect_host()
        if host.server_side_verification:
            self.server_side_only = True
            self._toolchain = None
            self._say(host.notes)
            self._say("Candidates will be compiled and scored only by the "
                      "matching server.")
            return None
        if self.server_side_only:
            self._toolchain = None
            self._say("Server-side-only mode: the local compiler gate is "
                      "disabled; the matching server will score submissions.")
            return None

        from ..tools import pull_toolchain as pull

        pull.SERVER_URL = self.client.server_url
        pull.VERIFY_SSL = bool(self.client.verify_ssl)
        if not host.exact_legacy_ndk:
            support = host.legacy_support
            raise RuntimeError(
                (support.notes if support is not None else
                 "this host cannot run the exact legacy Android NDK toolchain")
                + ". Supported hosts are x86_64 Windows/Linux and Intel or "
                  "Apple Silicon macOS with Rosetta 2. Use --server-side-only "
                  "to let the matching server compile every submission.")
        package_platform = host.ndk_prebuilt or host.key
        required = pull.detect_required_packages(self.project, package_platform)
        if not required:
            raise RuntimeError(
                f"the server did not report a toolchain for {self.project}")
        packages = pull.get_server_packages(package_platform)
        by_name = {str(package.get("name")): package for package in packages}
        logical_name = required[0]
        if logical_name not in by_name:
            raise RuntimeError(
                f"toolchain {logical_name} has no {package_platform} variant")
        package = by_name[logical_name]
        package_root = TOOLCHAIN_ROOT / logical_name

        if not pull.is_package_cached(logical_name, package_platform, package):
            self._say(f"Pulling toolchain {logical_name} ({package_platform})")
            archive = pull.download_package(logical_name, package, package_platform)
            package_root = pull.extract_package(archive, logical_name)
            archive.unlink(missing_ok=True)
            registry = pull.load_local_registry()
            registry["packages"][logical_name] = {
                **package,
                "cached_at": time.time(),
                "cache_path": str(package_root),
                "platform": package_platform,
                "tested": False,
            }
            pull.save_local_registry(registry)

        resolved = pull.validate_installed_package(
            package_root, package, platform=package_platform)
        test = smoke_test(resolved)
        if not test.get("ok"):
            message = (
                "toolchain smoke test failed: " +
                str(test.get("error") or "unknown error"))
            if host.rosetta_required:
                message += (
                    ". This Apple Silicon host needs Rosetta 2 to run the "
                    "Intel macOS NDK r10e compiler")
            raise RuntimeError(message)

        # The package is trusted only after this run has compiled and
        # linked a real translation unit.  Persist that fact so the next
        # run does not redownload an already validated package, and so the
        # server-side resolver never executes an untested cache record.
        registry = pull.load_local_registry()
        record = registry.get("packages", {}).get(logical_name)
        if not isinstance(record, dict):
            record = {}
        record.update({
            **package,
            "cached_at": float(record.get("cached_at") or time.time()),
            "cache_path": str(package_root),
            "platform": package_platform,
            "tested": True,
        })
        registry.setdefault("packages", {})[logical_name] = record
        pull.save_local_registry(registry)

        self._toolchain = resolved
        self._say(f"Toolchain ready: {resolved.compiler}")
        return resolved

    def classify_linker_generated_targets(self) -> int:
        """Let the server classify linker-generated targets in one batch.

        Older servers do not expose this endpoint, so the worker keeps its
        per-function PLT detection as a compatibility fallback.  On a current
        server all PLT entries are removed from the work queue before the
        first ordinary function is claimed.
        """
        classifier = getattr(self.client, "classify_linker_generated", None)
        if not callable(classifier):
            return 0
        try:
            result = classifier()
        except Exception as exc:
            self._say(
                "Server-side linker-generated classification is unavailable; "
                f"using the per-function fallback: {exc}")
            return 0

        detected = int(result.get("detected") or 0)
        classified = int(result.get("classified") or 0)
        if classified:
            self.result.skipped += classified
            self._say(
                f"Server classified {classified} linker-generated function(s) "
                f"as skipped ({detected} detected)")
        elif detected:
            self._say(
                f"Server found {detected} linker-generated function(s); "
                "they were already skipped")
        return classified

    def classify_trivial_stubs(self) -> int:
        """Let the server skip compiler-generated return-only stubs in bulk.

        These targets have no developer-written logic to reconstruct, even
        when a worker can reproduce their bytes exactly.  Older servers do
        not expose the endpoint, in which case ordinary work continues.
        """
        classifier = getattr(self.client, "classify_trivial_stubs", None)
        if not callable(classifier):
            return 0
        try:
            result = classifier()
        except Exception as exc:
            self._say(
                "Server-side trivial-stub classification is unavailable; "
                f"continuing without it: {exc}")
            return 0

        detected = int(result.get("detected") or 0)
        classified = int(result.get("classified") or 0)
        if classified:
            self.result.skipped += classified
            self._say(
                f"Server classified {classified} trivial compiler stub(s) "
                f"as skipped ({detected} detected)")
        elif detected:
            self._say(
                f"Server found {detected} trivial compiler stub(s); "
                "they were already skipped")
        return classified

    def _build_agent(self) -> Any:
        if self._agent is not None:
            return self._agent
        from ..workflow.agent import AgentConfig, AgentWorker

        overrides: dict[str, Any] = {}
        if self.provider:
            overrides["provider"] = self.provider
        if self.model:
            overrides["model"] = self.model
        if self.debug:
            overrides["debug"] = True
        # The provider override must also select that provider's saved
        # endpoint and credentials, not just rename the default provider.
        config = AgentConfig.from_workflow(self.provider or None, **overrides)
        # These hosted providers expose an OpenAI-compatible API.
        if config.provider in {"openrouter", "together", "groq"}:
            config.provider = "openai"
        self._agent = AgentWorker(config)
        return self._agent

    def _prompt(
        self,
        function: dict[str, Any],
        details: dict[str, Any],
        feedback: list[str],
    ) -> str:
        address = str(function.get("addr") or "")
        pseudo = str(details.get("pseudo") or "")[:50000]
        assembly = str(details.get("asm") or "")[:50000]
        source = str(details.get("src") or "")[:20000]
        feedback_text = "\n".join(feedback[-3:]) if feedback else "No previous result."
        return f"""Reconstruct one C++ function for an Android x86 binary.

Address: {address}
Known name: {function.get('name') or function.get('ghidra_name') or '(unknown)'}
Size: {function.get('size') or 0} bytes

Pseudocode:
```cpp
{pseudo}
```

Assembly reference:
```asm
{assembly}
```

Current source (may be only a stub):
```cpp
{source}
```

Previous attempt feedback (authoritative; fix these failures in the next answer):
{feedback_text}

Hard constraints:
- Do not use inline assembly: no `asm`, `__asm__`, `_asm`, `.byte`, naked
  attributes, emitted machine bytes, or code-segment pragmas.  The matching
  server rejects every candidate containing them.
- Do not include headers or use the standard library.  The candidate must be
  a standalone C++ translation unit that compiles with Android NDK r10e
  GCC 4.8 using `-std=gnu++11`.
- Ghidra markers such as `__regparm3`, `undefined4`, and `code` are not C++
  types.  Express a regparm convention as
  `__attribute__((regparm(3)))`; use only built-in C++ types or your own
  complete declarations, and never use an undefined type such as `FILE`.
- Preserve every register-carried parameter shown by the assembly.  Under
  regparm(3), EAX, EDX, and ECX carry the first, second, and third arguments.
  Give each used register a real C++ parameter and pass that parameter where
  the assembly uses the register; do not replace it with zero or a literal.
- The target is position-independent code.  File-scope globals and their
  addresses are often needed to make GCC emit the EBX/GOT prologue and
  GOT-relative loads shown in the assembly.  Preserve global reads instead of
  replacing them with null, zero, or a guessed absolute address.
- A call immediately followed by `add ebx, <constant>` is often GCC's
  compiler-generated PC-relative thunk, not a source-level call.  Do not
  declare or call that helper explicitly; let the compiler emit it.
- Preserve the exact global-load shape.  If the assembly loads a value
  from `[ebx + disp]` and then computes an address from that loaded
  value, declare an external object/array and take its address.  Do not
  introduce an extra pointer dereference or replace the global with
  null/zero.
- Preserve every semantic call and every argument.  If the pseudocode
  passes an error code to `strerror`, pass the corresponding register
  parameter instead of substituting zero; if it calls a variadic
  function such as `fprintf`, preserve all arguments and their order.
- Define the requested function with a real body.  Do not rename it, and do
  not return a declaration, placeholder, unexplained empty body, or
  `__builtin_unreachable`; the candidate must emit observable code.
- Prefer compiler built-ins when they express the target operation, such as
  `__builtin_abort()` instead of declaring or calling `abort()`.  Do not invent
  built-ins: `strerror` is a normal library function, not `__builtin_strerror`.
- Treat the current source as a baseline.  If it already compiles, prefer
  returning it unchanged or making only the correction requested by the
  authoritative feedback; do not replace working declarations and globals
  with speculative ones.
- For an ordinary function, put a GCC function attribute before the function
  name, as in `void __attribute__((regparm(3))) name(...)`.  A constructor or
  destructor has no return type and must put the attribute after its parameter
  list, as in `Class::~Class() __attribute__((regparm(3))) { ... }`.  Never emit
  `void` or an attribute before the name for a constructor/destructor.
- Give an external array a concrete bound when taking its address or doing
  pointer arithmetic.  An incomplete `extern char name[]` is rejected by
  GCC 4.8 in that expression.
- If reproducing the assembly would seem to require inline assembly, return
  the closest ordinary C++ implementation instead; never emit assembly.

Return one or more complete C++ definitions.  Each definition must contain a
real function body, not '===', TODO, or an empty placeholder.  Preserve the
observable behavior in the pseudocode and assembly.  Use this exact format:

ALTERNATIVE 1: <short explanation>
```cpp
<complete function definition>
```
"""

    def _compile_locally(self, source: str) -> tuple[bool, str]:
        """Apply a local compiler gate before asking the server to score.

        This is not the matching verdict.  Only the matching server's
        verification response may update progress or mark a function as
        matched or partial.
        """
        if self._toolchain is None:
            return False, "toolchain is not ready"
        scratch = Path(tempfile.mkdtemp(prefix="rcr-client-"))
        try:
            source_path = scratch / "candidate.cpp"
            object_path = scratch / "candidate.o"
            source_path.write_text(source, encoding="utf-8")
            command = [str(self._toolchain.compiler), "-c"]
            command.extend(self._toolchain.compiler_flag_args)
            command.extend(["-o", str(object_path), str(source_path)])
            completed = subprocess.run(
                command,
                cwd=str(scratch),
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
            if completed.returncode == 0 and object_path.exists():
                return True, ""
            return False, (completed.stderr or completed.stdout or
                           f"compiler returned {completed.returncode}").strip()
        except subprocess.TimeoutExpired:
            return False, "compiler timed out"
        except Exception as exc:
            return False, str(exc)
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def _cache_source(self, address: str, source: str) -> Path:
        path = PROJECT_CACHE / self.project / "src" / f"{address}.cpp"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return path

    def _next_function(self) -> Optional[tuple[dict[str, Any], dict[str, Any]]]:
        """Return the next unclaimed function together with its lease."""
        if self.target_address:
            details = self.client.get_function(self.target_address)
            function = details.get("function") if isinstance(details, dict) else None
            if not function:
                raise RuntimeError(
                    f"function {self.target_address} does not exist in project "
                    f"{self.project}")
            if not isinstance(function, dict):
                function = dict(vars(function))
            status = str(function.get("status") or "unmatched")
            score = float(function.get("score") or 0)
            if status == "skipped":
                raise RuntimeError(
                    f"function {self.target_address} is skipped and cannot be "
                    "reconstructed")
            if status == "matched" and score >= 100:
                raise RuntimeError(
                    f"function {self.target_address} is already matched at "
                    f"{score:.0f}%")
            lease = self.client.claim(self.target_address, lease_hours=2.0)
            return function, lease

        for status in ("partial", "unmatched"):
            functions = self.client.list_functions(status=status, limit=500)
            for function in functions:
                address = str(function.addr).lower()
                if address in self._attempted:
                    continue
                try:
                    lease = self.client.claim(address, lease_hours=2.0)
                except Exception:
                    # Another worker may have claimed it between the list and
                    # claim calls.  Continue to the next candidate.
                    continue
                return function, lease
        return None

    def _work_function(self, function: dict[str, Any]) -> str:
        if not isinstance(function, dict):
            function = dict(vars(function))
        address = str(function.get("addr") or "").lower()
        self._attempted.add(address)
        feedback: list[str] = []
        initial_score = float(function.get("score") or 0)
        best_score = initial_score
        best_source = ""
        best_server_status = str(function.get("status") or "unmatched")
        model_attempts = 0
        last_failure = ""
        self._say(f"  {address}: starting server score {initial_score:.0f}%")

        try:
            details = self.client.get_function(address)
            if _is_linker_plt_thunk(str(details.get("asm") or "")):
                reason = PLT_SKIP_REASON
                self._say(f"  {address}: skipped - {reason}")
                try:
                    self.client.set_status(
                        address, "skipped", notes=reason)
                except Exception as exc:
                    self._say(
                        f"  {address}: could not record skipped status: {exc}")
                return "skipped"

            agent = self._build_agent()
            for attempt in range(1, self.max_attempts + 1):
                model_attempts = attempt
                prompt = self._prompt(function, details, feedback)
                try:
                    response = agent._call_llm(prompt)
                    alternatives = agent._parse_llm_response(response)
                except Exception as exc:
                    last_failure = f"The model request failed: {exc}"
                    self._say(f"  attempt {attempt}: provider error: {exc}")
                    feedback.append(last_failure)
                    continue
                if not alternatives:
                    last_failure = (
                        "The model did not return a complete C++ alternative.")
                    self._say(f"  attempt {attempt}: {last_failure}")
                    feedback.append(last_failure)
                    continue
                for alternative_index, alternative in enumerate(alternatives[:3], 1):
                    candidate_number = alternative.get("number") or alternative_index
                    source = normalize_cxx_special_members(
                        str(alternative.get("code") or "").strip())
                    if not source:
                        last_failure = "The candidate contained no source code."
                        self._say(
                            f"  attempt {attempt}, candidate {candidate_number}: "
                            f"{last_failure}")
                        feedback.append(last_failure)
                        continue

                    # Reuse the legacy workflow's safety validation before
                    # compiling.  In particular, inline assembly is not a
                    # valid reconstruction and the matching server rejects it.
                    try:
                        valid, validation_error = agent._validate_source(source)
                    except Exception:
                        valid, validation_error = True, ""
                    if valid and re.search(
                            r"\b__builtin_unreachable\b", source):
                        valid = False
                        validation_error = (
                            "Forbidden pattern: __builtin_unreachable "
                            "(the candidate must emit observable code)")
                    if not valid:
                        last_failure = (
                            f"Source validation failed: {validation_error}")
                        self._say(
                            f"  attempt {attempt}, candidate {candidate_number}: "
                            f"rejected: {validation_error}")
                        feedback.append(last_failure)
                        continue

                    self._cache_source(address, source)
                    if self.server_side_only:
                        # Thin clients have no local NDK.  Submit directly and
                        # let the server's trusted compiler gate the source.
                        compiles, compiler_error = True, ""
                    else:
                        compiles, compiler_error = self._compile_locally(source)
                    if not compiles:
                        last_failure = (
                            "Local compiler error:\n" + compiler_error[:5000])
                        diagnostic_lines = [
                            line.strip() for line in compiler_error.splitlines()
                            if line.strip()
                        ]
                        error_lines = [
                            line for line in diagnostic_lines
                            if "error:" in line.lower()
                        ]
                        first_error = (error_lines or diagnostic_lines or
                                       ["unknown compiler error"])[0]
                        self._say(
                            f"  attempt {attempt}, candidate {candidate_number}: "
                            f"local compile failed")
                        self._say(f"    {first_error[:500]}")
                        feedback.append(last_failure)
                        continue
                    try:
                        submitted = self.client.submit(
                            address,
                            source,
                            notes=str(
                                alternative.get("explanation") or "remote worker"),
                        )
                    except Exception as exc:
                        self.result.submit_errors += 1
                        last_failure = (
                            f"The matching server rejected the submission: {exc}")
                        self._say(
                            f"  attempt {attempt}, candidate {candidate_number}: "
                            f"submission failed: {exc}")
                        feedback.append(last_failure)
                        continue

                    self.result.submitted += 1
                    if not submitted.get("verified", True):
                        self.result.submit_errors += 1
                        reason = str(submitted.get("error") or
                                     submitted.get("reason") or
                                     "server verification failed")
                        last_failure = (
                            f"The matching server could not validate the "
                            f"submission: {reason}")
                        self._say(
                            f"  attempt {attempt}, candidate {candidate_number}: "
                            f"server verification failed: {reason}")
                        feedback.append(last_failure)
                        continue

                    self.result.server_validated += 1
                    score = float(submitted.get("score") or 0)
                    exact = bool(submitted.get("exact"))
                    server_status = str(submitted.get("status") or "")
                    if not server_status:
                        server_status = (
                            "matched" if exact else
                            "partial" if score >= 50 else
                            "unmatched"
                        )
                    reason = (submitted.get("reason") or submitted.get("error")
                              or "unverified")
                    selected_compiler = str(
                        submitted.get("selected_candidate") or "")
                    compiler_text = (
                        f"; compiler {selected_compiler}" if selected_compiler else "")
                    previous_best = best_score
                    if score > best_score or (
                            score == best_score and
                            best_server_status == "unmatched" and
                            server_status != "unmatched"):
                        best_score = score
                        best_source = source
                        best_server_status = server_status
                    improvement = score - previous_best
                    total_change = score - initial_score
                    self._say(
                        f"  attempt {attempt}, candidate {candidate_number}: "
                        f"server score {score:.0f}% ({server_status}); "
                        f"reason {reason}; "
                        f"improvement {improvement:+.0f}%; "
                        f"total change {total_change:+.0f}%{compiler_text}")

                    if exact or server_status == "matched" or score >= 100:
                        digest = hashlib.sha256(source.encode()).hexdigest()[:12]
                        self._say(
                            f"  {address}: {initial_score:.0f}% -> {score:.0f}% "
                            f"({total_change:+.0f}%); {model_attempts} model "
                            f"attempt(s), source {digest}")
                        return "matched"
                    diff = str(submitted.get("asm_diff")
                               or submitted.get("asm_summary") or "")
                    feedback.append(
                        f"Attempt {attempt}: score {score:.0f}, reason {reason}. "
                        f"Assembly feedback:\n{diff[:10000]}")

            total_change = best_score - initial_score
            if best_source:
                digest = hashlib.sha256(best_source.encode()).hexdigest()[:12]
                self._say(
                    f"  {address}: {initial_score:.0f}% -> {best_score:.0f}% "
                    f"({total_change:+.0f}%); {model_attempts} model attempt(s), "
                    f"source {digest}")
            else:
                detail = ""
                if last_failure:
                    detail = "; " + " ".join(last_failure.split())[:300]
                self._say(
                    f"  {address}: {initial_score:.0f}% -> {best_score:.0f}% "
                    f"({total_change:+.0f}%); {model_attempts} model attempt(s), "
                    f"no improvement{detail}")
            if initial_score == 0 and best_score == 0:
                self._say(
                    f"  {address}: WARNING: 0% is not progress; inspect the "
                    "authoritative reason and assembly feedback before "
                    "retrying this function")
            return "partial" if best_server_status == "partial" else "failed"
        finally:
            # An exact match is released by the server.  Releasing it again
            # is harmless (the server rejects only a missing ownership check).
            try:
                self.client.release(address, "remote worker finished attempts")
            except Exception:
                pass

    def run(self) -> WorkerResult:
        """Prepare the client and process work until stopped."""
        self.ensure_authenticated()
        self.pull_project_manifest()
        self.client.set_client(self.project)
        self.classify_linker_generated_targets()
        self.classify_trivial_stubs()
        self.pull_toolchain()

        while True:
            if self.max_functions and self.result.processed >= self.max_functions:
                self.result.stopped = True
                break
            selection = self._next_function()
            if selection is None:
                self._say("No available functions remain.")
                break
            function, _lease = selection
            if isinstance(function, dict):
                address = str(function.get("addr") or "").lower()
            else:
                address = str(getattr(function, "addr", "") or "").lower()
            if not address:
                raise RuntimeError("the matching server returned a function without an address")
            self._say(f"Working on {address}")
            try:
                outcome = self._work_function(function)
            except Exception:
                # If target selection fails after the claim but before the
                # function's own finally block, do not leak the lease.
                try:
                    self.client.release(
                        address, "remote worker failed before processing")
                except Exception:
                    pass
                raise
            if outcome == "skipped":
                self.result.skipped += 1
            else:
                self.result.processed += 1
                if outcome == "matched":
                    self.result.matched += 1
                elif outcome == "partial":
                    self.result.partial += 1
                else:
                    self.result.failed += 1
            self._say(
                f"Progress: processed {self.result.processed}; "
                f"matched {self.result.matched}; "
                f"partial {self.result.partial}; "
                f"failed {self.result.failed}; "
                f"skipped {self.result.skipped}; "
                f"submitted {self.result.submitted}; "
                f"server-validated {self.result.server_validated}; "
                f"submit errors {self.result.submit_errors}")
            if self.target_address:
                self.result.stopped = True
                break
            if self.once and self.result.processed >= 1:
                self.result.stopped = True
                break
        return self.result
