"""The compiler: turn a function's C++ into an object file.

The game was built with a particular compiler, a particular version,
with particular flags.  A score that says "these bytes are identical"
is only meaningful if the candidate was compiled the same way, so the
flags matter as much as the source.

The toolchain registry lives in :mod:`rcr.compileflags`: it holds the
builds that were found in the binaries themselves, each with the flags
that build used.  This module finds the compiler on the machine and
compiles with the flags the registry gives.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence

from ..util import SCRATCH_ROOT as DEFAULT_SCRATCH_ROOT
from ..util import TOOLCHAIN_ROOT
from .toolchain_resolver import ToolchainMetadataError, validate_safe_relative_path

#: Where the compiler scratch space goes.
#:
#: The system drive is often full on a machine that has been used for
#: months of analysis, and a compile that cannot write its temporary
#: files fails for a reason that has nothing to do with the source.  So
#: the scratch space is put on the drive the project lives on.
SCRATCH_ROOT = DEFAULT_SCRATCH_ROOT


class CompileError(Exception):
    """The source did not compile."""


@dataclass
class CompileResult:
    """What one compile produced."""
    ok: bool = False
    obj: bytes = b""
    error: str = ""
    stdout: str = ""
    stderr: str = ""
    elapsed: float = 0.0
    command: str = ""
    flags: str = ""
    build: int = 0
    lang: str = "cpp"

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "error": self.error,
            "elapsed": round(self.elapsed, 2),
            "command": self.command,
            "flags": self.flags,
            "build": self.build,
            "lang": self.lang,
            "stdout": self.stdout[:4000],
            "stderr": self.stderr[:4000],
        }


def find_compiler() -> str:
    """Find the MSVC compiler on this machine.

    The 2015 compiler is preferred: that is the one the 0.12 build was
    made with, and a different compiler produces different bytes.
    """
    candidates = [
        r"C:\Program Files (x86)\Microsoft Visual Studio 14.0\VC\bin\amd64\cl.exe",
        r"C:\Program Files\Microsoft Visual Studio 14.0\VC\bin\amd64\cl.exe",
        r"C:\Program Files (x86)\Microsoft Visual Studio 14.0\VC\bin\cl.exe",
    ]
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    # The build environment the game itself was made with.
    for candidate in sorted(Path(r"C:\Program Files (x86)\Microsoft Visual Studio")
                            .glob("*/VC/bin/amd64/cl.exe")):
        return str(candidate)
    try:
        result = subprocess.run(
            ["vswhere", "-latest", "-products", "*", "-requires",
             "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
             "-property", "installationPath"],
            capture_output=True, text=True, timeout=10)
        if result.returncode == 0 and result.stdout.strip():
            path = (Path(result.stdout.strip()) / "VC" / "Tools" / "MSVC"
                    / "14.0" / "bin" / "HostX64" / "x64" / "cl.exe")
            if path.exists():
                return str(path)
            found = sorted((Path(result.stdout.strip()) / "VC" / "Tools" / "MSVC")
                           .glob("*/bin/HostX64/x64/cl.exe"))
            if found:
                return str(found[-1])
    except Exception:
        pass
    return ""


COMPILER = find_compiler()

#: Cached Android NDK packages used by the ELF clients.
TOOLCHAIN_CACHE = TOOLCHAIN_ROOT / ".toolchain_cache.json"
LEGACY_TOOLCHAIN_CACHE = Path(__file__).resolve().parents[2] / "toolchains" / \
    ".toolchain_cache.json"


def _toolchain_packages() -> dict[str, Any]:
    for cache in (TOOLCHAIN_CACHE, LEGACY_TOOLCHAIN_CACHE):
        try:
            packages = json.loads(cache.read_text(encoding="utf-8")) \
                .get("packages", {}) or {}
            if packages:
                return packages
        except Exception:
            continue
    return {}


def find_gnu_compiler(name: str = "android-ndk-r10e-x86-4.8") -> str:
    """Find the cached Android NDK compiler for an ELF client.

    Compiler paths are always relative to the installed package root.  An
    absolute or escaping path in mutable cache metadata is rejected rather
    than executed.
    """
    package = _toolchain_packages().get(name) or {}
    compiler = str(package.get("compiler_path") or "")
    cache_path = str(package.get("cache_path") or "")
    if not compiler or not cache_path:
        return ""
    try:
        relative = validate_safe_relative_path(compiler, field_name="compiler_path")
        root = Path(cache_path).expanduser().resolve()
        candidate = (root / relative).resolve()
        candidate.relative_to(root)
    except (OSError, ValueError, ToolchainMetadataError):
        return ""
    return str(candidate) if candidate.is_file() else ""


def gnu_flags(name: str = "android-ndk-r10e-x86-4.8") -> str:
    """Return Android x86 compile flags, including the package's paths.

    The compiler driver does not discover the NDK sysroot by itself.
    Keeping these paths next to the compiler in the cache record makes
    verification work from a downloaded package rather than only from a
    developer's activated shell.
    """
    package = _toolchain_packages().get(name) or {}
    flags = str(package.get("default_cxx_flags") or "")
    root_text = str(package.get("cache_path") or "")
    if not root_text:
        return flags
    root = Path(root_text).expanduser().resolve()

    def package_path(field: str) -> Path | None:
        value = str(package.get(field) or "")
        if not value:
            return None
        try:
            relative = validate_safe_relative_path(value, field_name=field)
            path = (root / relative).resolve()
            path.relative_to(root)
        except (OSError, ValueError, ToolchainMetadataError):
            return None
        return path

    sysroot = package_path("sysroot_path")
    gcc_lib = package_path("gcc_lib_path")
    gnustl_include = package_path("gnustl_include_path")
    gnustl_lib = package_path("gnustl_lib_path")
    extras = []
    if sysroot is not None:
        extras.append(f"--sysroot={sysroot}")
    if gnustl_include is not None:
        extras.append(f"-I{gnustl_include}")
    if sysroot is not None:
        extras.append(f"-I{sysroot / 'usr' / 'include'}")
    if gcc_lib is not None:
        extras.append(f"-I{gcc_lib / 'include'}")
    if gnustl_lib is not None:
        extras.append(f"-L{gnustl_lib}")
    if sysroot is not None:
        extras.append(f"-L{sysroot / 'usr' / 'lib'}")
    if gcc_lib is not None:
        extras.append(f"-L{gcc_lib}")
    return " ".join([flags, *extras]).strip()


def is_gnu_compiler(compiler: str) -> bool:
    """Whether a compiler path is a GCC/Clang driver rather than cl.exe."""
    lowered = (compiler or "").replace("/", "\\").lower()
    return ("android" in lowered or "linux-android" in lowered) and \
        (lowered.endswith("g++.exe") or lowered.endswith("gcc.exe") or
         lowered.endswith("clang.exe") or lowered.endswith("clang++.exe") or
         lowered.endswith("g++") or lowered.endswith("gcc") or
         lowered.endswith("clang") or lowered.endswith("clang++"))


def flags_for(build: Optional[dict[str, Any]] = None) -> str:
    """The flags to compile with.

    The build comes from the toolchain registry, which read the flags
    out of the binary itself.  When there is no build, the flags the
    0.12 game was made with are used.

    ``/GL`` is deliberately not there.  It makes the compiler write a
    link-time code generation intermediate file, which holds the
    function in a form only the linker understands; the bytes cannot be
    read back out of it, and a score cannot be computed from a file
    that cannot be read.  Every other flag is left alone.
    """
    if build and build.get("flags"):
        flags = build["flags"]
        if isinstance(flags, (list, tuple)):
            flags = " ".join(flags)
        return _without_gl(flags)
    return "/c /O2 /GS- /EHsc /MD /Zi"


def _without_gl(flags: str) -> str:
    """Take ``/GL`` out of a flag list, whatever it is spelled as."""
    out: list[str] = []
    for token in flags.split():
        if token.upper() in ("/GL", "-GL"):
            continue
        out.append(token)
    return " ".join(out)


def compiler_for_build(build: int) -> str:
    """Pick the installed compiler for a toolset build number.

    Several VS2015 builds share one cl.exe on a machine.  The build is
    still recorded so a source pinning ``// roc-cl:`` is rechecked with
    the same toolset family rather than whichever compiler happens to be
    first on PATH.
    """
    if not build:
        return COMPILER
    try:
        from ..compileflags import TOOLCHAINS
        family = str((TOOLCHAINS.get(int(build)) or {}).get("family") or "")
    except Exception:
        family = ""
    found = find_compiler()
    if not found:
        return ""
    if family in ("v140", "v141", "v142", "v143", ""):
        return found
    # An older build with no installed toolset cannot be reproduced
    # byte-for-byte; the closest available compiler is still worth trying.
    return found


def _flag_sequence(flags: str | Sequence[str]) -> list[str]:
    """Return flags as argv tokens without splitting path-valued options."""
    if isinstance(flags, str):
        return [token for token in flags.split() if token]
    return [str(token).strip() for token in flags if str(token).strip()]


def _normalize_flags(flags: str | Sequence[str], gnu: bool = False) -> list[str]:
    """Make a flag list safe for a single source compilation.

    ``/GL`` produces an LTCG file the linker can read but the scorer
    cannot.  ``/c`` stops cl linking, and ``/Gy`` gives each function its
    own COMDAT section, which is how RoConstruct reads functions back out
    of a COFF object.  GCC needs only ``-c``; its objects already carry
    function symbols and sizes.

    A sequence is kept as a sequence all the way to ``subprocess.run``.
    This matters for trusted toolchain roots such as ``C:\\Jane Doe\\...``:
    splitting a joined string would turn one ``--sysroot=...`` option into
    several meaningless arguments.
    """
    if gnu:
        tokens = _flag_sequence(flags)
        if not tokens:
            tokens = _flag_sequence(gnu_flags())
        upper = {token.lower() for token in tokens}
        if "-c" not in upper:
            tokens.insert(0, "-c")
        return tokens

    raw_tokens = _flag_sequence(flags) or _flag_sequence(flags_for())
    tokens = [token for token in raw_tokens
              if token.upper() not in ("/GL", "-GL")
              # /Fo is supplied explicitly below; a second one makes cl
              # treat the object path as an ignored source file (D9027).
              and token[:3].upper() not in ("/FO", "-FO")]
    upper = {token.upper() for token in tokens}
    if "/C" not in upper and "-C" not in upper:
        tokens.insert(0, "/c")
    if "/GY" not in upper and "-GY" not in upper:
        tokens.insert(1, "/Gy")
    return tokens


def compile_source(source: str,
                   flags: str | Sequence[str] = "",
                   expected_name: str = "",
                   compiler: str = "",
                   timeout: int = 60,
                   log: Any = None,
                   build: int = 0,
                   lang: str = "cpp") -> CompileResult:
    """Compile C++ source to a COFF or ELF object file.

    The object file's bytes are what the comparison is made against, so
    they are returned whole.  A ``// roc-cl:`` build number selects the
    matching MSVC toolset; an Android GNU compiler is used when one is
    passed explicitly.  ``// roc-lang: c`` compiles the source as C.
    """
    started = time.time()
    result = CompileResult()
    result.build = int(build or 0)
    result.lang = "c" if str(lang).lower() == "c" else "cpp"
    compiler = compiler or compiler_for_build(result.build) or COMPILER
    if not compiler or not os.path.exists(compiler):
        result.error = "no compiler found"
        result.elapsed = time.time() - started
        return result

    gnu = is_gnu_compiler(compiler)
    flags = _normalize_flags(flags or (gnu_flags() if gnu else flags_for()),
                             gnu=gnu)
    SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="compile_", dir=str(SCRATCH_ROOT)))
    try:
        src_file = tmp / ("func.c" if result.lang == "c" else "func.cpp")
        obj_file = tmp / "func.obj"
        src_file.write_text(source, encoding="utf-8")

        if gnu:
            argv = [compiler] + flags + ["-o", str(obj_file), str(src_file)]
        else:
            # Keep MSVC on the same argv-only execution path as GNU.  The
            # previous shell=True command string allowed worker-controlled
            # source directives to inject another command.
            argv = ([compiler] + flags +
                    [f"/Fo{obj_file}", str(src_file)])
        command = subprocess.list2cmdline(argv)
        result.command = command
        result.flags = " ".join(flags)
        if log is not None:
            log.step("compiling: %s" % command)

        try:
            completed = subprocess.run(
                argv,
                shell=False, capture_output=True, text=True,
                timeout=timeout, cwd=str(tmp))
        except subprocess.TimeoutExpired:
            result.error = "the compiler did not finish in %d seconds" % timeout
            result.elapsed = time.time() - started
            return result
        except Exception as exc:
            result.error = str(exc)
            result.elapsed = time.time() - started
            return result

        result.stdout = completed.stdout or ""
        result.stderr = completed.stderr or ""
        if completed.returncode != 0:
            result.error = "the compiler returned %d" % completed.returncode
            result.elapsed = time.time() - started
            return result
        if not obj_file.exists():
            result.error = "the compiler produced no object file"
            result.elapsed = time.time() - started
            return result
        result.obj = obj_file.read_bytes()
        result.ok = True
        result.elapsed = time.time() - started
        if log is not None:
            log.step("compiled: %d bytes in %.1fs"
                     % (len(result.obj), result.elapsed))
        return result
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
