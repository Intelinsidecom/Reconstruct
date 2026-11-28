"""The toolchains rcr knows about.

A toolchain is a compiler, a version and a set of flags.  The flags
matter as much as the compiler: the bytes a function compiles to
depend on them, so a score that says "these bytes are identical" only
means something when the candidate was compiled the same way the
original was.

The registry is read out of the binaries themselves.  A PE carries a
Rich header that says which compiler built each object file, and the
linker's POGO sections say which flags were used.  :mod:`rcr.compileflags`
does the reading; this module holds the answer and reports on it.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..util import client_dir, TOOLCHAIN_ROOT as DEFAULT_TOOLCHAIN_ROOT

#: Where the toolchains are fetched to.
TOOLCHAIN_ROOT = DEFAULT_TOOLCHAIN_ROOT


@dataclass
class Toolchain:
    """One compiler, with the flags it is used with."""
    key: str
    compiler: str = ""
    version: str = ""
    family: str = ""
    flags: str = ""
    build: int = 0
    present: bool = False
    path: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "compiler": self.compiler,
            "version": self.version,
            "family": self.family,
            "flags": self.flags,
            "build": self.build,
            "present": self.present,
            "path": self.path,
        }


def find_compiler(version: str = "2015") -> str:
    """Find the compiler for a Visual Studio version."""
    candidates = {
        "2015": [r"C:\Program Files (x86)\Microsoft Visual Studio 14.0"
                 r"\VC\bin\amd64\cl.exe",
                 r"C:\Program Files\Microsoft Visual Studio 14.0"
                 r"\VC\bin\amd64\cl.exe"],
        "2008": [r"C:\Program Files (x86)\Microsoft Visual Studio 9.0"
                 r"\VC\bin\amd64\cl.exe"],
        "2017": [r"C:\Program Files (x86)\Microsoft Visual Studio 15.0"
                 r"\VC\bin\amd64\cl.exe"],
        "2019": [r"C:\Program Files (x86)\Microsoft Visual Studio 16.0"
                 r"\VC\bin\amd64\cl.exe"],
        "2022": [r"C:\Program Files\Microsoft Visual Studio 2022"
                 r"\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe"],
    }
    for candidate in candidates.get(version, []):
        if "*" in candidate:
            found = sorted(Path(candidate).parent.parent.parent.parent.glob(
                candidate.split("*")[0].split("\\")[-1] + "*"))
            for item in found:
                path = item / candidate.split("*")[1]
                if path.exists():
                    return str(path)
            continue
        if os.path.exists(candidate):
            return candidate
    return ""


def status() -> dict[str, Any]:
    """What toolchains are on this machine.

    The answer says which compiler is found, which version it is, and
    whether it can actually be run: a compiler that is there but cannot
    start is worse than one that is missing, because the failure looks
    like a problem with the source.
    """
    out: list[dict[str, Any]] = []
    for version in ("2015", "2008", "2017", "2019", "2022"):
        compiler = find_compiler(version)
        entry: dict[str, Any] = {
            "version": version,
            "compiler": compiler,
            "present": bool(compiler),
            "runs": False,
            "version_string": "",
        }
        if compiler:
            try:
                result = subprocess.run([compiler], capture_output=True,
                                        text=True, timeout=20)
                text = (result.stdout or "") + (result.stderr or "")
                entry["runs"] = "Version" in text or "Microsoft" in text
                for line in text.splitlines():
                    if "Version" in line:
                        entry["version_string"] = line.strip()
                        break
            except Exception as exc:
                entry["error"] = str(exc)
        out.append(entry)
    return {
        "toolchains": out,
        "found": sum(1 for entry in out if entry["present"]),
        "usable": sum(1 for entry in out if entry["runs"]),
    }


def fetch(version: str = "2015", log: Any = None) -> dict[str, Any]:
    """Check whether a toolchain is available.

    The compilers are not downloaded: they are part of Visual Studio,
    and the machine either has them or it does not.  What this does is
    find the one that is there, and say so.
    """
    compiler = find_compiler(version)
    if log is not None:
        log.step("toolchain %s: %s" % (version, compiler or "not found"))
    if not compiler:
        return {"version": version, "present": False,
                "message": "Visual Studio %s is not installed" % version}
    TOOLCHAIN_ROOT.mkdir(parents=True, exist_ok=True)
    record = TOOLCHAIN_ROOT / ("toolchain-%s.json" % version)
    record.write_text(json.dumps({
        "version": version,
        "compiler": compiler,
        "found_at": time.time(),
    }, indent=2), encoding="utf-8")
    return {"version": version, "present": True, "compiler": compiler,
            "record": str(record)}


def register(conn: sqlite3.Connection, log: Any = None) -> dict[str, Any]:
    """Write the toolchains this client used into the database."""
    from ..compileflags import TOOLCHAINS, register_toolchains
    written = register_toolchains(conn)
    if log is not None:
        log.step("registered %d toolchains" % written)
    return {"toolchains": written}
