"""Run Ghidra headless export for one Android x86 shared object.

Usage:
    python run_android_ghidra_export.py <so-path> <client-name> [--symbol-functions]

``--symbol-functions`` creates functions at exported ELF symbol addresses before
the rcr export. The 0.12 Android x86 library needs it because Ghidra's default
auto-analysis only recovers a small fraction of its stripped function bodies.

Python's subprocess passes the argument list directly, which avoids cmd.exe
mangling the parentheses in the versioned source directory.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

GHIDRA = Path(r"E:\ghidra_12.2_PUBLIC_20261016\ghidra_12.2_PUBLIC")
JDK = Path(r"E:\jdk-25.0.5.0.2_windows-x64_bin\jdk-25.0.5.0.2")
ROOT = Path(r"E:\RobloxClientRecomp\rcr")
SCRIPTS = ROOT / "scripts"

args = [value for value in sys.argv[1:] if value != "--symbol-functions"]
symbol_functions = "--symbol-functions" in sys.argv[1:]
so = Path(args[0]).resolve()
client = args[1]
# Ghidra's analyzeHeadless.bat is a cmd.exe script: parentheses in the
# versioned source directory make cmd.exe fail before Java starts.  Analyze a
# byte-identical copy that lives in a plain path instead.
plain = ROOT / "work" / "android_so" / so.name
if not plain.is_file():
    raise SystemExit("missing plain-path copy: %s" % plain)
so = plain
project = ROOT / "work" / ("ghidra_" + client)
out = ROOT / "out" / client / "ghidra_export"
project.mkdir(parents=True, exist_ok=True)
out.mkdir(parents=True, exist_ok=True)

env = os.environ.copy()
env["JAVA_HOME"] = str(JDK)
env["PATH"] = str(JDK / "bin") + os.pathsep + env.get("PATH", "")

cmd = [
    str(GHIDRA / "support" / "analyzeHeadless.bat"),
    str(project), client,
    "-import", str(so),
    "-scriptPath", str(SCRIPTS),
]
if symbol_functions:
    cmd += ["-postScript", "ghidra_create_symbol_functions.java"]
cmd += [
    "-postScript", "ghidra_rcr_export.java", str(out),
    "-deleteProject",
    "-max-cpu", "6",
]
print("running:", " ".join(cmd), flush=True)
log = out / "_export.log"
with log.open("w", encoding="utf-8", errors="replace") as handle:
    proc = subprocess.run(cmd, env=env, stdout=handle, stderr=subprocess.STDOUT)
print("exit", proc.returncode, "log", log, flush=True)
sys.exit(proc.returncode)
