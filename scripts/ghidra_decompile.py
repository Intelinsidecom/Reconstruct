#!/usr/bin/env python3
"""Run Ghidra headless decompilation and export rcr-compatible pseudo.

Example:
  python scripts/ghidra_decompile.py \
    --binary "E:/.../libminecraftpe.so" \
    --out "E:/RobloxClientRecomp/rcr/out/mcpe0132_ax86/ghidra_export" \
    --ghidra "E:/ghidra_12.2_PUBLIC_20261016/ghidra_12.2_PUBLIC"
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


DEFAULT_GHIDRA = Path(r"E:\ghidra_12.2_PUBLIC_20261016\ghidra_12.2_PUBLIC")
DEFAULT_BINARY = Path(r"E:\RobloxClientRecomp\Minecraft - Pocket Edition 0.13.2 (780130201) (x86)\lib\x86\libminecraftpe.so")
DEFAULT_OUT = Path(r"E:\RobloxClientRecomp\rcr\out\mcpe0132_ax86\ghidra_export")


def find_headless(ghidra_home: Path) -> Path:
    candidates = [
        ghidra_home / "support" / "analyzeHeadless.bat",
        ghidra_home / "support" / "analyzeHeadless",
    ]
    for c in candidates:
        if c.exists():
            return c
    raise FileNotFoundError(f"analyzeHeadless not found under {ghidra_home}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(DEFAULT_BINARY))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--ghidra", default=str(DEFAULT_GHIDRA))
    ap.add_argument("--project-dir", default="", help="Ghidra project directory. Default: temp dir")
    ap.add_argument("--project-name", default="rcr_decomp")
    ap.add_argument("--processor", default="", help="Optional Ghidra processor spec, e.g. x86:LE:32:default")
    ap.add_argument("--keep-project", action="store_true")
    ap.add_argument("--script", default="ghidra_rcr_export.java")
    args = ap.parse_args()

    binary = Path(args.binary).resolve()
    out_dir = Path(args.out).resolve()
    ghidra_home = Path(args.ghidra).resolve()
    headless = find_headless(ghidra_home)
    script_dir = Path(__file__).resolve().parent
    script_path = script_dir / args.script
    if not script_path.exists():
        raise FileNotFoundError(f"script not found: {script_path}")
    if not binary.exists():
        raise FileNotFoundError(f"binary not found: {binary}")

    out_dir.mkdir(parents=True, exist_ok=True)

    temp_project = None
    temp_binary_dir = None
    if args.project_dir:
        project_dir = Path(args.project_dir).resolve()
        project_dir.mkdir(parents=True, exist_ok=True)
    else:
        temp_project = Path(tempfile.mkdtemp(prefix="rcr_ghidra_"))
        project_dir = temp_project

    # analyzeHeadless.bat breaks on paths with () etc; copy to a safe temp name.
    import_binary = binary
    if any(c in str(binary) for c in "()&^%!"):
        temp_binary_dir = Path(tempfile.mkdtemp(prefix="rcr_ghidra_bin_"))
        import_binary = temp_binary_dir / binary.name.replace("(", "").replace(")", "").replace(" ", "_")
        shutil.copy2(binary, import_binary)
        print(f"Copied binary to safe path: {import_binary}", flush=True)

    cmd = [
        str(headless),
        str(project_dir),
        args.project_name,
        "-import",
        str(import_binary),
    ]
    if args.processor:
        cmd += ["-processor", args.processor]
    cmd += [
        "-overwrite",
        "-scriptPath",
        str(script_dir),
        "-postScript",
        args.script,
        str(out_dir),
    ]
    if not args.keep_project and not args.project_dir:
        cmd.append("-deleteProject")

    env = os.environ.copy()
    # Ghidra Java script compilation needs javac/JDK on PATH.
    jdk_candidates = [
        Path(r"C:\Program Files\Java\jdk-11.0.30"),
        Path(r"C:\Program Files\Eclipse Adoptium\jdk-17"),
    ]
    for jdk in jdk_candidates:
        if (jdk / "bin" / "javac.exe").exists():
            env["JAVA_HOME"] = str(jdk)
            env["PATH"] = str(jdk / "bin") + os.pathsep + env.get("PATH", "")
            break

    print("Running:", " ".join(cmd), flush=True)
    try:
        if os.name == "nt" and headless.suffix.lower() == ".bat":
            proc = subprocess.run(subprocess.list2cmdline(cmd), cwd=str(script_dir), shell=True, env=env)
        else:
            proc = subprocess.run(cmd, cwd=str(script_dir), env=env)
        rc = proc.returncode
    finally:
        if temp_project and not args.keep_project:
            shutil.rmtree(temp_project, ignore_errors=True)
        if temp_binary_dir:
            shutil.rmtree(temp_binary_dir, ignore_errors=True)

    if rc != 0:
        print(f"Ghidra headless failed with exit code {rc}", file=sys.stderr)
        return rc

    # quick sanity check
    funcs = out_dir / "functions"
    count = sum(1 for _ in funcs.rglob("*.c")) + sum(1 for _ in funcs.rglob("*.cpp")) if funcs.exists() else 0
    print(f"Exported functions: {count} -> {out_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
