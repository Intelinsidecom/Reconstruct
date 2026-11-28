"""Export a client into a folder a worker can use.

The tree is the working surface: every analysed function gets one file
in each of ``pseudo``, ``asm`` and ``src``.  The file is named after the
function's address and nothing else, so the name of a function can change
without any file moving:

::

    out/<client>/
      manifest.json          every function, with the paths of its files
      match/
        pseudo/4000ce70.cpp  the decompiled C, read only
        asm/4000ce70.asm     the disassembly, read only
        src/4000ce70.cpp     the worker's file

An address names exactly one function, so the flat layout cannot collide,
and a flat directory can be listed, copied and resumed a page at a time.
The names a function has - its demangled symbol, its mangled symbol, its
aliases, the source it aligns to, the functions it calls and the globals
and literals it touches - live *inside* the three files as comments, put
there by :mod:`rcr.exportnames`.  That is what a worker reads to know
what a function is called and what it has to compile to.

The manifest is written last and is the authority on what exists.  When
an export is interrupted, the manifest says how far it got, and the next
run resumes from there instead of starting again.
"""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from . import disasm
from .exportnames import NameIndex, name_block
from .util import as_int_address, dumps, fmt_address

MANIFEST_VERSION = 3


@dataclass
class ExportPaths:
    """Where one function's files live."""

    addr: str
    pseudo: Path
    asm: Path
    src: Path


@dataclass
class ExportResult:
    """What an export did."""

    total: int = 0
    written: int = 0
    skipped: int = 0
    missing_pseudo: int = 0
    missing_asm: int = 0
    elapsed: float = 0.0
    pruned: int = 0
    manifest: Optional[Path] = None
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "total": self.total,
            "written": self.written,
            "skipped": self.skipped,
            "missing_pseudo": self.missing_pseudo,
            "missing_asm": self.missing_asm,
            "pruned": self.pruned,
            "elapsed": round(self.elapsed, 1),
            "manifest": str(self.manifest) if self.manifest else "",
            "errors": self.errors[:20],
        }


def paths_for(root: Path, addr: str) -> ExportPaths:
    """The three files one function owns.  The stem is the address only."""
    root = Path(root)
    addr = fmt_address(as_int_address(addr))
    return ExportPaths(
        addr=addr,
        pseudo=root / "pseudo" / ("%s.cpp" % addr),
        asm=root / "asm" / ("%s.asm" % addr),
        src=root / "src" / ("%s.cpp" % addr),
    )


# -- the writers ----------------------------------------------------------
def write_pseudo(entry: dict[str, Any], path: Path, summary: dict[str, Any],
                 doc: str = "") -> None:
    """Write the decompiled source, keeping the decompiler's own header."""
    lines = list(name_block(summary, "// "))
    lines.append("//")
    lines.append("// This file is read only: it is the decompiler's output.")
    lines.append("")
    if doc.strip():
        lines.append(doc.strip())
    else:
        lines.append("// No decompiled source for this function.")
        lines.append("// It was found by the splitter but the decompiler did "
                     "not produce any")
        lines.append("// output for it.  The names above are still the names "
                     "to use.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_asm(entry: dict[str, Any], path: Path, summary: dict[str, Any],
              arch: str = "x64", names: Optional[NameIndex] = None) -> None:
    """Write the disassembly, with every target it mentions named."""
    try:
        data = bytes.fromhex(entry.get("bytes") or "")
    except ValueError:
        data = b""

    def annotate(instruction: Any) -> str:
        if names is None:
            return ""
        return _annotation(names, instruction)

    text = disasm.function_asm(
        data, summary["addr"], arch,
        name=summary["name"] or ("sub_" + summary["addr"]),
        size=summary.get("size") or entry.get("size") or 0,
        comments=name_block(summary, ""),
        annotate=annotate,
    )
    path.write_text(text, encoding="utf-8")


def source_metadata_block(summary: dict[str, Any], code: bytes = b"",
                          arch: str = "x64", image_base: int = 0,
                          max_disasm_lines: int = 200) -> list[str]:
    """RoConstruct-style metadata and target bytes for a ``src/`` file.

    ``// roc-cl:`` and ``// roc-flags:`` are directives: the verifier reads
    them so a worker's file is rechecked with the same compiler build and
    flags it was written for.  The disassembly is reference material; the
    bytes still come from the analysis database.
    """
    lines: list[str] = ["// --- rcr / roc metadata ---"]
    addr = summary.get("addr", "")
    lines.append("// addr: 0x%s" % addr)
    lines.append("// size: %d bytes" % (summary.get("size") or len(code)))
    build = summary.get("compiler_build") or 0
    family = summary.get("compiler_family") or ""
    if build:
        lines.append("// compiler build: %s%s" % (
            build, (" (%s)" % family) if family else ""))
    else:
        lines.append("// compiler build: unknown")
    lines.append("// byte verifiable: %s" % (
        "yes" if summary.get("byte_verifiable") else "no"))
    lines.append("// roc-lang: cpp")
    if build:
        lines.append("// roc-cl: %s" % build)
    flags = summary.get("flags") or ""
    if flags:
        lines.append("// roc-flags: %s" % flags)

    lines.append("// --- target disassembly (read only) ---")
    try:
        data = bytes.fromhex(summary.get("bytes") or "") if not code else code
    except ValueError:
        data = code
    decoder = disasm.disassembler(arch)
    if data and decoder is not None:
        low = int(str(addr), 16)
        low_base = int(image_base or 0) & 0xFFFFFFFF
        va = int(image_base or 0) + ((low - low_base) & 0xFFFFFFFF)
        count = 0
        last_end: int | None = None
        truncated = False
        for instruction in decoder.disasm(data, va):
            operand = (" " + instruction.op_str).rstrip()
            lines.append("// %016x  %-24s %s%s" % (
                instruction.address, instruction.bytes.hex(),
                instruction.mnemonic, operand))
            count += 1
            last_end = instruction.address + len(instruction.bytes)
            if count >= max_disasm_lines:
                lines.append("// ... (%d more bytes omitted)" % (len(data) - count))
                truncated = True
                break
        if not truncated and last_end is not None:
            consumed = last_end - va
            if 0 <= consumed < len(data):
                tail = data[consumed:]
                lines.append("// ... %d trailing byte(s) do not decode: %s" %
                             (len(tail), tail.hex()))
    else:
        lines.append("// bytes: %s" % (data.hex() if data else "(none)"))
    lines.append("// --- end target disassembly ---")
    return lines


def write_src(entry: dict[str, Any], path: Path, summary: dict[str, Any],
              arch: str = "x64") -> None:
    """Write the worker's file: the names, then a stub that compiles."""
    addr = summary["addr"]
    try:
        code = bytes.fromhex(entry.get("bytes") or "")
    except ValueError:
        code = b""
    lines = list(name_block(summary, "// "))
    lines.append("//")
    lines.extend(source_metadata_block(summary, code=code, arch=arch))
    lines.append("//")
    lines.append("//")
    lines.append("// Write C++ here that compiles to the same bytes as the "
                 "function at 0x%s," % addr)
    lines.append("// then run:")
    lines.append("//")
    lines.append("//     rcr match verify one <client> %s" % addr)
    lines.append("//")
    lines.append("// The score is only ever written by that command, after "
                 "the edited file")
    lines.append("// has actually been compiled.  The stub below is a "
                 "placeholder: rename it to")
    lines.append("// the exact symbol and give it the prototype above, or the "
                 "compiled bytes will")
    lines.append("// never line up with the target.")
    if summary.get("name_kind") == "temporary":
        lines.append("//")
        lines.append("// NOTE: this function has no real name yet.  The name "
                     "above is a")
        lines.append("// placeholder made up by a tool.")
    lines.append("")
    lines.append("void func_%s()" % addr)
    lines.append("{")
    lines.append("}")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _annotation(names: NameIndex, instruction: Any) -> str:
    """The name of the address one instruction refers to, if any."""
    operand = getattr(instruction, "op_str", "") or ""
    mnemonic = (getattr(instruction, "mnemonic", "") or "").lower()
    text = ""
    if mnemonic.startswith(("call", "jmp", "j", "bl", "b", "bx")):
        target = _direct_target(operand)
        if target is not None:
            text = names.note_for_target(target)
    if not text and "rip" in operand:
        target = _rip_target(instruction)
        if target is not None:
            text = names.note_for_target(target)
    if len(text) > 120:
        text = text[:117] + "..."
    return text


def _direct_target(operand: str) -> Optional[int]:
    match = None
    for token in operand.replace(",", " ").split():
        token = token.strip("[]")
        if token.startswith("0x"):
            match = token
            break
    if match is None:
        return None
    try:
        return int(match, 16)
    except ValueError:
        return None


def _rip_target(instruction: Any) -> Optional[int]:
    operand = getattr(instruction, "op_str", "") or ""
    marker = operand.find("rip")
    if marker < 0:
        return None
    _, _, tail = operand[marker:].partition("+")
    if not tail:
        _, _, tail = operand[marker:].partition("-")
        sign = -1
    else:
        sign = 1
    token = tail.split("]")[0].strip()
    try:
        displacement = int(token, 16)
    except ValueError:
        return None
    return (int(getattr(instruction, "address", 0))
            + int(getattr(instruction, "size", 0))
            + sign * displacement)


# -- reading the decompilation -------------------------------------------
def _address_in(header: str) -> str:
    """The rcr address out of a decompiler file's header."""
    for line in header.splitlines()[:20]:
        if "Address" not in line:
            continue
        _, _, tail = line.partition(":")
        for token in tail.split():
            token = token.strip().strip("*")
            try:
                value = int(token, 16)
            except ValueError:
                continue
            return fmt_address(value)
    return ""


def load_documents(root: Path) -> dict[str, str]:
    """Every decompiled function's full text, keyed by address.

    The whole file is kept, header included: the header names the
    function, its prototype, its locals and its callers, and the worker
    needs those names as much as it needs the C.
    """
    documents: dict[str, str] = {}
    root = Path(root)
    functions = root / "functions"
    base = functions if functions.exists() else root
    for path in base.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in (".c", ".cpp"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        addr = _address_in(text[:4096])
        if addr:
            documents[addr] = text
    return documents


# -- pruning --------------------------------------------------------------
def prune_nested_folders(root: Path, addrs: Iterable[str],
                         log: Any = None) -> int:
    """Remove the per-function folders an older export wrote.

    Only a folder whose name ends in ``_<address>`` for one of this
    client's functions, and which holds only files whose names end in
    ``_<address>``, is removed.  Anything else is left alone.
    """
    root = Path(root)
    wanted = {fmt_address(as_int_address(addr)) for addr in addrs}
    suffixes = {addr: "_" + addr for addr in wanted}
    removed = 0
    for kind in ("pseudo", "asm", "src"):
        directory = root / kind
        if not directory.is_dir():
            continue
        with os.scandir(directory) as entries:
            folders = [entry for entry in entries if entry.is_dir()]
        for entry in folders:
            addr = ""
            for candidate, suffix in suffixes.items():
                if entry.name.endswith(suffix):
                    addr = candidate
                    break
            if not addr:
                continue
            inner = list(Path(entry.path).iterdir())
            if any(not path.is_file() or ("_" + addr) not in path.name
                   for path in inner):
                continue
            try:
                shutil.rmtree(entry.path)
                removed += 1
            except OSError as exc:
                if log is not None:
                    log.step("could not remove %s: %s" % (entry.path, exc))
    if log is not None:
        log.step("removed %d per-function folders" % removed)
    return removed


# -- the run --------------------------------------------------------------
def export_tree(root: Path,
                entries: Iterable[dict[str, Any]],
                write_pseudo_fn: Callable[..., None] | None = None,
                write_asm_fn: Callable[..., None] | None = None,
                write_src_fn: Callable[..., None] | None = None,
                resume: bool = True,
                progress: Callable[[int, int], None] | None = None,
                names: Optional[NameIndex] = None,
                documents: Optional[dict[str, str]] = None,
                arch: str = "x64",
                prune_folders: bool = False,
                keep_src: bool = False,
                merge_manifest: bool = False,
                log: Any = None,
                ) -> ExportResult:
    """Write one file per function into a flat tree and a manifest beside it.

    ``entries`` yields one dict per function with at least an ``addr``
    key and, when the analysis saved them, the raw ``bytes``.  Content
    comes from :mod:`rcr.exportnames`; the optional writers exist so a
    caller can override one file kind without reimplementing the other
    two.
    """
    started = time.time()
    result = ExportResult()
    root = Path(root)
    entries = list(entries)
    total = len(entries)
    for kind in ("pseudo", "asm", "src"):
        (root / kind).mkdir(parents=True, exist_ok=True)

    names = names or NameIndex(None)
    documents = documents or {}
    pseudo_writer = write_pseudo_fn or write_pseudo
    asm_writer = write_asm_fn or write_asm
    src_writer = write_src_fn or write_src

    manifest_path = root / "manifest.json"
    previous_rows: dict[str, dict[str, Any]] = {}
    if merge_manifest and manifest_path.exists():
        try:
            old = json.loads(manifest_path.read_text(encoding="utf-8"))
            previous_rows = {row.get("addr", ""): row
                             for row in old.get("functions", [])}
        except Exception:
            previous_rows = {}
    done: set[str] = set()
    if resume and manifest_path.exists():
        try:
            previous = json.loads(manifest_path.read_text(encoding="utf-8"))
            done = {row["addr"] for row in previous.get("functions", [])
                    if row.get("complete")}
        except Exception:
            done = set()
        if log is not None:
            log.step("resuming: %d functions already done" % len(done))

    manifest: list[dict[str, Any]] = []
    addresses: list[str] = []
    for index, entry in enumerate(entries):
        result.total += 1
        addr = fmt_address(as_int_address(entry.get("addr", "0")))
        paths = paths_for(root, addr)
        summary = names.summary(addr, documents.get(addr, ""))
        summary["name"] = summary["name"] or entry.get("name") or ""
        summary["size"] = summary["size"] or entry.get("size") or 0

        row = {
            "addr": addr,
            "name": summary["name"],
            "name_kind": entry.get("name_kind") or summary.get("name_kind") or "",
            "owner": entry.get("owner") or summary.get("owner") or "",
            "size": summary["size"],
            "pseudo": paths.pseudo.relative_to(root).as_posix(),
            "asm": paths.asm.relative_to(root).as_posix(),
            "src": paths.src.relative_to(root).as_posix(),
            "complete": False,
        }
        addresses.append(addr)

        if addr in done and all(path.exists() for path in
                                (paths.pseudo, paths.asm, paths.src)):
            row["complete"] = True
            manifest.append(row)
            result.skipped += 1
            continue

        ok = True
        doc = documents.get(addr, "")
        for path, writer, kind in (
                (paths.pseudo, pseudo_writer, "pseudo"),
                (paths.asm, asm_writer, "asm"),
                (paths.src, src_writer, "src")):
            if kind == "src" and keep_src and path.exists():
                continue
            try:
                if kind == "asm":
                    writer(entry, path, summary, arch=arch, names=names)
                elif kind == "pseudo":
                    writer(entry, path, summary, doc=doc)
                elif kind == "src":
                    writer(entry, path, summary, arch=arch)
                else:
                    writer(entry, path, summary)
            except Exception as exc:
                result.errors.append("%s %s: %s" % (addr, kind, exc))
                ok = False
        if not paths.pseudo.exists():
            result.missing_pseudo += 1
        if not paths.asm.exists():
            result.missing_asm += 1
        row["complete"] = ok and all(path.exists() for path in
                                     (paths.pseudo, paths.asm, paths.src))
        if row["complete"]:
            result.written += 1
        manifest.append(row)

        if progress and index % 2000 == 0:
            progress(index, total)

    if prune_folders:
        result.pruned = prune_nested_folders(root, addresses, log=log)

    if merge_manifest:
        # A partial export touches a few addresses and must not make the
        # rest of the tree disappear from the manifest.
        merged = dict(previous_rows)
        for row in manifest:
            merged[row["addr"]] = row
        functions = [merged[addr] for addr in sorted(merged)]
    else:
        functions = manifest
    manifest_path.write_text(dumps({
        "version": MANIFEST_VERSION,
        "written_at": time.time(),
        "total": len(functions),
        "written": sum(1 for row in functions if row.get("complete")),
        "functions": functions,
    }), encoding="utf-8")
    result.manifest = manifest_path
    result.elapsed = time.time() - started
    return result


def read_manifest(root: Path) -> dict[str, Any]:
    """Read a manifest written by :func:`export_tree`."""
    path = Path(root) / "manifest.json"
    if not path.exists():
        return {"version": 0, "total": 0, "functions": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {"version": 0, "total": 0, "functions": []}


def verify_tree(root: Path) -> dict[str, Any]:
    """Check a tree against its manifest.

    This is the answer to "why are there only four thousand asm files":
    it says which functions have all three files, which have none, and
    which are missing one.
    """
    manifest = read_manifest(root)
    root = Path(root).resolve()
    counts = {"total": 0, "complete": 0, "pseudo": 0, "asm": 0, "src": 0,
              "missing_pseudo": 0, "missing_asm": 0, "missing_src": 0,
              "orphan_files": 0, "nested_folders": 0}
    # The manifest paths are already relative to the tree, so they are
    # compared as text: resolving twenty four thousand paths on Windows
    # costs more than the rest of the verification put together.
    listed: set[str] = set()
    for row in manifest.get("functions", []):
        counts["total"] += 1
        complete = True
        for key in ("pseudo", "asm", "src"):
            value = row.get(key)
            if not value:
                counts["missing_" + key] += 1
                complete = False
                continue
            path = root / value
            listed.add(Path(value).as_posix())
            if path.is_file():
                counts[key] += 1
            else:
                counts["missing_" + key] += 1
                complete = False
        if complete:
            counts["complete"] += 1
    for kind in ("pseudo", "asm", "src"):
        directory = root / kind
        if not directory.exists():
            continue
        for path in directory.rglob("*"):
            relative = path.relative_to(root).as_posix()
            if path.is_file() and relative not in listed:
                counts["orphan_files"] += 1
            elif path.is_dir():
                counts["nested_folders"] += 1
    return counts
