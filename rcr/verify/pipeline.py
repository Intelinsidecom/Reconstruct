"""The verification pipeline: compile, compare, write.

This is the only place that writes ``match_functions.score``.  The rule
is the same one RoConstruct uses:

1. Take the worker's C++ for a function.
2. Compile it with the compiler and flags recorded for the target.
3. Compare the resulting bytes with the target's bytes, masking every
   relocated field on both sides.
4. Write the score that came out of the comparison.

Only an exact match gives 100.  A fuzzy score is a hint for the worker,
not a verified match.
"""

from __future__ import annotations

import functools
import json
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Optional

from ..util import as_int_address, fmt_address, out_dir
from ..demangle import demangle
from ..platform.elf import ELFImage
from ..platform.pe import PEImage
from .compiler import (CompileResult, compile_source, find_gnu_compiler,
                       gnu_flags)
from .compiler_candidates import ResolvedCompilerCandidate
from .asmdiff import instruction_diff
from .elf_relocs import infer_elf32_x86_relocations
from .score import (Score, coff_diagnostics, coff_functions,
                    elf_diagnostics, elf_functions, score_bytes)

# RoConstruct directives, with rcr- accepted as a local alias.
_DIRECTIVE_RE = re.compile(
    r"(?m)^[ \t]*//[ \t]*(?:roc|rcr)-(lang|flags|cl|lib|archive):[ \t]*(\S.*?)[ \t]*$")


def normalize(addr: str) -> str:
    """rcr's eight hex digit address form."""
    try:
        return fmt_address(as_int_address(addr))
    except Exception:
        return str(addr).lower().replace("0x", "").zfill(8)


def source_directives(source: str) -> dict[str, str]:
    """The ``// roc-*`` metadata lines in a candidate.

    ``roc-cl`` pins the compiler build and ``roc-flags`` pins the flags,
    so a source file can be rechecked on another machine with the same
    settings the worker used.
    """
    out: dict[str, str] = {}
    for match in _DIRECTIVE_RE.finditer(source or ""):
        out[match.group(1)] = match.group(2).strip()
    return out


def reject_unsafe_source(source: str) -> str:
    """Refuse shortcuts that would match bytes without writing C++.

    The matching server applies this check itself; it must not trust the
    downloadable client to have rejected the same constructs.  Inline
    assembly, naked functions, unreachable-only bodies, emitted-byte
    directives, and source-level optimization directives are therefore
    refused before compilation.

    Includes are also constrained: quoted includes are rejected outright,
    while an angle-bracket include must be a literal, relative path.  This
    prevents a worker from using an absolute or parent-traversing include
    to turn compiler diagnostics into a filesystem-existence or contents
    oracle.
    """
    masked = _mask_source_comments_and_strings(source or "")
    # Parse preprocessing directives after comments have become whitespace.
    # This catches both ``# /*comment*/ include "file"`` and
    # ``#include /*comment*/ "file"`` while preserving the quoted header
    # name long enough to validate it.
    preprocessor = _mask_source_comments(source or "")
    # Include paths are not C++ tokens.  In particular, a permitted
    # relative angle include such as <asm/types.h> must not be mistaken
    # for an inline-assembly keyword.
    masked_code = re.sub(
        r"(?m)^[ \t]*#[ \t]*include[^\r\n]*", "", masked)
    if re.search(
            r"\b(?:__asm__|__asm|_asm|asm)\b", masked_code,
            re.IGNORECASE):
        return "inline_asm_rejected"
    if (re.search(r"\b(?:__emit|_emit)\b", masked_code, re.IGNORECASE) or
            re.search(r"(?m)^\s*\.(?:byte|long|word)\b", masked_code,
                      re.IGNORECASE) or
            re.search(r"(?im)^\s*#\s*pragma\s+code_seg\b", masked_code)):
        return "emitted_bytes_rejected"
    if re.search(r"\bnaked\b", masked_code, re.IGNORECASE):
        return "naked_function_rejected"
    if re.search(r"\b__builtin_unreachable\b", masked_code):
        return "unreachable_code_rejected"
    if (re.search(r"(?im)^\s*#\s*pragma\b", masked_code) or
            re.search(r"\b_Pragma\s*\(", masked_code) or
            re.search(
                r"\b__attribute__\s*\(\(\s*(?:optimize|target|"
                r"target_clones|flatten|always_inline|noinline|noclone|"
                r"noipa|hot|cold|pure|const|malloc|noreturn|returns_twice|"
                r"interrupt)\b",
                masked_code)):
        return "compiler_directive_rejected"

    if re.search(r"#\s*(import|using)\b|"
                 r"#\s*pragma\s+(comment|include_alias)", preprocessor):
        return "quoted_include_rejected"
    if re.search(r"(?m)^[ \t]*#[ \t]*include_next\b", preprocessor):
        return "unsafe_include_rejected"

    include_re = re.compile(
        r"(?m)^[ \t]*#[ \t]*include[ \t]*(?:"
        r"([<\"])([^>\r\n\"]+)[>\"]|([^\s/]+))")
    for match in include_re.finditer(preprocessor):
        opening, literal, macro = match.groups()
        if opening == "\"":
            return "quoted_include_rejected"
        if macro is not None:
            return "unsafe_include_rejected"
        include_path = literal.replace("\\", "/")
        if (not include_path or include_path.startswith("/") or
                re.match(r"^[A-Za-z]:", include_path) or
                ".." in include_path.split("/")):
            return "unsafe_include_rejected"
    return ""


def target_bytes(conn: sqlite3.Connection, addr: str) -> tuple[bytes, int]:
    """The bytes of the target function from the analysis database."""
    row = conn.execute("SELECT bytes, size FROM funcs WHERE addr=?",
                       (addr,)).fetchone()
    if not row:
        return b"", 0
    raw, size = row[0] or "", row[1] or 0
    try:
        data = bytes.fromhex(raw)
    except ValueError:
        data = b""
    return data, size or len(data)


@functools.lru_cache(maxsize=4)
def _load_image(path: str, mtime_ns: int, size: int) -> PEImage:
    """Load a PE once per client; the image is immutable while verifying."""
    return PEImage.load(Path(path))


@functools.lru_cache(maxsize=4)
def _load_elf_image(path: str, mtime_ns: int, size: int) -> ELFImage:
    """Load and map one final ELF once per client."""
    return ELFImage.load(Path(path))


def _function_rva(conn: sqlite3.Connection, addr: int) -> tuple[int, int]:
    """Full image base and the function's RVA.

    The analysis database stores the low 32 bits of each address.  The
    image base is 0x140000000, so the difference has to be reconstructed
    against the low 32 bits of that base.
    """
    row = conn.execute(
        "SELECT exe_path, image_base FROM clients ORDER BY name LIMIT 1").fetchone()
    base = int(row[1] or 0) if row else 0
    path = str(row[0] or "") if row else ""
    if path and Path(path).exists():
        stat = Path(path).stat()
        image = _load_image(path, stat.st_mtime_ns, stat.st_size)
        base = int(image.base or base)
    low_base = base & 0xFFFFFFFF
    delta = (addr - low_base) & 0xFFFFFFFF
    if delta >= 0x80000000:
        delta -= 0x100000000
    return base, delta


def _client_executable_paths(conn: sqlite3.Connection) -> list[Path]:
    """Recorded client image paths from ``exe_path`` and ``exe``.

    ``exe_path`` is normally the absolute path.  Some analysis databases
    leave it NULL while ``exe`` contains the path, so both columns are
    accepted.  Missing files are retained: their recorded suffix still
    identifies an ELF client and prevents a missing binary from silently
    routing verification through the PE/MSVC path.
    """
    try:
        row = conn.execute(
            "SELECT exe, exe_path FROM clients ORDER BY name LIMIT 1").fetchone()
    except sqlite3.Error:
        return []
    if not row:
        return []

    out: list[Path] = []
    seen: set[str] = set()
    # Prefer the explicit path, then fall back to the ``exe`` column.
    for raw in (row[1], row[0]):
        if not raw:
            continue
        path = Path(str(raw)).expanduser()
        key = os.path.normcase(str(path.absolute()))
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def _is_elf_path(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def _client_elf_image(conn: sqlite3.Connection) -> Optional[ELFImage]:
    """Load the final ELF image recorded for this analysis client."""
    for path in _client_executable_paths(conn):
        if not _is_elf_path(path):
            continue
        try:
            stat = path.stat()
            return _load_elf_image(str(path), stat.st_mtime_ns, stat.st_size)
        except Exception:
            continue
    return None


def client_is_elf(conn: sqlite3.Connection) -> bool:
    """Whether this client's image is an ELF shared object, not a PE."""
    try:
        for path in _client_executable_paths(conn):
            lowered = str(path).lower()
            if lowered.endswith((".so", ".elf", ".o")) or _is_elf_path(path):
                return True
        meta = conn.execute("SELECT value FROM meta WHERE key='meta'").fetchone()
        if meta and meta[0]:
            return str(json.loads(meta[0]).get("kind", "")).lower() == "elf"
    except Exception:
        pass
    return False


class RelocationMetadataError(ValueError):
    """Stored relocation metadata is malformed and cannot be trusted."""


def _database_relocations(raw: Any) -> dict[int, int]:
    """Parse the analysis database's function-relative relocation list.

    Historical rows contain a JSON list of four-byte field offsets.  A
    mapping may additionally record each field's width.  Both forms are
    authoritative, so malformed nonempty metadata raises instead of being
    silently treated as absent and replaced by an inferred relocation map.
    """
    if raw is None or raw == "":
        return {}
    try:
        values = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError) as exc:
        raise RelocationMetadataError(
            f"invalid relocation metadata JSON: {exc}") from exc

    entries: list[tuple[int, int]] = []
    try:
        if isinstance(values, dict):
            for key, width in values.items():
                entries.append((int(key), int(width)))
        elif isinstance(values, (list, tuple)):
            for value in values:
                if isinstance(value, (list, tuple)) and len(value) == 2:
                    entries.append((int(value[0]), int(value[1])))
                else:
                    entries.append((int(value), 4))
        else:
            raise RelocationMetadataError(
                "relocation metadata must be an array or object")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, RelocationMetadataError):
            raise
        raise RelocationMetadataError(
            f"invalid relocation metadata entry: {exc}") from exc

    out: dict[int, int] = {}
    for offset, width in entries:
        if offset < 0:
            raise RelocationMetadataError(
                f"relocation offset must not be negative: {offset}")
        if width <= 0 or width > 16:
            raise RelocationMetadataError(
                f"invalid relocation field width at offset {offset}: {width}")
        previous = out.get(offset)
        if previous is not None and previous != width:
            raise RelocationMetadataError(
                f"conflicting relocation widths at offset {offset}")
        out[offset] = width
    return out


def target_relocs(conn: sqlite3.Connection, addr: str,
                  size: int) -> tuple[dict[int, int], str]:
    """Relocated fields inside the target function.

    PE base relocations and nonempty database relocation metadata remain
    authoritative.  Malformed nonempty database metadata fails closed.  For
    an ELF32 x86 client with no retained database metadata, a conservative
    instruction-level inference is used and is clearly labelled as such.
    Inferred fields are never persisted.
    """
    try:
        addr_int = as_int_address(addr)
    except Exception:
        return {}, "invalid-address"

    row = conn.execute("SELECT relocs FROM funcs WHERE addr=?", (addr,)).fetchone()
    try:
        db_relocs = _database_relocations(row[0] if row else None)
        db_error = False
    except RelocationMetadataError:
        db_relocs = {}
        db_error = True

    if client_is_elf(conn):
        # Nonempty stored metadata is authoritative even when malformed.
        # Fail closed rather than silently replacing it with a guess.
        if db_error:
            return {}, "db-invalid"
        if db_relocs:
            return db_relocs, "db"

        image = _client_elf_image(conn)
        if image is None or not image.is_elf32_x86():
            # An unavailable image is not evidence that the function has no
            # relocations.  Falling back to an empty map would re-enable
            # union-mask scoring and permit candidate-only relocations to
            # hide unrelated target constants.
            return {}, "unavailable"
        target, _target_size = target_bytes(conn, addr)
        if target:
            inferred = infer_elf32_x86_relocations(
                target, addr_int, image, image.got_bases())
            return inferred, "elf32-inferred"
        return {}, "unavailable"

    # Nonempty database metadata is authoritative for either image format.
    if db_error:
        return {}, "db-invalid"
    if db_relocs:
        return db_relocs, "db"

    try:
        base, rva = _function_rva(conn, addr_int)
    except Exception:
        return {}, "unavailable"
    if not base or not size:
        return {}, "unavailable"
    row = conn.execute(
        "SELECT exe_path FROM clients ORDER BY name LIMIT 1").fetchone()
    path = str(row[0] or "") if row else ""
    if not path or not Path(path).exists():
        return {}, "unavailable"
    try:
        stat = Path(path).stat()
        image = _load_image(path, stat.st_mtime_ns, stat.st_size)
    except Exception:
        return {}, "unavailable"
    widths = getattr(image, "reloc_widths", None) or {}
    out: dict[int, int] = {}
    for va, width in widths.items():
        offset = int(va) - base
        if rva <= offset < rva + size:
            out[offset - rva] = int(width)
    if out:
        return out, "pe"
    sites = getattr(image, "relocs", None) or []
    for va in sites:
        offset = int(va) - base
        if rva <= offset < rva + size:
            out[offset - rva] = 4
    # The image loaded successfully, so an empty map means this particular
    # function has no relocated fields.  It is still authoritative and must
    # be compared strictly with the candidate's relocation layout.
    return out, "pe"


def _mask_source_comments(source: str) -> str:
    """Blank comments while preserving strings and source line structure."""
    out = list(source)
    index = 0
    length = len(source)
    while index < length:
        if source.startswith("//", index):
            end = source.find("\n", index)
            if end < 0:
                end = length
            for offset in range(index, end):
                out[offset] = " "
            index = end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            end = length if end < 0 else end + 2
            for offset in range(index, min(end, length)):
                if source[offset] != "\n":
                    out[offset] = " "
            index = max(end, index + 1)
            continue
        if source[index] in ('"', "'"):
            quote = source[index]
            position = index + 1
            while position < length:
                if source[position] == "\\":
                    position += 2
                    continue
                if source[position] == quote:
                    position += 1
                    break
                if source[position] == "\n":
                    break
                position += 1
            index = max(position, index + 1)
            continue
        index += 1
    return "".join(out)


def _mask_source_comments_and_strings(source: str) -> str:
    """Blank comments and literals while preserving source line structure."""
    out = list(source)
    index = 0
    length = len(source)
    while index < length:
        if source.startswith("//", index):
            end = source.find("\n", index)
            if end < 0:
                end = length
            for offset in range(index, end):
                out[offset] = " "
            index = end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            end = length if end < 0 else end + 2
            for offset in range(index, min(end, length)):
                if source[offset] != "\n":
                    out[offset] = " "
            index = max(end, index + 1)
            continue
        if source[index] in ('"', "'"):
            quote = source[index]
            position = index + 1
            while position < length:
                if source[position] == "\\":
                    position += 2
                    continue
                if source[position] == quote:
                    position += 1
                    break
                if source[position] == "\n":
                    break
                position += 1
            for offset in range(index, min(position, length)):
                if source[offset] != "\n":
                    out[offset] = " "
            index = max(position, index + 1)
            continue
        index += 1
    return "".join(out)


def function_names_from_source(source: str) -> list[str]:
    """Return the source-level names of all function definitions."""
    names: list[str] = []
    masked = _mask_source_comments_and_strings(source or "")
    for line in masked.splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if "(" not in text or ")" not in text:
            continue
        # A declaration ends in a semicolon and has no body.
        if text.endswith(";"):
            continue
        attribute = re.search(
            r"__attribute__\s*\(\(.*?\)\)\s*"
            r"((?:~?[A-Za-z_][A-Za-z0-9_]*::)*"
            r"~?[A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
        name = attribute.group(1) if attribute else ""
        if not name:
            head = text.split("(")[0].strip()
            pieces = head.replace("*", " ").split()
            name = pieces[-1] if pieces else ""
        if not name or name.startswith("operator"):
            continue
        if not re.match(
                r"^(?:~?[A-Za-z_][A-Za-z0-9_]*::)*"
                r"~?[A-Za-z_][A-Za-z0-9_]*$", name):
            continue
        if name not in names:
            names.append(name)
    return names


def function_name_from_source(source: str) -> str:
    """The first source-level function name (legacy compatibility helper)."""
    names = function_names_from_source(source)
    return names[0] if names else ""


def target_function_names(conn: sqlite3.Connection, addr: str) -> set[str]:
    """Names that may identify the requested target function.

    Address-based names are always accepted because exported reconstruction
    stubs use ``func_<address>`` while reconstructed sources commonly use
    ``sub_<address>``.  A known analysis name is accepted as well, but a
    helper with an unrelated name is not.
    """
    normalized = normalize(addr)
    names = {f"sub_{normalized}", f"func_{normalized}"}
    try:
        row = conn.execute(
            "SELECT name FROM funcs WHERE addr=?", (normalized,)).fetchone()
        if row and row[0]:
            names.add(str(row[0]))
    except sqlite3.Error:
        pass
    try:
        row = conn.execute(
            "SELECT symbol FROM alignments WHERE addr=?",
            (normalized,)).fetchone()
        if row and row[0]:
            names.add(str(row[0]))
    except sqlite3.Error:
        pass
    return set(names)


def requested_function_name(
    conn: sqlite3.Connection,
    addr: str,
    source: str,
) -> str:
    """Select the one source definition that represents the target."""
    normalized = normalize(addr)
    defined = function_names_from_source(source)
    allowed = target_function_names(conn, normalized)
    exact = [name for name in defined if name in allowed]
    if len(exact) == 1:
        return exact[0]
    return ""


def symbol_matches_expected(symbol: str, expected: str) -> bool:
    """Whether an emitted symbol is the requested source-level function."""
    if not expected:
        return False
    if symbol == expected:
        return True
    try:
        readable = demangle(symbol)
    except Exception:
        return False
    # Scope is part of the function identity.  ``Other::bar`` must not
    # satisfy a request for ``Target::bar`` merely because their leaf
    # names happen to match.
    return readable == expected


def function_arch(conn: sqlite3.Connection) -> str:
    """The architecture to disassemble with, when the client records it."""
    try:
        row = conn.execute(
            "SELECT arch FROM clients ORDER BY name LIMIT 1").fetchone()
    except sqlite3.Error:
        return "x64"
    return str(row[0] or "x64") if row else "x64"


def function_flags(conn: sqlite3.Connection, addr: str) -> str:
    """The flags the analysis recorded for this function."""
    row = conn.execute(
        "SELECT compiler_flags FROM funcs WHERE addr=?", (addr,)).fetchone()
    return str(row[0] or "") if row else ""


def function_build(conn: sqlite3.Connection, addr: str) -> int:
    """The compiler build the analysis recorded for this function."""
    row = conn.execute(
        "SELECT compiler_build FROM funcs WHERE addr=?", (addr,)).fetchone()
    try:
        return int(row[0] or 0) if row else 0
    except (TypeError, ValueError):
        return 0


def _verify_with_compiler_candidates(
    conn: sqlite3.Connection,
    addr: str,
    source: str,
    candidates: list[ResolvedCompilerCandidate],
    *,
    target: bytes,
    size: int,
    target_relocs: dict[int, int],
    reloc_source: str,
    strict_relocations: bool,
    expected_name: str,
    lang: str,
    log: Any = None,
) -> dict[str, Any]:
    """Compile and score one source with a trusted candidate matrix.

    Every eligible candidate is attempted independently.  The winner is the
    highest score.  Equal scores prefer the mandatory baseline, then
    explicit candidate priority, and finally stable catalog order.  The
    baseline preference does not hide a better-scoring optional candidate.
    """
    started = time.time()
    attempts: list[dict[str, Any]] = []
    winner: Optional[dict[str, Any]] = None

    for candidate in candidates:
        attempt: dict[str, Any] = {
            "candidate": candidate.id,
            "package": candidate.package,
            "profile": candidate.profile,
            "compiler_version": candidate.compiler_version,
            "priority": candidate.priority,
            "baseline": candidate.baseline,
            "order": candidate.order,
            "compiler": str(candidate.compiler),
            "flags": candidate.flag_string,
            "ok": False,
            "score": 0,
            "reason": "not_attempted",
            "exact": False,
        }
        compiled = compile_source(
            source,
            flags=candidate.flags,
            expected_name=expected_name,
            compiler=str(candidate.compiler),
            build=0,
            lang=lang,
            log=log,
        )
        attempt["elapsed"] = round(compiled.elapsed, 2)
        if not compiled.ok:
            attempt["reason"] = "compile_failed"
            attempt["error"] = compiled.error
            attempt["compiler_output"] = (
                compiled.stdout + "\n" + compiled.stderr)[:4000]
            attempts.append(attempt)
            continue

        functions = elf_functions(compiled.obj, expected_name=expected_name)
        diagnostics_fn = elf_diagnostics
        if not functions:
            diagnostics = diagnostics_fn(compiled.obj)
            if diagnostics["code_emitted"]:
                reason = "no_function_symbols"
                hint = ("The object has code but no usable function symbol for "
                        "%s." % (expected_name or "the target"))
            else:
                reason = "no_code_emitted"
                hint = ("The compiler emitted no executable section.  Define "
                        "the requested function at file scope with a real body.")
            attempt["reason"] = reason
            attempt["error"] = hint
            attempt["sections"] = diagnostics["sections"]
            attempt["symbols"] = diagnostics["symbols"]
            attempts.append(attempt)
            continue

        best = Score()
        best_code, best_relocs = b"", {}
        emitted_names: list[str] = []
        for name, code, relocs in functions:
            emitted_names.append(name)
            if not symbol_matches_expected(name, expected_name):
                continue
            result = score_bytes(
                target,
                code,
                target_relocs=target_relocs,
                candidate_relocs=relocs,
                strict_relocations=strict_relocations,
            )
            if not best_code or result.score > best.score:
                best = result
                best_code, best_relocs = code, relocs

        if not best_code:
            attempt["reason"] = "requested_symbol_not_found"
            attempt["error"] = (
                "The compiler emitted no symbol for the requested function")
            attempt["emitted_symbols"] = emitted_names[:20]
            attempts.append(attempt)
            continue

        attempt.update({
            "ok": True,
            "score": best.score,
            "reason": best.reason,
            "exact": best.exact,
            "candidate_size": best.candidate_size,
            "differences": best.differences,
            "relocations": best.relocations,
            "first_difference": best.first_difference,
        })
        attempt["_code"] = best_code
        attempt["_relocs"] = best_relocs
        attempts.append(attempt)

        better = winner is None
        if winner is not None:
            if attempt["score"] != winner["score"]:
                better = attempt["score"] > winner["score"]
            elif attempt["baseline"] != winner["baseline"]:
                # The mandatory baseline wins an equal-score tie even when
                # an optional candidate declares a numerically higher
                # priority.
                better = bool(attempt["baseline"])
            elif attempt["priority"] != winner["priority"]:
                better = attempt["priority"] > winner["priority"]
            else:
                better = attempt["order"] < winner["order"]
        if better:
            winner = attempt

    public_attempts: list[dict[str, Any]] = []
    for attempt in attempts:
        public_attempts.append({
            key: value for key, value in attempt.items()
            if not key.startswith("_")
        })

    if winner is None:
        compile_failures = [attempt for attempt in attempts
                            if attempt.get("reason") == "compile_failed"]
        reason = ("compile_failed" if compile_failures else
                  (attempts[0].get("reason") if attempts else "all_candidates_failed"))
        result: dict[str, Any] = {
            "addr": addr,
            "score": 0,
            "reason": reason,
            "exact": False,
            "size": size,
            "candidate_size": 0,
            "differences": 0,
            "relocations": 0,
            "target_relocations": len(target_relocs),
            "reloc_source": reloc_source,
            "strict_relocations": strict_relocations,
            "elapsed": round(time.time() - started, 2),
            "flags": attempts[0].get("flags", "") if attempts else "",
            "build": 0,
            "compiler": attempts[0].get("compiler", "") if attempts else "",
            "lang": lang,
            "error": "all_candidates_failed",
            "candidate_attempts": public_attempts,
            "selected_candidate": "",
        }
        # The public error stays coarse so callers can classify the failure,
        # but the compiler's own diagnostic must not be lost here.  Without
        # these fields the GUI can only say "all_candidates_failed" even when
        # stderr contains the exact C++ mistake.
        failure = next((attempt for attempt in compile_failures
                        if attempt.get("compiler_output")), None)
        if failure is not None:
            result["compiler_output"] = failure["compiler_output"]
            result["compiler_error"] = failure.get("error", "")
            result["failed_candidate"] = failure.get("candidate", "")
            result["failed_compiler"] = failure.get("compiler", "")
        return result

    diagnosis = instruction_diff(
        target,
        winner["_code"],
        target_relocs,
        winner["_relocs"],
        arch=function_arch(conn),
        target_addr=as_int_address(addr),
        strict_relocations=strict_relocations,
    )
    return {
        "addr": addr,
        "score": winner["score"],
        "reason": winner["reason"],
        "exact": winner["exact"],
        "size": size,
        "candidate_size": winner.get("candidate_size", 0),
        "differences": winner.get("differences", 0),
        "relocations": winner.get("relocations", 0),
        "target_relocations": len(target_relocs),
        "reloc_source": reloc_source,
        "strict_relocations": strict_relocations,
        "elapsed": round(time.time() - started, 2),
        "flags": winner.get("flags", ""),
        "build": 0,
        "compiler": winner.get("compiler", ""),
        "lang": lang,
        "asm_diff": diagnosis["text"],
        "asm_summary": diagnosis["summary"],
        "asm_hints": diagnosis["hints"],
        "asm_first_difference": diagnosis["first_difference"],
        "whats_wrong": diagnosis,
        "mismatch_class": diagnosis["mismatch_class"],
        "candidate_attempts": public_attempts,
        "selected_candidate": winner["candidate"],
        "compiler_version": winner.get("compiler_version", ""),
        "compiler_candidate": winner["candidate"],
        "flag_provenance": {
            "profile": winner.get("profile", ""),
            "priority": winner.get("priority", 0),
        },
    }


def verify_source(
    conn: sqlite3.Connection,
    addr: str,
    source: str,
    flags: str = "",
    log: Any = None,
    build: Optional[int] = None,
    lang: str = "",
    compiler_candidates: Optional[list[ResolvedCompilerCandidate]] = None,
) -> dict[str, Any]:
    """Compile the source and score it against the target."""
    addr = normalize(addr)
    started = time.time()
    target, size = target_bytes(conn, addr)
    if not target:
        return {"addr": addr, "score": 0, "reason": "no_target_bytes",
                "size": size, "elapsed": 0.0}

    is_elf = client_is_elf(conn)
    directives = source_directives(source)
    rejected = reject_unsafe_source(source)
    if rejected:
        return {"addr": addr, "score": 0, "reason": rejected,
                "size": size, "elapsed": 0.0,
                "flags": directives.get("flags", "")}

    if not flags:
        # Compiler flags come from the trusted target record.  A source
        # directive is worker-controlled and must never select arbitrary
        # compiler options in an authoritative verification.
        flags = function_flags(conn, addr)
        if not flags and is_elf:
            flags = gnu_flags()
    if build is None:
        build = function_build(conn, addr)
    if not lang:
        lang = directives.get("lang", "")
    lang = "c" if lang.lower() == "c" else "cpp"

    target_relocs, reloc_source = target_relocs_for_function(conn, addr, size)
    if reloc_source in ("db-invalid", "unavailable", "invalid-address"):
        invalid = reloc_source == "db-invalid"
        return {
            "addr": addr,
            "score": 0,
            "reason": ("invalid_relocation_metadata" if invalid else
                       "unavailable_relocation_metadata"),
            "exact": False,
            "size": size,
            "elapsed": round(time.time() - started, 2),
            "reloc_source": reloc_source,
            "strict_relocations": False,
            "error": (
                "Stored relocation metadata is malformed; refusing to infer "
                "or verify this function until the analysis data is repaired"
                if invalid else
                "The target image or its relocation metadata could not be "
                "loaded; refusing non-strict verification because an empty "
                "relocation map cannot be distinguished from missing data"),
        }
    strict_relocations = reloc_source in (
        "elf32-inferred", "db", "pe")
    expected_name = requested_function_name(conn, addr, source)
    if not expected_name:
        return {
            "addr": addr,
            "score": 0,
            "reason": "requested_symbol_not_found",
            "exact": False,
            "size": size,
            "elapsed": round(time.time() - started, 2),
            "error": (
                "The source does not define the requested target function; "
                "an unrelated helper cannot be scored for this address"),
            "target_function_names": sorted(target_function_names(conn, addr)),
        }
    if compiler_candidates:
        return _verify_with_compiler_candidates(
            conn,
            addr,
            source,
            compiler_candidates,
            target=target,
            size=size,
            target_relocs=target_relocs,
            reloc_source=reloc_source,
            strict_relocations=strict_relocations,
            expected_name=expected_name,
            lang=lang,
            log=log,
        )
    compiler_path = find_gnu_compiler() if is_elf else ""
    compiled: CompileResult = compile_source(
        source, flags=flags, expected_name=expected_name,
        compiler=compiler_path, build=build or 0, lang=lang, log=log)
    if not compiled.ok:
        return {"addr": addr, "score": 0, "reason": "compile_failed",
                "size": size, "elapsed": round(time.time() - started, 2),
                "error": compiled.error,
                "compiler_output": (compiled.stdout + "\n" + compiled.stderr)[:4000],
                "flags": compiled.flags, "build": build, "lang": lang}

    if is_elf or compiled.obj[:4] == b"\x7fELF":
        functions = elf_functions(compiled.obj, expected_name=expected_name)
        diagnostics_fn = elf_diagnostics
    else:
        functions = coff_functions(compiled.obj, expected_name=expected_name)
        diagnostics_fn = coff_diagnostics
    if not functions:
        # A clean compile is not enough: an inline member definition that
        # is never referenced is discarded and leaves no .text bytes.
        # Say which one happened instead of reporting a generic failure.
        diagnostics = diagnostics_fn(compiled.obj)
        if diagnostics["code_emitted"]:
            reason = "no_function_symbols"
            hint = ("The object has code but no usable function symbol for "
                    "%s." % (expected_name or "the target"))
        else:
            reason = "no_code_emitted"
            hint = ("The compiler emitted no executable section.  A function "
                    "defined inside a class body is discarded when it is "
                    "never called; define it out of line at file scope "
                    "(for example `Class::%s(...) { ... }`)."
                    % (expected_name or "method"))
        return {"addr": addr, "score": 0, "reason": reason,
                "size": size, "elapsed": round(time.time() - started, 2),
                "flags": compiled.flags, "build": build, "lang": lang,
                "compiler": compiler_path or (
                    compiled.command.split(" ", 1)[0].strip('"')
                    if compiled.command else ""),
                "sections": diagnostics["sections"],
                "symbols": diagnostics["symbols"],
                "expected_name": expected_name, "hint": hint}

    best = Score()
    best_code, best_relocs = b"", {}
    emitted_names: list[str] = []
    for name, code, relocs in functions:
        emitted_names.append(name)
        if not symbol_matches_expected(name, expected_name):
            continue
        result = score_bytes(target, code, target_relocs=target_relocs,
                             candidate_relocs=relocs,
                             strict_relocations=strict_relocations)
        if result.score > best.score:
            best = result
            best_code, best_relocs = code, relocs

    if not best_code:
        return {
            "addr": addr,
            "score": 0,
            "reason": "requested_symbol_not_found",
            "exact": False,
            "size": size,
            "elapsed": round(time.time() - started, 2),
            "flags": compiled.flags,
            "build": build,
            "lang": lang,
            "expected_name": expected_name,
            "emitted_symbols": emitted_names[:20],
            "error": (
                "The compiler emitted no symbol for the requested function"),
        }

    # A score is a number; this is the part the worker can act on.  It is
    # computed from the same bytes and the same relocation masks, so the
    # report cannot disagree with the score.
    diagnosis = instruction_diff(
        target, best_code, target_relocs, best_relocs,
        arch=function_arch(conn), target_addr=as_int_address(addr),
        strict_relocations=strict_relocations)
    return {
        "addr": addr,
        "score": best.score,
        "reason": best.reason,
        "exact": best.exact,
        "size": size,
        "candidate_size": best.candidate_size,
        "differences": best.differences,
        "relocations": best.relocations,
        "target_relocations": len(target_relocs),
        "reloc_source": reloc_source,
        "strict_relocations": strict_relocations,
        "elapsed": round(time.time() - started, 2),
        "flags": compiled.flags,
        "build": build,
        "compiler": compiler_path or (
            compiled.command.split(" ", 1)[0].strip('"')
            if compiled.command else ""),
        "lang": lang,
        "asm_diff": diagnosis["text"],
        "asm_summary": diagnosis["summary"],
        "asm_hints": diagnosis["hints"],
        "asm_first_difference": diagnosis["first_difference"],
        "whats_wrong": diagnosis,
        "mismatch_class": diagnosis["mismatch_class"],
    }


# The public name used by callers that do not care where relocations came
# from.  Kept separate so verify_source stays readable.
target_relocs_for_function = target_relocs


def verify_function(conn: sqlite3.Connection, addr: str, source: str,
                    flags: str = "", log: Any = None) -> dict[str, Any]:
    """The old name for :func:`verify_source`."""
    return verify_source(conn, addr, source, flags=flags, log=log)


def store_result(match_db: sqlite3.Connection, result: dict[str, Any],
                 source_path: str = "") -> None:
    """Write a verification result, retaining the best verified candidate.

    A later attempt can be worse than an earlier one.  The matching table
    represents the best verified result, so a lower score must not erase the
    score, evidence, or source of the better candidate.  The attempt count
    and update time still advance so repeated work remains visible.
    """
    now = time.time()
    addr = result.get("addr", "")
    notes = result.get("reason", "")
    if result.get("error"):
        notes = "%s: %s" % (notes, result["error"])
    candidate_score = float(result.get("score", 0) or 0)

    existing = match_db.execute(
        "SELECT score, source_path, notes, verify_state, verified_at "
        "FROM match_functions WHERE addr=?", (addr,)).fetchone()
    existing_score = float(existing[0] or 0) if existing else 0.0

    if not existing or candidate_score >= existing_score:
        match_db.execute(
            "UPDATE match_functions SET score=?, notes=?, source_path=?, "
            "verify_state=?, verified_at=?, updated_at=?, "
            "attempt_count=COALESCE(attempt_count, 0)+1, "
            "first_attempted_at=COALESCE(first_attempted_at, ?) WHERE addr=?",
            (candidate_score, notes, source_path,
             result.get("reason", ""), now, now, now, addr))
    else:
        match_db.execute(
            "UPDATE match_functions SET updated_at=?, "
            "attempt_count=COALESCE(attempt_count, 0)+1, "
            "first_attempted_at=COALESCE(first_attempted_at, ?) WHERE addr=?",
            (now, now, addr))
    match_db.commit()


def verify_and_store(rcr_conn: sqlite3.Connection,
                     match_db: sqlite3.Connection, addr: str,
                     source_file: Optional[Path] = None,
                     flags: str = "", log: Any = None,
                     client: str = "") -> dict[str, Any]:
    """Verify one function and write the score.

    The source comes from the worker's file in the export tree.  If no
    file is given, the export tree is searched for the function's file.
    """
    addr = normalize(addr)
    source = ""
    path = ""
    if source_file is not None and Path(source_file).exists():
        path = str(source_file)
        source = Path(source_file).read_text(encoding="utf-8", errors="replace")
    else:
        found = find_source_file(addr, client=client)
        if found is not None:
            path = str(found)
            source = found.read_text(encoding="utf-8", errors="replace")

    if not source:
        return {"addr": addr, "score": 0, "reason": "no_source"}

    result = verify_source(rcr_conn, addr, source, flags=flags, log=log)
    store_result(match_db, result, source_path=path)
    return result


def auto_verify(rcr_conn: sqlite3.Connection, match_db: sqlite3.Connection,
                addr: str, source_file: Optional[Path] = None,
                client_name: str = "", flags: str = "",
                log: Any = None) -> dict[str, Any]:
    """Compile, score, and persist one worker submission."""
    return verify_and_store(rcr_conn, match_db, addr,
                            source_file=source_file, flags=flags,
                            log=log, client=client_name)


def _safe_project_file(root: Path, relative: str) -> Optional[Path]:
    """Resolve one project-relative file without following it outside root."""
    text = str(relative or "").strip()
    if not text or "\x00" in text or "\\" in text:
        return None
    path = Path(text)
    if path.is_absolute() or any(part in {"", ".", ".."}
                                 for part in path.parts):
        return None
    try:
        resolved_root = root.resolve()
        resolved = (resolved_root / path).resolve()
        resolved.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    return resolved


def _safe_project_match_root(client: str) -> Optional[Path]:
    """Resolve one project's match directory inside the output tree."""
    name = str(client or "").strip()
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name) or
            name in {".", ".."}):
        return None
    try:
        output_root = out_dir("").resolve()
        project_root = out_dir(name)
        current = project_root
        while current != output_root and current.parent != current:
            if current.is_symlink():
                return None
            current = current.parent
        resolved = (project_root / "match").resolve()
        resolved.relative_to(output_root)
    except (OSError, ValueError):
        return None
    return resolved


def _project_match_roots(client: str) -> list[Path]:
    """Return the confined match roots that may be searched for a source."""
    if client:
        root = _safe_project_match_root(client)
        return [root] if root is not None else []

    roots: list[Path] = []
    try:
        output_root = out_dir("").resolve()
        children = sorted(output_root.iterdir())
    except OSError:
        return roots
    for child in children:
        root = _safe_project_match_root(child.name)
        if root is not None and root.is_dir():
            roots.append(root)
    return roots


def find_source_file(addr: str, client: str = "") -> Optional[Path]:
    """Find the worker's source file in the export tree.

    Files with ``__<addr>.cpp`` win, then ordinary ``*_<addr>.cpp`` files,
    then any other file carrying the address.  Templates and generated
    stubs are avoided so a submit with no explicit file verifies the
    file a worker actually edited.  Project names, manifest entries, and
    discovered files are all confined to the selected project tree; a
    traversal or symbolic-link escape can never become verification input.
    """
    addr = normalize(addr)
    for root in _project_match_roots(client):
        src_dir = _safe_project_file(root, "src")
        if src_dir is None or not src_dir.is_dir():
            continue
        candidates: list[tuple[int, int, str, Path]] = []
        for path in src_dir.rglob("*.cpp"):
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                continue
            safe_path = _safe_project_file(root, relative)
            if safe_path is None or not safe_path.is_file():
                continue
            stem = safe_path.stem.lower()
            name = safe_path.name.lower()
            if stem == addr:
                rank = 1
            elif "__%s" % addr in stem:
                rank = 0
            elif stem.endswith("_%s" % addr) and "template" not in stem:
                rank = 1
            elif addr in stem:
                rank = 2
            else:
                continue
            candidates.append((rank, len(name), name, safe_path))
        if candidates:
            return min(candidates)[3]

        manifest = _safe_project_file(root, "manifest.json")
        if manifest is None or not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except Exception:
            continue
        functions = data.get("functions", [])
        if not isinstance(functions, list):
            continue
        for row in functions:
            if not isinstance(row, dict):
                continue
            if normalize(str(row.get("addr") or "")) != addr:
                continue
            path = _safe_project_file(root, str(row.get("src") or ""))
            if path is not None and path.is_file():
                return path
    return None
