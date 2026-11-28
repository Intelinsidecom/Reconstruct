"""Extract structured, name-matched symbol hints from cross-build PDB files.

This script never maps addresses between the Android x86 ELF targets and the
Windows PDBs. It only matches normalized function names and records evidence
that is explicitly labelled as an external hint.

Usage:
    python scripts/extract_pdb_symbol_hints.py

Outputs:
    rcr/out/symbol_hints/pdb_symbols.json

Requires the `pdbparse` package (for its MSVC undecorator). All PDB container
and CodeView symbol parsing here is self-contained.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import struct
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

try:
    from pdbparse import undname as cv_undname
except Exception:  # pragma: no cover - environment guard
    cv_undname = None

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
OUT = ROOT / "out"
HINT_OUT = OUT / "symbol_hints" / "pdb_symbols.json"

CLIENTS = (
    "mcpe012_ax86",
    "mcpe0132_ax86",
    "mcpe0132_ax86_libgnustl",
    "mcpe0132_ax86_libfmod",
)

# The exported pseudo files keep Ghidra's richer name evidence. The manifest
# name is often a bare or rcr-preferred label, while the decompiler header has
# the raw symbol, the full demangled name and the owning class.
PSEUDO_RAW_RE = re.compile(r"^// raw name:\s*(.*?)\s*$", re.M)
PSEUDO_DEMANGLED_RE = re.compile(r"^// demangled:\s*(.*?)\s*$", re.M)
PSEUDO_CLASS_RE = re.compile(r"^\s*\* Class\s*:\s*(.*?)\s*$", re.M)

# Source id, path, rank (lower is closer to the 0.13.x Android target), note.
PDB_SOURCES = (
    (
        "ogl015",
        Path(r"E:\RobloxClientRecomp\Minecraft.Win32.OGL 0.15\Minecraft.Win32.OGL.pdb"),
        1,
        "Closest Windows build (0.15) to the Android 0.12/0.13.x targets; public symbols only.",
    ),
    (
        "narration015",
        Path(r"E:\RobloxClientRecomp\Narration_NoGeneratedLevel_20170216\Narration_NoGeneratedLevel_20170216\Minecraft.Win32.OGL.pdb"),
        1,
        "Byte-identical duplicate of ogl015; deduplicated by SHA256.",
    ),
    (
        "mcpe_debug_snapshot",
        Path(r"E:\RobloxClientRecomp\MCPE\ver\jew\MinecraftWin32.pdb"),
        2,
        "Older Debug snapshot (mc-cpp-snapshot); has private symbols and locals, but code differs.",
    ),
    (
        "legends_dx11",
        Path(r"E:\RobloxClientRecomp\minecraft_legends\Win32.DX11.Release\Minecraft.Windows.pdb"),
        3,
        "Much newer v141 build; fallback only, has private symbols and locals.",
    ),
)

S_END = 0x0006
S_REGISTER = 0x1106
S_LDATA32 = 0x110C
S_GDATA32 = 0x110D
S_PUB32 = 0x110E
S_LPROC32 = 0x110F
S_GPROC32 = 0x1110
S_REGREL32 = 0x1111
S_BLOCK32 = 0x1103
S_BPREL32 = 0x110B
S_LOCAL = 0x113E
S_LPROC32_ID = 0x1146
S_GPROC32_ID = 0x1147

PROC_LEAVES = {S_LPROC32, S_GPROC32, S_LPROC32_ID, S_GPROC32_ID}
LOCAL_LEAVES = {S_LOCAL, S_BPREL32, S_REGREL32, S_REGISTER}
GLOBAL_LEAVES = {S_LDATA32, S_GDATA32, S_PUB32}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


class PdbFile:
    """Minimal MSF 7.0 reader that only materializes requested streams."""

    MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"

    def __init__(self, path: Path):
        self.path = path
        self.fh = path.open("rb")
        magic = self.fh.read(32)
        if magic != self.MAGIC:
            raise ValueError(f"Unsupported PDB container in {path}")
        (
            self.block_size,
            _free,
            self.num_blocks,
            self.dir_bytes,
            _unknown,
            self.block_map_addr,
        ) = struct.unpack("<IIIIII", self.fh.read(24))
        map_blocks = (self.dir_bytes + self.block_size - 1) // self.block_size
        raw_map = self._read_aligned(self.block_map_addr, map_blocks * self.block_size)
        map_nums = struct.unpack_from("<%dI" % map_blocks, raw_map, 0)
        dir_data = b"".join(self._read_blocks(map_nums))[: self.dir_bytes]
        stream_count = struct.unpack_from("<I", dir_data, 0)[0]
        sizes = struct.unpack_from("<%dI" % stream_count, dir_data, 4)
        off = 4 + 4 * stream_count
        self.stream_blocks: list[tuple[int, tuple[int, ...]]] = []
        for size in sizes:
            count = 0 if size in (0, 0xFFFFFFFF) else (size + self.block_size - 1) // self.block_size
            blocks = struct.unpack_from("<%dI" % count, dir_data, off) if count else ()
            off += count * 4
            self.stream_blocks.append((0xFFFFFFFF if size == 0xFFFFFFFF else size, blocks))
        self._cache: dict[int, bytes] = {}

    def _read_aligned(self, block: int, size: int) -> bytes:
        self.fh.seek(block * self.block_size)
        return self.fh.read(size)

    def _read_blocks(self, blocks: Iterable[int]) -> Iterator[bytes]:
        for block in blocks:
            yield self._read_aligned(block, self.block_size)

    @property
    def stream_count(self) -> int:
        return len(self.stream_blocks)

    def stream_size(self, index: int) -> int:
        return self.stream_blocks[index][0]

    def stream(self, index: int) -> bytes:
        if index < 0 or index >= len(self.stream_blocks):
            return b""
        if index not in self._cache:
            size, blocks = self.stream_blocks[index]
            data = b"".join(self._read_blocks(blocks)) if blocks else b""
            self._cache[index] = data[:size] if size != 0xFFFFFFFF else data
        return self._cache[index]

    def pdb_identity(self) -> dict[str, Any]:
        data = self.stream(1)
        if len(data) < 28:
            return {}
        version, signature, age = struct.unpack_from("<III", data, 0)
        guid = data[12:28]
        return {
            "pdb_version": version,
            "signature": f"{signature:08X}",
            "age": age,
            "guid": str(_guid(guid)),
        }

    def dbi_header(self) -> dict[str, Any]:
        data = self.stream(3)
        if len(data) < 64:
            raise ValueError("DBI stream too short")
        fields = struct.unpack_from("<IIIhHhHhHIIIIIIIIHHI", data, 0)
        names = (
            "magic", "version", "age", "gssymStream", "vers", "pssymStream",
            "pdbver", "symrecStream", "pdbver2", "module_size", "secconSize",
            "secmapSize", "filinfSize", "tsmapSize", "mfcIndex", "dbghdrSize",
            "ecinfoSize", "flags", "machine", "resvd",
        )
        return dict(zip(names, fields))

    def modules(self) -> list[dict[str, Any]]:
        dbi = self.dbi_header()
        data = self.stream(3)
        pos, end = 64, 64 + dbi["module_size"]
        modules: list[dict[str, Any]] = []
        while pos < end:
            _opened, = struct.unpack_from("<I", data, pos)
            pos += 4
            section, = struct.unpack_from("<h", data, pos)
            pos += 4
            offset, size, _flags = struct.unpack_from("<iiI", data, pos)
            pos += 12
            _mod_index, = struct.unpack_from("<h", data, pos)
            pos += 4
            pos += 8  # dataCRC, relocCRC
            _mod_flags, stream_index = struct.unpack_from("<Hh", data, pos)
            pos += 4
            sym_size, old_line_size, line_size = struct.unpack_from("<III", data, pos)
            pos += 12
            n_src, = struct.unpack_from("<h", data, pos)
            pos += 4
            pos += 12  # offsets, niSource, niCompiler
            mod_name, pos = _cstr(data, pos)
            obj_name, pos = _cstr(data, pos)
            pos = (pos + 3) // 4 * 4
            modules.append({
                "stream": stream_index,
                "sym_size": sym_size,
                "old_line_size": old_line_size,
                "line_size": line_size,
                "source_file_count": n_src,
                "module": _clean_path(mod_name),
                "object": _clean_path(obj_name),
                "section": section,
                "offset": offset,
                "size": size,
            })
        return modules


def _guid(raw: bytes):
    if len(raw) != 16:
        return ""
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    return f"{{{a:08X}-{b:04X}-{c:04X}-{raw[8:10].hex().upper()}-{raw[10:16].hex().upper()}}}"


def _cstr(data: bytes, pos: int) -> tuple[str, int]:
    end = data.find(b"\x00", pos)
    if end < 0:
        return data[pos:].decode("utf-8", "replace"), len(data)
    return data[pos:end].decode("utf-8", "replace"), end + 1


def _clean_path(value: str) -> str:
    value = value.replace("\r", " ").replace("\n", " ").strip()
    return re.sub(r"\s+", " ", value)


def iter_records(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield (leaf, payload). PDB length counts bytes after the length field."""
    pos = 0
    limit = len(data)
    while pos + 4 <= limit:
        length = struct.unpack_from("<H", data, pos)[0]
        if length < 2:
            break
        end = pos + 2 + length
        if end > limit:
            break
        leaf = struct.unpack_from("<H", data, pos + 2)[0]
        yield leaf, data[pos + 4:end]
        pos += (2 + length + 3) // 4 * 4


@contextlib.contextmanager
def _silence_native_stdout():
    """pdbparse's C undecorator writes diagnostics to fd 1, not sys.stdout."""
    saved = os.dup(1)
    null = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(null, 1)
        yield
    finally:
        os.dup2(saved, 1)
        os.close(null)
        os.close(saved)


def demangle(name: str, flags: int | None = None) -> str:
    if cv_undname is None or not name.startswith("?"):
        return name
    if flags is None:
        flags = (
            cv_undname.UNDNAME_NO_ARGUMENTS
            | cv_undname.UNDNAME_NO_FUNCTION_RETURNS
            | cv_undname.UNDNAME_NO_SPECIAL_SYMS
            | cv_undname.UNDNAME_NO_ACCESS_SPECIFIERS
            | cv_undname.UNDNAME_NO_MEMBER_TYPE
        )
    try:
        with contextlib.redirect_stdout(io.StringIO()), _silence_native_stdout():
            return cv_undname.undname(name, flags)
    except Exception:
        return name


def normalize_name(name: str) -> str:
    name = demangle(name.strip())
    name = re.sub(r"^@ILT\+\d+\((.*)\)$", r"\1", name)
    name = re.sub(r"^_+(?=[A-Za-z?])", "", name)
    name = name.replace("`", "")
    name = re.sub(r"\s+", "", name)
    name = name.replace("_const", "const").replace("_volatile", "volatile")
    name = name.replace("unsigned", "uint")
    name = name.replace("std::", "std::")
    name = re.sub(r"(?<![:]):(?!:)", "", name)  # collapse stray single colons
    name = name.strip("'\"")
    return name.lower()


def name_keys(name: str) -> set[str]:
    """Return strict normalized keys; bare component matching is intentionally omitted."""
    full = normalize_name(name)
    if not full:
        return set()
    return {full} if len(full) > 3 else set()


def target_name_candidates(row: dict[str, Any], tree: Path) -> dict[str, str]:
    """Every full name we have for one target function, keyed by normalization.

    Values describe where the candidate came from so injected hints can show
    which target-side evidence produced the match.
    """
    addr = row.get("addr") or ""
    path = tree / "pseudo" / ("%s.cpp" % addr)
    raw = demangled = class_name = ""
    if path.is_file():
        text = path.read_text(encoding="utf-8", errors="replace")
        match = PSEUDO_RAW_RE.search(text)
        raw = match.group(1).strip() if match else ""
        match = PSEUDO_DEMANGLED_RE.search(text)
        demangled = match.group(1).strip() if match else ""
        match = PSEUDO_CLASS_RE.search(text)
        class_name = match.group(1).strip() if match else ""

    pairs: list[tuple[str, str]] = []
    manifest_name = row.get("name") or ""
    if manifest_name:
        pairs.append((manifest_name, "manifest"))
    if raw:
        pairs.append((raw, "raw"))
    if demangled:
        pairs.append((demangled, "demangled"))
    if class_name:
        if raw and raw != manifest_name:
            pairs.append((f"{class_name}::{raw}", "class+raw"))
        if manifest_name:
            pairs.append((f"{class_name}::{manifest_name}", "class+manifest"))

    result: dict[str, str] = {}
    for value, origin in pairs:
        for key in name_keys(value):
            result.setdefault(key, origin)
    return result


def _local_record(leaf: int, payload: bytes) -> dict[str, Any] | None:
    try:
        if leaf == S_LOCAL:
            if len(payload) < 6:
                return None
            type_index, flags = struct.unpack_from("<HI", payload, 0)
            name, _ = _cstr(payload, 6)
            usage = "parameter" if flags & 1 else "local"
            if flags & (1 << 8):
                usage += " (optimized out)"
            return {"name": name, "kind": usage, "type_index": type_index, "flags": flags}
        if leaf == S_BPREL32:
            if len(payload) < 8:
                return None
            offset, type_index = struct.unpack_from("<iI", payload, 0)
            name, _ = _cstr(payload, 8)
            return {"name": name, "kind": "frame-relative", "offset": offset, "type_index": type_index}
        if leaf == S_REGREL32:
            if len(payload) < 10:
                return None
            offset, type_index, register = struct.unpack_from("<iIH", payload, 0)
            name, _ = _cstr(payload, 10)
            return {"name": name, "kind": "register-relative", "offset": offset,
                    "register": register, "type_index": type_index}
        if leaf == S_REGISTER:
            if len(payload) < 6:
                return None
            register, type_index = struct.unpack_from("<HI", payload, 0)
            name, _ = _cstr(payload, 6)
            return {"name": name, "kind": "register", "register": register, "type_index": type_index}
    except Exception:
        return None
    return None


def _global_record(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 10:
        return None
    sym_type, offset, segment = struct.unpack_from("<IIH", payload, 0)
    name, _ = _cstr(payload, 10)
    if not name:
        return None
    return {"name": name, "name_demangled": demangle(name), "offset": offset,
            "segment": segment, "type_index": sym_type}


def _proc_record(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 36:
        return None
    (_parent, _end, _next, code_size, _dbg_start, _dbg_end, type_index,
     code_offset, segment, flags) = struct.unpack_from("<IIIIIIIIHB", payload, 0)
    name, _ = _cstr(payload, 35)
    if not name:
        return None
    return {
        "name": name,
        "name_demangled": demangle(name),
        "code_size": code_size,
        "code_offset": code_offset,
        "segment": segment,
        "flags": flags,
        "type_index": type_index,
    }


def collect_source(pdb_path: Path, source_id: str, rank: int, note: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "source_id": source_id,
        "path": str(pdb_path),
        "rank": rank,
        "note": note,
        "exists": pdb_path.is_file(),
    }
    if not pdb_path.is_file():
        result["errors"] = ["PDB path missing"]
        return result

    result["size"] = pdb_path.stat().st_size
    result["sha256"] = sha256_file(pdb_path)
    pdb = PdbFile(pdb_path)
    result.update(pdb.pdb_identity())
    dbi = pdb.dbi_header()
    result["dbi_module_count"] = len(pdb.modules())

    by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)
    public_names: list[dict[str, Any]] = []
    all_global_names: set[str] = set()

    # Public/global streams are cheap and present in every PDB, including
    # public-only release PDBs such as the 0.15 build.
    for stream_index in (dbi["symrecStream"], dbi["pssymStream"], dbi["gssymStream"]):
        if 0 <= stream_index < pdb.stream_count:
            for leaf, payload in iter_records(pdb.stream(stream_index)):
                if leaf in GLOBAL_LEAVES:
                    record = _global_record(payload)
                    if record:
                        public_names.append(record)
                        if len(all_global_names) < 25_000:
                            all_global_names.add(record["name_demangled"])

    for record in public_names:
        for key in name_keys(record["name_demangled"]):
            by_key[key].append({
                "kind": "public-symbol",
                "name": record["name_demangled"],
                "locals": [],
                "globals": [],
                "public_refs": [],
            })

    private_functions = 0
    for module in pdb.modules():
        stream_index = module["stream"]
        if stream_index < 0 or stream_index >= pdb.stream_count:
            continue
        data = pdb.stream(stream_index)[: module["sym_size"]]
        if data[:4] in (b"\x04\x00\x00\x00", b"\x02\x00\x00\x00"):
            data = data[4:]
        current: dict[str, Any] | None = None
        scope_depth = 0
        module_globals: list[dict[str, Any]] = []
        module_functions: list[dict[str, Any]] = []
        for leaf, payload in iter_records(data):
            if leaf in PROC_LEAVES:
                proc = _proc_record(payload)
                if proc:
                    private_functions += 1
                    current = {
                        "kind": "private-function",
                        "name": proc["name_demangled"],
                        "module": module["module"],
                        "object": module["object"],
                        "code_size": proc["code_size"],
                        "code_offset": proc["code_offset"],
                        "locals": [],
                        "globals": [],
                        "public_refs": [],
                    }
                    module_functions.append(current)
                    scope_depth = 0
                continue
            if leaf == S_END:
                if scope_depth > 0:
                    scope_depth -= 1
                else:
                    current = None
                continue
            if leaf == S_BLOCK32:
                scope_depth += 1
                continue
            if current is not None and leaf in LOCAL_LEAVES:
                local = _local_record(leaf, payload)
                if local and local["name"]:
                    current["locals"].append(local)
            if leaf in GLOBAL_LEAVES:
                glob = _global_record(payload)
                if glob:
                    module_globals.append(glob)
                    if len(all_global_names) < 25_000:
                        all_global_names.add(glob["name_demangled"])
            if current is not None and leaf in GLOBAL_LEAVES:
                glob = _global_record(payload)
                if glob:
                    current["globals"].append(glob)

        # Module-level globals are kept once per source. The injector can
        # cross-reference them against target text instead of duplicating the
        # full list into every function hint.
        for function in module_functions:
            for key in name_keys(function["name"]):
                by_key[key].append(function)

    result["private_function_count"] = private_functions
    result["public_record_count"] = len(public_names)
    result["global_symbol_names"] = sorted(all_global_names)
    result["functions_by_key"] = {key: values for key, values in by_key.items()}
    return result


def dedupe_sources(sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, str] = {}
    kept: list[dict[str, Any]] = []
    for source in sources:
        if not source.get("exists"):
            continue
        digest = source.get("sha256", "")
        if digest and digest in seen:
            source["duplicate_of"] = seen[digest]
            source["functions_by_key"] = {}
            continue
        if digest:
            seen[digest] = source["source_id"]
        kept.append(source)
    return kept


def confidence(source: dict[str, Any], match_kind: str) -> tuple[str, str]:
    if source["rank"] == 1:
        level = "medium" if match_kind == "full" else "low"
    elif source["rank"] == 2:
        level = "medium-low" if match_kind == "full" else "low"
    else:
        level = "low"
    reason = (
        "Name-only match; PDB addresses are build-specific and are not used. "
        f"Source rank {source['rank']}: {source['note']}"
    )
    return level, reason


def main() -> int:
    HINT_OUT.parent.mkdir(parents=True, exist_ok=True)
    sources = [
        collect_source(path, source_id, rank, note)
        for source_id, path, rank, note in PDB_SOURCES
    ]
    sources = dedupe_sources(sources)

    combined: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for source in sources:
        for key, entries in source.get("functions_by_key", {}).items():
            for entry in entries:
                combined[key].append((source, entry))

    clients_out: dict[str, Any] = {}
    for client in CLIENTS:
        manifest_path = OUT / client / "match" / "manifest.json"
        if not manifest_path.is_file():
            clients_out[client] = {"matched": 0, "functions": [], "error": "manifest missing"}
            continue
        tree = OUT / client / "match"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        matched: list[dict[str, Any]] = []
        for row in manifest.get("functions", []):
            name = row.get("name") or ""
            origins = target_name_candidates(row, tree)
            # Longest full name first: qualified/demangled names are less
            # ambiguous than a bare manifest label.
            ordered_keys = sorted(origins, key=len, reverse=True)
            best_match: tuple[str, dict[str, Any], dict[str, Any], str] | None = None
            for key in ordered_keys:
                candidates = combined.get(key, [])
                if not candidates:
                    continue
                # Prefer the closest source, then private functions with locals.
                candidates = sorted(
                    candidates,
                    key=lambda pair: (
                        pair[0]["rank"],
                        0 if pair[1]["kind"] == "private-function" else 1,
                    ),
                )
                source, entry = candidates[0]
                best_match = (key, source, entry, origins[key])
                break
            if not best_match:
                continue
            key, source, entry, match_origin = best_match
            level, reason = confidence(source, "full")
            hints = []
            seen_hint = set()
            for candidate_key in ordered_keys:
                for cand_source, cand_entry in combined.get(candidate_key, []):
                    sig = (cand_source["source_id"], cand_entry["name"],
                           tuple(x["name"] for x in cand_entry["locals"]),
                           tuple(x["name"] for x in cand_entry["public_refs"]))
                    if sig in seen_hint:
                        continue
                    seen_hint.add(sig)
                    hint_level, hint_reason = confidence(cand_source, "full")
                    if len(hints) >= 4:
                        break
                    hints.append({
                        "source_id": cand_source["source_id"],
                        "pdb_guid": cand_source.get("guid"),
                        "pdb_age": cand_source.get("age"),
                        "source_rank": cand_source["rank"],
                        "function_name": cand_entry["name"],
                        "kind": cand_entry["kind"],
                        "module": cand_entry.get("module"),
                        "object": cand_entry.get("object"),
                        "locals": cand_entry["locals"],
                        "globals": cand_entry["globals"],
                        "public_refs": cand_entry["public_refs"],
                        "match_key": candidate_key,
                        "match_origin": origins[candidate_key],
                        "confidence": hint_level,
                        "confidence_reason": hint_reason,
                    })
                if len(hints) >= 4:
                    break
            matched.append({
                "addr": row.get("addr"),
                "name": name,
                "match_key": key,
                "match_origin": match_origin,
                "hints": hints,
                "primary_confidence": level,
                "primary_confidence_reason": reason,
            })
        clients_out[client] = {"matched": len(matched), "functions": matched}

    payload = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "method": (
            "normalized full-name matching only; candidates come from the "
            "manifest name and the pseudo header's raw/demangled/class names; "
            "no address mapping and no bare-name fallback"
        ),
        "warning": (
            "All names below are external hints from Windows cross-build PDBs. "
            "They are not authoritative for the Android x86 target bytes and must "
            "not replace Ghidra locals without manual confirmation."
        ),
        "sources": [
            {k: v for k, v in source.items() if k != "functions_by_key"}
            for source in sources
        ],
        "clients": clients_out,
    }
    HINT_OUT.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {HINT_OUT}")
    for client, data in clients_out.items():
        print(f"  {client}: {data['matched']} matched functions")
    for source in sources:
        print(f"  {source['source_id']}: private={source.get('private_function_count', 0)} "
              f"public={source.get('public_record_count', 0)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
