"""Evidence packs: everything known about a function, in one place.

The point of the whole tool is to hand the agent as much as possible and ask
it for as little as possible. A pack is the unit of that exchange. For one
binary function it carries:

  * the address, size and raw bytes, so the agent can compile and diff
  * the disassembly, and the operand-independent shape
  * every string the function touches, and every source file and line the
    binary says it came from
  * the class it belongs to, if the binary says so
  * the functions it calls and the functions that call it, each with their
    own alignment, so the agent can see the neighbourhood
  * the reference source of the best candidates, quoted verbatim

A pack is written as JSON so it can be handed to any agent, and it is
written to disk so it can be reviewed by a human before it is sent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from ..util import loads, out_dir, write_json


def _disassemble(raw: bytes, addr: int, arch: str = "x86") -> list[str]:
    """A readable listing of one function."""
    from ..analyze.split import disassembler

    md = disassembler(arch)
    out: list[str] = []
    for address, size, mnemonic, operands in md.disasm_lite(raw, addr):
        out.append("%08x  %-28s %s %s" % (address, raw[address - addr:address - addr + size].hex(),
                                          mnemonic, operands))
    return out


def build_pack(conn: Any, addr: str, trees: dict[str, Path] | None = None,
               with_source: bool = True) -> dict[str, Any]:
    """Gather everything known about one function into a single dict."""
    row = conn.execute(
        "SELECT addr, size, kind, unit, shape, bytes, calls, branches, cconv, "
        "relocs, call_targets, external_calls, imports, strings, data_refs, "
        "global_reads, global_writes, stack_args, this_reads, this_writes, "
        "constants, file_refs, func_names, rtti FROM funcs WHERE addr = ?",
        (addr,)).fetchone()
    if row is None:
        raise KeyError("no function at %s" % addr)

    alignment = conn.execute(
        "SELECT file_id, tree, rel, symbol, cls, line, conf, band, why "
        "FROM alignments WHERE addr = ?", (addr,)).fetchone()

    # Who wrote this function: the game, or a third-party library.  The
    # work left over in a library is the part of the library that was
    # changed, and it is a different job from the game's own code, so
    # the agent needs to know which one it is looking at.
    owner = conn.execute(
        "SELECT owner, kind, tier, evidence FROM ownership WHERE addr = ?",
        (addr,)).fetchone()

    pack: dict[str, Any] = {
        "addr": row["addr"],
        "size": int(row["size"] or 0),
        "kind": row["kind"],
        "unit": row["unit"],
        "shape": row["shape"],
        "bytes": row["bytes"] or "",
        "listing": _disassemble(bytes.fromhex(row["bytes"] or ""),
                                int(row["addr"], 16)),
        "calls": int(row["calls"] or 0),
        "branches": int(row["branches"] or 0),
        "calling_convention": row["cconv"],
        "relocs": loads(row["relocs"]) if row["relocs"] else [],
        "call_targets": loads(row["call_targets"]) if row["call_targets"] else [],
        "external_calls": loads(row["external_calls"]) if row["external_calls"] else [],
        "imports": loads(row["imports"]) if row["imports"] else [],
        "strings": loads(row["strings"]) if row["strings"] else [],
        "data_refs": loads(row["data_refs"]) if row["data_refs"] else [],
        "global_reads": loads(row["global_reads"]) if row["global_reads"] else [],
        "global_writes": loads(row["global_writes"]) if row["global_writes"] else [],
        "stack_args": loads(row["stack_args"]) if row["stack_args"] else [],
        "this_reads": loads(row["this_reads"]) if row["this_reads"] else [],
        "this_writes": loads(row["this_writes"]) if row["this_writes"] else [],
        "constants": loads(row["constants"]) if row["constants"] else [],
        "file_refs": loads(row["file_refs"]) if row["file_refs"] else [],
        "function_names": loads(row["func_names"]) if row["func_names"] else [],
        "rtti": loads(row["rtti"]) if row["rtti"] else {},
        "alignment": None,
        "owner": None,
        "source": [],
        "neighbours": {"calls": [], "callers": []},
        "candidates": [],
    }

    if owner is not None:
        pack["owner"] = {
            "library": owner["owner"] or "",
            "kind": owner["kind"] or "",
            "tier": owner["tier"] or "",
            "evidence": owner["evidence"] or "",
        }

    if alignment is not None:
        pack["alignment"] = {
            "tree": alignment["tree"],
            "rel": alignment["rel"],
            "symbol": alignment["symbol"],
            "cls": alignment["cls"],
            "line": alignment["line"],
            "confidence": alignment["conf"],
            "band": alignment["band"],
            "why": alignment["why"],
        }

    for target in pack["call_targets"]:
        neighbour = _neighbour(conn, target)
        if neighbour:
            pack["neighbours"]["calls"].append(neighbour)
    for caller in _callers(conn, addr):
        neighbour = _neighbour(conn, caller)
        if neighbour:
            pack["neighbours"]["callers"].append(neighbour)

    pack["candidates"] = _candidates(conn, addr, with_source=with_source)

    if with_source:
        pack["source"] = _source_text(conn, pack["candidates"], trees)

    # The stock upstream function this one is a change of.  It is the
    # difference between "write this function" and "find what Mojang
    # changed in it", which is a much smaller job.
    if pack["owner"] and pack["owner"]["kind"] == "library":
        upstream = _library_source(conn, addr, pack["owner"]["library"])
        if upstream:
            pack["library_source"] = upstream
            if with_source:
                pack["source"].extend(_source_text(
                    conn, [dict(upstream, confidence=0.0, why="library")],
                    trees))
    return pack


def _neighbour(conn: Any, addr: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT f.addr, f.size, f.kind, f.unit, a.band, a.rel, a.symbol, a.cls, "
        "a.conf FROM funcs f LEFT JOIN alignments a ON a.addr = f.addr "
        "WHERE f.addr = ?", (addr,)).fetchone()
    if row is None:
        return None
    return {
        "addr": row["addr"],
        "size": int(row["size"] or 0),
        "kind": row["kind"],
        "band": row["band"],
        "rel": row["rel"],
        "symbol": row["symbol"],
        "cls": row["cls"],
        "confidence": row["conf"],
    }


def _callers(conn: Any, addr: str) -> list[str]:
    return [row["src"] for row in conn.execute(
        "SELECT src FROM edges WHERE dst = ? LIMIT 64", (addr,))]


def _candidates(conn: Any, addr: str, with_source: bool = True) -> list[dict[str, Any]]:
    """Every source location that was considered for this function.

    Ranked by how strongly the evidence points at it, because the agent
    should look at the best candidate first.
    """
    out: list[dict[str, Any]] = []
    for row in conn.execute(
            "SELECT h.tree, h.rel, h.line, h.name, h.kind, h.conf, h.why "
            "FROM source_hits h WHERE h.addr = ? ORDER BY h.conf DESC", (addr,)):
        out.append({
            "tree": row["tree"],
            "rel": row["rel"],
            "line": row["line"],
            "symbol": row["name"] or "",
            "owner": row["kind"] or "",
            "confidence": round(float(row["conf"] or 0.0), 3),
            "why": row["why"] or "",
        })
    return out


# The upstream tree that holds each library's stock source.  A function
# that belongs to a library and was changed by Mojang is a diff against
# this tree, and the agent needs the tree to make that diff.
LIBRARY_TREE = {
    "zlib": "zlib-1.2.7",
    "libpng": "libpng-1.5.13",
    "cpprest": "cpprestsdk-2.6.0",
    "leveldb": "leveldb-1.18",
    "jsoncpp": "jsoncpp-1.7.7",
    "raknet": "mcpe",
    "xbox": "",
}


def _leaf(name: str) -> str:
    """The unqualified name of a symbol.

    "web::json::value::serialize" is "serialize", and
    "RakNet::RakPeer::Get64BitUniqueRandom" is
    "Get64BitUniqueRandom".  The upstream tree is searched by the leaf,
    because the same function is spelled with a different namespace in
    different places.
    """
    text = str(name or "").split("(")[0].strip()
    if "::" in text:
        text = text.rsplit("::", 1)[1]
    return text.strip()


def _find_upstream(conn: Any, tree: str, leaf: str) -> Any:
    """The upstream symbol whose name is the binary's name.

    A name that came out of a PDB or a decompiler can be cut short:
    "deflate_slo" is "deflate_slow", and
    "Get64BitUniqueRandom" is "Get64BitUniqueRandomNumber".  The
    lost part is the tail, so the upstream name starts with the whole
    binary name and is only a little longer.

    A shorter cut is tried as a last resort, but only when it is still
    most of the name and only one upstream symbol could match it: a
    cut that is too short matches half the library and points at the
    wrong function.
    """
    row = conn.execute(
        "SELECT s.name, s.scope, s.cls, s.line, s.kind, f.tree, f.rel "
        "FROM source_symbols s JOIN source_files f ON f.id = s.file_id "
        "WHERE f.tree = ? AND s.name = ? LIMIT 1", (tree, leaf)).fetchone()
    if row is not None:
        return row

    # GLOB is case-sensitive, unlike LIKE, so "png_do_b" cannot match
    # "png_do_bgr" by accident of case.
    def starts_with(cut: str) -> list[Any]:
        return list(conn.execute(
            "SELECT s.name, s.scope, s.cls, s.line, s.kind, f.tree, f.rel "
            "FROM source_symbols s JOIN source_files f ON f.id = s.file_id "
            "WHERE f.tree = ? AND s.name GLOB ?",
            (tree, cut + "*")))

    rows = starts_with(leaf)
    if len(rows) == 1 and len(rows[0]["name"]) <= len(leaf) + 6:
        return rows[0]

    floor = max(6, len(leaf) // 2)
    for length in range(len(leaf) - 1, floor, -1):
        cut = leaf[:length]
        rows = starts_with(cut)
        if len(rows) != 1:
            continue
        found = rows[0]["name"]
        if len(found) <= len(cut) + 4:
            return rows[0]
    return None


def _library_source(conn: Any, addr: str, library: str) -> dict[str, Any]:
    """The stock upstream function this library function is a change of.

    The binary knows the function's own name; the upstream tree has the
    function of that name.  Pointing at it turns the work from "write
    this function" into "find what Mojang changed in this function",
    which is a much smaller job.
    """
    tree = LIBRARY_TREE.get(library, "")
    if not tree:
        return {}

    # The name the aligner gave the function comes first: it was
    # matched to this very tree, so it is the most reliable one.
    names: list[str] = []
    alignment = conn.execute(
        "SELECT symbol FROM alignments WHERE addr = ? AND tree = ?",
        (addr, tree)).fetchone()
    if alignment is not None and alignment["symbol"]:
        names.append(alignment["symbol"])
    symbol = conn.execute(
        "SELECT name FROM binary_symbols WHERE addr = ?", (addr,)).fetchone()
    if symbol is not None and symbol["name"]:
        names.append(symbol["name"])

    tried: set[str] = set()
    for name in names:
        leaf = _leaf(name)
        if not leaf or len(leaf) < 4 or leaf in tried:
            continue
        tried.add(leaf)
        row = _find_upstream(conn, tree, leaf)
        if row is not None:
            return _library_row(row)
    return {}


def _library_row(row: Any) -> dict[str, Any]:
    return {
        "tree": row["tree"],
        "rel": row["rel"],
        "line": int(row["line"] or 0),
        "symbol": row["name"] or "",
        "kind": row["kind"] or "",
        "scope": row["scope"] or "",
        "cls": row["cls"] or "",
    }


def _source_text(conn: Any, candidates: Iterable[dict[str, Any]],
                 trees: dict[str, Path] | None) -> list[dict[str, Any]]:
    """The source of the best candidates, quoted verbatim.

    This is the part that saves the agent the most work: if the reference
    source already contains this function, the agent does not have to write
    it at all.
    """
    if not trees:
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for candidate in candidates:
        key = (candidate["tree"], candidate["rel"])
        if key in seen or not candidate["rel"]:
            continue
        seen.add(key)
        root = trees.get(candidate["tree"])
        if root is None:
            continue
        path = Path(root) / candidate["rel"]
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        line = int(candidate["line"] or 0)
        if line < 1:
            line = 1
        low = max(0, line - 31)
        high = min(len(lines), line + 30)
        out.append({
            "tree": candidate["tree"],
            "rel": candidate["rel"],
            "path": str(path),
            "line": line,
            "symbol": candidate.get("symbol") or "",
            "confidence": candidate.get("confidence", 0.0),
            "why": candidate.get("why", ""),
            "excerpt": "\n".join("%5d  %s" % (index + 1, lines[index])
                                 for index in range(low, high)),
        })
        if len(out) >= 4:
            break
    return out


def write_pack(conn: Any, addr: str, destination: Path,
               trees: dict[str, Path] | None = None) -> Path:
    """Write one evidence pack to disk."""
    pack = build_pack(conn, addr, trees)
    path = Path(destination) / ("%s.json" % addr)
    write_json(path, pack, indent=2)
    return path


def write_residual_packs(conn: Any, name: str, destination: Path,
                         trees: dict[str, Path] | None = None,
                         limit: int = 0) -> int:
    """Write an evidence pack for every residual function.

    These are the functions no reference source accounts for. They are the
    work list.

    The order matters. The functions with the most evidence come first,
    because those are the ones the agent can settle quickly, and a queue
    that starts with the hardest work hides the fact that progress is
    being made.
    """
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    sql = ("SELECT a.addr FROM alignments a JOIN funcs f ON f.addr = a.addr "
           "WHERE a.band = 'residual' AND f.kind = 'code' "
           "ORDER BY (CASE WHEN f.strings NOT IN ('[]','') THEN 4 ELSE 0 END) + "
           "(CASE WHEN f.file_refs NOT IN ('[]','') THEN 4 ELSE 0 END) + "
           "(CASE WHEN f.func_names NOT IN ('[]','') THEN 2 ELSE 0 END) + "
           "(CASE WHEN f.imports NOT IN ('[]','') THEN 1 ELSE 0 END) DESC, "
           "f.size DESC")
    if limit:
        sql += " LIMIT %d" % limit
    # The rows are fetched up front: building a pack runs other queries on
    # the same connection, which would disturb a live cursor.
    addresses = [row["addr"] for row in conn.execute(sql)]
    written = 0
    for addr in addresses:
        write_pack(conn, addr, destination, trees)
        written += 1
    return written
