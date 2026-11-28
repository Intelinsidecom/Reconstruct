"""Alignment: match binary functions to functions in the reference source.

The job of the aligner is to decide, for every function in the binary, which
function in the reference source it is. That decision has three possible
answers, and the difference between them is the whole point of the tool:

  auto       the binary function is confidently the source function. The
             source is reused verbatim and no agent work is needed.
  candidate  the evidence points somewhere but does not settle it. A human
             or an agent confirms it.
  residual   nothing in the reference source accounts for this function.
             This is the work the agent actually has to do.

Evidence
--------
The signals are independent, so they are combined with a noisy-or: each one
can only raise confidence, and two weak signals that agree beat one strong
signal that might be wrong.

  assert anchor   the binary carries "file: <path> line: <n>". That names an
                  exact source line. Nothing is more precise.
  literal        the function prints or compares a string that appears
                  verbatim in one source file. The longer and rarer the
                  string, the stronger the evidence.
  function name  MSVC bakes __FUNCTION__ into assertion messages.
  rtti class     the binary says the function belongs to class X.
  virtual slot   the function sits at slot N of a vtable; the source class
                  has a virtual function in the same position.
  call graph     the function calls another function that is confidently
                  aligned to class X, so it probably lives in class X too.
  size and shape the source method's body length and shape are in the same
                  ballpark as the binary function's.
"""

from __future__ import annotations

import bisect
import math
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from ..util import as_int_address, fmt_address, loads
from .index import FUNCTION_KINDS

# Weights for each signal, expressed as the confidence a perfect instance of
# that signal contributes on its own.
WEIGHTS = {
    "assert": 0.78,
    "pdb": 0.78,
    "literal": 0.42,
    "name": 0.62,
    "rtti": 0.30,
    "virtual": 0.26,
    "callgraph": 0.24,
    "size": 0.12,
}

AUTO_BAND = 0.80
CANDIDATE_BAND = 0.45
# Below this a file-level attribution is not worth recording.
FILE_BAND = 0.30

# A literal shorter than this is too common to be evidence.
MIN_LITERAL = 8
# How many leading characters are used to bucket literals.
PREFIX = 8
# A bucket larger than this holds literals whose opening characters are
# common; they are weak evidence and expensive to scan.
LARGE_BUCKET = 40


@dataclass
class SourceSymbol:
    id: int
    file_id: int
    kind: str
    name: str
    scope: str
    cls: str
    line: int
    end_line: int
    params: str = ""
    ret: str = ""

    @property
    def qualified(self) -> str:
        if self.cls:
            return "%s::%s" % (self.cls, self.name)
        return self.name

    @property
    def body(self) -> int:
        return max(0, self.end_line - self.line + 1)


@dataclass
class Hit:
    """One candidate source location for one binary function.

    Two confidences are kept apart on purpose:

    ``confidence``
        How strongly the evidence points at *this symbol*. Only evidence
        that names a particular function contributes here.

    ``file_confidence``
        How strongly the evidence points at *this file*. Every independent
        observation that lands anywhere in the file counts, because the
        question "which file did this come from" is easier than "which
        function" and is worth answering on its own.
    """

    file_id: int
    line: int
    tree: str = ""
    rel: str = ""
    symbol: str = ""
    cls: str = ""
    signals: dict[str, float] = field(default_factory=dict)
    file_signals: dict[str, list[float]] = field(default_factory=dict)

    def add(self, name: str, weight: float) -> None:
        """Record a piece of evidence for this symbol."""
        current = self.signals.get(name, 0.0)
        if weight > current:
            self.signals[name] = weight

    def add_to_file(self, name: str, weight: float) -> None:
        """Record a piece of evidence for the file this symbol sits in."""
        self.file_signals.setdefault(name, []).append(weight)

    @property
    def confidence(self) -> float:
        """How strongly the evidence points at this symbol."""
        return _noisy_or(self.signals.values())

    @property
    def file_confidence(self) -> float:
        """How strongly the evidence points at this file."""
        weights: list[float] = []
        for group in self.file_signals.values():
            weights.extend(group)
        return _noisy_or(weights)

    @property
    def why(self) -> str:
        return ",".join(
            "%s=%.2f" % (name, weight)
            for name, weight in sorted(self.signals.items(),
                                       key=lambda item: -item[1]))

    @property
    def file_why(self) -> str:
        """The file-level evidence, with each observation counted."""
        parts: list[str] = []
        for name, group in sorted(self.file_signals.items()):
            best = max(group)
            count = len(group)
            parts.append("%s=%.2fx%d" % (name, best, count)
                         if count > 1 else "%s=%.2f" % (name, best))
        return ",".join(parts)


def _noisy_or(weights: Iterable[float]) -> float:
    """Combine independent pieces of evidence.

    Each one can only raise the confidence, and two weak signals that
    agree beat one strong signal that might be wrong.
    """
    remaining = 1.0
    for weight in weights:
        remaining *= (1.0 - min(0.99, max(0.0, weight)))
    return 1.0 - remaining


class SourceIndex:
    """The indexed reference trees, loaded for matching."""

    def __init__(self, conn: Any) -> None:
        self.files: dict[int, tuple[str, str]] = {}
        self.lines: dict[int, int] = {}
        for row in conn.execute(
                "SELECT id, tree, rel, lines FROM source_files"):
            file_id = int(row["id"])
            self.files[file_id] = (row["tree"], row["rel"])
            self.lines[file_id] = int(row["lines"] or 0)

        self.by_rel: dict[str, list[int]] = {}
        for file_id, (_tree, rel) in self.files.items():
            self.by_rel.setdefault(rel.lower(), []).append(file_id)

        self.symbols: dict[int, list[SourceSymbol]] = {}
        for row in conn.execute(
                "SELECT id, file_id, kind, name, scope, cls, line, end_line, "
                "params, ret FROM source_symbols"):
            symbol = SourceSymbol(
                id=int(row["id"]),
                file_id=int(row["file_id"]),
                kind=row["kind"],
                name=row["name"] or "",
                scope=row["scope"] or "",
                cls=row["cls"] or "",
                line=int(row["line"] or 0),
                end_line=int(row["end_line"] or row["line"] or 0),
                params=row["params"] or "",
                ret=row["ret"] or "",
            )
            self.symbols.setdefault(symbol.file_id, []).append(symbol)
        for group in self.symbols.values():
            group.sort(key=lambda item: (item.line, -item.end_line))
        self.symbol_starts: dict[int, list[int]] = {}
        self.symbol_by_qualified: dict[tuple[int, str], SourceSymbol] = {}

        # Literals bucketed by their first characters, so a binary string can
        # be matched against the source without scanning every literal.
        self.literals: dict[str, list[tuple[int, int, str]]] = {}
        self.literals_exact: dict[str, list[tuple[int, int, str]]] = {}
        self.literal_count = 0
        for row in conn.execute(
                "SELECT file_id, line, text FROM source_literals"):
            text = row["text"] or ""
            if len(text) < MIN_LITERAL:
                continue
            entry = (int(row["file_id"]), int(row["line"] or 0), text)
            self.literals.setdefault(text[:PREFIX], []).append(entry)
            self.literals_exact.setdefault(text, []).append(entry)
            self.literal_count += 1

        # Class names, for the RTTI signal.
        self.classes: dict[str, list[int]] = {}
        for symbol_file, group in self.symbols.items():
            for symbol in group:
                if symbol.kind in ("class", "struct", "union"):
                    key = symbol.name.lower()
                    self.classes.setdefault(key, []).append(symbol_file)

        # Function names, for the __FUNCTION__ signal.
        self.by_name: dict[str, list[SourceSymbol]] = {}
        for group in self.symbols.values():
            for symbol in group:
                if symbol.kind in FUNCTION_KINDS:
                    self.by_name.setdefault(symbol.name.lower(), []).append(symbol)
                    self.symbol_by_qualified[(symbol.file_id,
                                              symbol.qualified)] = symbol

    # --- lookups ---------------------------------------------------------------

    def file_for_path(self, path: str) -> list[int]:
        """Tree files a build-machine path could refer to."""
        from .index import path_candidates

        for candidate in path_candidates(path):
            found = self.by_rel.get(candidate)
            if found:
                return found
        return []

    def best_file_for_path(self, path: str, line: int) -> list[int]:
        """The tree files a path could refer to, best first.

        Two trees can hold the same relative path: the 2016 tree and the 2017
        tree do. The build is from 2016, so the tree whose file is long
        enough to contain the asserted line, and which has a symbol
        covering that line, is the one that was built.
        """
        found = self.file_for_path(path)
        if len(found) < 2:
            return found
        scored: list[tuple[int, int]] = []
        for file_id in found:
            total = self.lines.get(file_id, 0)
            score = 0
            if line and total >= line:
                score += 2
            if line and self.enclosing(file_id, line) is not None:
                score += 1
            scored.append((score, file_id))
        scored.sort(reverse=True)
        best = scored[0][0]
        return [file_id for score, file_id in scored if score == best]

    def enclosing(self, file_id: int, line: int) -> SourceSymbol | None:
        """The innermost symbol that covers a line.

        The symbols of a file are sorted by their start line, so the search
        starts from the last symbol that could begin at or before the line
        and walks backwards. Scanning the whole file for every lookup does
        not scale.
        """
        group = self.symbols.get(file_id)
        if not group:
            return None
        starts = self.symbol_starts.setdefault(file_id, [item.line for item in group])
        position = bisect.bisect_right(starts, line)
        best: SourceSymbol | None = None
        for index in range(position - 1, -1, -1):
            symbol = group[index]
            if symbol.end_line < line:
                if best is not None:
                    break
                continue
            if best is None or symbol.body < best.body:
                best = symbol
                if symbol.end_line < line:
                    break
        return best

    def literals_in(self, text: str) -> list[tuple[int, int, str]]:
        """Source literals that appear inside a binary string.

        A literal matches at an offset when the binary string starts with it
        there. That is a single C-level comparison, and it is exact: the
        bucket key is the literal's first eight characters, so a literal can
        only match at an offset whose first eight characters agree.
        """
        out: list[tuple[int, int, str]] = []
        seen: set[tuple[int, int]] = set()
        for file_id, line, literal in self.literals_exact.get(text, ()):
            if (file_id, line) not in seen:
                seen.add((file_id, line))
                out.append((file_id, line, literal))
        for start in range(0, max(1, len(text) - PREFIX + 1)):
            bucket = self.literals.get(text[start:start + PREFIX])
            if not bucket or len(bucket) > LARGE_BUCKET:
                # A bucket this large means the opening characters are
                # common. Such a literal is weak evidence anyway, and
                # scanning it would cost more than it is worth.
                continue
            for file_id, line, literal in bucket:
                if (file_id, line) in seen:
                    continue
                if text.startswith(literal, start):
                    seen.add((file_id, line))
                    out.append((file_id, line, literal))
        return out

    def frequency(self, literal: str) -> int:
        """How many places in the source use this literal."""
        exact = self.literals_exact.get(literal)
        if exact is not None:
            return len(exact)
        return len(self.literals.get(literal[:PREFIX], ()))

    def class_home(self, cls: str) -> tuple[int, str] | None:
        """Where a class is declared: the file and the qualified name.

        The class name may be qualified ("RBX::Network::Players") or bare
        ("Players"), and the source may spell it either way.
        """
        if not cls:
            return None
        for key in (cls.lower(), cls.rsplit("::", 1)[-1].lower()):
            for file_id in self.classes.get(key, ()):
                for symbol in self.symbols.get(file_id, ()):
                    if symbol.kind in ("class", "struct", "union"):
                        if symbol.name.lower() == key:
                            return file_id, symbol.qualified
        return None

    def symbol_line(self, file_id: int, qualified: str) -> int:
        """The line a qualified symbol starts on."""
        symbol = self.symbol_by_qualified.get((file_id, qualified))
        if symbol is not None:
            return symbol.line
        for candidate in self.symbols.get(file_id, ()):
            if candidate.qualified == qualified:
                return candidate.line
        return 0


def _literal_weight(literal: str, frequency: int) -> float:
    """Longer and rarer literals are better evidence."""
    length = min(1.0, (len(literal) - MIN_LITERAL) / 40.0)
    rarity = 1.0 / math.log(frequency + 2, 2)
    return WEIGHTS["literal"] * (0.45 + 0.55 * length) * min(1.0, rarity + 0.25)


# The upstream trees of the libraries the binary embeds, and the version
# string each one answers to.  A function aligned to one of these is
# stock library code.
LIBRARY_TREES = {
    "zlib-1.2.7": "zlib",
    "libpng-1.5.13": "libpng",
    "cpprestsdk-2.6.0": "cpprest",
    "leveldb-1.18": "leveldb",
    "jsoncpp-1.7.7": "jsoncpp",
}


def align(conn: Any, progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Align every binary function in the database to the reference source."""
    say = progress or (lambda _message: None)
    index = SourceIndex(conn)
    say("  %d files, %d symbols, %d literals"
        % (len(index.files), sum(len(v) for v in index.symbols.values()),
           index.literal_count))

    functions = _load_functions(conn)
    say("  %d binary functions" % len(functions))

    # Pass one: the evidence that lives inside a single function.
    candidates: dict[str, list[Hit]] = {}
    for row in functions:
        addr = row["addr"]
        hits: list[Hit] = []
        _collect_asserts(index, row, hits)
        _collect_literals(index, row, hits)
        _collect_names(index, row, hits)
        _collect_rtti(index, row, hits)
        candidates[addr] = hits

    # Pass two: the call graph. A function that calls a confidently aligned
    # member of class X is probably a member of class X too.
    _propagate_calls(conn, functions, candidates, index, say)

    # Pass three: pool the evidence that lands in the same file.
    _pool_by_file(candidates)

    # Score, band, and write.
    alignments: list[tuple[Any, ...]] = []
    hits_rows: list[tuple[Any, ...]] = []
    bands = {"auto": 0, "candidate": 0, "file": 0, "binary": 0,
             "residual": 0}
    matched_symbols: set[tuple[int, str]] = set()

    for row in functions:
        addr = row["addr"]
        hits = candidates.get(addr, [])
        scored: list[tuple[float, Hit]] = []
        for hit in hits:
            _apply_size_signal(row, hit, index)
            scored.append((hit.confidence, hit))
        scored.sort(key=lambda item: -item[0])
        best_file = max(hits, key=lambda hit: hit.file_confidence) if hits else None

        for hit in hits:
            tree, rel = index.files.get(hit.file_id, ("", ""))
            hits_rows.append((addr, tree, rel, hit.line, hit.symbol, hit.cls,
                              hit.confidence, hit.why))

        if not scored or best_file is None or \
                best_file.file_confidence < FILE_BAND:
            bands["residual"] += 1
            alignments.append((addr, None, None, None, None, None, None,
                               scored[0][0] if scored else 0.0, "residual",
                               ""))
            continue

        best_conf, best = scored[0]
        if best_conf >= AUTO_BAND:
            band = "auto"
        elif best_conf >= CANDIDATE_BAND:
            band = "candidate"
        else:
            # The file is known but the function inside it is not. That is
            # still worth recording: it tells the agent where to look, and
            # it is what makes the per-file coverage table meaningful.
            band = "file"
        bands[band] += 1

        if band == "file":
            # The evidence points at a file, not at one function in it.
            # The file with the most support wins, and the line recorded is
            # the strongest single piece of evidence inside it.
            chosen = best_file
            conf = chosen.file_confidence
            symbol = ""
            cls = ""
            why = chosen.file_why
        else:
            chosen = best
            conf = best_conf
            symbol = best.symbol
            cls = best.cls
            why = best.why
        tree, rel = index.files.get(chosen.file_id, ("", ""))
        alignments.append((addr, chosen.file_id, tree, rel, symbol,
                           cls, chosen.line, conf, band, why))
        if band in ("auto", "candidate"):
            matched_symbols.add((best.file_id, best.symbol))

    # A reference binary that already names a function is a better answer
    # than nothing, so residual rows get the cross match when one exists.
    alignments, cross_count = _merge_cross(conn, alignments)
    bands["binary"] = cross_count
    bands["residual"] -= cross_count

    # The binary's own export table names its functions exactly.  That is
    # the compiler's word for it, so a residual function with an export
    # is known: it just has no counterpart in the reference source.
    alignments, export_count = _merge_exports(conn, alignments)
    bands["binary"] += export_count
    bands["residual"] -= export_count

    # A library's functions are laid down in the order they appear in the
    # library's own source file, so the ones that no name or string reach
    # can still be placed by the ones that do.
    filled = _fill_library_gaps(conn, alignments, say)
    if filled:
        say("  library gaps filled: %d" % filled)
        bands["candidate"] += filled
        bands["residual"] -= filled

    from ..store import insert_many

    conn.execute("DELETE FROM alignments")
    conn.execute("DELETE FROM source_hits")
    insert_many(conn,
                "INSERT INTO alignments(addr, file_id, tree, rel, symbol, cls, "
                "line, conf, band, why) VALUES(?,?,?,?,?,?,?,?,?,?)", alignments)
    insert_many(conn,
                "INSERT OR IGNORE INTO source_hits(addr, tree, rel, line, "
                "name, kind, conf, why) VALUES(?,?,?,?,?,?,?,?)", hits_rows)
    conn.commit()

    return {
        "functions": len(functions),
        "bands": bands,
        "hits": len(hits_rows),
        "symbols_matched": len(matched_symbols),
    }


def _load_functions(conn: Any) -> list[dict[str, Any]]:
    """Load the per-function evidence the aligner needs.

    Only real code is loaded. The exception-handling funclets, the
    security-cookie handlers, the this-pointer adjustors and the import
    thunks are all generated by the compiler or the linker: they have no
    counterpart in the source, so aligning them to one would be a lie.
    The data islands are not code at all.

    The shape is deliberately not loaded: it can be tens of kilobytes for a
    big function, and the aligner does not use it.
    """
    rows: list[dict[str, Any]] = []

    # Names the own PDB, or a cross match into a reference binary, knows
    # for this function. They are a different quality of evidence from the
    # __FUNCTION__ strings baked into assertion messages, so they travel
    # under their own key.
    #
    # Every writer of an address has its own habit: PDB names arrive as a
    # 32-bit integer, funcs.addr is the canonical 8-digit hex. Both are
    # canonicalised here so the join is on the value, not the spelling.
    pdb_names: dict[str, list[str]] = {}
    for row in conn.execute("SELECT addr, name FROM binary_symbols"):
        try:
            key = fmt_address(as_int_address(row["addr"]))
        except ValueError:
            continue
        pdb_names.setdefault(key, []).append(row["name"])
    for row in conn.execute(
            "SELECT addr, ref_name FROM cross_matches "
            "WHERE band IN ('auto', 'candidate') AND ref_name IS NOT NULL "
            "AND ref_name <> '' AND conf >= ?", (CANDIDATE_BAND,)):
        try:
            key = fmt_address(as_int_address(row["addr"]))
        except ValueError:
            continue
        if row["ref_name"] not in pdb_names.setdefault(key, []):
            pdb_names[key].append(row["ref_name"])

    for row in conn.execute(
            "SELECT addr, size, kind, strings, file_refs, func_names, rtti, "
            "calls, call_targets FROM funcs WHERE kind = 'code'"):
        rows.append({
            "addr": row["addr"],
            "size": int(row["size"] or 0),
            "kind": row["kind"],
            "strings": loads(row["strings"]) if row["strings"] else [],
            "file_refs": loads(row["file_refs"]) if row["file_refs"] else [],
            "func_names": loads(row["func_names"]) if row["func_names"] else [],
            "pdb_names": pdb_names.get(row["addr"], []),
            "rtti": loads(row["rtti"]) if row["rtti"] else {},
            "calls": int(row["calls"] or 0),
            "call_targets": loads(row["call_targets"]) if row["call_targets"] else [],
        })
    return rows


def _merge_cross(conn: Any, alignments: list[tuple[Any, ...]]) -> list[tuple[Any, ...]]:
    """Give residual functions the answer a reference binary already has.

    A cross match does not point at source, so it gets its own band rather
    than pretending to be one of the source bands. The band still counts as
    accounted for, and it carries the reference binary's name.

    A match below the candidate threshold is not an answer: it is a
    guess, and a guess is not written on the binary function.
    """
    best: dict[str, Any] = {}
    for row in conn.execute(
            "SELECT addr, ref, ref_addr, ref_name, ref_cls, ref_slot, conf, "
            "band, why FROM cross_matches WHERE band IN ('auto', 'candidate') "
            "AND conf >= ?", (CANDIDATE_BAND,)):
        current = best.get(row["addr"])
        if current is None or (bool(row["ref_name"]), row["conf"]) > \
                (bool(current["ref_name"]), current["conf"]):
            best[row["addr"]] = row
    if not best:
        return alignments

    out: list[tuple[Any, ...]] = []
    converted = 0
    for item in alignments:
        addr = item[0]
        if item[8] == "residual" and addr in best:
            row = best[addr]
            out.append((
                addr, None, "ref:%s" % row["ref"], row["ref_addr"] or "",
                row["ref_name"] or "", row["ref_cls"] or "", row["ref_slot"] or 0,
                float(row["conf"] or 0.0), "binary",
                "cross:%s" % (row["why"] or ""),
            ))
            converted += 1
        else:
            out.append(item)
    return out, converted


def _fill_library_gaps(conn: Any, alignments: list[tuple[Any, ...]],
                       say: Callable[[str], None]) -> int:
    """Name the library functions no other evidence reached.

    A library is compiled as a unit and linked as a unit: its functions
    appear in the binary in the order they appear in its source file.
    Once some of those functions are matched by name or by string, the
    rest are the library's own functions, in order, whether or not any
    evidence names them.

    This matters for two reasons.  A library function that no evidence
    reaches is the part of the library Mojang changed, and saying
    nothing about it is what leaves it in the game's residual pile to be
    written from scratch.  It also fixes names that went stale between
    versions: the 0.6.1 reference calls a function ``png_do_background``
    and the libpng 1.5.13 in this binary calls the same code
    ``png_do_compose``, and the tree this build embeds is the right one
    to be named after.

    The rule is deliberately narrow.  A stretch of the image is only
    filled when the number of unaccounted binary functions in it equals
    the number of unaccounted functions in the source, so the pairing
    is one to one and order is the only evidence used.  When the counts
    disagree, this build inlined or removed something and the stretch
    is left alone.
    """
    by_addr = {row[0]: row for row in alignments}
    code = [row["addr"] for row in conn.execute(
        "SELECT addr FROM funcs WHERE kind = 'code' ORDER BY addr")]
    order = [as_int_address(addr) for addr in code]
    filled = 0

    # Every library file at least one function was matched to.
    files: dict[tuple[str, str], list[tuple[Any, ...]]] = {}
    for row in alignments:
        if row[2] in LIBRARY_TREES and row[3] and \
                row[8] in ("auto", "candidate", "file"):
            files.setdefault((row[2], row[3]), []).append(row)

    for (tree, rel), anchors in sorted(files.items()):
        sources = [row for row in conn.execute(
            "SELECT s.id, s.name, s.cls, s.line FROM source_symbols s "
            "JOIN source_files f ON f.id = s.file_id "
            "WHERE f.tree = ? AND f.rel = ? AND s.kind IN "
            "('function', 'method') ORDER BY s.line",
            (tree, rel))]
        if not sources:
            continue

        # The binary order has to follow the source order, or order is
        # not evidence for this file.
        pairs = sorted(((as_int_address(row[0]), row[6], row[5])
                        for row in anchors if row[6]),
                       key=lambda item: item[0])
        if pairs and any(pairs[i][1] > pairs[i + 1][1]
                         for i in range(len(pairs) - 1)):
            continue

        def place(targets: list[str], symbols: list[Any], why: str) -> int:
            if not targets or len(targets) != len(symbols):
                return 0
            confidence = 0.85 if len(targets) == 1 else 0.75
            for addr, symbol in zip(targets, symbols):
                row = list(by_addr[addr])
                row[1] = symbol["id"]
                row[2] = tree
                row[3] = rel
                row[4] = symbol["name"] or ""
                row[5] = symbol["cls"] or ""
                row[6] = symbol["line"]
                row[7] = confidence
                row[8] = "candidate"
                row[9] = why
                by_addr[addr] = tuple(row)
            return len(targets)

        def open_functions(low: int, high: int) -> list[str]:
            return [addr for addr in code
                    if low < as_int_address(addr) < high
                    and by_addr[addr][8] == "residual"]

        # Between two anchors.
        for index in range(len(pairs) - 1):
            low, high = pairs[index], pairs[index + 1]
            gap_sources = [symbol for symbol in sources
                           if low[1] < symbol["line"] < high[1]]
            if not gap_sources or len(gap_sources) > 8:
                continue
            filled += place(
                open_functions(low[0], high[0]), gap_sources,
                "order in %s between %s and %s" % (
                    rel, low[2] or "?", high[2] or "?"))

        # Before the first anchor, and after the last one.  How far the
        # stretch may reach is decided by the source: there are only
        # as many functions left as the file still has.
        edge_low, edge_high = pairs[0], pairs[-1]
        for step, edge, which in ((-1, edge_low, "before"),
                                  (1, edge_high, "after")):
            remaining = [symbol for symbol in sources
                         if (symbol["line"] < edge[1] if step < 0
                             else symbol["line"] > edge[1])]
            if not remaining or len(remaining) > 8:
                continue
            found: list[str] = []
            position = bisect.bisect_left(order, edge[0]) + (
                -1 if step < 0 else 1)
            while 0 <= position < len(order) and len(found) < len(remaining):
                addr = code[position]
                if by_addr[addr][8] != "residual":
                    break
                found.append(addr)
                position += step
            if len(found) != len(remaining):
                continue
            if step < 0:
                found.reverse()
                remaining = list(reversed(remaining))
            filled += place(found, remaining,
                            "order in %s, %s the first matched function"
                            % (rel, which))

    if filled:
        say("  %d library functions placed by their order in the source"
            % filled)
    alignments[:] = [by_addr[row[0]] for row in alignments]
    return filled


def _merge_exports(conn: Any,
                   alignments: list[tuple[Any, ...]]
                   ) -> tuple[list[tuple[Any, ...]], int]:
    """Give residual functions the name from the binary's own exports.

    An exported name is the compiler's own word for the function.  It
    does not point at source, so it gets the same band a cross match
    gets, but it is stronger evidence than any of them: nothing was
    inferred about it.
    """
    best: dict[str, Any] = {}
    for row in conn.execute("SELECT addr, demangled, name FROM exports"):
        plain = row["demangled"] or ""
        if not plain:
            continue
        best[row["addr"]] = plain
    if not best:
        return alignments, 0

    out: list[tuple[Any, ...]] = []
    converted = 0
    for item in alignments:
        addr = item[0]
        if item[8] == "residual" and addr in best:
            out.append((
                addr, None, "export:pe", "", best[addr], "", 0,
                1.0, "binary", "export:%s" % best[addr],
            ))
            converted += 1
        else:
            out.append(item)
    return out, converted


def _pool_by_file(candidates: dict[str, list[Hit]]) -> None:
    """Pool the evidence that lands in the same file.

    A binary function that uses five strings from one source file has five
    independent chances of having come from that file. That is a different
    question from "which function in the file", and it gets its own
    confidence.
    """
    for hits in candidates.values():
        groups: dict[int, Hit] = {}
        for hit in hits:
            group = groups.get(hit.file_id)
            if group is None:
                group = Hit(file_id=hit.file_id, line=hit.line)
                groups[hit.file_id] = group
            for name, weight in hit.signals.items():
                group.add_to_file(name, weight)
            # The group's location follows the strongest single piece of
            # evidence inside the file.
            if hit.confidence > group.confidence:
                group.line = hit.line
                group.symbol = hit.symbol
                group.cls = hit.cls
        for hit in hits:
            group = groups.get(hit.file_id)
            if group is not None:
                hit.file_signals = group.file_signals


def _collect_asserts(index: SourceIndex, row: dict[str, Any],
                     hits: list[Hit]) -> None:
    """The binary said "file: X line: N". That is an exact location.

    A bare ``__FILE__`` path, with no line, still names the file but not the
    place in it, so it counts for less.
    """
    for ref in row["file_refs"]:
        path = ref.get("path")
        if not path:
            continue
        line = int(ref.get("line") or 0)
        for file_id in index.best_file_for_path(path, line):
            if not line:
                hit = Hit(file_id=file_id, line=0)
                hit.add("assert", WEIGHTS["assert"] * 0.62)
                hits.append(hit)
                continue
            symbol = index.enclosing(file_id, line)
            hit = Hit(file_id=file_id, line=line)
            if symbol is not None:
                hit.symbol = symbol.qualified
                hit.cls = symbol.cls
                hit.add("assert", WEIGHTS["assert"])
                # A line inside the body is stronger than a line on a
                # declaration, because the body is where the assert is.
                if symbol.line <= line <= symbol.end_line:
                    hit.add("assert", min(0.92, WEIGHTS["assert"] + 0.14))
            else:
                hit.add("assert", WEIGHTS["assert"] * 0.7)
            hits.append(hit)


def _collect_literals(index: SourceIndex, row: dict[str, Any],
                      hits: list[Hit]) -> None:
    """A string the function uses appears in one source file."""
    for text in row["strings"]:
        if len(text) < MIN_LITERAL:
            continue
        for file_id, line, literal in index.literals_in(text):
            symbol = index.enclosing(file_id, line)
            hit = Hit(file_id=file_id, line=line)
            if symbol is not None:
                hit.symbol = symbol.qualified
                hit.cls = symbol.cls
            hit.add("literal", _literal_weight(literal, index.frequency(literal)))
            hits.append(hit)


def _namespace_path(scope: str) -> str:
    """The namespace a declaration sits in, as lower-case components."""
    return "::".join(part for part in (scope or "").split("::")
                     if part).lower()


def _class_leaf(cls: str) -> str:
    """The class name itself, without the namespace in front of it.

    The source may write the class with its namespace (``web::json::
    value``) or without it (``value``); both name the same class.
    """
    parts = [part for part in (cls or "").split("::") if part]
    return parts[-1].lower() if parts else ""


def _same_namespace(left: str, right: str) -> bool:
    """Whether two namespace paths can be the same namespace.

    One build may write the namespace deeper than another, so a path is
    the same namespace when one of them is the front of the other.  A
    path that is not known at all agrees with everything: it says
    nothing, and nothing must not rule anything out.
    """
    if not left or not right:
        return True
    short, long_ = sorted((left.split("::"), right.split("::")),
                           key=len)
    return long_[:len(short)] == short


def _collect_names(index: SourceIndex, row: dict[str, Any],
                   hits: list[Hit]) -> None:
    """__FUNCTION__ strings give a qualified method name.

    Names recovered from a PDB, or inherited from a reference binary the
    function was cross-matched into, are weighed the same way: the compiler
    knew the name, so it is the strongest single observation after an
    assert anchor.

    A qualified name says which namespace it is in, and the source may
    offer the same member name in more than one namespace.  When it
    does, the namespace the name says is the one that is used.
    """
    evidence = [(name, WEIGHTS["name"]) for name in row["func_names"]]
    evidence += [(name, WEIGHTS["pdb"]) for name in row["pdb_names"]]
    for name, weight in evidence:
        bare = name.split("(")[0]
        parts = [part for part in bare.split("::") if part]
        if not parts:
            continue
        method = parts[-1].lower()
        owner = parts[-2].lower() if len(parts) > 1 else ""
        namespace = _namespace_path("::".join(parts[:-2]))

        candidates: list[tuple[SourceSymbol, bool]] = []
        for symbol in index.by_name.get(method, ()):
            if owner:
                # A qualified name names its class.  A source symbol
                # with no class at all cannot be that class's member,
                # even when the member's own name agrees.
                if not symbol.cls or _class_leaf(symbol.cls) != owner:
                    continue
            source_namespace = _namespace_path(symbol.scope)
            if namespace and source_namespace and not _same_namespace(
                    namespace, source_namespace):
                # The name says which namespace the member is in, and
                # the source puts it in another one.  Two classes with
                # the same member name in different namespaces are two
                # different functions.
                continue
            candidates.append((symbol, True))
        if not candidates:
            continue

        for symbol, _same in candidates:
            hit = Hit(file_id=symbol.file_id, line=symbol.line)
            hit.symbol = symbol.qualified
            hit.cls = symbol.cls
            hit.add("name", weight)
            if owner and _class_leaf(symbol.cls) == owner:
                hit.add("name", min(0.90, weight + 0.22))
            hits.append(hit)


def _collect_rtti(index: SourceIndex, row: dict[str, Any],
                  hits: list[Hit]) -> None:
    """The binary knows the owning class; the source knows where it lives."""
    info = row.get("rtti") or {}
    name = (info.get("class") or "").strip()
    if not name:
        return
    for file_id in index.classes.get(name.lower(), ()):
        for symbol in index.symbols.get(file_id, ()):
            if symbol.kind in ("class", "struct") and symbol.name == name:
                hit = Hit(file_id=file_id, line=symbol.line)
                hit.symbol = symbol.qualified
                hit.cls = symbol.cls or symbol.name
                hit.add("rtti", WEIGHTS["rtti"])
                hits.append(hit)


def _apply_size_signal(row: dict[str, Any], hit: Hit,
                       index: SourceIndex) -> None:
    """A binary function and the source method it claims to be should be
    roughly the same size.

    The binary side is measured in bytes and the source side in lines, so
    the comparison is a density: compiled code runs somewhere between one
    and a few hundred bytes per source line. A function that is five bytes
    long cannot be a two-hundred-line method, and that mismatch is worth
    knowing about. This only breaks ties; it never decides.
    """
    if not hit.symbol:
        return
    symbol = index.symbol_by_qualified.get((hit.file_id, hit.symbol))
    if symbol is None:
        return
    binary = row["size"]
    source = symbol.body
    if source <= 0 or binary <= 0:
        return
    density = binary / float(source)
    if 1.0 <= density <= 400.0:
        hit.add("size", WEIGHTS["size"])


def _propagate_calls(conn: Any, functions: list[dict[str, Any]],
                     candidates: dict[str, list[Hit]],
                     index: SourceIndex, say: Callable[[str], None]) -> None:
    """Use the call graph to colour functions by the class they live in.

    A function that calls a member of class X is probably a member of class
    X too. That is weaker evidence than the binary naming the class, but
    it is what connects the thousands of functions that carry no string, no
    path and no name of their own.
    """
    # The classes that are known with certainty, and where they live.
    confident: dict[str, tuple[str, int, str]] = {}
    for addr, hits in candidates.items():
        best = None
        for hit in hits:
            if hit.cls and hit.confidence >= AUTO_BAND:
                if best is None or hit.confidence > best.confidence:
                    best = hit
        if best is not None:
            confident[addr] = (best.cls, best.file_id, best.symbol)

    # The class declaration for each class name, so a propagated function
    # can be given a real source location rather than a bare name.
    class_home: dict[str, tuple[int, str]] = {}

    def home_for(cls: str) -> tuple[int, str] | None:
        if cls in class_home:
            return class_home[cls]
        found = index.class_home(cls)
        if found is not None:
            class_home[cls] = found
        return found

    # A few rounds are enough to reach the common case: a helper that
    # calls a member function of the same class, one step removed.
    changed = True
    rounds = 0
    while changed and rounds < 4:
        changed = False
        rounds += 1
        for row in functions:
            addr = row["addr"]
            if addr in confident:
                continue
            for target in row["call_targets"]:
                known = confident.get(target)
                if not known:
                    continue
                owner, owner_file, owner_symbol = known
                hits = candidates.setdefault(addr, [])
                attached = False
                for hit in hits:
                    if hit.cls and hit.cls != owner:
                        continue
                    if not hit.cls:
                        hit.cls = owner
                        # The class is now known but the function is not.
                        # If the class is declared in this same file, its
                        # declaration is the best thing to point at.
                        location = home_for(owner)
                        if location is not None and location[0] == hit.file_id:
                            hit.symbol = location[1]
                            hit.line = index.symbol_line(hit.file_id, location[1])
                    hit.add("callgraph", WEIGHTS["callgraph"])
                    attached = True
                    break
                if not attached:
                    # The function had no evidence of its own. Give it the
                    # class's declaration as a location, so the alignment
                    # says where to look rather than nothing at all.
                    location = home_for(owner)
                    if location is None:
                        continue
                    file_id, symbol = location
                    hit = Hit(file_id=file_id, line=index.symbol_line(file_id, symbol))
                    hit.symbol = symbol
                    hit.cls = owner
                    hit.add("callgraph", WEIGHTS["callgraph"])
                    hits.append(hit)
                confident[addr] = (owner, owner_file, owner_symbol)
                changed = True
                break
        say("  call graph round %d: %d functions coloured" % (rounds, len(confident)))
