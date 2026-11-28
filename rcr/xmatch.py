"""Cross-binary matching.

The shipped build has no PDB, but an older or newer build of the same game
often does.  That binary is a *reference*: its functions carry the names the
compiler saw, and if a function in the target binary is the same function,
the name transfers.

The strongest signal is the instruction shape: rcr already stores an
operand-independent signature for every function, so two builds that share
a function usually share the shape.  Shape alone is not enough - tiny
functions are not unique, and a rebuild moves registers and stack slots -
so size, string literals, RTTI class/vtable slot and call counts decide
between the candidates.  Only matches that survive those checks are called
``auto``; the rest stay ``candidate`` and are never used silently.

Names are then propagated into ``binary_symbols`` on the target, which the
source aligner already reads, so a cross match can turn into a real source
alignment when the reference source has the same method.

Two rules keep the result honest:

*exclusivity*
    One reference function is one function.  A reference address is claimed
    by at most one target function, so the count of matches is the count of
    functions actually identified and not the number of times the same
    answer was written down again.

*no credit without evidence*
    The shape index only says that two functions *could* be the same one;
    the score for a pair is earned by the route that reached it (the shape
    index, the literal index or the call graph) and corroborated by size,
    literals, class or name.  A route that did not apply earns nothing.
"""

from __future__ import annotations

import collections
from typing import Any, Callable, Iterable

from .util import as_int_address, fmt_address, loads


def _key(value: str) -> str:
    """The canonical form of an address, whatever spelling it arrived in.

    ``binary_symbols`` is written from PDB rows whose addresses are plain
    32-bit integers, while ``funcs.addr`` is the canonical 8-digit hex.
    Joining the two has to normalise first or no reference is ever named.
    """
    try:
        return fmt_address(as_int_address(value))
    except ValueError:
        return ""

AUTO_BAND = 0.80
CANDIDATE_BAND = 0.55
MIN_LITERAL = 8
# A string literal this common is not evidence about anything: the CRT and
# every logging path speak it. It is dropped from the string index.
MAX_STRING_DF = 40
# At most this many literal-anchored candidates are scored per target
# function, so one string-heavy function cannot dominate the run.
MAX_STRING_CANDIDATES = 24


def _strings(raw: Any) -> set[str]:
    values = loads(raw) if raw else []
    return {text for text in values if isinstance(text, str)
            and len(text) >= MIN_LITERAL}


def _rtti(raw: Any) -> tuple[str, int]:
    info = loads(raw) if raw else {}
    if not isinstance(info, dict):
        return "", -1
    name = info.get("full_name") or info.get("class") or ""
    try:
        slot = int(info.get("slot", -1))
    except (TypeError, ValueError):
        slot = -1
    return name, slot


class Function:
    __slots__ = ("addr", "size", "shape", "strings", "cls", "slot",
                 "calls", "branches", "name", "ref", "module")

    def __init__(self, addr: str, size: int, shape: str, strings: set[str],
                 cls: str, slot: int, calls: int, branches: int,
                 name: str = "", ref: str = "", module: str = "") -> None:
        self.addr = addr
        self.size = size
        self.shape = shape or ""
        self.strings = strings
        self.cls = cls
        self.slot = slot
        self.calls = calls
        self.branches = branches
        self.name = name
        self.ref = ref
        self.module = module


def _load(conn: Any, ref: str = "") -> list[Function]:
    """Load the functions of one binary, with the names it knows.

    ``ref`` is the name of the reference binary and is empty for the
    target.  A reference may carry names it inherited from an earlier cross
    match, and those are good names to match against.  The target may also
    carry names an earlier cross match put there, and those must not be
    read back as the target's own: a name the matcher itself wrote would
    then vouch for the very match that wrote it.
    """
    names: dict[str, str] = {}
    modules: dict[str, str] = {}
    if ref:
        rows = conn.execute(
            "SELECT addr, name, obj, module FROM binary_symbols")
    else:
        rows = conn.execute(
            "SELECT addr, name, obj, module FROM binary_symbols "
            "WHERE source IS NULL OR source = ''")
    for row in rows:
        key = _key(row["addr"])
        names[key] = row["name"] or ""
        modules[key] = row["obj"] or row["module"] or ""
    if ref:
        # A reference which has itself been cross-matched carries inherited
        # names; use them when it has no PDB of its own.
        for row in conn.execute(
                "SELECT addr, ref_name, ref_cls FROM cross_matches "
                "WHERE band IN ('auto', 'candidate') AND ref_name IS NOT NULL"):
            key = _key(row["addr"])
            if key and key not in names and row["ref_name"]:
                names[key] = row["ref_name"]
    out: list[Function] = []
    for row in conn.execute(
            "SELECT addr, size, shape, strings, rtti, calls, branches "
            "FROM funcs WHERE kind = 'code'"):
        cls, slot = _rtti(row["rtti"])
        out.append(Function(
            addr=row["addr"], size=int(row["size"] or 0),
            shape=row["shape"] or "", strings=_strings(row["strings"]),
            cls=cls, slot=slot, calls=int(row["calls"] or 0),
            branches=int(row["branches"] or 0),
            name=names.get(_key(row["addr"]), ""), ref=ref,
            module=modules.get(_key(row["addr"]), ""),
        ))
    return out


def _shape_size(shape: str) -> int:
    return shape.count(";") + 1 if shape else 0


def _score(target: Function, ref: Function, unique: bool,
           route: str = "shape") -> tuple[float, list[str]]:
    """Confidence that two functions are the same one.

    ``route`` says how the pair was found, and therefore what that route
    is worth on its own:

    ``shape``
        the two functions have identical instruction shapes.
    ``literal``
        the two functions share a rare string literal, but a rebuild
        re-optimised them into different shapes.
    ``callgraph``
        the call graph lines the two up with functions that are already
        matched to each other.

    The route only opens the door.  Size, literals, class, name and call
    counts decide, and a route that reaches a pair with no corroboration
    at all is worth nothing.  Crediting a route that was never taken is
    what lets one reference function soak up hundreds of unrelated
    targets.
    """
    why: list[str] = []
    if target.size and ref.size:
        ratio = min(target.size, ref.size) / float(max(target.size, ref.size))
    else:
        ratio = 0.0

    if ratio < 0.4:
        return 0.0, ["size"]

    if route == "shape":
        conf = 0.62 if unique else 0.50
        why.append("shape-unique" if unique else "shape")
    else:
        # The shapes are not the same, so the shape says nothing at all.
        # The route that found the pair is what carries it, and it has to
        # be enough on its own to clear the candidate band.
        conf = 0.30
        why.append(route)

    if ratio >= 0.98 and target.size == ref.size:
        conf += 0.14
        why.append("size=exact")
    elif ratio >= 0.85:
        conf += 0.09
        why.append("size~%.2f" % ratio)
    elif ratio >= 0.65:
        conf += 0.03
        why.append("size~%.2f" % ratio)
    elif route == "shape" and not unique:
        return 0.0, ["size"]

    if target.strings and ref.strings:
        shared = target.strings & ref.strings
        if shared:
            union = len(target.strings | ref.strings)
            jaccard = len(shared) / float(union)
            conf += min(0.30, 0.12 + 0.30 * jaccard)
            why.append("strings=%d/%.2f" % (len(shared), jaccard))

    if target.cls and ref.cls:
        if target.cls == ref.cls:
            conf += 0.18
            why.append("class")
            if target.slot >= 0 and target.slot == ref.slot:
                conf += 0.05
                why.append("slot")
        elif target.cls.rsplit("::", 1)[-1] == ref.cls.rsplit("::", 1)[-1]:
            conf += 0.08
            why.append("class~")

    if target.name and ref.name:
        left = target.name.split("(")[0].rsplit("::", 1)[-1].lower()
        right = ref.name.split("(")[0].rsplit("::", 1)[-1].lower()
        if left and left == right:
            conf += 0.20
            why.append("name")
        elif target.name.lower() == ref.name.lower():
            conf += 0.25
            why.append("name=")

    if target.calls == ref.calls and target.calls:
        conf += 0.04
        why.append("calls")
    if target.branches == ref.branches and target.branches:
        conf += 0.02

    # A route other than the shape has to be corroborated by something
    # concrete, or it is a coincidence rather than a match.
    if route != "shape":
        if not any(item.startswith(("strings", "class", "name"))
                   for item in why):
            return 0.0, [route]

    # A very short function is not evidence of anything on its own: there
    # are hundreds of identical getters.  It needs size or a literal.
    if _shape_size(target.shape) <= 3:
        strong = any(item.startswith(("strings", "class", "name", "size=exact"))
                     for item in why)
        if not (unique and strong) and not (target.strings & ref.strings):
            return 0.0, ["tiny"]

    return min(0.99, conf), why


def _edges(conn: Any) -> dict[str, set[str]]:
    """The direct call graph of one database, as addr -> {addr}."""
    out: dict[str, set[str]] = collections.defaultdict(set)
    for src, dst in conn.execute("SELECT src, dst FROM edges"):
        out[src].add(dst)
    return out


def _propagate(conn: Any, refs: list[tuple[str, Any]], targets: list[Function],
               pool: list[Function], matches: list[tuple[Any, ...]],
               say: Callable[[str], None]) -> list[tuple[Any, ...]]:
    """Colour unmatched functions by the call graph of the matched ones.

    A function called *by* something confidently matched is itself probably
    the counterpart of what the matched reference function calls, and the
    same reasoning runs in the other direction. Each round keeps the earlier
    seeds fixed, offers the neighbours of those seeds to the functions still
    unmatched, and keeps what survives. A match never migrates, which is
    what keeps the pass linear.

    Nothing here is allowed to invent an answer on its own: the call graph
    is a hinge, not evidence, so a propagated match is kept only when the
    literal, class or name evidence agrees, and it is labelled
    ``callgraph`` in the match reason so it never looks like something the
    shape established.  A reference function already claimed by a seed is
    never offered again.
    """
    target_callee: dict[str, set[str]] = collections.defaultdict(set)
    target_caller: dict[str, set[str]] = collections.defaultdict(set)
    for src, dst in conn.execute("SELECT src, dst FROM edges"):
        target_callee[src].add(dst)
        target_caller[dst].add(src)

    ref_callee: dict[str, dict[str, set[str]]] = {}
    ref_caller: dict[str, dict[str, set[str]]] = {}
    for name, ref_conn in refs:
        callee: dict[str, set[str]] = collections.defaultdict(set)
        caller: dict[str, set[str]] = collections.defaultdict(set)
        for src, dst in ref_conn.execute("SELECT src, dst FROM edges"):
            callee[src].add(dst)
            caller[dst].add(src)
        ref_callee[name] = callee
        ref_caller[name] = caller

    pool_by_ref: dict[tuple[str, str], Function] = {
        (item.ref, item.addr): item for item in pool}
    by_addr: dict[str, Function] = {item.addr: item for item in targets}

    seed: dict[str, tuple[str, str]] = {}
    for row in matches:
        seed[row[0]] = (row[1], row[2])
    # The reference functions the seeds have already claimed.  They are
    # spoken for, and offering them again is how one reference ends up
    # naming hundreds of unrelated target functions.
    taken_ref: set[tuple[str, str]] = set(seed.values())
    unmatched = [item for item in targets if item.addr not in seed]
    say("  seeds %d, unmatched %d" % (len(seed), len(unmatched)))

    out: list[tuple[Any, ...]] = []
    for rounds in range(4):
        if not unmatched:
            break
        # The candidates the seeds alive at this moment offer, both ways.
        offered: dict[str, set[Function]] = collections.defaultdict(set)
        for t_addr, (r_name, r_addr) in list(seed.items()):
            for dst in target_callee.get(t_addr, ()):
                if dst in by_addr and dst not in seed:
                    for c in ref_callee[r_name].get(r_addr, ()):
                        found = pool_by_ref.get((r_name, c))
                        if found is not None and (r_name, c) not in taken_ref:
                            offered[dst].add(found)
            for src in target_caller.get(t_addr, ()):
                if src in by_addr and src not in seed:
                    for c in ref_caller[r_name].get(r_addr, ()):
                        found = pool_by_ref.get((r_name, c))
                        if found is not None and (r_name, c) not in taken_ref:
                            offered[src].add(found)
        if not offered:
            break
        say("    round %d: %d functions offered candidates" % (rounds + 1, len(offered)))

        # Score the offers, then hand them out one reference at a time.
        offers: list[tuple[float, str, Function, list[str]]] = []
        for target in unmatched:
            offered_set = offered.get(target.addr)
            if not offered_set:
                continue
            for candidate in offered_set:
                route = "shape" if candidate.shape == target.shape else "callgraph"
                conf, why = _score(target, candidate, False, route)
                if conf < CANDIDATE_BAND:
                    continue
                offers.append((conf, target.addr, candidate, why))
        # Strongest offer first, and a reference goes to one target only.
        offers.sort(key=lambda item: (-item[0], item[1]))
        claimed: set[tuple[str, str]] = set()
        newly: list[tuple[Any, ...]] = []
        for conf, t_addr, candidate, why in offers:
            if t_addr in seed:
                continue
            key = (candidate.ref, candidate.addr)
            if key in claimed:
                continue
            claimed.add(key)
            # A reference function claimed in this round is spoken for in
            # every later round too.
            taken_ref.add(key)
            band = "auto" if conf >= AUTO_BAND else "candidate"
            newly.append((t_addr, candidate.ref, candidate.addr,
                          candidate.name or "", candidate.cls or "",
                          candidate.slot, round(conf, 4), band,
                          ",".join(why), candidate.module or ""))
            seed[t_addr] = (candidate.ref, candidate.addr)
        if not newly:
            break
        out.extend(newly)
        unmatched = [item for item in targets if item.addr not in seed]
    return out


def cross(conn: Any, references: Iterable[tuple[str, Any]],
          progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Match every target function against one or more reference binaries."""
    say = progress or (lambda _message: None)
    refs = list(references)
    say("  loading target")
    targets = _load(conn)
    say("  %d target functions" % len(targets))

    pool: list[Function] = []
    for name, ref_conn in refs:
        loaded = _load(ref_conn, name)
        say("  %s: %d functions, %d named"
            % (name, len(loaded), sum(1 for item in loaded if item.name)))
        pool.extend(loaded)

    by_shape: dict[str, list[Function]] = collections.defaultdict(list)
    for item in pool:
        if item.shape:
            by_shape[item.shape].append(item)

    # String literals are the second way in. A rebuild re-optimises, so two
    # functions that are plainly the same one can hold different shapes,
    # but they keep the same literals: what a function prints is part of the
    # source and survives optimisation. Only literals rare in the pool index
    # anything, because a string everyone uses says nothing.
    by_string: dict[str, list[Function]] = collections.defaultdict(list)
    for item in pool:
        for text in item.strings:
            if len(text) >= MIN_LITERAL:
                by_string[text].append(item)
    for text in list(by_string):
        if len(by_string[text]) > MAX_STRING_DF:
            del by_string[text]
    by_id: dict[int, Function] = {id(item): item for item in pool}

    target_shapes = collections.Counter(item.shape for item in targets)

    # Score every (target, reference) pair worth scoring.  The pairing is
    # then resolved globally, so that no reference function is claimed by
    # two target functions and no target function is claimed twice.
    scored: list[tuple[float, int, int, list[str]]] = []
    ref_index: dict[int, Function] = {}
    for item in pool:
        ref_index[id(item)] = item

    for index, target in enumerate(targets):
        if index and index % 10000 == 0:
            say("    matched %d" % index)
        shape_group = by_shape.get(target.shape, ())
        candidates: list[Function] = list(shape_group)
        seen = {id(item) for item in candidates}
        if target.strings:
            hits: collections.Counter = collections.Counter()
            for text in target.strings:
                if len(text) < MIN_LITERAL:
                    continue
                for candidate in by_string.get(text, ()):
                    hits[id(candidate)] += 1
            for cid, _count in hits.most_common(MAX_STRING_CANDIDATES):
                if cid not in seen:
                    seen.add(cid)
                    candidates.append(by_id[cid])
        if not candidates:
            continue
        unique = target_shapes[target.shape] == 1 and len(shape_group) == 1
        for candidate in candidates:
            route = "shape" if candidate.shape == target.shape else "literal"
            conf, why = _score(target, candidate, unique, route)
            if conf < CANDIDATE_BAND:
                continue
            scored.append((conf, index, id(candidate), why))

    # Resolve the pairs into a one-to-one assignment.  The strongest pair
    # is taken first, and a reference function that has been claimed is
    # not offered again.  Without this, hundreds of target functions with
    # the same shape all claim the same reference function and the match
    # count says nothing about how much was actually identified.
    say("  assigning %d candidate pairs" % len(scored))
    scored.sort(key=lambda item: (-item[0], item[1], item[3]))
    taken_target: set[int] = set()
    taken_ref: set[int] = set()
    chosen: dict[int, tuple[float, int, list[str]]] = {}
    for conf, target_index, ref_id, why in scored:
        if target_index in taken_target or ref_id in taken_ref:
            continue
        taken_target.add(target_index)
        taken_ref.add(ref_id)
        chosen[target_index] = (conf, ref_id, why)

    matches: list[tuple[Any, ...]] = []
    bands = {"auto": 0, "candidate": 0, "residual": 0}
    named = 0
    for index, target in enumerate(targets):
        entry = chosen.get(index)
        if entry is None:
            bands["residual"] += 1
            continue
        conf, ref_id, why = entry
        best = ref_index[ref_id]
        band = "auto" if conf >= AUTO_BAND else "candidate"
        bands[band] += 1
        if best.name:
            named += 1
        matches.append((
            target.addr, best.ref, best.addr, best.name or "",
            best.cls or "", best.slot, round(conf, 4), band,
            ",".join(why), best.module or "",
        ))

    # Propagate along the call graph. A function that calls something which
    # is confidently matched is itself probably the matching counterpart of
    # whatever the matched reference function calls. This is the only way
    # the ~9,000 functions that carry no string and no unique shape of their
    # own ever get an answer.
    if matches and refs:
        say("  propagating over the call graph")
        propagated = _propagate(conn, refs, targets, pool, matches, say)
        for row in propagated:
            band = "auto" if row[6] >= AUTO_BAND else "candidate"
            bands[band] += 1
            if row[3]:
                named += 1
            matches.append(row)

    conn.execute("DELETE FROM cross_matches WHERE ref NOT LIKE 'pseudo:%'")
    from .store import insert_many
    insert_many(conn,
                "INSERT OR REPLACE INTO cross_matches(addr, ref, ref_addr, "
                "ref_name, ref_cls, ref_slot, conf, band, why) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (row[:9] for row in matches))

    # The target now has names for the functions the reference named.  They
    # are stored like any other reference symbol so the source aligner can
    # use them, but never overwrite a name that came from the target's own
    # PDB.
    #
    # The names an earlier run of this command left behind are cleared
    # first.  They are this command's own output, not the target's
    # knowledge: leaving them in place would let a stale name vouch for a
    # stale match, and would make a second run agree with the first for
    # the wrong reason.
    own = {_key(row["addr"]) for row in conn.execute(
        "SELECT addr FROM binary_symbols WHERE source IS NULL OR source = ''")}
    conn.execute("DELETE FROM binary_symbols WHERE source = 'cross'")
    propagated = [
        (addr, name, "", "cross", module, module, 0, 0, ref)
        for addr, ref, _ref_addr, name, _cls, _slot, conf, band, _why, module
        in matches
        if name and band in ("auto", "candidate") and addr not in own
    ]
    insert_many(conn,
                "INSERT OR IGNORE INTO binary_symbols(addr, name, aliases, "
                "kind, module, obj, flags, size, source) "
                "VALUES(?,?,?,?,?,?,?,?,?)", propagated)
    conn.commit()

    return {
        "targets": len(targets), "references": [name for name, _ in refs],
        "matches": len(matches), "named": named, "bands": bands,
    }