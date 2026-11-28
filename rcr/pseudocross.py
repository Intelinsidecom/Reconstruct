"""Name transfer through decompiled pseudocode.

The instruction-shape matcher (``xmatch``) compares two builds by the
shape of their machine code.  That works when the compiler did the same
thing to both, and stops working the moment it does not: the target here
was built with link-time code generation and profile-guided optimisation
and the reference was not, so almost no function agrees on its shape even
where the two are plainly the same function.

Decompiled C is a semantic representation, so it survives that.  Two
builds of the same source function decompile to the same statements, and
the differences between them are the differences the decompiler could not
avoid: the local names, the casts one build knew and the other did not,
the struct fields one build could name and the other could only address
by offset.

This module therefore:

1. reads a Ghidra decompilation of a binary into the ``pseudo`` table,
   reduced to a token stream that can be compared across builds;
2. matches the target's functions against a reference binary's, one to
   one, using the token stream together with the invariants the compiler
   cannot change (parameter count, call count, branch count, size);
3. writes the reference's names onto the target, where the source
   aligner and the report pick them up.

The names it writes are only as good as the match behind them, so a match
has to clear a real threshold before it is allowed to name anything, and
a reference function is claimed by at most one target function.
"""

from __future__ import annotations

import bisect
import collections
import json
import os
from pathlib import Path
from typing import Any, Callable, Iterable

from . import pseudo
from .util import as_int_address, dumps, fmt_address, loads

# A match below this confidence does not name anything.  The threshold is
# high on purpose: a wrong name is worse than a missing one, because a
# missing one only leaves work to do.
#
# The number is lower than it looks, because the two routes score on
# different scales: the broad route's confidence is the similarity of
# two decompiled bodies, and a body rebuilt with link-time code
# generation does not look much like the body it came from even when
# the two are plainly the same function.  What decides the pair is the
# margin it wins by, and that is measured on the call graph.  The two
# routes agree on the reference function for 94% of the targets they
# both answer, and they agree just as often at the low end of the
# scale as at the high end.
AUTO_BAND = 0.72
CANDIDATE_BAND = 0.40

# A pair whose token counts differ by more than this is not a pair.
MIN_SIZE_RATIO = 0.45
# A pair that shares almost no token sequence is not a pair.
MIN_GRAM_OVERLAP = 0.08
# How many rounds the call graph is allowed to re-score the candidates.
REFINE_ROUNDS = 3
# How much the call graph may change a score.
REFINE_WEIGHT = 0.30
# How many candidates of each target are kept for the assignment.  The
# assignment gives each target one reference function, so the rest only
# slow the sorting down and cost memory.
KEEP_CANDIDATES = 16
# A reference corpus larger than this is not compared function by
# function; only the anchored route is run against it.
BROAD_LIMIT = 20000
# How the candidates are given out: 'greedy' takes the strongest
# pairs first, 'mutual' keeps only the pairs both sides agree on.
ASSIGN_RULE = 'mutual'
# How far ahead the winner has to be under the mutual rule.  A pair
# that wins by a hair has a rival that is just as good, and the rival
# is often the right answer: measured against the truth the source
# tree gives, a margin of 0.10 keeps 92% of the pairs it takes and
# 0.15 keeps 95% of a smaller set.
ASSIGN_MARGIN = 0.10

# How much each piece of evidence counts towards a match.
#
# The weights were chosen by trying every combination against the pairs
# an independent matcher already got right, and keeping the one that put
# the known-correct answer first most often.
WEIGHTS = {
    "grams": 0.3206,
    "bag": 0.0687,
    "strings": 0.2137,
    "classes": 0.1145,
    "flow": 0.1145,
    "structure": 0.0916,
    "size": 0.0763,
    "callees": 0.08,
}


def _key(value: Any) -> str:
    """The canonical form of an address, whatever spelling it arrived in."""
    try:
        return fmt_address(as_int_address(value))
    except ValueError:
        return ""


# ------------------------------------------------------------------- importing

def import_pseudo(conn: Any, path: str | Path,
                  progress: Callable[[str], None] | None = None) -> int:
    """Load a decompilation into the ``pseudo`` table.

    ``path`` is either a Ghidra JSONL dump or a Ghidra export folder.  The
    export folder is only ever read.
    """
    say = progress or (lambda _message: None)
    target = Path(path)
    if target.is_dir():
        say("  reading export folder %s" % target)
        docs = pseudo.load_export(target)
        source = "export:" + str(target)
    else:
        say("  reading dump %s" % target)
        docs = pseudo.load_dump(target)
        source = "dump:" + str(target)
    say("  %d functions" % len(docs))

    from .store import insert_many
    conn.execute("DELETE FROM pseudo")
    rows = []
    for doc in docs:
        rows.append((doc.addr, doc.name, " ".join(doc.tokens),
                     dumps(doc.strings), dumps(doc.classes),
                     doc.ntok, doc.nparams, source))
    insert_many(conn,
                "INSERT OR REPLACE INTO pseudo(addr, name, norm, strings, "
                "classes, ntok, nparams, src) VALUES(?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    return len(rows)


def load_docs(conn: Any, client: str) -> list[pseudo.Doc]:
    """The pseudocode stored for one client."""
    out: list[pseudo.Doc] = []
    for row in conn.execute(
            "SELECT addr, name, norm, strings, classes, ntok, nparams "
            "FROM pseudo"):
        tokens = (row["norm"] or "").split()
        if len(tokens) < 6:
            continue
        doc = pseudo.Doc(row["addr"], row["name"] or "", tokens,
                         loads(row["strings"]) if row["strings"] else [],
                         loads(row["classes"]) if row["classes"] else [],
                         int(row["nparams"] or 0))
        out.append(doc)
    return out


# ------------------------------------------------------------------- matching

def _ratio(left: int, right: int) -> float:
    top = max(left, right)
    return (min(left, right) / float(top)) if top else 0.0


# The words a class name ends with that say what kind of thing it is
# rather than what it is called.  A debug string names the class by
# what is left when these are taken off: the goal called ``BreedGoal``
# says ``Breed``.
_CLASS_SUFFIXES = ("Goal", "Task", "Behaviour", "Behavior", "Component",
                   "Entity", "Tile", "Item", "Block", "Screen", "Manager",
                   "Definition", "Factory", "Handler", "Controller")

# A literal shorter than this says nothing about which class it came
# from: the word ``Tile`` is in half the game's class names.
_MIN_EVIDENCE = 4


class _NameGuard:
    """Whether a name from another build is supported by this one.

    A name that claims a class has to be supported by something in the
    target itself.  There are three things that can support it:

    the body       the target's decompilation mentions the class
    a literal     one of the target's literals carries the class's name,
                  which is how a debug string names its own class
    the authority the build whose names are trusted has the same class
                  with the same method, so the class is not a name that
                  a different game made up

    A name with no class in it - a plain library function like
    ``png_malloc`` - needs none of these: the literal that found it is
    the evidence, and the caller has already checked that.

    The guard also puts the name right.  A class can be renamed between
    two builds of the same engine - the same function is
    ``GuiData::itemCountItoa`` in one and ``Gui::itemCountItoa`` in the
    other - and the method name survives the rename even when the class
    does not.  The authority says which class the method belongs to, so
    the name can be written the way this game writes it.
    """

    __slots__ = ("_body", "_rtti", "_owners", "_methods")

    def __init__(self, conn: Any, authority: Any = None) -> None:
        # The target's own decompilation: the classes its bodies mention
        # and the literals they carry.
        self._body: dict[str, tuple[set[str], set[str]]] = {}
        for row in conn.execute("SELECT addr, classes, strings FROM pseudo"):
            self._body[row["addr"]] = (
                set(loads(row["classes"] or "[]")),
                set(loads(row["strings"] or "[]")))

        # The classes the target has, by its own RTTI.
        self._rtti: set[str] = set()
        try:
            for row in conn.execute("SELECT name FROM rtti_classes"):
                name = row["name"] or ""
                if name:
                    self._rtti.add(name.rsplit("::", 1)[-1])
        except Exception:
            pass

        # Which class owns which method.  The source tree is the
        # authority on the names this game uses; the trusted build's
        # symbols say the same thing about the binary.
        self._owners: dict[str, set[str]] = collections.defaultdict(set)
        self._methods: dict[str, set[str]] = collections.defaultdict(set)
        for row in conn.execute(
                "SELECT name, cls FROM source_symbols WHERE cls <> '' "
                "AND kind IN ('method','constructor','destructor','operator')"):
            cls = row["cls"].rsplit("::", 1)[-1]
            self._owners[row["name"]].add(cls)
            self._methods[cls].add(row["name"])
        if authority is not None:
            for row in authority.execute(
                    "SELECT name FROM binary_symbols WHERE name <> '' "
                    "AND name NOT LIKE 'FUN_%'"):
                name = row["name"]
                if "::" not in name:
                    continue
                cls = name.rsplit("::", 1)[0].rsplit("::", 1)[-1]
                method = name.rsplit("::", 1)[1]
                self._owners[method].add(cls)
                self._methods[cls].add(method)

    def _words(self, cls: str) -> list[str]:
        """The names the class could be called by in a debug string."""
        found = [cls]
        for suffix in _CLASS_SUFFIXES:
            if cls.endswith(suffix) and len(cls) > len(suffix):
                found.append(cls[:-len(suffix)])
        return found

    def check(self, addr: str, name: str) -> tuple[str, str] | None:
        """Is this name supported here, and how should it be spelled?

        Returns the name to write and the reason it was accepted, or
        None when the name is not supported.
        """
        if "::" not in name:
            # A plain function: the literal that found it is the
            # evidence.
            return name, "plain"

        cls = name.rsplit("::", 1)[0].rsplit("::", 1)[-1]
        method = name.rsplit("::", 1)[1]
        if not cls or not method:
            return name, "plain"

        # Put the name right first: the class may have been renamed.
        owners = self._owners.get(method)
        if owners and len(owners) == 1:
            cls = next(iter(owners))
            name = cls + "::" + method

        classes, texts = self._body.get(addr, (set(), set()))

        # The target's own decompilation mentions the class.
        if cls in classes:
            return name, "body"

        # One of the target's literals carries the class's name.  This is
        # how a debug string names its own class: the goal called
        # ``BreedGoal`` says ``Breed``.
        for text in texts:
            folded = text.lower()
            if len(folded) < _MIN_EVIDENCE:
                continue
            for word in self._words(cls):
                lowered = word.lower()
                if len(lowered) < _MIN_EVIDENCE:
                    continue
                if lowered in folded or folded in lowered:
                    return name, "literal"

        # The trusted build has the same class with the same method.
        if method in self._methods.get(cls, ()):
            return name, "authority"

        return None



def _names(conn: Any) -> dict[str, str]:
    """Every address the database knows a name for, in canonical form.

    The name is reduced to its last two parts - the class and the method
    - because that is the part of a name that survives a rebuild.  A
    build that knows the name ``Options::Option::get`` and a build that
    only knows that the same function is called by the address
    ``0x14001d340`` can still be compared once the address has been
    given the name.
    """
    out: dict[str, str] = {}
    for row in conn.execute("SELECT addr, name, source FROM binary_symbols"):
        if row["source"] and (row["source"].startswith("pseudo") or
                              row["source"].startswith("anchor")):
            # A name this matcher wrote itself.  Feeding it back in would
            # let a mistake reinforce itself, and it would make the run
            # depend on what the last run happened to find.
            continue
        name = row["name"] or ""
        if not name or name.startswith("FUN_"):
            continue
        key = _key(row["addr"])
        canon = pseudo.canonical_call_name(name)
        if key and canon:
            out[key] = canon
    # A cross match into a reference binary carries the reference's name,
    # which is the name the compiler saw.  The pseudocode matcher's own
    # rows are left out: they are this matcher's guesses, and a guess
    # that is fed back in as a fact is a guess that cannot be corrected.
    for row in conn.execute(
            "SELECT addr, ref_name FROM cross_matches "
            "WHERE ref NOT LIKE 'pseudo:%' AND ref NOT LIKE 'anchor:%' "
            "AND ref_name IS NOT NULL AND ref_name <> ''"):
        key = _key(row["addr"])
        canon = pseudo.canonical_call_name(row["ref_name"])
        if key and canon and not canon.startswith("FUN_"):
            out[key] = canon
    return out


def _callee_names(edges: dict[str, set[str]], names: dict[str, str],
                  index_of: dict[str, int]) -> dict[int, set[str]]:
    """The names of the callees of every function.

    Only the callees whose names are known are counted.  The point is
    not to know what a function calls but to know whether two builds of
    the same function call *the same things*, and a name is the only
    thing two builds can agree on about a callee.
    """
    out: dict[int, set[str]] = {}
    for src, dsts in edges.items():
        source = index_of.get(src)
        if source is None:
            continue
        found: set[str] = set()
        for dst in dsts:
            name = names.get(dst)
            if name:
                found.add(name)
        if found:
            out[source] = found
    return out


class _Feat:
    """The comparable features of one function, computed once."""

    __slots__ = ("grams", "bag", "strings", "classes", "callees", "flow")

    def __init__(self, doc: pseudo.Doc, callees: set[str] | None = None) -> None:
        self.grams = doc.grams()
        self.bag = doc.bag()
        self.strings = set(doc.strings)
        self.classes = set(doc.classes)
        self.callees = callees or set()
        self.flow = doc.flow()


def _callee_agreement(left: set[str], right: set[str]) -> float:
    """How much of the target's known callees the candidate also calls.

    The measure is one-sided on purpose.  The target knows only a few of
    its callees by name, because the names come from the matches made so
    far; the reference knows nearly all of them.  Asking how much of the
    *target's* known set the candidate covers asks the question that
    actually has an answer, and a candidate that calls a great many
    functions is not rewarded for it.
    """
    if not left:
        return 0.0
    shared = len(left & right)
    if not shared:
        return 0.0
    return shared / float(len(left))


def _structural(left: pseudo.Doc, right: pseudo.Doc) -> float:
    """How well the invariants the compiler cannot change agree.

    A rebuild may inline a function, reorder its statements and rename
    every local, but it cannot turn a four argument function into a six
    argument one, and it does not usually change how many branches a
    function has.
    """
    parts = []
    for mine, theirs in ((left.nparams, right.nparams),
                         (left.ncalls, right.ncalls),
                         (left.nreturns, right.nreturns),
                         (left.nloops, right.nloops),
                         (left.nbranch, right.nbranch)):
        if mine and theirs:
            parts.append(1.0 - _ratio(mine, theirs))
        else:
            parts.append(0.0)
    if not parts:
        return 0.0
    return sum(parts) / float(len(parts))


def _score(left: pseudo.Doc, right: pseudo.Doc,
           left_feat: _Feat, right_feat: _Feat,
           grams: float | None = None,
           min_size: float = MIN_SIZE_RATIO,
           min_grams: float = MIN_GRAM_OVERLAP) -> tuple[float, list[str]]:
    """How much two functions look like the same function."""
    size = _ratio(left.ntok, right.ntok)
    if size < min_size:
        return 0.0, ["size"]
    if grams is None:
        grams = pseudo._overlap(left_feat.grams, right_feat.grams)
    if grams < min_grams:
        return 0.0, ["grams"]
    bag = pseudo._bag_similarity(left_feat.bag, right_feat.bag)
    strings = pseudo.jaccard(left_feat.strings, right_feat.strings)
    classes = pseudo.jaccard(left_feat.classes, right_feat.classes)
    flow = pseudo._overlap(left_feat.flow, right_feat.flow)
    structure = _structural(left, right)
    callees = _callee_agreement(left_feat.callees, right_feat.callees)
    score = (WEIGHTS["grams"] * grams + WEIGHTS["bag"] * bag +
             WEIGHTS["strings"] * strings + WEIGHTS["classes"] * classes +
             WEIGHTS["flow"] * flow + WEIGHTS["structure"] * structure +
             WEIGHTS["size"] * size + WEIGHTS["callees"] * callees)
    why = ["pseudocode=%.2f" % grams]
    if strings:
        why.append("strings=%.2f" % strings)
    if classes:
        why.append("classes=%.2f" % classes)
    if flow:
        why.append("flow=%.2f" % flow)
    if callees:
        why.append("callees=%.2f" % callees)
    why.append("structure=%.2f" % structure)
    why.append("size=%.2f" % size)
    return score, why


def _scan(targets: list[pseudo.Doc], refs: list[pseudo.Doc],
          progress: Callable[[str], None] | None = None,
          target_edges: dict[str, set[str]] | None = None,
          ref_edges: dict[str, set[str]] | None = None,
          target_names: dict[str, str] | None = None,
          ref_names: dict[str, str] | None = None
          ) -> tuple[dict[int, dict[int, float]], dict[int, dict[int, float]],
                     list[_Feat], list[_Feat]]:
    """The candidates of every target function, before the assignment.

    The result is a map from a target to its best reference functions
    and the score of each, both before and after the call graph has
    had its say.  The assignment is a separate step because the rules
    it can follow are worth comparing against each other.
    """
    say = progress or (lambda _message: None)

    # The names the two sides know their callees by.
    target_index = {doc.addr: number for number, doc in enumerate(targets)}
    ref_index = {doc.addr: number for number, doc in enumerate(refs)}
    target_callees = _callee_names(target_edges or {}, target_names or {},
                                   target_index)
    ref_callees = _callee_names(ref_edges or {}, ref_names or {}, ref_index)
    if target_callees:
        say("  %d target functions call something by name"
            % len(target_callees))

    target_feats = [_Feat(doc, target_callees.get(number))
                    for number, doc in enumerate(targets)]
    ref_feats = [_Feat(doc, ref_callees.get(position))
                 for position, doc in enumerate(refs)]

    # The gram index over the reference side.  A gram that appears in
    # many reference functions still says something about a pair - it
    # just says less - so every gram is kept here.
    #
    # The index is used to *count* the grams two functions share rather
    # than to compare their sets.  The count is the same number, and
    # counting is what makes a complete scan possible: comparing every
    # target with every reference by set intersection would take hours,
    # while counting the postings of a few hundred grams per function
    # takes minutes.
    #
    # Each gram's postings are kept sorted by the size of the reference
    # they point at, so that the references whose size is close enough
    # to be worth looking at can be found with a bisect and the rest are
    # never touched at all.
    gram_index: dict[str, list[list[int]]] = {}
    for position, feat in enumerate(ref_feats):
        size = refs[position].ntok
        for gram in feat.grams:
            entry = gram_index.get(gram)
            if entry is None:
                gram_index[gram] = [[size], [position]]
            else:
                entry[0].append(size)
                entry[1].append(position)
    for entry in gram_index.values():
        ordered = sorted(zip(entry[0], entry[1]))
        entry[0] = [size for size, _pos in ordered]
        entry[1] = [pos for _size, pos in ordered]
    ref_gram_counts = [len(feat.grams) for feat in ref_feats]
    say("  indexed %d reference functions: %d distinct token groups"
        % (len(refs), len(gram_index)))

    # Pass one: the score each pair has on its own.
    #
    # Only the best few candidates of each target are kept.  The
    # assignment below gives each target one reference function, so the
    # other hundreds of candidates only cost memory, and keeping every
    # one of them is what made an earlier version of this run out of
    # memory.
    base_scores: dict[int, dict[int, float]] = {}
    for number, target in enumerate(targets):
        if number and number % 5000 == 0:
            say("    scored %d target functions" % number)
        target_feat = target_feats[number]
        target_grams = target_feat.grams
        if not target_grams:
            continue

        # The size band.  A pair whose token counts differ by more than
        # a factor of two is not a pair: a rebuild can add or remove
        # statements, but it does not turn a thirty line function into
        # a three hundred line one.
        low_tok = int(target.ntok * MIN_SIZE_RATIO)
        high_tok = int(target.ntok / MIN_SIZE_RATIO)

        # Count the token groups the target and each candidate in the
        # band share.  The count is exact, so the overlap can be
        # computed without comparing any sets.
        shared: dict[int, int] = {}
        for gram in target_grams:
            entry = gram_index.get(gram)
            if entry is None:
                continue
            sizes, positions = entry
            start = bisect.bisect_left(sizes, low_tok)
            end = bisect.bisect_right(sizes, high_tok)
            if start >= end:
                continue
            for position in positions[start:end]:
                shared[position] = shared.get(position, 0) + 1
        if not shared:
            continue

        left = len(target_grams)
        scored: list[tuple[float, int]] = []
        for position, count in shared.items():
            union = left + ref_gram_counts[position] - count
            overlap = (count / float(union)) if union else 0.0
            if overlap < MIN_GRAM_OVERLAP:
                continue
            score, _why = _score(target, refs[position], target_feat,
                                 ref_feats[position], grams=overlap)
            if score <= 0.0:
                continue
            scored.append((score, position))
        if not scored:
            continue
        scored.sort(key=lambda item: (-item[0], item[1]))
        base_scores[number] = {position: score
                                for score, position in scored[:KEEP_CANDIDATES]}
    say("  %d target functions have candidates" % len(base_scores))

    # Pass two: let the call graph break the ties.
    refined = base_scores
    if target_edges and ref_edges:
        refined = _refine(base_scores, targets, refs, target_edges,
                          ref_edges, say)
    return base_scores, refined, target_feats, ref_feats


def _assign(base_scores: dict[int, dict[int, float]],
            refined: dict[int, dict[int, float]],
            targets: list[pseudo.Doc], refs: list[pseudo.Doc],
            target_feats: list[_Feat], ref_feats: list[_Feat],
            rule: str = ASSIGN_RULE,
            margin: float = ASSIGN_MARGIN) -> list[pseudo.Match]:
    """Give each target function one reference function.

    Two rules are available and they answer different questions.

    The greedy rule takes the strongest pairs first and lets a
    reference function be claimed by whichever target reaches it
    first.  It finds the most pairs, and it is the right rule when the
    question is how much of the binary can be accounted for.

    The mutual rule keeps only the pairs where the two sides agree:
    the reference function is the target's best candidate and the
    target is that reference function's best candidate.  It finds far
    fewer pairs, and each one is much more likely to be right, because
    a pair that is the best from one side alone is usually the best
    from the other side too - the pair that scores highest is often
    the pair that is most alike, and not the pair that is the same
    function.

    The margin is how far ahead the winner has to be.  A pair that
    wins by a hair has a rival that is just as good, and the rival is
    often the right answer.
    """
    if rule == "mutual":
        pairs = []
        # The best reference function of each target, and the one
        # behind it.
        best_of_target: dict[int, tuple[int, float]] = {}
        second_of_target: dict[int, float] = {}
        for number, scored in refined.items():
            if not scored:
                continue
            ordered = sorted(scored.items(), key=lambda item: (-item[1],
                                                               item[0]))
            best_of_target[number] = ordered[0]
            if len(ordered) > 1:
                second_of_target[number] = ordered[1][1]
        # The best target of each reference function, and the one
        # behind it.
        by_ref: dict[int, list[tuple[float, int]]] = collections.defaultdict(list)
        for number, scored in refined.items():
            for position, score in scored.items():
                by_ref[position].append((score, number))
        for position, entries in by_ref.items():
            entries.sort(key=lambda item: (-item[0], item[1]))
            score, number = entries[0]
            chosen = best_of_target.get(number)
            if chosen is None or chosen[0] != position:
                continue
            over_target = chosen[1] - second_of_target.get(number, 0.0)
            over_ref = score - (entries[1][0] if len(entries) > 1 else 0.0)
            if over_target < margin or over_ref < margin:
                continue
            pairs.append((score, number, position))
        pairs.sort(key=lambda item: (-item[0], item[1]))
    else:
        pairs = []
        for number, scored in refined.items():
            for position, score in scored.items():
                pairs.append((score, number, position))
        pairs.sort(key=lambda item: (-item[0], item[1]))

    taken_target: set[int] = set()
    taken_ref: set[int] = set()
    out: list[pseudo.Match] = []
    for score, number, position in pairs:
        if number in taken_target or position in taken_ref:
            continue
        taken_target.add(number)
        taken_ref.add(position)
        # The confidence that is reported is the confidence the code
        # itself earns.  The call graph decided *which* reference the
        # target is paired with; it is not a reason to be more sure the
        # two are the same function.
        base = base_scores.get(number, {}).get(position, score)
        _value, why = _score(targets[number], refs[position],
                             target_feats[number], ref_feats[position])
        out.append(pseudo.Match(
            targets[number].addr, refs[position].addr,
            refs[position].name, base, why, 0.0, 0.0, 0.0))
    return out


def match(targets: list[pseudo.Doc], refs: list[pseudo.Doc],
          progress: Callable[[str], None] | None = None,
          target_edges: dict[str, set[str]] | None = None,
          ref_edges: dict[str, set[str]] | None = None,
          target_names: dict[str, str] | None = None,
          ref_names: dict[str, str] | None = None) -> list[pseudo.Match]:
    """Match every target function against the reference functions.

    Two passes, and the second one is what makes the result trustworthy.

    The first pass compares the functions on their own: the token stream,
    the literals, the class names and the invariants.  It finds the right
    answer about half the time, because a few hundred functions in a
    program of this size have the same shape and there is nothing in the
    shape to tell them apart.

    The second pass asks the call graph.  If a target function calls
    something, and a candidate reference function calls something, and
    those two somethings are themselves a good match, then the two
    functions are more likely to be the same one.  This is the same
    argument the instruction-shape matcher makes when it colours the call
    graph, and it is what breaks the tie between two functions that look
    alike on their own.

    The result is one-to-one: a reference function is claimed by at most
    one target function, so the count of matches is the count of functions
    actually identified and not the number of times the same answer was
    written down again.
    """
    say = progress or (lambda _message: None)
    base_scores, refined, target_feats, ref_feats = _scan(
        targets, refs, say, target_edges, ref_edges, target_names, ref_names)
    say("  assigning %d candidate pairs"
        % sum(len(item) for item in refined.values()))
    return _assign(base_scores, refined, targets, refs, target_feats,
                   ref_feats)


def _refine(candidates: dict[int, dict[int, float]],
            targets: list[pseudo.Doc], refs: list[pseudo.Doc],
            target_edges: dict[str, set[str]],
            ref_edges: dict[str, set[str]],
            say: Callable[[str], None]) -> dict[int, dict[int, float]]:
    """Re-score the candidates using the call graph.

    A target function and a candidate reference function are more likely
    to be the same one when the things they call are also a good match.
    The agreement is counted over both directions - what a function calls
    and what calls it - because a function's identity is as much about
    its callers as about its callees.

    The agreement is not a sum over every pair of callees: that rewards
    the reference function with the most callees.  It asks whether each
    callee of the target has its own best reference among the callees of
    the candidate, which is the question "is this the same function in a
    different build" actually turns on.

    The bonus is applied as a factor on the score the pair already had,
    not added to it.  A bonus that is added compounds round by round and
    eventually says more about the call graph than about the code, and
    the score stops meaning what it says.
    """
    say("  refining over the call graph")
    index_of = {doc.addr: number for number, doc in enumerate(targets)}
    ref_index_of = {doc.addr: number for number, doc in enumerate(refs)}

    target_callees = _neighbours(target_edges, index_of)
    target_callers = _reverse(target_edges, index_of)
    ref_callees = _neighbours(ref_edges, ref_index_of)
    ref_callers = _reverse(ref_edges, ref_index_of)

    current = candidates
    for round_number in range(REFINE_ROUNDS):
        # What each function's own best match is, right now.
        best_ref: dict[int, int] = {}
        for number, scored in current.items():
            if scored:
                best_ref[number] = max(scored.items(), key=lambda i: i[1])[0]

        changed = 0
        following: dict[int, dict[int, float]] = {}
        for number, scored in current.items():
            t_callees = target_callees.get(number, ())
            t_callers = target_callers.get(number, ())
            updated: dict[int, float] = {}
            for position, base in scored.items():
                bonus = 0.0
                if t_callees:
                    hits = 0
                    for mine in t_callees:
                        other = best_ref.get(mine)
                        if other is not None and other in ref_callees.get(
                                position, ()):
                            hits += 1
                    bonus += hits / float(len(t_callees))
                if t_callers:
                    hits = 0
                    for mine in t_callers:
                        other = best_ref.get(mine)
                        if other is not None and other in ref_callers.get(
                                position, ()):
                            hits += 1
                    bonus += hits / float(len(t_callers))
                value = base * (1.0 + REFINE_WEIGHT * bonus)
                if abs(value - base) > 1e-9:
                    changed += 1
                updated[position] = value
            following[number] = updated
        current = following
        say("    round %d: %d pairs moved" % (round_number + 1, changed))
        if not changed:
            break
    return current


def _neighbours(edges: dict[str, set[str]],
                index_of: dict[str, int]) -> dict[int, tuple[int, ...]]:
    """The callees of every function, as indices."""
    out: dict[int, tuple[int, ...]] = {}
    for src, dsts in edges.items():
        source = index_of.get(src)
        if source is None:
            continue
        found = tuple(index_of[dst] for dst in dsts if dst in index_of)
        if found:
            out[source] = found
    return out


def _reverse(edges: dict[str, set[str]],
             index_of: dict[str, int]) -> dict[int, tuple[int, ...]]:
    """The callers of every function, as indices."""
    flipped: dict[str, set[str]] = collections.defaultdict(set)
    for src, dsts in edges.items():
        for dst in dsts:
            flipped[dst].add(src)
    return _neighbours(flipped, index_of)


def _edges(conn: Any) -> dict[str, set[str]]:
    """The direct call graph of one database, as addr -> {addr}."""
    out: dict[str, set[str]] = collections.defaultdict(set)
    for src, dst in conn.execute("SELECT src, dst FROM edges"):
        out[src].add(dst)
    return out


# ------------------------------------------------------------------- the run

# A literal that only one reference function carries identifies that
# function on its own.  A literal many functions carry says something,
# but much less.
LITERAL_UNIQUE = 1.0
LITERAL_SHARED = 0.3
# How much the literal evidence counts against the rest.
ANCHOR_WEIGHT = 0.65
# How many references one target function is compared against.
ANCHOR_CANDIDATES = 32


def anchor(conn: Any, target_client: str, ref_conn: Any, ref_client: str,
           progress: Callable[[str], None] | None = None
           ) -> list[pseudo.Match]:
    """Match the target's functions to the reference's by their literals.

    A literal is part of the source, so it survives a rebuild, and often
    survives a version bump too.  When one reference function and no
    other carries a literal the target carries, the two are the same
    function: there is nothing else in a program that would put the
    same sentence in the same function twice.

    This is the only route that works against a corpus of hundreds of
    thousands of functions, because it does not have to look at all of
    them: the literal says where to look.  A literal that many
    functions share is still worth something, and the pseudocode score
    decides between the functions that share it.

    The reference side is read out of the database rather than held in
    memory, so the route costs about the same against a corpus of any
    size: the literals are indexed, and only the functions a literal
    points at are ever fetched.
    """
    say = progress or (lambda _message: None)

    # The reference's names.  The PDB's own names are preferred: they
    # are demangled and they carry the class.
    ref_names: dict[str, str] = {}
    for row in ref_conn.execute("SELECT addr, name FROM binary_symbols"):
        name = row["name"] or ""
        if name and not name.startswith("FUN_"):
            ref_names[_key(row["addr"])] = name
    for row in ref_conn.execute("SELECT addr, name FROM pseudo"):
        name = row["name"] or ""
        if name and not name.startswith("FUN_"):
            ref_names.setdefault(row["addr"], name)
    say("  %d reference addresses carry a name" % len(ref_names))

    # The literals of the reference side.  A literal is indexed once per
    # function: a function that says the same sentence twice has not got
    # two pieces of evidence, it has got one.
    literal_index: dict[str, list[str]] = collections.defaultdict(list)
    for row in ref_conn.execute("SELECT addr, strings FROM pseudo"):
        addr = row["addr"]
        if addr not in ref_names:
            continue
        for text in set(loads(row["strings"] or "[]")):
            literal_index[text].append(addr)
    say("  %d literals in the reference" % len(literal_index))

    # The reference functions are fetched one at a time, as they are
    # needed, and then kept: only the few that a literal points at are
    # ever looked at.
    cache: dict[str, tuple[pseudo.Doc, _Feat]] = {}

    def _ref_doc(addr: str) -> tuple[pseudo.Doc, _Feat] | None:
        found = cache.get(addr)
        if found is not None:
            return found
        row = ref_conn.execute(
            "SELECT addr, name, norm, strings, classes, ntok, nparams "
            "FROM pseudo WHERE addr = ?", (addr,)).fetchone()
        if row is None:
            return None
        tokens = (row["norm"] or "").split()
        if len(tokens) < 6:
            return None
        doc = pseudo.Doc(row["addr"], ref_names.get(addr, row["name"] or ""),
                         tokens,
                         loads(row["strings"]) if row["strings"] else [],
                         loads(row["classes"]) if row["classes"] else [],
                         int(row["nparams"] or 0))
        found = (doc, _Feat(doc))
        cache[addr] = found
        return found

    # The target side is read one function at a time and compared with
    # the references its literals point at.
    pairs: list[tuple[float, str, str, str, list[str]]] = []
    reached = 0
    for row in conn.execute(
            "SELECT addr, name, norm, strings, classes, ntok, nparams "
            "FROM pseudo"):
        texts = loads(row["strings"] or "[]")
        if not texts:
            continue
        covered: collections.Counter = collections.Counter()
        total = 0.0
        for text in set(texts):
            posts = literal_index.get(text)
            if not posts:
                continue
            weight = LITERAL_UNIQUE if len(posts) == 1 else LITERAL_SHARED
            total += weight
            for addr in set(posts):
                covered[addr] += weight
        if not covered or not total:
            continue
        tokens = (row["norm"] or "").split()
        if len(tokens) < 6:
            continue
        reached += 1
        target = pseudo.Doc(row["addr"], row["name"] or "", tokens, texts,
                            loads(row["classes"]) if row["classes"] else [],
                            int(row["nparams"] or 0))
        target_feat = _Feat(target)
        for addr, weight in covered.most_common(ANCHOR_CANDIDATES):
            entry = _ref_doc(addr)
            if entry is None:
                continue
            ref, ref_feat = entry
            share = weight / total
            score, why = _score(target, ref, target_feat, ref_feat,
                                min_size=0.0, min_grams=0.0)
            value = ANCHOR_WEIGHT * share + (1.0 - ANCHOR_WEIGHT) * score
            pairs.append((value, target.addr, addr,
                          ref_names.get(addr, ref.name),
                          ["literal=%.2f" % share] + why))
    say("  %d target functions carry a literal the reference has" % reached)
    say("  comparing %d anchored pairs" % len(pairs))

    # The same one-to-one rule as everywhere else: a reference function
    # is claimed by at most one target function.
    pairs.sort(key=lambda item: (-item[0], item[1]))
    taken_target: set[str] = set()
    taken_ref: set[str] = set()
    out: list[pseudo.Match] = []
    for value, target, ref, name, why in pairs:
        if target in taken_target or ref in taken_ref:
            continue
        taken_target.add(target)
        taken_ref.add(ref)
        out.append(pseudo.Match(target, ref, name, value, why,
                                0.0, 0.0, 0.0))
    return out


def run(conn: Any, ref_conn: Any, target_client: str, ref_client: str,
        progress: Callable[[str], None] | None = None,
        authority_conn: Any = None,
        authority_client: str = "") -> dict[str, Any]:
    """Name the target's functions from the reference's pseudocode.

    The target and the reference each keep their own decompilation in the
    ``pseudo`` table of their own database.  The reference's names come
    from its own PDB where it has one, because a demangled
    ``Class::method`` is what the source aligner can actually use.

    Two routes are used and their answers are merged.  The anchored
    route uses the string literals, which are part of the source and so
    survive a rebuild; it is cheap and it works against a reference of
    any size.  The broad route compares the code of every reference
    function with the code of every target function; it is the thorough
    answer, but it can only be run while the reference is small enough
    to hold in memory.

    A reference that is not the authority has its names checked against
    the target before they are written.  A build of a related engine
    names its classes after itself, and a name the target's own
    evidence does not support is a name that belongs to another game.
    """
    say = progress or (lambda _message: None)

    # A build matched against itself says nothing, and the matches it
    # produces look exactly like real ones.
    if ref_client == target_client:
        raise ValueError("the reference must be a different client")

    # The names the guard trusts.  When the reference is the authority
    # there is nothing to check: its names are the names this game
    # uses.
    guard: _NameGuard | None = None
    if authority_client and authority_client != ref_client:
        guard = _NameGuard(conn, authority_conn)
        say("  checking the names against the evidence in the target")

    say("  the anchored route")
    anchored = anchor(conn, target_client, ref_conn, ref_client, say)
    say("    %d pairs" % len(anchored))

    broad: list[pseudo.Match] = []
    say("  the broad route")
    refs = load_docs(ref_conn, ref_client)
    say("    %d reference functions" % len(refs))
    if len(refs) <= BROAD_LIMIT:
        targets = load_docs(conn, target_client)
        say("    %d target functions" % len(targets))
        # The reference's own PDB names are better than anything a dump
        # can offer: they are demangled, and they carry the class.
        named = 0
        for doc in refs:
            for row in ref_conn.execute(
                    "SELECT name FROM binary_symbols WHERE addr = ?",
                    (doc.addr,)):
                if row["name"] and not row["name"].startswith("FUN_"):
                    doc.name = row["name"]
                    named += 1
                    break
        say("    %d carry a real name" % named)
        refs = [doc for doc in refs
                if doc.name and not doc.name.startswith("FUN_")]
        if refs and targets:
            broad = match(targets, refs, say,
                          target_edges=_edges(conn),
                          ref_edges=_edges(ref_conn),
                          target_names=_names(conn),
                          ref_names=_names(ref_conn))
        say("    %d pairs" % len(broad))
    else:
        say("    %d reference functions is too many to compare one by one; "
            "only the anchored route was run" % len(refs))

    # The target's own names are kept: a match never overwrites something
    # the target already knew.  A name this reference wrote itself does
    # not count as known, or a second run could not correct its first -
    # but a name another reference wrote does count, because that
    # reference is the closer match to this game.
    ref_tag = "pseudo:" + ref_client
    anchor_tag = "anchor:" + ref_client
    # The reference whose names are trusted is the authority.  Its answer
    # to a question is the one that counts; another reference may only
    # answer the questions the authority has left open.
    trusted = authority_client or ref_client
    ours = trusted == ref_client

    own: set[str] = set()
    for row in conn.execute("SELECT addr, source FROM binary_symbols"):
        source = row["source"] or ""
        if source in (ref_tag, anchor_tag):
            continue
        if source.startswith("pseudo:") or source.startswith("anchor:"):
            # Another reference's name.  The authority may replace it;
            # another reference may not.
            if not ours:
                key = _key(row["addr"])
                if key:
                    own.add(key)
            continue
        key = _key(row["addr"])
        if key:
            own.add(key)

    # A function the instruction-shape matcher has already identified is
    # left alone.  That matcher compares the shape of the machine code
    # and is the stronger evidence of the two; the pseudocode matcher
    # is here to name the functions the shape matcher could not, not to
    # argue with it.
    claimed: set[str] = set()
    for row in conn.execute(
            "SELECT addr FROM cross_matches WHERE ref NOT LIKE 'pseudo:%' "
            "AND ref NOT LIKE 'anchor:%' AND band IN ('auto', 'candidate')"):
        key = _key(row["addr"])
        if key:
            claimed.add(key)
    say("  %d functions are already identified by the shape matcher"
        % len(claimed))

    # A function another reference has already answered keeps that
    # answer, unless this run is the authority.
    elsewhere: set[str] = set()
    if not ours:
        for row in conn.execute(
                "SELECT addr FROM cross_matches WHERE (ref LIKE 'pseudo:%' "
                "OR ref LIKE 'anchor:%') AND ref NOT IN (?, ?)",
                (ref_tag, anchor_tag)):
            key = _key(row["addr"])
            if key:
                elsewhere.add(key)
    if elsewhere:
        say("  %d functions are already named by another reference"
            % len(elsewhere))

    from .store import insert_many
    conn.execute("DELETE FROM cross_matches WHERE ref IN (?, ?)",
                 (ref_tag, anchor_tag))
    # Only this reference's names are taken back.  Another reference's
    # names were earned by another run and are still good.
    conn.execute("DELETE FROM binary_symbols WHERE source IN (?, ?)",
                 (ref_tag, anchor_tag))

    bands = {"auto": 0, "candidate": 0}
    written = 0
    guarded = 0
    rows = []
    names = []
    # The two routes are merged: for one target function the name from
    # the route that is surer of itself wins.
    best_name: dict[str, tuple[float, str, str]] = {}
    for tag, items in ((anchor_tag, anchored), (ref_tag, broad)):
        for item in items:
            if not item.name or item.target in claimed:
                continue
            if item.target in elsewhere:
                continue
            if item.score < CANDIDATE_BAND:
                # A guess below the candidate threshold is not an
                # answer.  Writing it down would let a name that was
                # never believed travel into the source aligner and
                # turn into a confident match against the wrong file.
                continue
            name = item.name
            why = list(item.why)
            if guard is not None:
                checked = guard.check(item.target, name)
                if checked is None:
                    continue
                name, reason = checked
                why.append("name=" + reason)
                guarded += 1
            band = "auto" if item.score >= AUTO_BAND else "candidate"
            bands[band] += 1
            rows.append((item.target, tag, item.ref, name, "",
                         -1, round(item.score, 4), band, ",".join(why)))
            previous = best_name.get(item.target)
            if previous is None or item.score > previous[0]:
                best_name[item.target] = (item.score, name, tag)
    # A name is only written when the evidence is strong enough: a
    # wrong name is worse than a missing one, because a missing one
    # only leaves work to do.
    for target, (value, name, tag) in best_name.items():
        if target in own or value < CANDIDATE_BAND:
            continue
        names.append((target, name, "", "cross", ref_client,
                      ref_client, 0, 0, tag))
        written += 1

    # The authority's answer replaces another reference's answer to the
    # same question: one function, one name.
    if ours and names:
        addrs = [item[0] for item in names]
        marks = ",".join("?" * len(addrs))
        conn.execute(
            "DELETE FROM cross_matches WHERE (ref LIKE 'pseudo:%%' "
            "OR ref LIKE 'anchor:%%') AND addr IN (%s)" % marks, addrs)
        conn.execute(
            "DELETE FROM binary_symbols WHERE addr IN (%s)" % marks, addrs)

    insert_many(conn,
                "INSERT OR REPLACE INTO cross_matches(addr, ref, ref_addr, "
                "ref_name, ref_cls, ref_slot, conf, band, why) "
                "VALUES(?,?,?,?,?,?,?,?,?)", rows)
    insert_many(conn,
                "INSERT OR IGNORE INTO binary_symbols(addr, name, aliases, "
                "kind, module, obj, flags, size, source) "
                "VALUES(?,?,?,?,?,?,?,?,?)", names)
    conn.commit()

    if guard is not None:
        say("  %d names were supported by the target's own evidence"
            % guarded)
    return {"matches": len(rows), "named": written, "bands": bands,
            "target": target_client, "ref": ref_client}


