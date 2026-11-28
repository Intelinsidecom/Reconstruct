"""How a function was matched, kept apart from how good the match is.

The matching database has two different numbers in it, and they answer
different questions:

``score``
    How close the worker's compiled bytes are to the target's.  This
    number is the result of compiling the source and comparing the
    bytes, and it is written by exactly one thing: the verifier.  No
    other code writes it, and no code sets it by hand.

``evidence``
    Why this function was matched to that reference function in the
    first place.  A cross match has a confidence, a band and a reason,
    and those are what says whether the match is worth working on.

Keeping them apart matters because a cross match can be a very good
guess and still be nowhere near a hundred percent right.  A confidence
of ``0.99`` says "the shapes agree almost exactly"; it does not say
"the compiled bytes are identical", and writing it into ``score``
would claim something the comparison never showed.

The evidence is stored as JSON so that one function can carry several
sources at once: a vtable slot from one donor, a literal from
another, and a cross match from a third.  The list is sorted by
confidence, best first, and each entry says which donor it came from
and why it was believed.
"""

from __future__ import annotations

import json
import sqlite3
import time
from typing import Any, Iterable, Optional


#: The bands a cross match can be in, best first.  The order is the
#: order of how much the band settles the match.
BAND_ORDER = ("auto", "candidate", "file", "binary", "residual")


def _band_rank(band: str) -> int:
    """How much a band settles a match; lower is better."""
    try:
        return BAND_ORDER.index(band)
    except ValueError:
        return len(BAND_ORDER)


def load_evidence(text: Optional[str]) -> list[dict[str, Any]]:
    """The evidence list stored in a row.

    A row that has no evidence yet, or whose evidence was written by an
    older version of this code, gives an empty list rather than an
    error: the evidence is a record of what was known, and what was
    known can always be recorded again.
    """
    if not text:
        return []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if isinstance(data, dict):
        # An older format: one object with a list inside it.
        rows = data.get("matches")
        if isinstance(rows, list):
            return [row for row in rows if isinstance(row, dict)]
        return [data]
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    return []


def dump_evidence(rows: Iterable[dict[str, Any]]) -> str:
    """The evidence list as the text that is stored.

    The list is sorted by confidence, best first, and then by source
    so that two runs that found the same things produce the same text.
    """
    items = [dict(row) for row in rows if isinstance(row, dict)]
    items.sort(key=lambda row: (-float(row.get("confidence") or 0.0),
                                str(row.get("source") or ""),
                                str(row.get("ref") or "")))
    return json.dumps(items, ensure_ascii=False, sort_keys=True)


def merge_evidence(existing: Optional[str],
                   incoming: Iterable[dict[str, Any]]) -> tuple[str, int]:
    """Add evidence to what a row already has.

    The same piece of evidence is only kept once: a row is keyed by
    the reference it came from and the source that produced it, so
    running the cross match twice does not double up the list.
    """
    rows = load_evidence(existing)
    seen = {(str(row.get("source") or ""), str(row.get("ref") or ""))
            for row in rows}
    added = 0
    for row in incoming:
        if not isinstance(row, dict):
            continue
        key = (str(row.get("source") or ""), str(row.get("ref") or ""))
        if key in seen:
            # The same evidence, found again: keep the more confident
            # of the two rather than the one that happened to arrive
            # first.
            for index, old in enumerate(rows):
                old_key = (str(old.get("source") or ""),
                           str(old.get("ref") or ""))
                if old_key != key:
                    continue
                if float(row.get("confidence") or 0.0) > \
                        float(old.get("confidence") or 0.0):
                    rows[index] = dict(row)
                break
            continue
        seen.add(key)
        rows.append(dict(row))
        added += 1
    return dump_evidence(rows), added


def cross_match_rows(conn: sqlite3.Connection,
                     only_named: bool = False) -> list[dict[str, Any]]:
    """The cross matches in the analysis database, as evidence rows.

    Each row says which reference function the target function was
    matched to, what that reference function was called, how confident
    the match was, what band it fell in, and why the match was made.
    """
    query = ("SELECT addr, ref, ref_addr, ref_name, ref_cls, ref_slot, "
             "conf, band, why FROM cross_matches")
    if only_named:
        query += " WHERE ref_name IS NOT NULL AND ref_name != ''"
    out: list[dict[str, Any]] = []
    for row in conn.execute(query):
        addr, ref, ref_addr, ref_name, ref_cls, ref_slot, conf, band, why = row
        out.append({
            "addr": addr or "",
            "source": "cross",
            "ref": ref or "",
            "ref_addr": ref_addr or "",
            "name": ref_name or "",
            "cls": ref_cls or "",
            "slot": ref_slot if ref_slot is not None else -1,
            "confidence": round(float(conf or 0.0), 4),
            "band": band or "",
            "why": why or "",
        })
    out.sort(key=lambda row: (-row["confidence"], row["ref"]))
    return out


def migrate_cross_matches(rcr_conn: sqlite3.Connection,
                          match_conn: sqlite3.Connection,
                          log: Any = None,
                          dry_run: bool = False) -> dict[str, Any]:
    """Move the cross matches into the matching database's evidence.

    The cross matches stay in the analysis database: they are what the
    cross matcher produced, and they are worth being able to look at.
    What changes is that the matching database also knows about them,
    as evidence, so that the confidence of a cross match is never
    confused with the score of a verified function.

    Nothing here writes ``score``.  The score is the verifier's alone.
    """
    def say(message: str) -> None:
        if log is not None:
            log.step(message)

    rows = cross_match_rows(rcr_conn)
    say("%d cross matches in the analysis" % len(rows))

    # Group the evidence by the function it belongs to.
    by_addr: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_addr.setdefault(row["addr"], []).append(row)
    say("%d functions have a cross match" % len(by_addr))

    # The functions the matching database knows about.
    known = {row[0] for row in match_conn.execute(
        "SELECT addr FROM match_functions")}
    missing = sorted(set(by_addr) - known)
    if missing:
        say("%d of them are not in the matching database yet" % len(missing))
        # A cross match can point at an address that was never analysed
        # as a function.  Those matches are worth keeping, so they are
        # written into the analysis database's own evidence table
        # rather than being thrown away.
        if not dry_run:
            _record_orphans(rcr_conn, missing, by_addr, log=log)

    added = 0
    updated = 0
    unchanged = 0
    started = time.time()
    for index, (addr, items) in enumerate(sorted(by_addr.items())):
        if addr not in known:
            continue
        row = match_conn.execute(
            "SELECT evidence FROM match_functions WHERE addr=?", (addr,)
        ).fetchone()
        existing = row[0] if row else None
        before = len(load_evidence(existing))
        text, count = merge_evidence(existing, items)
        after = len(load_evidence(text))
        if count:
            added += count
            if not dry_run:
                match_conn.execute(
                    "UPDATE match_functions SET evidence=? WHERE addr=?",
                    (text, addr))
            updated += 1
        else:
            unchanged += 1
        if log is not None and index % 500 == 0:
            log.progress("cross-match evidence", index + 1, len(by_addr),
                         every=500)

    if not dry_run:
        match_conn.commit()

    elapsed = time.time() - started
    result = {
        "cross_matches": len(rows),
        "functions": len(by_addr),
        "evidence_added": added,
        "functions_updated": updated,
        "functions_unchanged": unchanged,
        "not_in_matching_db": len(missing),
        "elapsed": round(elapsed, 1),
        "dry_run": bool(dry_run),
    }
    say("added %d pieces of evidence to %d functions (%d unchanged)"
        % (added, updated, unchanged))
    return result


def _record_orphans(rcr_conn: sqlite3.Connection,
                    addrs: list[str],
                    by_addr: dict[str, list[dict[str, Any]]],
                    log: Any = None) -> int:
    """Keep the cross matches for addresses that are not functions.

    A cross match can point at an address that was never analysed as a
    function: the cross matcher found a shape it liked, but the
    analysis did not make a function out of it.  The match is not
    wrong, it is just about something this database does not have.

    The match is written into the analysis database's own evidence
    table, so it is not lost, and it is left out of the matching
    database, because there is no function there to attach it to.
    """
    written = 0
    for addr in addrs:
        for item in by_addr.get(addr, []):
            name = item.get("name") or ""
            if not name:
                continue
            try:
                rcr_conn.execute(
                    "INSERT INTO name_evidence(addr, name, source, "
                    "confidence, cls, method, why, created_at) "
                    "VALUES(?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(addr, name, source) DO UPDATE SET "
                    "confidence = MAX(name_evidence.confidence, "
                    "excluded.confidence), why = excluded.why",
                    (addr, name, "cross:%s" % item.get("ref", ""),
                     item.get("confidence", 0.0), item.get("cls", ""),
                     "", "cross match to an address with no function: %s"
                     % item.get("why", ""), time.time()))
                written += 1
            except sqlite3.Error:
                continue
    if written and log is not None:
        log.step("kept %d cross matches for addresses with no function"
                 % written)
    try:
        rcr_conn.commit()
    except sqlite3.Error:
        pass
    return written


def evidence_for(match_conn: sqlite3.Connection,
                 addr: str) -> list[dict[str, Any]]:
    """The evidence recorded for one function."""
    row = match_conn.execute(
        "SELECT evidence FROM match_functions WHERE addr=?", (addr,)).fetchone()
    return load_evidence(row[0] if row else None)


def summary(match_conn: sqlite3.Connection) -> dict[str, Any]:
    """How much evidence the matching database holds, and where from."""
    rows = match_conn.execute(
        "SELECT evidence FROM match_functions "
        "WHERE evidence IS NOT NULL AND evidence != ''").fetchall()
    by_source: dict[str, int] = {}
    total = 0
    functions = 0
    for (text,) in rows:
        items = load_evidence(text)
        if not items:
            continue
        functions += 1
        for item in items:
            source = str(item.get("source") or "unknown")
            by_source[source] = by_source.get(source, 0) + 1
            total += 1
    return {
        "functions_with_evidence": functions,
        "evidence_rows": total,
        "by_source": dict(sorted(by_source.items())),
    }
