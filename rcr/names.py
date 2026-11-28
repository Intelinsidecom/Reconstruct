"""Name quality: what a function's name is worth, and when it may be used.

A binary that ships without a PDB still carries a name for every
function, but not every name is a name.  Three kinds are told apart:

``real``
    The function has a name somebody chose: ``Tile::onFertilized``,
    ``AABB::clipXCollide``, ``operator delete``.  This is what a
    reconstruction worker needs.

``temporary``
    The name was made up by a tool because nothing better was known:
    ``FUN_1402f8600``, ``sub_401000``, ``LAB_1234``.  It says nothing
    about what the function does and must not be treated as an answer.

``generated``
    The function was made by the compiler, not by a programmer: the
    unwinding helpers, the exception filters, the security cookie
    checks, the deleting destructors.  They are not part of the game's
    source and are not worth reconstructing.

The distinction is kept in the database (``funcs.name_kind``) rather than
in the reader's head, because a worker that starts a function from a
temporary name has started from nothing, and a report that counts a
compiler-generated helper as an unnamed game function is wrong.
"""

from __future__ import annotations

import re
import sqlite3
import time
from typing import Any, Iterable

from .demangle import demangle

# The prefixes a decompiler or a splitter uses when it has no name.
TEMPORARY_PREFIXES = (
    "FUN_", "fun_", "sub_", "SUB_", "LAB_", "DAT_", "thunk_FUN_",
    "thunk_sub_", "j_", "nullsub_", "nullsub", "Undefined", "undefined",
    "Ordinal", "switchD_", "IN_", "code_", "FUN", "loc_", "LAB",
)

# The names the compiler gives its own helpers.
GENERATED_PREFIXES = (
    "Unwind@", "Catch@", "Catch", "_guard_", "__guard", "__CxxFrameHandler",
    "__EH", "__FrameHandler", "_purecall", "purecall", "@_guard",
)

#: The names the compiler gives the functions it makes for the static
#: objects in a translation unit.  These are not the programmer's
#: functions: they run the constructor or the destructor of a global
#: variable, and they exist only because that variable does.  The name
#: says which variable, which is useful to know, but there is nothing
#: in the game's source that a worker could reconstruct.
GENERATED_PATTERNS = (
    # ``dynamic initializer for 'Options::Option::MUSIC'``
    "dynamic initializer for",
    # ``dynamic atexit destructor for 'Tile::SOUND_STONE'``
    "dynamic atexit destructor for",
    # ``dynamic_initializer_for_'MusicManager::MENU'``
    "dynamic_initializer_for_",
    # ``atexit_destructor_for_'Foo'``
    "atexit_destructor_for_",
    # ``dynamic atexit destructor for 'Foo'``
    "dynamic_atexit_destructor_for_",
)

# A destructor the compiler emitted is still a real name: it says which
# class the function belongs to.
_REAL_EXCEPTIONS = ("scalar deleting destructor", "vector deleting destructor")


def is_generated(name: str | None) -> bool:
    """True when the name belongs to a compiler-generated helper."""
    if not name:
        return False
    if name.startswith(GENERATED_PREFIXES):
        return True
    # MSVC writes its vector deleting destructor as ``Class::`vector
    # deleting destructor'``.  That is a real name, so it is excluded.
    if "deleting destructor" in name:
        return False
    # The functions the compiler writes to initialise or to destroy a
    # global variable are not the programmer's functions.
    for pattern in GENERATED_PATTERNS:
        if pattern in name:
            return True
    return False


def is_temporary(name: str | None) -> bool:
    """True when the name was made up because nothing better was known."""
    if not name:
        return True
    if is_generated(name):
        return False
    if name.startswith(TEMPORARY_PREFIXES):
        return True
    # ``FUN_1402f8600`` and friends: a prefix plus a hex address.
    if re.match(r"^(FUN|sub|LAB|DAT)_[0-9a-fA-F]+$", name):
        return True
    return False


def is_real(name: str | None) -> bool:
    """True when the name says what the function is."""
    if not name or is_temporary(name):
        return False
    return True


def classify(name: str | None) -> str:
    """``real``, ``temporary``, ``generated`` or ``unknown``."""
    if not name:
        return "unknown"
    if is_generated(name):
        return "generated"
    if is_temporary(name):
        return "temporary"
    return "real"


def split_name(name: str | None) -> tuple[str, str]:
    """``Tile::onFertilized`` -> ``("Tile", "onFertilized")``."""
    if not name:
        return "", ""
    text = name
    if text.startswith("_Z"):
        text = demangle(text)
    if "::" not in text:
        return "", text
    head, _, tail = text.rpartition("::")
    return head, tail


def best_name(conn: sqlite3.Connection, addr: str) -> tuple[str, str, str]:
    """The best name known for one function.

    Returns ``(name, kind, source)``.  The order of preference is the
    order of trust: an export table entry was written by the compiler, a
    symbol recovered from a PDB was written by the programmer, and a
    cross-build guess is only as good as the match that produced it.
    """
    row = conn.execute(
        "SELECT name FROM exports WHERE addr = ?", (addr,)).fetchone()
    if row and row[0]:
        return row[0], classify(row[0]), "export"
    row = conn.execute(
        "SELECT name, source FROM binary_symbols WHERE addr = ?", (addr,)).fetchone()
    if row and row[0] and is_real(row[0]):
        return row[0], classify(row[0]), row[1] or "symbol"
    row = conn.execute(
        "SELECT name FROM pseudo WHERE addr = ?", (addr,)).fetchone()
    if row and row[0]:
        return row[0], classify(row[0]), "pseudo"
    return "", "unknown", ""


def classify_all(conn: sqlite3.Connection) -> dict[str, int]:
    """Write ``funcs.name_kind`` for every function that has a name.

    A name that has already been promoted into ``funcs.name`` is kept.
    The classification pass must never undo a promotion: the promotion
    is the expensive part, and the classification only says what kind of
    name a function has.
    """
    counts = {"real": 0, "temporary": 0, "generated": 0, "unknown": 0}
    updates: list[tuple[str, str, str, str, str, float]] = []
    for row in conn.execute("SELECT addr, name, name_source FROM funcs"):
        addr, held, held_source = row[0], row[1], row[2]
        if held and classify(held) == "real" and held_source not in ("pseudo", ""):
            # A name that was promoted or read from a trusted source.
            # The source is the reason it is kept: a name that came from
            # the pseudo code is a tool's guess and can be replaced, but
            # a name that came from a donor or a symbol table was put
            # there deliberately.
            kind = classify(held)
            source = held_source or "promoted"
            counts[kind] = counts.get(kind, 0) + 1
            updates.append((held, kind, source, time.time(), addr))
            continue
        name, kind, source = best_name(conn, addr)
        counts[kind] = counts.get(kind, 0) + 1
        if not name:
            continue
        updates.append((name, kind, source, time.time(), addr))
    conn.executemany(
        "UPDATE funcs SET name = ?, name_kind = ?, name_source = ?, "
        "name_updated_at = ? WHERE addr = ?", updates)
    conn.commit()
    return counts


def record(conn: sqlite3.Connection, addr: str, name: str, source: str,
           confidence: float, why: str = "", cls: str = "",
           method: str = "") -> None:
    """Remember one candidate name and where it came from."""
    if not addr or not name:
        return
    conn.execute(
        "INSERT INTO name_evidence(addr, name, source, confidence, cls, method, "
        "why, created_at) VALUES(?,?,?,?,?,?,?,?) "
        "ON CONFLICT(addr, name, source) DO UPDATE SET "
        "confidence = MAX(name_evidence.confidence, excluded.confidence), "
        "why = excluded.why",
        (addr, name, source, confidence, cls, method, why, time.time()))


def candidates(conn: sqlite3.Connection, addr: str) -> list[dict[str, Any]]:
    """Every candidate name known for one function, best first."""
    rows = conn.execute(
        "SELECT name, source, confidence, cls, method, why FROM name_evidence "
        "WHERE addr = ? ORDER BY confidence DESC", (addr,)).fetchall()
    return [{"name": r[0], "source": r[1], "confidence": r[2], "cls": r[3],
             "method": r[4], "why": r[5]} for r in rows]


def promote(conn: sqlite3.Connection, min_confidence: float = 0.5,
            dry_run: bool = False) -> dict[str, int]:
    """Write the best candidate into ``funcs.name``.

    A name is only written when it is real, when it clears the
    confidence bar, and when no better name is already there.  Anything
    else stays in ``name_evidence``, where it is still inspectable, and
    the function keeps its temporary name in ``funcs.name``.
    """
    stats = {"promoted": 0, "kept": 0, "skipped_temporary": 0,
             "skipped_confidence": 0, "skipped_existing": 0}
    rows = conn.execute(
        "SELECT addr, name, source, confidence, cls, method FROM name_evidence "
        "WHERE confidence >= ? ORDER BY addr, confidence DESC", (min_confidence,)
    ).fetchall()
    current = {r[0]: (r[1] or "", r[2] or "") for r in
               conn.execute("SELECT addr, name, name_source FROM funcs")}
    updates: list[tuple[str, str, str, float, str]] = []
    for addr, name, source, confidence, cls, method in rows:
        kind = classify(name)
        if kind != "real":
            stats["skipped_temporary"] += 1
            continue
        if confidence < min_confidence:
            stats["skipped_confidence"] += 1
            continue
        held, held_source = current.get(addr, ("", ""))
        if held and classify(held) == "real" and held != name:
            # Two real names for one function: the one already there came
            # from a source that is trusted more than this one.
            if held_source in ("export", "pdb") and source not in ("export", "pdb"):
                stats["skipped_existing"] += 1
                continue
        if held == name:
            stats["kept"] += 1
            continue
        updates.append((name, "real", source, confidence, addr))
        current[addr] = (name, source)
        stats["promoted"] += 1
    if updates and not dry_run:
        conn.executemany(
            "UPDATE funcs SET name = ?, name_kind = ?, name_source = ?, "
            "name_confidence = ?, name_updated_at = ? WHERE addr = ?",
            [(n, k, s, c, time.time(), a) for n, k, s, c, a in updates])
        conn.commit()
    return stats


def report(conn: sqlite3.Connection) -> dict[str, Any]:
    """What the naming state of this client looks like."""
    total = conn.execute("SELECT COUNT(*) FROM funcs").fetchone()[0]
    code = conn.execute(
        "SELECT COUNT(*) FROM funcs WHERE kind = 'code'").fetchone()[0]
    kinds = {r[0] or "unknown": r[1] for r in conn.execute(
        "SELECT name_kind, COUNT(*) FROM funcs GROUP BY name_kind")}
    sources = {r[0] or "-": r[1] for r in conn.execute(
        "SELECT name_source, COUNT(*) FROM funcs WHERE name IS NOT NULL "
        "GROUP BY name_source ORDER BY 2 DESC")}
    evidence = conn.execute(
        "SELECT COUNT(*) FROM name_evidence").fetchone()[0]
    by_source = {r[0]: r[1] for r in conn.execute(
        "SELECT source, COUNT(*) FROM name_evidence GROUP BY source "
        "ORDER BY 2 DESC")}
    temporary = conn.execute(
        "SELECT COUNT(*) FROM funcs WHERE kind = 'code' AND "
        "(name_kind IS NULL OR name_kind = 'temporary')").fetchone()[0]
    return {
        "funcs": total,
        "code": code,
        "kinds": kinds,
        "sources": sources,
        "evidence_rows": evidence,
        "evidence_by_source": by_source,
        "code_without_real_name": temporary,
    }
