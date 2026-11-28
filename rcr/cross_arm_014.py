"""Cross-edition naming from mc_arm_014 (Minecraft Windows Phone DX11, ARMv7)
into mcpe012_x64 (Minecraft 0.12 x64).

mc_arm_014 is a different binary (ARMv7, different base, different layout) from
mcpe012_x64 (x64).  There is no byte-level address correspondence between them.
What *is* shared is the game's own class and method names: both builds were
compiled from the same Minecraft Pocket Edition source tree, so a function named
``Tile::onFertilized`` in the ARM build is very likely the same function as one
named ``Tile::onFertilized`` in the x64 build, even though they live at different
addresses and were compiled by different ABIs.

This module uses that shared naming as a *cross-edition naming donor*: for every
mc_arm_014 symbol whose name (or class) matches a mcpe012_x64 function, it
records the ARM symbol's demangled name and mangled form as additional evidence
and aliases on the x64 function.  Nothing here claims a byte-for-byte match;
the entries are labelled ``arm:014`` so a worker can tell them apart from the
x64 build's own PDB-derived names.

The match is name/class based and conservative:

* a full ``Class::method`` name that appears in both builds is a strong signal
  (confidence 0.85);
* a class-only match (the x64 function is known to be in class C, and the ARM
  build has class C in its vtables) is weaker (confidence 0.70) and only used
  for vtable-method aliases;
* the ARM mangled form (``_ZN...``) is always written as an alias when it is
  present, because it is the one thing the x64 build's MSVC mangling does not
  already give the worker.

Nothing here overwrites a name that came from the x64 build's own PDB or export
table: ``binary_symbols`` rows are only written when the x64 function has none
yet, and ``name_evidence`` rows are keyed by (addr, name, source) so they
accumulate alongside the existing evidence rather than replacing it.
"""

from __future__ import annotations

import re
import sqlite3
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Iterable

from . import store
from .names import is_real, record
from .util import as_int_address, fmt_address

#: The two clients this module reads and writes.
ARM_CLIENT = "mc_arm_014"
X64_CLIENT = "mcpe012_x64"

#: Source labels written into ``binary_symbols.source`` and
#: ``name_evidence.source`` so every imported name is traceable.
SOURCE_SYMBOL = "arm:014:symbol"
SOURCE_VTABLE = "arm:014:vtable"

#: Confidence for a full Class::method name that appears in both builds.
CONF_SYMBOL = 0.85

#: Confidence for a class-only (vtable slot) match.
CONF_VTABLE = 0.70

#: ARM addresses with a real Class::method name in the dynamic symbol table.
#  (There are ~49k binary_symbols total, but only the Class::method ones are
#   useful cross-edition signals; the plain ``_ZN...``-only ones without a
#   demangled counterpart are skipped.)
MIN_METHOD_NAME_LEN = 4


def _arm_name_of(row: dict[str, Any]) -> str:
    n = (row.get("name") or "").strip()
    return n


def _arm_mangled_of(row: dict[str, Any]) -> str:
    a = (row.get("aliases") or "").strip()
    if a:
        return a
    # The funcs table sometimes carries the mangled form in func_names.
    fn = (row.get("func_names") or "")
    if fn:
        try:
            data = __import__("json").loads(fn)
        except Exception:
            data = {}
        if isinstance(data, dict):
            m = data.get("mangled") or data.get("name")
            if m and (m.startswith("_Z") or m.startswith("?")):
                return m
    return ""


def _is_class_method(name: str) -> bool:
    return "::" in name and len(name.split("::", 1)[0]) >= 2


def _class_of(name: str) -> str:
    if "::" not in name:
        return ""
    return name.split("::", 1)[0].strip().lower()


def run(conn: sqlite3.Connection,
        arm_conn: sqlite3.Connection,
        progress: Callable[[str], None] | None = None) -> dict[str, Any]:
    say = progress or (lambda _m: None)

    say("loading mc_arm_014 binary_symbols")
    arm_symbols: list[dict[str, Any]] = []
    for row in arm_conn.execute(
            "SELECT addr, name, aliases, source FROM binary_symbols"
            " WHERE name IS NOT NULL AND name != ''"):
        arm_symbols.append(dict(row))

    say("  %d ARM binary_symbols" % len(arm_symbols))

    # arm name (lowercased) -> list of {addr, name, mangled, source}
    arm_by_name: dict[str, list[dict[str, Any]]] = {}
    for row in arm_symbols:
        name = _arm_name_of(row)
        if not name or len(name) < MIN_METHOD_NAME_LEN:
            continue
        if not is_real(name):
            continue
        key = name.lower()
        arm_by_name.setdefault(key, []).append({
            "addr": fmt_address(as_int_address(row["addr"])),
            "name": name,
            "mangled": _arm_mangled_of(row),
            "source": row.get("source") or "android:dynsym",
        })

    say("  %d ARM symbols with a real name" % sum(len(v) for v in arm_by_name.values()))

    # ARM vtable classes: class -> list of (slot, arm_addr, method_name)
    say("loading mc_arm_014 vtable_slots")
    arm_vtables: dict[str, list[dict[str, Any]]] = {}
    for row in arm_conn.execute(
            "SELECT cls, slot, addr, donor_name, donor_mangled, confidence, why"
            " FROM vtable_slots WHERE cls != ''"):
        cls = (row["cls"] or "").strip()
        if not cls:
            continue
        method = (row["donor_name"] or "").strip()
        if not method:
            continue
        arm_vtables.setdefault(cls.lower(), []).append({
            "slot": int(row["slot"] or 0),
            "addr": fmt_address(as_int_address(row["addr"])),
            "method": method,
            "mangled": (row["donor_mangled"] or "").strip(),
            "conf": float(row["confidence"] or 0),
            "why": (row["why"] or "").strip(),
        })

    say("  %d ARM vtable classes" % len(arm_vtables))

    # x64 functions, with the names they already have.
    say("loading mcpe012_x64 funcs")
    x64_funcs: list[dict[str, Any]] = []
    for row in conn.execute(
            "SELECT addr, name, name_kind, name_source FROM funcs"
            " WHERE kind = 'code' AND name IS NOT NULL AND name != ''"):
        x64_funcs.append(dict(row))

    say("  %d x64 code functions with a name" % len(x64_funcs))

    # Which x64 addrs already have a binary_symbols entry (any source).
    say("loading mcpe012_x64 existing binary_symbols")
    existing_bs: set[str] = set()
    x64_bs_by_addr: dict[str, dict[str, Any]] = OrderedDict()
    for row in conn.execute("SELECT addr, name, aliases, source FROM binary_symbols"):
        existing_bs.add(row["addr"])
        x64_bs_by_addr[row["addr"]] = dict(row)

    say("  %d x64 addresses already have a binary_symbols entry" % len(existing_bs))

    # Sparse lookup: arm name -> x64 addrs that already carry that exact name.
    # Used to decide whether the ARM name is new info for that x64 function.
    x64_names_by_addr: dict[str, str] = {}
    for row in x64_funcs:
        x64_names_by_addr[row["addr"]] = (row.get("name") or "").strip().lower()

    stats = {
        "arm_symbols_read": len(arm_symbols),
        "arm_symbols_real_named": sum(len(v) for v in arm_by_name.values()),
        "arm_vtable_classes": len(arm_vtables),
        "x64_funcs_read": len(x64_funcs),
        "x64_with_existing_bs": len(existing_bs),
        "symbol_matches": 0,
        "symbol_matches_new_bs": 0,
        "symbol_evidence_written": 0,
        "vtable_class_matches": 0,
        "vtable_evidence_written": 0,
        "x64_addrs_touched": set(),
    }

    # ----------------------------------------------------------------- symbol
    # For each x64 function whose real name matches an ARM symbol name, record
    # the ARM name + mangled form as evidence and (when the x64 function has no
    # binary_symbols entry yet) as a binary_symbols row.
    say("cross-referencing ARM symbols to x64 addresses by name")
    for x64_row in x64_funcs:
        x64_addr = x64_row["addr"]
        x64_name = (x64_row["name"] or "").strip()
        if not x64_name or not is_real(x64_name):
            continue
        x64_cls = _class_of(x64_name)
        key = x64_name.lower()
        candidates = arm_by_name.get(key)
        if not candidates:
            continue

        # The ARM symbol with the same name — usually one, sometimes more
        # (overloaded methods in the ARM build).
        best = candidates[0]
        reason = ("cross-edition symbol match: mc_arm_014 @%s"
                  % best["addr"])
        if best["mangled"]:
            reason += "  mangled=%s" % best["mangled"]
        if len(candidates) > 1:
            reason += "  (%d ARM symbols share this name)" % len(candidates)

        # name_evidence always; it accumulates without clobbering.
        record(conn, x64_addr, best["name"], SOURCE_SYMBOL,
               CONF_SYMBOL, why=reason, cls=best["name"].split("::")[0]
               if "::" in best["name"] else "",
               method=best["name"].split("::")[-1]
               if "::" in best["name"] else best["name"])
        stats["symbol_evidence_written"] += 1
        stats["x64_addrs_touched"].add(x64_addr)
        stats["symbol_matches"] += 1

        # binary_symbols: ensure the ARM mangled form is available as an alias
        # for this x64 function.  When the x64 function has no binary_symbols entry
        # yet we insert one keyed by SOURCE_SYMBOL; when it already has one (from the
        # x64 build's own PDB or another donor) we append the ARM mangled form to its
        # aliases so the worker sees both manglings without losing the existing name.
        # The source label on the row stays whatever the x64 build already had (or
        # SOURCE_SYMBOL when we inserted), because the row's source says where the
        # *function name* came from, and the mangled aliases are just extra spellings.
        alias = best["mangled"]
        if alias:
            existing = x64_bs_by_addr.get(x64_addr)
            existing_aliases = (existing.get("aliases") or "").strip() if existing else ""
            if existing_aliases:
                # Append, de-duplicating against what is already there.
                parts = [p.strip() for p in re.split(r"[;,]", existing_aliases) if p.strip()]
            else:
                parts = []
            if alias not in parts:
                parts.append(alias)
                new_aliases = ", ".join(parts)
                if existing:
                    conn.execute(
                        "UPDATE binary_symbols SET aliases=? WHERE addr=?",
                        (new_aliases, x64_addr))
                    x64_bs_by_addr[x64_addr]["aliases"] = new_aliases
                else:
                    conn.execute(
                        "INSERT INTO binary_symbols"
                        " (addr, name, aliases, kind, module, obj, flags, size, source)"
                        " VALUES (?, ?, ?, 'code', 'mc_arm_014', '', 0, 0, ?)",
                        (x64_addr, best["name"], new_aliases, SOURCE_SYMBOL))
                    x64_bs_by_addr[x64_addr] = {
                        "addr": x64_addr, "name": best["name"],
                        "aliases": new_aliases, "source": SOURCE_SYMBOL,
                        "kind": "code", "module": "mc_arm_014",
                        "obj": "", "flags": 0, "size": 0,
                    }
                stats["symbol_matches_new_bs"] += 1
                stats["x64_addrs_touched"].add(x64_addr)

    # ----------------------------------------------------- vtable class match
    # For each x64 function whose class matches an ARM vtable class, record the
    # ARM method names for that class's slots as additional evidence.  This is
    # weaker than a full name match (different methods can share a class) and is
    # only used to add aliases the x64 build did not already have.
    say("cross-referencing ARM vtable classes to x64 addresses by class")
    for x64_row in x64_funcs:
        x64_addr = x64_row["addr"]
        x64_name = (x64_row["name"] or "").strip()
        if not x64_name:
            continue
        x64_cls = _class_of(x64_name)
        if not x64_cls:
            continue
        slots = arm_vtables.get(x64_cls)
        if not slots:
            continue

        # Record each ARM method in this class as evidence for the x64 function,
        # but only the ones whose method name the x64 function does not already
        # carry (avoid spamming duplicates) and only a capped number per function
        # (the class may be large).
        x64_method = x64_name.split("::")[-1].lower() if "::" in x64_name else ""
        written_here = 0
        for slot in slots[:12]:
            method = slot["method"]
            if not is_real(method):
                continue
            method_tail = method.split("::")[-1].lower() if "::" in method else method.lower()
            if method_tail == x64_method:
                # The x64 function already has this method name; the ARM mangled
                # form is the only new info, and that comes through the symbol
                # path above (same-name match) when the full names agree.
                continue
            reason = ("cross-edition vtable class match: %s slot %d @ mc_arm_014 @%s"
                      % ((slot.get("cls") or x64_cls), slot["slot"], slot["addr"]))
            if slot["mangled"]:
                reason += "  mangled=%s" % slot["mangled"]
            record(conn, x64_addr, method, SOURCE_VTABLE,
                   CONF_VTABLE, why=reason,
                   cls=slot.get("cls") or x64_cls, method=method)
            written_here += 1
            stats["x64_addrs_touched"].add(x64_addr)
            if written_here >= 8:
                break
        if written_here:
            stats["vtable_class_matches"] += 1
            stats["vtable_evidence_written"] += written_here

    conn.commit()

    # Clean up the internal counter before returning.
    stats.pop("_last_changes", None)
    stats["x64_addrs_touched"] = len(stats["x64_addrs_touched"])

    say("done")
    say("  symbol matches (same name in both): %d" % stats["symbol_matches"])
    say("    new binary_symbols rows written: %d" % stats["symbol_matches_new_bs"])
    say("    name_evidence rows written: %d" % stats["symbol_evidence_written"])
    say("  vtable class matches: %d" % stats["vtable_class_matches"])
    say("    vtable name_evidence rows written: %d" % stats["vtable_evidence_written"])
    say("  distinct x64 addresses touched: %d" % stats["x64_addrs_touched"])
    return stats


def main() -> int:
    import sys
    from .cli import _LOG

    arm_conn = store.connect(ARM_CLIENT)
    x64_conn = store.connect(X64_CLIENT)
    try:
        stats = run(x64_conn, arm_conn, progress=_LOG.step)
    finally:
        arm_conn.close()
        x64_conn.close()
    print("---")
    for k, v in stats.items():
        if k == "x64_addrs_touched":
            continue
        print("  %-28s %s" % (k, v))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
