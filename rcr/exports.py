"""Read the binary's own export table.

The export table is written by the compiler, and it is the only place a
Windows binary says what its own functions are called.  Nothing is
inferred about it: the names are there, with the addresses they belong
to, and the address is exact.

Two things make this worth reading:

* the names are the compiler's own, so they are the strongest name
  evidence rcr has - stronger than anything recovered by decompiling,
  because they were written before the code was compiled;
* the names say which library a function came from.  A build that
  ships the C++ REST SDK exports its ``web::`` symbols, and a function
  with one of those names is library code and not the game's.

The names are mangled.  ``rcr.demangle`` reverses the part of the
mangling that says which class and namespace a name belongs to, which
is the part that matters here.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import demangle
from .util import as_int_address, fmt_address


def read_exports(exe: Path) -> list[tuple[str, str, str, int]]:
    """The export table of a binary.

    Returns ``(address, mangled, demangled, ordinal)`` for every export,
    with the address in the canonical truncated form the rest of rcr
    uses.
    """
    from .platform import load

    image = load(Path(exe))
    out: list[tuple[str, str, str, int]] = []
    for va, name in sorted(image.exports.items()):
        try:
            addr = fmt_address(as_int_address(va))
        except ValueError:
            continue
        out.append((addr, name, demangle.demangle(name), 0))
    return out


def import_exports(conn: Any, name: str,
                   progress: Any = None) -> dict[str, Any]:
    """Read a client's export table and store it.

    The names are also written to ``binary_symbols`` so that the source
    aligner can use them, but the export table keeps its own row: it is
    evidence of a different kind, and it is worth being able to tell
    where a name came from.
    """
    say = progress or (lambda _message: None)

    row = conn.execute("SELECT exe_path FROM clients WHERE name = ?",
                       (name,)).fetchone()
    if row is None or not row["exe_path"]:
        raise ValueError("client %s is not registered" % name)
    exe = Path(row["exe_path"])

    exports = read_exports(exe)
    say("  %d exports in %s" % (len(exports), exe.name))

    from .store import insert_many

    conn.execute("DELETE FROM exports")
    rows = []
    for addr, mangled, plain, ordinal in exports:
        owner = demangle.namespace_of(plain)
        rows.append((addr, mangled, plain, ordinal, owner))
    insert_many(conn,
                "INSERT OR REPLACE INTO exports(addr, name, demangled, "
                "ordinal, owner) VALUES(?,?,?,?,?)", rows)

    # The names become the client's own names.  A name that came from
    # the client's own PDB is better than an export name, and is kept;
    # a name recovered by decompiling is worse, and is replaced.
    own = {row["addr"] for row in conn.execute(
        "SELECT addr FROM binary_symbols WHERE source IS NULL "
        "OR source = ''")}
    replaced = 0
    written = 0
    names = []
    for addr, mangled, plain, _ordinal in exports:
        if addr in own:
            replaced += 1
            continue
        names.append((addr, plain, "", "code", "export", "export", 0, 0,
                      "export:pe"))
        written += 1
    conn.execute("DELETE FROM binary_symbols WHERE source LIKE 'export:%'")
    insert_many(conn,
                "INSERT OR REPLACE INTO binary_symbols(addr, name, aliases, "
                "kind, module, obj, flags, size, source) "
                "VALUES(?,?,?,?,?,?,?,?,?)", names)
    conn.commit()

    functions = {row["addr"] for row in conn.execute(
        "SELECT addr FROM funcs WHERE kind = 'code'")}
    on_function = sum(1 for addr, _m, _p, _o in exports if addr in functions)
    say("  %d exports name a code function" % on_function)
    say("  %d names written, %d left to the names already there"
        % (written, replaced))
    return {"exports": len(exports), "on_function": on_function,
            "written": written, "kept": replaced}
