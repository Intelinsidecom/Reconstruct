"""Read library markers from another analysis of the same binary.

A function that uses a string only one library uses belongs to that
library: zlib says "incorrect header check", libpng says "Missing PLTE
before IDAT", and no game code says either.  This is the strongest
ownership evidence there is short of the compiler's own name, because
the string is in the library's source and nowhere else.

The markers are found by decompiling the binary and looking for the
strings each library is known by.  Another analysis of the same binary
may have done that already, and the addresses it found are worth
keeping: they are evidence, not guesses, and they are recorded here so
that the work is not thrown away.

The file is a JSON object whose values are lists of addresses::

    {
      "cpprest": ["14001a3f0", "14001a450"],
      "zlib":    ["1403e7670"]
    }

The addresses may be given in any shape: a full virtual address, or
the truncated form the rest of rcr uses.  Either is fine, because the
truncated form is what the database stores.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .util import as_int_address, fmt_address

# The names the marker file may use, and the library each one means.
LIBRARY_NAMES = {
    "cpprest": "cpprest",
    "casablanca": "cpprest",
    "leveldb": "leveldb",
    "level database": "leveldb",
    "raknet": "raknet",
    "jsoncpp": "jsoncpp",
    "json": "jsoncpp",
    "zlib": "zlib",
    "libpng": "libpng",
    "png": "libpng",
    "xbox": "xbox",
    "xbox live": "xbox",
    "xbox sdk": "xbox",
    "mojang": "game",
    "mojang union": "game",
    "minecraft": "game",
    "external": "external",
    "external union": "external",
}


def _library(name: str) -> str:
    """The library a marker file's key means.

    A key may name a library outright ("zlib"), or say which side of
    the line the functions are on ("mojang class-qualified", "external
    union").  The second kind is just as useful: knowing a function is
    the game's own settles a question the linker order cannot.
    """
    text = str(name or "").strip().lower()
    if text in LIBRARY_NAMES:
        return LIBRARY_NAMES[text]
    # A key may end in a qualifier, as "cpprest (strings)" does.
    head = text.split("(")[0].strip()
    if head in LIBRARY_NAMES:
        return LIBRARY_NAMES[head]
    # A key may be a set that was put together, as "mojang_union" is.
    for prefix, owner in (("mojang", "game"), ("minecraft", "game"),
                          ("external", "external")):
        if text.startswith(prefix):
            return owner
    return text


def read_markers(path: Path) -> dict[str, list[str]]:
    """The marker file's contents, as library -> addresses."""
    text = Path(path).read_text(encoding="utf-8")
    raw = json.loads(text)
    if not isinstance(raw, dict):
        raise ValueError("the marker file must hold an object of lists")

    out: dict[str, list[str]] = {}
    for key, value in raw.items():
        if not isinstance(value, list):
            continue
        library = _library(key)
        bucket = out.setdefault(library, [])
        for item in value:
            try:
                addr = fmt_address(as_int_address(item))
            except (ValueError, TypeError):
                continue
            if addr not in bucket:
                bucket.append(addr)
    return out


def import_markers(conn: Any, path: Path,
                   progress: Any = None) -> dict[str, Any]:
    """Read a marker file and store what it says."""
    say = progress or (lambda _message: None)

    markers = read_markers(path)
    rows: list[tuple[Any, ...]] = []
    for library, addresses in sorted(markers.items()):
        say("  %-10s %d addresses" % (library, len(addresses)))
        for addr in addresses:
            rows.append((addr, library, "marker file %s" % Path(path).name))

    from .store import insert_many

    conn.execute("DELETE FROM library_markers")
    insert_many(conn,
                "INSERT OR REPLACE INTO library_markers(addr, library, "
                "evidence) VALUES(?,?,?)", rows)
    conn.commit()

    functions = {row["addr"] for row in conn.execute(
        "SELECT addr FROM funcs WHERE kind = 'code'")}
    on_function = sum(1 for addr, _lib, _why in rows if addr in functions)
    say("  %d markers name a code function" % on_function)
    return {"libraries": len(markers), "markers": len(rows),
            "on_function": on_function}
