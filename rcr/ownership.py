"""Who owns each function: the game, or a library.

The residual list is only useful if it says what kind of work each
function needs.  A function that belongs to a third-party library and
was changed by Mojang is a different job from a function that belongs
to the game, and the agent that does the work needs to know which.

The evidence is gathered from four places, strongest first:

``export``
    The binary's own export table names the function exactly.  It is
    the compiler's own word for it, and nothing can be more certain.

``marker``
    The function uses a string that only that library uses.  zlib says
    "incorrect header check"; libpng says "Missing PLTE before IDAT".
    No game code says those.

``name``
    A reference build called the function by a library name: a
    ``leveldb::`` method, a ``RakNet::`` method, a ``png_`` function.

``region``
    The linker put the library's code together, so a function between
    two of that library's functions belongs to it too.  This is the
    weakest evidence and is recorded as such.

How the answer is used
----------------------
``minecraft``
    The function belongs to the game.  This is the work that matters.

``<library>``
    The function belongs to a third-party library.

``unknown``
    Nothing says who owns it.  It is counted with the game, because
    that is where the work has to start.
"""

from __future__ import annotations

import collections
import json
import re
from typing import Any, Iterable

from .util import as_int_address, fmt_address, loads

# The upstream library trees and the library each one is.  A function
# matched to one of these trees is stock library code: it needs no
# work, because the source is already known.
LIBRARY_TREES = {
    "zlib-1.2.7": "zlib",
    "libpng-1.5.13": "libpng",
    "cpprestsdk-2.6.0": "cpprest",
    "leveldb-1.18": "leveldb",
    "jsoncpp-1.7.7": "jsoncpp",
    "jsoncpp-1.4.0": "jsoncpp",
}

# Some trees hold more than one library.  The Xbox Live SDK ships the
# C++ REST SDK and its task library alongside its own headers, so the
# library is decided by where in the tree the file sits.
PATH_OWNER = (
    ("cpprest/", "cpprest"),
    ("pplx/", "cpprest"),
    ("xsapi/", "xbox"),
    ("xim/", "xbox"),
    ("winrt/", "xbox"),
)


def library_of(tree: str, rel: str) -> str:
    """The library a tree/file pair belongs to."""
    owner = LIBRARY_TREES.get(tree)
    if owner:
        return owner
    path = (rel or "").replace("\\", "/").lstrip("./")
    for prefix, name in PATH_OWNER:
        if path.startswith(prefix):
            return name
    return ""

# The game tree.  A function matched to it is Minecraft's own code.
GAME_TREES = ("mcpe", "Minecraft", "minecraft")

# The namespace each library owns.  A qualified name that starts with
# one of these belongs to that library.
#
# The mapping is deliberately narrow.  ``Windows``, ``Platform`` and
# ``Microsoft`` are NOT libraries: they are the WinRT runtime, whose
# names the game's own code uses as well - a function called
# ``Windows::Storage::IStorageItem::Path::get`` is Minecraft talking to
# the filesystem, not the Xbox Live SDK.  Mapping them to a library put
# a stretch of the game under the Xbox name and left the library's real
# residual looking smaller than it was.
#
# ``Concurrency`` is the task library the C++ REST SDK is built on, and
# its headers are in that SDK's tree, so it belongs there.
NAMESPACE_OWNER = {
    "web": "cpprest",
    "pplx": "cpprest",
    "utility": "cpprest",
    "Concurrency": "cpprest",
    "leveldb": "leveldb",
    "RakNet": "raknet",
    "Json": "jsoncpp",
    "xbox": "xbox",
    "Xbl": "xbox",
}

# The C libraries have no namespace, so their names are matched by
# their first word.
C_OWNER = (
    (re.compile(r"^png_[A-Za-z0-9_]+$"), "libpng"),
    (re.compile(r"^(inflate|inflate_|inflateInit|inflateEnd|inflateCopy|"
                r"inflateGetHeader|inflateSync|inflateSyncPoint|"
                r"inflatePrime|inflateValidate|inflateUndermine|"
                r"deflate|deflate_|deflateInit|deflateEnd|deflateCopy|"
                r"deflateParams|deflateTune|deflateBound|deflatePending|"
                r"deflateReset|deflateSetDictionary|deflateGetDictionary|"
                r"deflatePrime|deflateSetHeader|compress|compress2|"
                r"compressBound|uncompress|gz[a-zA-Z0-9_]*|"
                r"crc32|crc32_combine|adler32|adler32_combine|"
                r"zlibVersion|zlibCompileFlags|zError|inflateBack|"
                r"inflateBackInit|inflateBackEnd|deflateSetDictionary)"),
     "zlib"),
)

# The strings each library is known by.  A function that uses one of
# them belongs to that library: the sentence is in the library's source
# and nowhere else.
MARKERS: dict[str, tuple[str, ...]] = {
    "libpng": (
        "Application built with libpng",
        "libpng error",
        "libpng version",
        "Unknown compression method in IHDR",
        "Unknown interlace method in IHDR",
        "Invalid color type/bit depth combination in IHDR",
        "Missing PLTE before IDAT",
        "Missing IHDR before IDAT",
        "Invalid IHDR chunk",
        "Out of place IHDR",
        "Incorrect IEND chunk length",
        "Duplicate PLTE chunk",
        "Invalid IHDR data",
    ),
    "zlib": (
        "incorrect header check",
        "unknown compression method",
        "invalid block type",
        "invalid stored block lengths",
        "invalid distance too far back",
        "need dictionary",
        "stream end",
        "buffer error",
        "unknown header flags set",
        "incorrect data check",
        "incorrect length check",
    ),
    "leveldb": (
        "Repaired leveldb",
        "CURRENT file does not end with newline",
        "Current memtable full; waiting",
        "leveldb::",
    ),
    "raknet": (
        "UNASSIGNED_RAKNET_GUID",
        "RakNet",
        "RakPeer",
    ),
    "jsoncpp": (
        "jsoncpp",
        "JsonCpp",
        "Json::Value",
    ),
    "cpprest": (
        "web::http",
        "cpprestsdk",
        "Casablanca",
    ),
    "xbox": (
        "Xbl",
        "Xbox Live",
    ),
}

# How far from a known library function a function may be and still be
# called part of that library.  The linker put each library's code in
# one place, so a function near that place is very likely from the same
# library; a function far away is not.
OWNER_RADIUS = 0x4000

# How far a library's stretch of the image reaches past its own last
# known function, to catch the functions that sit just outside the ones
# that are known.
OWNER_MARGIN = 0x800

# The strongest evidence is worth more than the weakest.
TIER_EXACT = "exact"
TIER_LIKELY = "likely"

KIND_GAME = "game"
KIND_LIBRARY = "library"
KIND_UNKNOWN = "unknown"

# The libraries whose code is distinctive enough to say "the function
# next to this one is from the same library".  The Windows and X-Box
# runtime is not: its names are everywhere, and so is its code, and
# saying "the function next to this one is also X-Box" would swallow
# the game's own code.
TERRITORY_OWNERS = ("cpprest", "leveldb", "raknet", "jsoncpp", "libpng",
                    "zlib")


def owner_of_name(name: str) -> str:
    """The library a qualified name belongs to, or an empty string."""
    if not name:
        return ""
    text = name.strip()
    for prefix in ("public:", "private:", "protected:"):
        if text.startswith(prefix):
            text = text[len(prefix):].strip()
    if text.startswith("`") or text.startswith("?"):
        return ""
    parts = [part for part in text.split("::") if part]
    if len(parts) >= 2:
        owner = NAMESPACE_OWNER.get(parts[0])
        if owner:
            return owner
    leaf = parts[-1] if parts else text
    if not leaf or " " in leaf:
        return ""
    for pattern, owner in C_OWNER:
        if pattern.match(leaf):
            return owner
    return ""


def _marker_owner(texts: Iterable[str]) -> tuple[str, str] | None:
    """The library a set of strings belongs to, and the string that says so."""
    for text in texts:
        for owner, markers in MARKERS.items():
            for marker in markers:
                if marker in text:
                    return owner, marker
    return None


def _territories(anchors: dict[str, list[int]]) -> list[tuple[int, int, str]]:
    """The stretches of the image that belong to a library.

    The linker put each library's code in one place, so a function
    between two of that library's functions belongs to it too.  That is
    the rule, and it is a much better rule than "near a library
    function": a single library function stranded among the game's code
    says nothing about its neighbours, while a run of them says
    everything about the code between them.

    A run is broken where the gap between two of the library's own
    functions is too large to be the same piece of code.  Each run is
    then extended a little at each end, to catch the functions that sit
    just outside the ones that are known.

    A library with several places - the C++ REST SDK has its JSON code
    in one stretch and its HTTP code in another - simply gets several
    stretches.
    """
    out: list[tuple[int, int, str]] = []
    for owner, rvas in anchors.items():
        if owner not in TERRITORY_OWNERS:
            continue
        ordered = sorted(rvas)
        start = previous = ordered[0]
        for rva in ordered[1:]:
            if rva - previous > OWNER_RADIUS:
                out.append((start - OWNER_MARGIN, previous + OWNER_MARGIN,
                            owner))
                start = rva
            previous = rva
        out.append((start - OWNER_MARGIN, previous + OWNER_MARGIN, owner))
    out.sort()
    return out


def _owner_at(territories: list[tuple[int, int, str]], rva: int) -> str:
    """The owner of the stretch of the image this address sits in."""
    import bisect

    if not territories:
        return ""
    keys = [item[0] for item in territories]
    position = bisect.bisect_right(keys, rva) - 1
    if position < 0:
        return ""
    low, high, owner = territories[position]
    if low <= rva <= high:
        return owner
    return ""


def classify(conn: Any, progress: Any = None) -> dict[str, Any]:
    """Work out who owns every function and write the answer down."""
    say = progress or (lambda _message: None)

    # --- the anchors -----------------------------------------------------------
    # An anchor is a function whose owner is known for certain.
    anchors: dict[str, list[int]] = collections.defaultdict(list)
    reasons: dict[str, tuple[str, str]] = {}

    def _anchor(addr: str, owner: str, kind: str, why: str) -> None:
        try:
            rva = as_int_address(addr) - _base(conn)
        except ValueError:
            return
        anchors[owner].append(rva)
        reasons.setdefault(addr, (owner, kind + ": " + why))

    # The export table is the compiler's own word.
    for row in conn.execute("SELECT addr, demangled FROM exports"):
        owner = owner_of_name(row["demangled"] or "")
        if owner:
            _anchor(row["addr"], owner, KIND_LIBRARY, "export")

    # A function matched to an upstream library tree is stock library code.
    # Only the strong bands count.  A "file" band says "this file probably
    # holds it", which is a guess about a file and not proof that the code
    # is the library's: the game and the library use the same words, and
    # a file-level guess on the wrong library would put a radius of game
    # code under the library's name.
    for row in conn.execute(
            "SELECT addr, tree, rel FROM alignments WHERE tree IS NOT NULL "
            "AND band IN ('auto', 'candidate')"):
        owner = library_of(row["tree"], row["rel"])
        if owner:
            _anchor(row["addr"], owner, KIND_LIBRARY, "matched %s" % row["tree"])

    # A library's own words.
    for row in conn.execute(
            "SELECT addr, strings FROM funcs WHERE kind = 'code' "
            "AND strings NOT IN ('', '[]')"):
        found = _marker_owner(loads(row["strings"] or "[]"))
        if found:
            _anchor(row["addr"], found[0], KIND_LIBRARY, "marker %r" % found[1])

    # A reference build's name for the function.
    for row in conn.execute(
            "SELECT addr, name FROM binary_symbols WHERE name IS NOT NULL "
            "AND name <> ''"):
        owner = owner_of_name(row["name"])
        if owner:
            _anchor(row["addr"], owner, KIND_LIBRARY, "name %s" % row["name"])

    # Markers found by another analysis of this binary.  A function that
    # uses a string only one library uses belongs to that library, and
    # the marker file knows where they are.
    #
    # The file may also say that a function is the game's own, or that
    # it belongs to some library that is not one of the ones tracked
    # here.  Those are answers too, and they settle a function that the
    # linker order alone would leave in doubt.
    marked_game: set[str] = set()
    marked_external: set[str] = set()
    for row in conn.execute("SELECT addr, library FROM library_markers"):
        owner = row["library"]
        if owner == "game":
            marked_game.add(row["addr"])
            continue
        if owner == "external":
            marked_external.add(row["addr"])
            continue
        _anchor(row["addr"], owner, KIND_LIBRARY, "library marker")

    say("  %d functions carry library evidence" % len(reasons))

    points = _territories(anchors)
    rows: list[tuple[Any, ...]] = []
    counts: collections.Counter = collections.Counter()
    for row in conn.execute("SELECT addr FROM funcs WHERE kind = 'code'"):
        addr = row["addr"]
        try:
            rva = as_int_address(addr) - _base(conn)
        except ValueError:
            continue
        found = reasons.get(addr)
        if found is not None:
            owner, why = found
            kind = KIND_LIBRARY
            tier = TIER_EXACT
        elif addr in marked_external:
            owner = "external"
            kind = KIND_LIBRARY
            tier = TIER_EXACT
            why = "external marker"
        elif addr in marked_game:
            owner = ""
            kind = KIND_GAME
            tier = TIER_EXACT
            why = "game marker"
        else:
            owner = _owner_at(points, rva)
            kind = KIND_LIBRARY if owner else KIND_UNKNOWN
            tier = TIER_LIKELY if owner else ""
            why = "in %s code" % owner if owner else ""
        rows.append((addr, owner, kind, tier, why))
        counts[(kind, owner or "-")] += 1

    conn.execute("DELETE FROM ownership")
    from .store import insert_many
    insert_many(conn,
                "INSERT INTO ownership(addr, owner, kind, tier, evidence) "
                "VALUES(?,?,?,?,?)", rows)
    conn.commit()

    # How each owner divides up between the bands says what work is
    # left: a library function that is still residual is a library
    # Mojang changed, and a game function that is still residual is
    # the game's own work.
    bands: dict[str, collections.Counter] = collections.defaultdict(
        collections.Counter)
    for row in conn.execute(
            "SELECT o.kind, o.owner, a.band FROM ownership o "
            "JOIN alignments a ON a.addr = o.addr"):
        key = "%s/%s" % (row["kind"], row["owner"] or "-")
        bands[key][row["band"] or "none"] += 1

    summary = {
        "functions": len(rows),
        "by_owner": {("%s/%s" % (kind, owner)): count
                     for (kind, owner), count in sorted(counts.items())},
        "bands": {name: dict(counter) for name, counter in bands.items()},
        "radius": OWNER_RADIUS,
    }
    say("  ownership written for %d functions" % len(rows))
    for name, counter in sorted(summary["bands"].items()):
        say("    %-24s %s" % (name, dict(counter)))
    return summary


def _base(conn: Any) -> int:
    """The address the image is based at, so RVAs can be compared."""
    row = conn.execute("SELECT value FROM meta WHERE key = 'base'").fetchone()
    if row is None:
        return 0
    try:
        return int(json.loads(row["value"]))
    except (ValueError, TypeError):
        return 0
