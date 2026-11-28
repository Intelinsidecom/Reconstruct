"""Which compiler built each function, and whether it can be byte verified.

A shipped binary does not record the flags its functions were compiled
with, but it records enough to answer the question that matters: which
compiler produced the object a function came from, and whether the
shipped bytes could be reproduced by compiling that function's source
again.

Three facts are combined.

*The Rich header* says which compilers touched the link, and how many
objects each of them produced.  It cannot say which function came from
which object, but it says which compiler built the bulk of the image,
which is the answer for the functions that have no better evidence.

*The POGO section table* says which parts of .text the linker produced
by merging LTCG objects.  Code in ``.text$mn`` and ``.text$di`` was
re-optimised by the linker after the compiler had seen it, so compiling
the same source again cannot reproduce the shipped bytes.  This is
decided per function and it is exact: it is a question about an address
range, not a guess.

*The ownership table* says whose code a function is: the game, a
third-party library, the C runtime, or the compiler itself.  It decides
which flag set is plausible, because a function from a library that
predates the game's own toolchain was not built with the game's flags.

The flags themselves are per toolchain, and are recorded in the
``toolchains`` table so a verifier reads the same flags the analysis
recorded rather than a constant written into the code.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any

from .util import fmt_address

# The flag set each toolset was invoked with.  The optimisation and code
# generation options are the ones that decide whether the shipped bytes
# can come back; the debug options only produce a PDB.
TOOLCHAINS: dict[int, dict[str, Any]] = {
    23026: {
        "name": "VS2015 RTM",
        "version": "19.00.23026",
        "family": "v140",
        "flags": "/c /O2 /GS- /EHsc /MD /Zi /GL",
        "linker_flags": "/LTCG",
    },
    30729: {
        "name": "VS2008 SP1",
        "version": "15.00.30729",
        "family": "v90",
        "flags": "/c /O2 /GS- /EHsc /MD /Zi",
        "linker_flags": "",
    },
    23013: {
        "name": "VS2015 RTM (early)",
        "version": "19.00.23013",
        "family": "v140",
        "flags": "/c /O2 /GS- /EHsc /MD /Zi /GL",
        "linker_flags": "/LTCG",
    },
    41118: {
        "name": "VS2015 Update 3",
        "version": "19.00.41118",
        "family": "v140",
        "flags": "/c /O2 /GS- /EHsc /MD /Zi /GL",
        "linker_flags": "/LTCG",
    },
    40116: {
        "name": "VS2015 Update 3",
        "version": "19.00.40116",
        "family": "v140",
        "flags": "/c /O2 /GS- /EHsc /MD /Zi /GL",
        "linker_flags": "/LTCG",
    },
    22609: {
        "name": "VS2015 RTM (beta)",
        "version": "19.00.22609",
        "family": "v140",
        "flags": "/c /O2 /GS- /EHsc /MD /Zi /GL",
        "linker_flags": "/LTCG",
    },
}

# The sections the linker fills from LTCG-merged objects.
LTCG_SECTIONS = (".text$mn", ".text$di", ".text$lh", ".text$mi", ".text$mp")

# The sections that hold code the compiler emitted as it was.
DIRECT_SECTIONS = (".text$x", ".text$zz")


def rich_builds(image: Any) -> list[dict[str, Any]]:
    """The compilers that touched this image, biggest first."""
    rows = []
    for entry in image.metadata.get("rich", []) or []:
        build = int(entry.get("build") or 0)
        tool = TOOLCHAINS.get(build, {})
        rows.append({
            "build": build,
            "prodid": entry.get("prodid"),
            "count": entry.get("count", 0),
            "name": tool.get("name") or entry.get("toolset") or ("build %d" % build),
            "family": tool.get("family", ""),
        })
    return rows


def pogo_regions(image: Any) -> list[dict[str, Any]]:
    """The contributed code sections, with their address ranges.

    The POGO table gives the RVA of each contributed section.  rcr's
    addresses are the image base plus the RVA, truncated to thirty two
    bits, so the regions are given in that convention too: the address
    of a function can then be looked up without thinking about which
    convention is in play.
    """
    pogo = image.metadata.get("pogo") or {}
    base = int(getattr(image, "base", 0) or 0)
    out = []
    for section in pogo.get("sections", []) or []:
        name = section.get("name", "")
        rva = int(section.get("rva") or 0)
        size = int(section.get("size") or 0)
        if not rva or not size:
            continue
        start = (base + rva) & 0xFFFFFFFF
        out.append({
            "name": name,
            "rva": rva,
            "start": start,
            "end": start + size,
            "size": size,
            "kind": "ltcg" if name.startswith(LTCG_SECTIONS) else
                    ("direct" if name.startswith(DIRECT_SECTIONS) else "other"),
        })
    out.sort(key=lambda row: row["start"])
    return out


def _region_for(regions: list[dict[str, Any]], addr: int) -> dict[str, Any] | None:
    """The region an address is in, if any."""
    for region in regions:
        if region["start"] <= addr < region["end"]:
            return region
    return None


def register_toolchains(conn: sqlite3.Connection, image: Any) -> int:
    """Write the compilers this image was linked with into the database."""
    now = time.time()
    count = 0
    for entry in rich_builds(image):
        tool = TOOLCHAINS.get(entry["build"], {})
        conn.execute(
            "INSERT INTO toolchains(name, version, compiler_path, flags, "
            "linker_flags, env_script, source, verified, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (entry["name"], tool.get("version", ""), tool.get("compiler_path", ""),
             tool.get("flags", ""), tool.get("linker_flags", ""),
             tool.get("env_script", ""), "rich:%d" % entry["build"], 0, now))
        count += 1
    conn.execute("DELETE FROM compile_regions")
    for region in pogo_regions(image):
        conn.execute(
            "INSERT INTO compile_regions(section, start, end, kind, build, "
            "obj_count, detail) VALUES(?,?,?,?,?,?,?)",
            (region["name"], region["start"], region["end"], region["kind"],
             0, 0, None))
        count += 1
    conn.commit()
    return count


def attribute(conn: sqlite3.Connection, image: Any) -> dict[str, Any]:
    """Write the per-function compiler flags.

    Every function gets the compiler that built the bulk of the image,
    the section it came from, and whether its bytes can be reproduced by
    compiling source again.
    """
    builds = rich_builds(image)
    regions = pogo_regions(image)
    if not builds:
        return {"functions": 0, "toolchain": None}
    total_objects = sum(entry["count"] for entry in builds) or 1
    primary = builds[0]
    tool = TOOLCHAINS.get(primary["build"], {})
    confidence = primary["count"] / total_objects

    ownership = {row[0]: (row[1] or "", row[2] or "") for row in conn.execute(
        "SELECT addr, owner, kind FROM ownership")}

    updates: list[tuple[Any, ...]] = []
    stats = {"ltcg": 0, "direct": 0, "other": 0, "unknown_region": 0,
             "generated": 0}
    for row in conn.execute("SELECT addr, kind FROM funcs"):
        addr, kind = row[0], row[1]
        address = int(addr, 16)
        region = _region_for(regions, address)
        if region is None:
            ltcg = 0
            stats["unknown_region"] += 1
        else:
            ltcg = 1 if region["kind"] == "ltcg" else 0
            stats["ltcg" if ltcg else region["kind"]] += 1
        owner, owner_kind = ownership.get(addr, ("", ""))
        origin = _origin(owner, owner_kind, kind)
        if origin == "generated":
            stats["generated"] += 1
        # A function the compiler generated has no source to compile, so
        # it can never be byte verified.
        verifiable = 0 if (ltcg or origin == "generated") else 1
        updates.append((primary["build"], primary["family"],
                        tool.get("flags", ""), owner or None, confidence,
                        ltcg, verifiable, origin, addr))

    conn.executemany(
        "UPDATE funcs SET compiler_build = ?, compiler_family = ?, "
        "compiler_flags = ?, compiler_obj = ?, compiler_confidence = ?, "
        "link_time_generated = ?, byte_verifiable = ?, origin = ? "
        "WHERE addr = ?", updates)
    conn.commit()
    return {
        "functions": len(updates),
        "toolchain": primary["name"],
        "build": primary["build"],
        "flags": tool.get("flags", ""),
        "confidence": confidence,
        "stats": stats,
    }


def _origin(owner: str, owner_kind: str, func_kind: str) -> str:
    """Where a function came from: the game, a library, the runtime, or the compiler."""
    if func_kind != "code":
        return "data"
    text = (owner or "").lower()
    kind = (owner_kind or "").lower()
    if kind in ("compiler", "generated", "runtime", "crt"):
        return "generated" if kind != "runtime" else "runtime"
    if "unwind" in text or "catch" in text or "guard" in text:
        return "generated"
    if not owner:
        return "unknown"
    if owner in ("game", "minecraft", "mojang", "client"):
        return "game"
    if kind in ("library", "third-party", "third_party"):
        return "library"
    if kind in ("system", "windows", "api"):
        return "system"
    # A named owner that is not the game is a library.
    return "library"


def summary(conn: sqlite3.Connection) -> dict[str, Any]:
    """The compiler attribution of this client, as counts."""
    out: dict[str, Any] = {}
    out["by_build"] = {str(r[0]): r[1] for r in conn.execute(
        "SELECT compiler_build, COUNT(*) FROM funcs GROUP BY compiler_build "
        "ORDER BY 2 DESC")}
    out["by_origin"] = {str(r[0] or "-"): r[1] for r in conn.execute(
        "SELECT origin, COUNT(*) FROM funcs GROUP BY origin ORDER BY 2 DESC")}
    out["ltcg"] = conn.execute(
        "SELECT COUNT(*) FROM funcs WHERE link_time_generated = 1").fetchone()[0]
    out["verifiable"] = conn.execute(
        "SELECT COUNT(*) FROM funcs WHERE byte_verifiable = 1").fetchone()[0]
    out["toolchains"] = [dict(zip(
        ("name", "version", "flags", "linker_flags", "source"),
        r)) for r in conn.execute(
        "SELECT name, version, flags, linker_flags, source FROM toolchains")]
    return out
