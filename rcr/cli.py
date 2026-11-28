"""The rcr command line.

    rcr client add <name> <exe>       register a shipped client binary
    rcr analyze <name>                recover functions and evidence from it
    rcr index <name>                  index the reference source trees
    rcr align <name>                  match binary functions to source
    rcr report <name>                 write the alignment report
    rcr toolchain fetch               fetch and verify the exact compiler

Every step writes to work/<name>/rcr.db, so the steps can be run in any
order and any step can be repeated without losing the others.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from . import store
from .util import (ROOT, WORKSPACE, as_int_address, client_dir, dumps, ensure,
                   fmt_address, out_dir, write_json)
from .workflow.match import (
    claim_function, check_function, submit_function,
    list_candidates, get_function_info, release_function
)
from .workflow.focus import (
    lock_focus, add_note, release_focus, list_focus
)

DEFAULT_TREES = ("rbxsrc2016", "Roblox [2017]")

# The upstream third-party libraries rcr knows how to match.  Each one
# is a tree of stock source: a function that matches one of them is
# stock library code, and the work left over in that library is the
# part Mojang changed.
LIBRARY_TREES = (
    "zlib-1.2.7",
    "libpng-1.5.13",
    "cpprestsdk-2.6.0",
    "leveldb-1.18",
    "jsoncpp-1.7.7",
)

# The tree that carries a vendored copy of zlib.  The binary embeds
# zlib 1.2.7 and the tree carries 1.2.13, so the vendored copy is not
# the reference for it and must not be indexed as one.
EXCLUDED_PATHS = ("handheld/project/uwp/zlib/zlib-1.2.13",)


def _say(message: str) -> None:
    print(message, flush=True)


class _CliLogger:
    """A logger that writes to the screen.

    The library's functions take a logger so that they can report what
    they are doing.  On the command line that logger is the screen:
    the same words, in the same order, with nothing extra.
    """

    def __init__(self, echo: Any = None) -> None:
        self.echo = echo or _say

    def step(self, message: str) -> None:
        self.echo(message)

    def info(self, message: str) -> None:
        self.echo(message)

    def warn(self, message: str) -> None:
        self.echo("WARNING: %s" % message)

    def error(self, message: str) -> None:
        self.echo("ERROR: %s" % message)

    def progress(self, what: str, done: int, total: int,
                 every: int = 100, extra: str = "") -> None:
        if total:
            percent = int(done * 100 / total)
        else:
            percent = 100
        line = "  %s: %d/%d (%d%%)" % (what, done, total, percent)
        if extra:
            line += "  %s" % extra
        self.echo(line)

    def __call__(self, message: str) -> None:
        self.step(message)

    def close(self) -> None:
        pass


#: The logger the command line uses.
_LOG = _CliLogger()


# --- client -----------------------------------------------------------------------


def cmd_client_add(args: argparse.Namespace) -> int:
    """Register a client binary: hash it, note where it came from."""
    exe = Path(args.exe).resolve()
    if not exe.is_file():
        _say("no such file: %s" % exe)
        return 2
    raw = exe.read_bytes()
    conn = store.connect(args.name)
    conn.execute(
        "INSERT INTO clients(name, exe, exe_path, sha256, size, arch, analyzed_at) "
        "VALUES(?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
        "exe=excluded.exe, exe_path=excluded.exe_path, sha256=excluded.sha256, "
        "size=excluded.size",
        (args.name, exe.name, str(exe), hashlib.sha256(raw).hexdigest(),
         len(raw), args.arch or "", 0.0),
    )
    # A shipped build with symbols: the PDB travels with it and is read
    # during analyze. Skipping it would throw away half the match power.
    pdb = Path(args.pdb).resolve() if args.pdb else None
    if pdb is not None:
        if not pdb.is_file():
            _say("no such pdb: %s" % pdb)
            return 2
        store.set_json(conn, "pdb_path", str(pdb))
    conn.commit()
    _say("client %s: %s" % (args.name, exe))
    _say("  size   %d bytes" % len(raw))
    _say("  sha256 %s" % hashlib.sha256(raw).hexdigest())
    if pdb is not None:
        _say("  pdb    %s" % pdb)
    conn.close()
    return 0


def cmd_client_list(args: argparse.Namespace) -> int:
    conn = store.connect("__list__")
    rows = list(conn.execute("SELECT name, exe, size, analyzed_at FROM clients"))
    conn.close()
    if not rows:
        _say("no clients registered")
        return 0
    for row in rows:
        _say("%-20s %-32s %10d bytes" % (row["name"], row["exe"], row["size"] or 0))
    return 0


# --- analyze ----------------------------------------------------------------------


def cmd_analyze(args: argparse.Namespace) -> int:
    """Recover functions, evidence and the call graph from the binary."""
    from .analyze import analyse
    from .platform import load

    conn = store.connect(args.name)
    row = conn.execute("SELECT exe_path FROM clients WHERE name = ?",
                       (args.name,)).fetchone()
    if row is None or not row["exe_path"]:
        _say("client %s is not registered; run 'rcr client add' first" % args.name)
        return 2
    exe = Path(row["exe_path"])

    _say("loading %s" % exe)
    started = time.time()
    image = load(exe)
    _say("  %s %s, base %#x, %d bytes of code"
         % (image.kind, image.arch, image.base, len(image.text_bytes)))

    result = analyse(image, progress=_LOG.step)
    rows = result["functions"]
    classes = result["classes"]
    meta = result["meta"]

    _say("writing %d functions" % len(rows))
    # The database can always be rebuilt from the binary, so durability is
    # turned off for the bulk write and restored afterwards. This is the
    # difference between a two minute write and a ten minute one.
    conn.execute("PRAGMA synchronous=OFF")
    conn.execute("DELETE FROM funcs")
    conn.execute("DELETE FROM edges")
    conn.execute("DELETE FROM rtti_classes")

    func_sql = (
        "INSERT INTO funcs(addr, size, kind, unit, shape, bytes, calls, branches, "
        "cconv, relocs, call_targets, external_calls, imports, strings, data_refs, "
        "global_reads, global_writes, virtual_slots, stack_args, this_reads, "
        "this_writes, constants, siblings, file_refs, func_names, rtti) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")

    def func_values(item: dict[str, Any]) -> tuple[Any, ...]:
        return (
            item["addr"], item["size"], item["kind"], item["unit"], item["shape"],
            item.get("bytes", ""),
            item["calls"], item["branches"], item["cconv"],
            dumps(item["relocs"]), dumps(item["call_targets"]),
            dumps(item["external_calls"]), dumps(item["imports"]),
            dumps(item["strings"]), dumps(item["data_refs"]),
            dumps(item["global_reads"]), dumps(item["global_writes"]),
            dumps(item["virtual_slots"]), dumps(item["stack_args"]),
            dumps(item["this_reads"]), dumps(item["this_writes"]),
            dumps(item["constants"]), dumps(item["siblings"]),
            dumps(item["file_refs"]), dumps(item["func_names"]),
            dumps(item["rtti"]),
        )

    store.insert_many(conn, func_sql, (func_values(item) for item in rows))

    edge_rows: list[tuple[Any, ...]] = []
    for item in rows:
        for target in item["call_targets"]:
            edge_rows.append((item["addr"], target))
    store.insert_many(conn, "INSERT OR IGNORE INTO edges(src, dst) VALUES(?,?)",
                      edge_rows)

    class_rows = []
    for entry in classes:
        class_rows.append((entry["full_name"], entry["namespace"],
                           dumps(entry["bases"]), fmt_address(entry["vtable"]),
                           dumps([fmt_address(slot) for slot in entry["slots"]]),
                           0))
    store.insert_many(conn,
                      "INSERT OR REPLACE INTO rtti_classes(name, namespace, bases, "
                      "vftable, funcs, in_source) VALUES(?,?,?,?,?,?)", class_rows)

    store.set_json(conn, "meta", meta)
    store.set_json(conn, "analysis_seconds", round(time.time() - started, 2))
    conn.execute("UPDATE clients SET analyzed_at = ? WHERE name = ?",
                 (time.time(), args.name))
    conn.commit()
    conn.execute("PRAGMA synchronous=NORMAL")

    from collections import Counter
    kinds = Counter(item["kind"] for item in rows)
    _say("done in %.1fs" % (time.time() - started))
    _say("  functions: %d" % len(rows))
    for kind, count in kinds.most_common():
        _say("    %-10s %d" % (kind, count))
    _say("  classes:   %d" % len(classes))
    conn.close()
    return 0


# --- index ------------------------------------------------------------------------


def _tree_list(args: argparse.Namespace) -> list[tuple[str, Path]]:
    """The reference trees to index, from the command line or the defaults.

    The upstream library trees under ``libs/`` are added when they are
    there: a stock library that the binary embeds is worth matching,
    because the difference between what matched and what did not is
    exactly the part of the library that was changed.
    """
    out: list[tuple[str, Path]] = []
    for spec in getattr(args, "tree", None) or []:
        name, _, path = spec.partition("=")
        if not path:
            name, path = Path(name).name, name
        out.append((name, Path(path).resolve()))
    if not out:
        base = ROOT.parent
        for name in DEFAULT_TREES:
            candidate = base / name
            if candidate.is_dir():
                out.append((name, candidate))
    # The upstream libraries are indexed whenever they are here, even
    # when the game trees were named on the command line: a stock
    # library that the binary embeds is worth matching, because the
    # difference between what matched and what did not is exactly the
    # part of the library that was changed.
    known = {name for name, _path in out}
    for name in LIBRARY_TREES:
        candidate = ROOT / "libs" / name
        if name not in known and candidate.is_dir():
            out.append((name, candidate))
    return out


def cmd_index(args: argparse.Namespace) -> int:
    """Index the reference source trees."""
    from .source.index import write_index

    trees = _tree_list(args)
    if not trees:
        _say("no reference trees found; pass --tree name=path")
        return 2
    conn = store.connect(args.name)

    # The trees already indexed are kept, unless the caller asks for a
    # clean slate.  Indexing one more library should not throw away the
    # game tree.
    if not getattr(args, "replace", False):
        existing = store.get_json(conn, "trees", []) or []
        known = {name for name, _path in trees}
        for name, path in existing:
            if name not in known:
                trees.append((name, Path(path)))
    else:
        trees = _tree_list(args)

    exclude = list(EXCLUDED_PATHS) + list(getattr(args, "exclude", None) or [])

    _say("indexing %d trees" % len(trees))
    started = time.time()
    counts = write_index(conn, trees, progress=_say, exclude=exclude)
    store.set_json(conn, "trees", [[name, str(path)] for name, path in trees])
    store.set_json(conn, "excluded", exclude)
    conn.commit()
    _say("indexed %d files, %d symbols, %d literals in %.1fs"
         % (counts["files"], counts["symbols"], counts["literals"],
            time.time() - started))
    conn.close()
    return 0


# --- align ------------------------------------------------------------------------


def cmd_align(args: argparse.Namespace) -> int:
    """Match binary functions to reference source."""
    from .source.align import align

    conn = store.connect(args.name)
    _say("aligning")
    started = time.time()
    result = align(conn, progress=_say)
    conn.commit()
    _say("done in %.1fs" % (time.time() - started))
    _say("  functions: %d" % result["functions"])
    for band, count in sorted(result["bands"].items()):
        _say("    %-10s %d" % (band, count))
    _say("  source symbols matched: %d" % result["symbols_matched"])
    conn.close()
    return 0


# --- pdb --------------------------------------------------------------------------


def cmd_pdb(args: argparse.Namespace) -> int:
    """Read names out of a shipped PDB and store them for the aligner.

    The names are the compiler's own, so they are stronger evidence than
    anything recovered from the binary alone. A build with a PDB needs no
    reference source to be matched at all.

    The PDB can be given as the file itself or as the symbol table
    Ghidra exports beside it.  The exported table holds the same names
    in text, and it is a great deal quicker to read than a symbol
    stream.
    """
    from . import pdb as pdb_reader
    from . import pseudo as pseudo_reader

    conn = store.connect(args.name)
    row = conn.execute("SELECT exe, exe_path FROM clients WHERE name = ?",
                       (args.name,)).fetchone()
    if row is None or not row["exe_path"]:
        _say("client %s is not registered; run 'rcr client add' first"
             % args.name)
        conn.close()
        return 2
    exe = Path(row["exe_path"])

    symbols: list[dict[str, Any]]
    started = time.time()
    if args.symbols:
        symbol_path = Path(args.symbols)
        if not symbol_path.is_file():
            _say("no such symbol table: %s" % symbol_path)
            conn.close()
            return 2
        _say("reading %s" % symbol_path)
        found = pseudo_reader.load_symbols(symbol_path)
        symbols = [{"addr": addr, "name": name, "aliases": [],
                    "kind": "code", "module": args.name, "obj": "",
                    "flags": 0, "size": 0}
                   for addr, name in found.items()]
    else:
        pdb_path = Path(args.pdb) if args.pdb else pdb_reader.find_pdb(exe)
        if pdb_path is None:
            _say("no PDB found for %s; pass --pdb <path> or --symbols <path>"
                 % exe)
            conn.close()
            return 2
        _say("reading %s" % pdb_path)
        symbols = pdb_reader.read_symbols(pdb_path, exe)
    _say("  %d named addresses in %.1fs" % (len(symbols), time.time() - started))

    functions = {row["addr"] for row in conn.execute(
        "SELECT addr FROM funcs WHERE kind = 'code'")}
    named = {fmt_address(as_int_address(item["addr"]))
             for item in symbols}
    _say("  %d of %d code functions have a name"
         % (len(functions & named), len(functions)))
    rows = [(fmt_address(as_int_address(item["addr"])), item["name"],
             dumps(item["aliases"]),
             item["kind"], item["module"], item["obj"], item["flags"],
             item["size"], "") for item in symbols]
    # The PDB's own names replace what was there.  The names from the
    # export table are the compiler's too, and are kept: the PDB is
    # the better source, and the export table is the only one that
    # names a function the PDB does not.
    conn.execute("DELETE FROM binary_symbols WHERE source IS NULL "
                 "OR source = ''")
    from .store import insert_many
    insert_many(conn,
                "INSERT OR REPLACE INTO binary_symbols(addr, name, aliases, "
                "kind, module, obj, flags, size, source) VALUES(?,?,?,?,?,?,?,?,?)",
                rows)
    if args.symbols:
        store.set_json(conn, "pdb_path", str(args.symbols))
    conn.commit()
    conn.close()
    return 0


# --- cross ------------------------------------------------------------------------


def cmd_cross(args: argparse.Namespace) -> int:
    """Match target functions against a reference binary that has symbols.

    Use it when the shipped build lost its PDB but another build of the
    same program kept one.  Every function that matches carries the
    reference's name into the target, which is what the source aligner
    eats.
    """
    from . import xmatch

    references: list[tuple[str, Any]] = []
    conn = store.connect(args.name)
    for spec in args.ref:
        ref, _, override = spec.partition("=")
        if not override:
            override = ""
        ref_conn = store.connect(ref)
        labels = {}
        labels["exe"] = ref_conn.execute(
            "SELECT exe_path FROM clients WHERE name = ?", (ref,)).fetchone()
        if labels["exe"] is None:
            _say("reference %s is not registered; run 'rcr client add' first"
                 % ref)
            ref_conn.close()
            conn.close()
            return 2
        references.append((ref, ref_conn))

    _say("cross matching %s against %s"
         % (args.name, ", ".join(name for name, _ in references)))
    started = time.time()
    result = xmatch.cross(conn, references, progress=_say)
    conn.close()
    for ref_conn in (item[1] for item in references):
        ref_conn.close()
    _say("done in %.1fs" % (time.time() - started))
    _say("  target functions: %d" % result["targets"])
    _say("  matches: %d (%d named)" % (result["matches"], result["named"]))
    for band, count in sorted(result["bands"].items()):
        _say("    %-10s %d" % (band, count))
    _say("run 'rcr align %s' to let the source aligner use these names"
         % args.name)
    return 0


# --- pseudo ----------------------------------------------------------------------


def cmd_pseudo(args: argparse.Namespace) -> int:
    """Match functions through their decompiled pseudocode.

    The instruction shape of a function changes completely when the
    optimiser changes, so two builds of the same source function often
    share no instruction sequence at all.  What does survive is the logic,
    and the decompiled C is where the logic is written down.  This command
    reads a decompilation in, matches the target against a reference
    binary through it, and carries the reference's names across.
    """
    from . import pseudocross

    conn = store.connect(args.name)
    try:
        if args.pseudo_command == "import":
            started = time.time()
            count = pseudocross.import_pseudo(conn, args.path, progress=_say)
            _say("imported %d functions in %.1fs" % (count, time.time() - started))
            return 0

        if args.ref == args.name:
            # Matching a build against itself says nothing, and the
            # matches it produces look like real ones.
            _say("the reference must be a different client")
            return 2

        ref_conn = store.connect(args.ref)
        authority_conn = None
        try:
            authority = getattr(args, "authority", "") or ""
            if authority and authority != args.ref:
                authority_conn = store.connect(authority)
            started = time.time()
            result = pseudocross.run(conn, ref_conn, args.name, args.ref,
                                      progress=_say,
                                      authority_conn=authority_conn,
                                      authority_client=authority)
        finally:
            if authority_conn is not None:
                authority_conn.close()
            ref_conn.close()
        _say("done in %.1fs" % (time.time() - started))
        _say("  matches: %d (%d named)" % (result["matches"], result["named"]))
        for band, count in sorted(result.get("bands", {}).items()):
            _say("    %-10s %d" % (band, count))
        _say("run 'rcr align %s' to let the source aligner use these names"
             % args.name)
        return 0
    finally:
        conn.close()


# --- exports ---------------------------------------------------------------------


def cmd_exports(args: argparse.Namespace) -> int:
    """Read the binary's own export table.

    The export table is written by the compiler, so every name in it is
    the real name of the function at that address.  It is also the only
    place the binary says which library its functions came from: a
    build that ships the C++ REST SDK exports its ``web::`` symbols.
    """
    from . import exports

    conn = store.connect(args.name)
    try:
        started = time.time()
        result = exports.import_exports(conn, args.name, progress=_say)
    except ValueError as error:
        _say(str(error))
        conn.close()
        return 2
    _say("done in %.1fs" % (time.time() - started))
    _say("  exports: %d" % result["exports"])
    _say("  naming a code function: %d" % result["on_function"])
    _say("  names written: %d" % result["written"])
    _say("run 'rcr align %s' to let the source aligner use these names"
         % args.name)
    conn.close()
    return 0


# --- markers ---------------------------------------------------------------------


def cmd_mark(args: argparse.Namespace) -> int:
    """Read library markers from another analysis of the same binary.

    A function that uses a string only one library uses belongs to that
    library.  The addresses may have been found by another pass over
    the same binary; they are evidence rather than guesses, and they
    are what tells the ownership classifier where each library's code
    is.
    """
    from . import markers

    conn = store.connect(args.name)
    try:
        result = markers.import_markers(conn, Path(args.file), progress=_say)
    except (OSError, ValueError) as error:
        _say(str(error))
        conn.close()
        return 2
    _say("  libraries: %d" % result["libraries"])
    _say("  markers: %d" % result["markers"])
    _say("  naming a code function: %d" % result["on_function"])
    _say("run 'rcr own %s' to use them" % args.name)
    conn.close()
    return 0


# --- ownership -------------------------------------------------------------------


def cmd_own(args: argparse.Namespace) -> int:
    """Say who wrote each function: the game, or a library.

    The residual list is only useful if it says what kind of work each
    function needs.  A function that belongs to a third-party library
    and was changed by Mojang is a different job from a function that
    belongs to the game.
    """
    from . import ownership

    conn = store.connect(args.name)
    started = time.time()
    result = ownership.classify(conn, progress=_say)
    _say("done in %.1fs" % (time.time() - started))
    _say("  functions: %d" % result["functions"])
    for key, count in sorted(result["by_owner"].items(),
                             key=lambda item: -item[1]):
        _say("    %-28s %d" % (key, count))
    conn.close()
    return 0


# --- report -----------------------------------------------------------------------


def cmd_report(args: argparse.Namespace) -> int:
    """Write the alignment report."""
    from .report import write_report

    conn = store.connect(args.name)
    path = write_report(conn, args.name, out_dir(args.name))
    conn.close()
    _say("report: %s" % path)
    return 0


# --- pack -------------------------------------------------------------------------


def cmd_pack(args: argparse.Namespace) -> int:
    """Write evidence packs: one per residual function, or one for an address."""
    from .agent.pack import write_pack, write_residual_packs

    conn = store.connect(args.name)
    trees = {name: Path(path) for name, path in
             (store.get_json(conn, "trees", []) or [])}
    destination = out_dir(args.name) / "packs"

    if args.addr:
        path = write_pack(conn, args.addr, destination, trees)
        _say("pack: %s" % path)
        conn.close()
        return 0

    written = write_residual_packs(conn, args.name, destination, trees,
                                    limit=args.limit)
    _say("wrote %d evidence packs to %s" % (written, destination))
    conn.close()
    return 0


def cmd_providers(args: argparse.Namespace) -> int:
    """Which model providers can be reached from this machine."""
    from .agent.providers import available_providers

    found = available_providers()
    if not found:
        _say("no model provider is configured")
        _say("set RCR_MODEL, and RCR_API_KEY for a hosted model")
        return 0
    for provider in found:
        _say("%-12s %-40s %s" % (provider.kind, provider.model, provider.base_url))
    return 0


# --- agent -------------------------------------------------------------------------


def cmd_agent(args: argparse.Namespace) -> int:
    """Hand residual functions to a model, one at a time.

    The model is given an evidence pack: the disassembly, the strings, the
    source location the binary points at, and the reference source of the
    best candidates. If the reference source already has the function, the
    model is told to say so rather than rewrite it.
    """
    from .agent.pack import build_pack
    from .agent.providers import Provider
    from .agent.worker import reconstruct_batch

    provider = Provider.from_env(kind=args.kind, model=args.model,
                                  base_url=args.base_url)
    if not provider.model:
        _say("no model given; set RCR_MODEL or pass --model")
        return 2
    if not provider.available():
        _say("cannot reach %s (%s %s)" % (provider.base_url, provider.kind,
                                          provider.model))
        return 2

    conn = store.connect(args.name)
    trees = {name: Path(path) for name, path in
             (store.get_json(conn, "trees", []) or [])}

    if args.addr:
        addresses = [args.addr]
    else:
        sql = ("SELECT a.addr FROM alignments a JOIN funcs f ON f.addr=a.addr "
               "WHERE a.band = 'residual' ORDER BY f.size DESC")
        if args.limit:
            sql += " LIMIT %d" % args.limit
        addresses = [row["addr"] for row in conn.execute(sql)]

    _say("%s: reconstructing %d functions with %s"
         % (args.name, len(addresses), provider.model))
    packs = [build_pack(conn, addr, trees) for addr in addresses]
    conn.close()

    destination = out_dir(args.name) / "reconstructed"
    results = reconstruct_batch(provider, packs, destination, progress=_say)
    done = sum(1 for item in results if item.ok)
    _say("done: %d of %d reconstructed, written to %s"
         % (done, len(results), destination))
    return 0


# --- toolchain --------------------------------------------------------------------


def cmd_toolchain_fetch(args: argparse.Namespace) -> int:
    """Find the compiler this client was built with."""
    from .verify.toolchain import fetch

    result = fetch(args.version, progress=_say)
    _say("  %s" % json.dumps(result, indent=2))
    return 0 if result.get("present") else 1


def cmd_toolchain_status(args: argparse.Namespace) -> int:
    """What toolchains are on this machine."""
    from .verify.toolchain import status

    _say(json.dumps(status(), indent=2))
    return 0


# --- names ------------------------------------------------------------------------


def cmd_names_report(args: argparse.Namespace) -> int:
    """What the naming state of a client looks like."""
    from . import names as namelib

    conn = store.connect(args.client)
    report = namelib.report(conn)
    _say(json.dumps(report, indent=2))
    if args.by_source:
        _say("")
        _say("by source:")
        for source, count in report.get("evidence_by_source", {}).items():
            _say("  %-24s %d" % (source, count))
    conn.close()
    return 0


def cmd_names_promote(args: argparse.Namespace) -> int:
    """Write the best candidate names into the database."""
    from . import names as namelib

    conn = store.connect(args.client)
    stats = namelib.promote(conn, args.min_confidence, dry_run=args.dry_run)
    _say(json.dumps(stats, indent=2))
    if not args.dry_run:
        namelib.classify_all(conn)
    conn.close()
    return 0


def cmd_names_classify(args: argparse.Namespace) -> int:
    """Say what kind of name every function has."""
    from . import names as namelib

    conn = store.connect(args.client)
    counts = namelib.classify_all(conn)
    _say(json.dumps(counts, indent=2))
    conn.close()
    return 0


def cmd_names_candidates(args: argparse.Namespace) -> int:
    """The candidate names for one function."""
    from . import names as namelib

    conn = store.connect(args.client)
    addr = args.addr.lower().replace("0x", "").zfill(8)
    for row in namelib.candidates(conn, addr):
        _say("  %.2f  %-24s %-50s %s" % (
            row["confidence"], row["source"], row["name"], row["why"]))
    conn.close()
    return 0


# --- compile flags ----------------------------------------------------------------


def cmd_compile_flags(args: argparse.Namespace) -> int:
    """Which compiler and flags each function was built with."""
    from . import compileflags
    from . import platform

    conn = store.connect(args.client)
    if args.attribute:
        # The flags are worked out from the binary itself: the Rich
        # header says which compilers touched it, and the link-time
        # code generation sections say which parts of the code the
        # linker re-optimised.
        row = conn.execute("SELECT exe_path FROM clients WHERE name=?",
                           (args.client,)).fetchone()
        if not row or not row[0] or not Path(row[0]).exists():
            _say("no binary for client %s; run 'rcr client add' first"
                 % args.client)
            conn.close()
            return 1
        _say("reading %s" % row[0])
        image = platform.load(Path(row[0]))
        result = compileflags.attribute(conn, image)
        _say(json.dumps(result, indent=2))
    summary = compileflags.summary(conn)
    conn.close()
    _say(json.dumps(summary, indent=2))
    return 0


# --- donor ------------------------------------------------------------------------


def cmd_donor_android(args: argparse.Namespace) -> int:
    """Use an Android build as a naming donor."""
    from . import names as namelib
    from . import platform
    from .donor import android as donorlib

    conn = store.connect(args.client)
    donor = donorlib.load_donor(Path(args.donor),
                                with_strings=not args.no_strings,
                                log=_LOG)
    _say("donor: %d functions, %d vtable classes, %d referenced literals"
         % (len(donor.functions), len(donor.vtables),
            len(donor.string_functions)))
    donorlib.import_symbols(conn, donor)

    target_strings = donorlib.target_function_strings(conn)
    client = conn.execute("SELECT exe_path FROM clients WHERE name=?",
                           (args.client,)).fetchone()
    if not client or not client[0]:
        _say("no client binary path; run 'rcr client add' first")
        conn.close()
        return 1
    image = platform.load(Path(client[0]))
    target = donorlib.target_vtables(image, log=_LOG)
    result = donorlib.transfer_vtables(conn, donor, target, target_strings,
                                       log=_LOG)
    _say("vtable transfer: %s" % json.dumps(result))
    if not args.no_strings:
        result = donorlib.transfer_literals(conn, donor, target_strings)
        _say("literal transfer: %s" % json.dumps(result))
    namelib.classify_all(conn)
    if not args.no_promote:
        stats = namelib.promote(conn, args.min_confidence)
        _say("promotion: %s" % json.dumps(stats))
        namelib.classify_all(conn)
    _say(json.dumps(namelib.report(conn), indent=2))
    conn.close()
    return 0


# --- export -----------------------------------------------------------------------


def cmd_export_tree(args: argparse.Namespace) -> int:
    """Write every analysed function out as a tree of files."""
    from .export import export_tree, load_documents, verify_tree
    from .exportnames import NameIndex

    conn = store.connect(args.client)
    rows = conn.execute(
        "SELECT f.addr, f.size, f.kind, f.bytes, f.name, f.name_kind, "
        "f.name_source, a.tree, a.rel, a.symbol, o.owner "
        "FROM funcs f "
        "LEFT JOIN alignments a ON a.addr = f.addr "
        "LEFT JOIN ownership o ON o.addr = f.addr "
        "ORDER BY f.addr")
    entries = []
    for row in rows:
        entries.append({
            "addr": row[0], "size": row[1] or 0, "kind": row[2],
            "bytes": row[3] or "", "name": row[4] or "",
            "name_kind": row[5] or "", "name_source": row[6] or "",
            "tree": row[7] or "", "rel": row[8] or "",
            "symbol": row[9] or "", "owner": row[10] or "",
        })
    arch_row = conn.execute("SELECT arch FROM clients WHERE name=?",
                            (args.client,)).fetchone()
    arch = (arch_row[0] if arch_row and arch_row[0] else "x64")
    pseudo = Path(args.pseudo) if args.pseudo else None
    documents: dict = {}
    if pseudo is not None and pseudo.exists():
        documents = load_documents(pseudo)
    else:
        for addr, src in conn.execute(
                "SELECT addr, src FROM pseudo WHERE src IS NOT NULL "
                "AND src <> ''"):
            documents[addr] = src
    names = NameIndex(conn, symbol_roots=[pseudo] if pseudo else (), log=_LOG)
    conn.close()

    root = Path(args.out) if args.out else (out_dir(args.client) / "match")
    result = export_tree(root, entries, resume=not args.no_resume,
                         names=names, documents=documents, arch=arch,
                         prune_folders=args.prune_folders,
                         keep_src=args.keep_src,
                         log=_LOG,
                         progress=lambda done, total: _say(
                             "  %d/%d" % (done, total)))
    _say(json.dumps(result.as_dict(), indent=2))
    _say(json.dumps(verify_tree(root), indent=2))
    return 0


# --- decomp -----------------------------------------------------------------------


def cmd_decomp_report(args: argparse.Namespace) -> int:
    """What is in the organised decompilation tree."""
    from . import decomp

    root = Path(args.root)
    _say(json.dumps(decomp.report(root), indent=2))
    return 0


def cmd_decomp_index(args: argparse.Namespace) -> int:
    """Build the organised decompilation tree."""
    import subprocess
    script = Path(__file__).resolve().parent.parent.parent / "tools" / \
        "build_decomp_tree.py"
    if not script.exists():
        _say("build_decomp_tree.py not found at %s" % script)
        return 1
    result = subprocess.run([sys.executable, "-u", str(script),
                             "--out", args.root])
    return result.returncode


def cmd_workflow_manual(args: argparse.Namespace) -> int:
    """Open the cross-platform manual editing window for one function."""
    from .workflow.manual_gui import open_manual_window

    return open_manual_window(
        args.client, args.addr, args.worker,
        server=getattr(args, "server", ""),
        verify_ssl=(False if getattr(args, "no_verify_ssl", False) else None),
        local_only=getattr(args, "local", False),
    )


# --- entry point ------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rcr",
        description="Roblox Client Reconstructor: recover a shipped client "
                    "binary and align it against reference source.")
    sub = parser.add_subparsers(dest="command")

    client = sub.add_parser("client", help="manage client binaries")
    client_sub = client.add_subparsers(dest="subcommand")
    add = client_sub.add_parser("add", help="register a client binary")
    add.add_argument("name")
    add.add_argument("exe")
    add.add_argument("--arch", default="")
    add.add_argument("--pdb", default="", help="a PDB shipped with it")
    add.set_defaults(func=cmd_client_add)
    listing = client_sub.add_parser("list", help="list registered clients")
    listing.set_defaults(func=cmd_client_list)

    analyze = sub.add_parser("analyze", help="recover functions and evidence")
    analyze.add_argument("name")
    analyze.set_defaults(func=cmd_analyze)

    index = sub.add_parser("index", help="index the reference source trees")
    index.add_argument("name")
    index.add_argument("--tree", action="append", metavar="NAME=PATH")
    index.add_argument("--replace", action="store_true",
                       help="forget the trees already indexed")
    index.add_argument("--exclude", action="append", metavar="PATH",
                       help="a path fragment to leave out of the index")
    index.set_defaults(func=cmd_index)

    exports = sub.add_parser(
        "exports", help="read the binary's own export table")
    exports.add_argument("name")
    exports.set_defaults(func=cmd_exports)

    own = sub.add_parser("own", help="say who wrote each function")
    own.add_argument("name")
    own.set_defaults(func=cmd_own)

    mark = sub.add_parser(
        "mark", help="read library markers from another analysis")
    mark.add_argument("name")
    mark.add_argument("--file", required=True,
                      help="a JSON file of library -> addresses")
    mark.set_defaults(func=cmd_mark)

    align = sub.add_parser("align", help="match binary functions to source")
    align.add_argument("name")
    align.set_defaults(func=cmd_align)

    pdb = sub.add_parser("pdb", help="read names out of a shipped PDB")
    pdb.add_argument("name")
    pdb.add_argument("--pdb", default="", help="the PDB, when not next to the exe")
    pdb.add_argument("--symbols", default="",
                     help="a Ghidra-exported PDB symbol table")
    pdb.set_defaults(func=cmd_pdb)

    cross = sub.add_parser("cross", help="match a build against a reference binary")
    cross.add_argument("name")
    cross.add_argument("--ref", action="append", required=True,
                       metavar="NAME=PATH",
                       help="a client with symbols, by name")
    cross.set_defaults(func=cmd_cross)

    pseudo = sub.add_parser(
        "pseudo", help="match functions through their decompiled pseudocode")
    pseudo_sub = pseudo.add_subparsers(dest="pseudo_command")
    pseudo_import = pseudo_sub.add_parser(
        "import", help="read a Ghidra dump or export folder into the database")
    pseudo_import.add_argument("name")
    pseudo_import.add_argument("path")
    pseudo_import.set_defaults(func=cmd_pseudo)
    pseudo_match = pseudo_sub.add_parser(
        "match", help="name the target's functions from a reference binary")
    pseudo_match.add_argument("name")
    pseudo_match.add_argument("--ref", required=True,
                              help="the reference client to match against")
    pseudo_match.add_argument("--authority", default="",
                              help="the client whose names are trusted; the "
                                   "names of any other reference are checked "
                                   "against the target's own evidence")
    pseudo_match.set_defaults(func=cmd_pseudo)

    report = sub.add_parser("report", help="write the alignment report")
    report.add_argument("name")
    report.set_defaults(func=cmd_report)

    pack = sub.add_parser("pack", help="write evidence packs for the agent")
    pack.add_argument("name")
    pack.add_argument("--addr", default="", help="one address instead of all")
    pack.add_argument("--limit", type=int, default=0)
    pack.set_defaults(func=cmd_pack)

    # --- matching ------------------------------------------------------------------
    match = sub.add_parser("match", help="RoConstruct-style function matching")
    match_sub = match.add_subparsers(dest="match_command")

    match_init = match_sub.add_parser("init", help="initialize matching database")
    match_init.add_argument("name")
    match_init.add_argument("--pseudo", default="",
                           help="the decompilation: a JSON-lines file or a "
                                "tree of one file per function (default: the "
                                "largest Ghidra export on this machine)")
    match_init.set_defaults(func=cmd_match_init)

    match_export = match_sub.add_parser("export", help="export function C++ files from Ghidra export")
    match_export.add_argument("name")
    match_export.add_argument("--pseudo", required=True,
                             help="path to Ghidra pseudo.jsonl export")
    match_export.add_argument("--out", default="",
                             help="output directory (default: work/<name>/match_functions)")
    match_export.add_argument("--addr", action="append", default=[],
                             help="export only this address (repeatable)")
    match_export.set_defaults(func=cmd_match_export)

    match_claim = match_sub.add_parser("claim", help="claim a function for work")
    match_claim.add_argument("name")
    match_claim.add_argument("addr")
    match_claim.add_argument("--worker", required=True)
    match_claim.add_argument("--hours", type=float, default=2)
    match_claim.set_defaults(func=cmd_match_claim)

    match_release = match_sub.add_parser("release", help="release a claim")
    match_release.add_argument("name")
    match_release.add_argument("addr")
    match_release.add_argument("--worker", required=True)
    match_release.set_defaults(func=cmd_match_release)

    match_status = match_sub.add_parser("status", help="set function match status")
    match_status.add_argument("name")
    match_status.add_argument("addr")
    match_status.add_argument("status",
                             choices=["unmatched", "partial", "matched", "claimed", "skipped"])
    match_status.add_argument("--notes", default="")
    match_status.set_defaults(func=cmd_match_status)

    match_list = match_sub.add_parser("list", help="list functions by status/owner/band")
    match_list.add_argument("name")
    match_list.add_argument("--status", choices=["unmatched", "partial", "matched", "claimed", "skipped"])
    match_list.add_argument("--owner")
    match_list.add_argument("--band")
    match_list.add_argument("--limit", type=int, default=50)
    match_list.set_defaults(func=cmd_match_list)

    match_stats = match_sub.add_parser("stats", help="matching statistics")
    match_stats.add_argument("name")
    match_stats.set_defaults(func=cmd_match_stats)

    match_purge = match_sub.add_parser("purge", help="purge expired claims")
    match_purge.add_argument("name")
    match_purge.set_defaults(func=cmd_match_purge)

    match_stubs = match_sub.add_parser(
        "classify-stubs",
        help="skip compiler-generated trivial return stubs in the local DB")
    match_stubs.add_argument("name")
    match_stubs.set_defaults(func=cmd_match_classify_stubs)

    match_verify = match_sub.add_parser("verify", help="byte-for-byte verify a function")
    verify_sub = match_verify.add_subparsers(dest="verify_command")
    verify_one = verify_sub.add_parser("one", help="verify a single function")
    verify_one.add_argument("name")
    verify_one.add_argument("addr")
    verify_one.add_argument("--source", help="path to source .cpp file")
    verify_one.set_defaults(func=cmd_match_verify_one)

    verify_batch = verify_sub.add_parser("batch", help="verify all matched/partial functions")
    verify_batch.add_argument("name")
    verify_batch.add_argument("--limit", type=int, default=0)
    verify_batch.add_argument("--verbose", action="store_true",
                              help="say which functions failed")
    verify_batch.set_defaults(func=cmd_match_verify_batch)

    # The evidence: why a function was matched, which is not the same
    # thing as how good the match turned out to be.
    evidence = match_sub.add_parser(
        "evidence", help="why a function was matched, apart from its score")
    evidence_sub = evidence.add_subparsers(dest="evidence_command")

    evidence_migrate = evidence_sub.add_parser(
        "migrate", help="move the cross matches into the evidence column")
    evidence_migrate.add_argument("name")
    evidence_migrate.add_argument("--dry-run", action="store_true",
                                  help="say what would move, move nothing")
    evidence_migrate.set_defaults(func=cmd_match_evidence_migrate)

    evidence_show = evidence_sub.add_parser(
        "show", help="show the evidence for one function")
    evidence_show.add_argument("name")
    evidence_show.add_argument("addr")
    evidence_show.set_defaults(func=cmd_match_evidence_show)

    evidence_report = evidence_sub.add_parser(
        "report", help="say how much evidence the database holds")
    evidence_report.add_argument("name")
    evidence_report.set_defaults(func=cmd_match_evidence_report)

    # --- names ---------------------------------------------------------------------
    names = sub.add_parser("names", help="the names a client knows")
    names_sub = names.add_subparsers(dest="names_command")

    names_report = names_sub.add_parser("report", help="what the naming state is")
    names_report.add_argument("client")
    names_report.add_argument("--by-source", action="store_true")
    names_report.set_defaults(func=cmd_names_report)

    names_promote = names_sub.add_parser("promote", help="write the best candidate names")
    names_promote.add_argument("client")
    names_promote.add_argument("--min-confidence", type=float, default=0.5)
    names_promote.add_argument("--dry-run", action="store_true")
    names_promote.set_defaults(func=cmd_names_promote)

    names_classify = names_sub.add_parser("classify", help="classify every function's name")
    names_classify.add_argument("client")
    names_classify.set_defaults(func=cmd_names_classify)

    names_candidates = names_sub.add_parser("candidates", help="the candidates for one function")
    names_candidates.add_argument("client")
    names_candidates.add_argument("addr")
    names_candidates.set_defaults(func=cmd_names_candidates)

    # --- compile flags --------------------------------------------------------------
    compile_cmd = sub.add_parser("compile", help="how each function was compiled")
    compile_sub = compile_cmd.add_subparsers(dest="compile_command")

    compile_flags = compile_sub.add_parser("flags", help="the compiler and flags per function")
    compile_flags.add_argument("client")
    compile_flags.add_argument("--attribute", action="store_true",
                               help="work out the flags and write them")
    compile_flags.set_defaults(func=cmd_compile_flags)

    # --- donor ----------------------------------------------------------------------
    donor = sub.add_parser("donor", help="use another build as a naming donor")
    donor_sub = donor.add_subparsers(dest="donor_command")

    donor_android = donor_sub.add_parser("android", help="use an Android build as a donor")
    donor_android.add_argument("client")
    donor_android.add_argument("--donor", required=True,
                               help="path to libminecraftpe.so")
    donor_android.add_argument("--no-strings", action="store_true")
    donor_android.add_argument("--no-promote", action="store_true")
    donor_android.add_argument("--min-confidence", type=float, default=0.5)
    donor_android.set_defaults(func=cmd_donor_android)

    # --- export ----------------------------------------------------------------------
    export = sub.add_parser("export", help="write the functions out as files")
    export_sub = export.add_subparsers(dest="export_command")

    export_tree = export_sub.add_parser(
        "tree", help="one file per function, named after its address")
    export_tree.add_argument("client")
    export_tree.add_argument("--out", default="")
    export_tree.add_argument("--pseudo", default="",
                             help="the Ghidra export directory, for names")
    export_tree.add_argument("--no-resume", action="store_true")
    export_tree.add_argument("--prune-folders", action="store_true",
                             help="remove the old per-function folders")
    export_tree.add_argument("--keep-src", action="store_true",
                             help="do not overwrite an existing src file")
    export_tree.set_defaults(func=cmd_export_tree)

    # --- decomp ----------------------------------------------------------------------
    decomp_cmd = sub.add_parser("decomp", help="the decompilations, by version and platform")
    decomp_sub = decomp_cmd.add_subparsers(dest="decomp_command")

    decomp_report = decomp_sub.add_parser("report", help="what is in the tree")
    decomp_report.add_argument("--root", default=str(WORKSPACE.parent / "decomp"))
    decomp_report.set_defaults(func=cmd_decomp_report)

    decomp_index = decomp_sub.add_parser("index", help="build the tree")
    decomp_index.add_argument("--root", default=str(WORKSPACE.parent / "decomp"))
    decomp_index.set_defaults(func=cmd_decomp_index)

    providers = sub.add_parser("providers", help="reachable model providers")
    providers.set_defaults(func=cmd_providers)

    agent = sub.add_parser("agent", help="reconstruct residual functions")
    agent.add_argument("name")
    agent.add_argument("--addr", default="", help="one address instead of all")
    agent.add_argument("--limit", type=int, default=0)
    agent.add_argument("--model", default="")
    agent.add_argument("--kind", default="",
                       choices=["", "openai", "anthropic", "ollama"])
    agent.add_argument("--base-url", default="")
    agent.set_defaults(func=cmd_agent)

    toolchain = sub.add_parser("toolchain", help="the exact build toolchain")
    toolchain_sub = toolchain.add_subparsers(dest="subcommand")
    fetch = toolchain_sub.add_parser("fetch", help="download and verify")
    fetch.set_defaults(func=cmd_toolchain_fetch)
    stat = toolchain_sub.add_parser("status", help="what is installed")
    stat.set_defaults(func=cmd_toolchain_status)

    # --- workflow ------------------------------------------------------------------
    from .workflow.agent import cmd_agent_work, cmd_agent_test_prompt
    from .workflow.config import cmd_workflow_config
    workflow = sub.add_parser("workflow", help="RoConstruct-style matching workflow")
    workflow_sub = workflow.add_subparsers(dest="workflow_command")
    
    # Config command
    w_config = workflow_sub.add_parser(
        "config", help="manage saved LLM provider configurations")
    w_config.add_argument("--show", action="store_true", help="show current config (keys masked)")
    w_config.add_argument(
        "--provider", default="",
        help="saved profile ID or provider type for --model/--list-models")
    w_config.add_argument("--model", default="", help="set model without removing the provider")
    w_config.add_argument("--list-models", action="store_true",
                          help="list live models from the provider API")
    w_config.set_defaults(func=cmd_workflow_config)
    
    w_claim = workflow_sub.add_parser("claim", help="claim a function for work")
    w_claim.add_argument("client")
    w_claim.add_argument("addr")
    w_claim.add_argument("--worker", default="local")
    w_claim.set_defaults(func=lambda a: print(claim_function(a.client, a.addr, a.worker)))
    
    w_check = workflow_sub.add_parser("check", help="check a function by compiling")
    w_check.add_argument("client")
    w_check.add_argument("addr")
    w_check.add_argument("--file", help="source file (default: src/<addr>.cpp)")
    w_check.add_argument("--context", type=int, default=99)
    w_check.set_defaults(func=lambda a: print(check_function(a.client, a.addr, 
        Path(a.file) if a.file else None, a.context)))
    
    w_submit = workflow_sub.add_parser("submit", help="submit a function")
    w_submit.add_argument("client")
    w_submit.add_argument("addr")
    w_submit.add_argument("--file", help="source file")
    w_submit.add_argument("--model", default="human")
    w_submit.add_argument("--notes", default="")
    w_submit.set_defaults(func=lambda a: print(submit_function(a.client, a.addr,
        Path(a.file) if a.file else None, a.model, a.notes)))
    
    w_manual = workflow_sub.add_parser(
        "manual", help="open a GUI for manual C++ work on one function")
    w_manual.add_argument("client")
    w_manual.add_argument("addr", nargs="?",
                          help="function address; omit to take the next one "
                               "from the matching server")
    w_manual.add_argument("--worker", default="human",
                          help="local claim owner (default: human)")
    w_manual.add_argument("--server", default="",
                          help="matching server URL; otherwise resolved from "
                               "RCR_SERVER or saved client config")
    w_manual.add_argument("--local", action="store_true",
                          help="use only the local matching database")
    w_manual.add_argument("--no-verify-ssl", action="store_true",
                          help="do not verify the matching server certificate")
    w_manual.set_defaults(func=cmd_workflow_manual)

    w_list = workflow_sub.add_parser("list", help="list candidate functions")
    w_list.add_argument("client")
    w_list.add_argument("--status", choices=["unmatched", "partial", "matched", "claimed", "skipped"])
    w_list.add_argument("--owner")
    w_list.add_argument("--band")
    w_list.add_argument("--min-score", type=int, default=0)
    w_list.add_argument("--max-score", type=int, default=100)
    w_list.add_argument("--limit", type=int, default=50)
    w_list.set_defaults(func=lambda a: print(json.dumps(list_candidates(a.client, a.status, a.owner, a.band, a.min_score, a.max_score, a.limit), indent=2)))
    
    w_release = workflow_sub.add_parser("release", help="release a function claim")
    w_release.add_argument("client")
    w_release.add_argument("addr")
    w_release.add_argument("--worker", default="local")
    w_release.add_argument("--reason", default="")
    w_release.set_defaults(func=lambda a: print(release_function(a.client, a.addr, a.worker, a.reason)))
    
    # Focus lock commands
    w_focus = workflow_sub.add_parser("focus", help="focus lock management")
    w_focus_sub = w_focus.add_subparsers(dest="focus_command")
    
    w_focus_lock = w_focus_sub.add_parser("lock", help="lock a function for focused work")
    w_focus_lock.add_argument("client")
    w_focus_lock.add_argument("addr")
    w_focus_lock.add_argument("--model", required=True)
    w_focus_lock.add_argument("--force", action="store_true")
    w_focus_lock.set_defaults(func=lambda a: print(json.dumps(lock_focus(a.client, a.addr, a.model, a.force), indent=2)))
    
    w_focus_note = w_focus_sub.add_parser("note", help="add a note to focus dossier")
    w_focus_note.add_argument("client")
    w_focus_note.add_argument("addr")
    w_focus_note.add_argument("note")
    w_focus_note.add_argument("--model")
    w_focus_note.set_defaults(func=lambda a: add_note(a.client, a.addr, a.note, a.model))
    
    w_focus_release = w_focus_sub.add_parser("release", help="release focus lock")
    w_focus_release.add_argument("client")
    w_focus_release.add_argument("addr")
    w_focus_release.add_argument("--model")
    w_focus_release.add_argument("--reason", default="")
    w_focus_release.add_argument("--force", action="store_true")
    w_focus_release.set_defaults(func=lambda a: print(release_focus(a.client, a.addr, a.model, a.reason, a.force)))
    
    w_focus_list = w_focus_sub.add_parser("list", help="list active focus locks")
    w_focus_list.add_argument("client")
    w_focus_list.set_defaults(func=lambda a: print(json.dumps(list_focus(a.client), indent=2)))
    
    # Agent commands
    w_agent = workflow_sub.add_parser("agent", help="LLM agent automation")
    w_agent_sub = w_agent.add_subparsers(dest="agent_command")
    
    w_agent_work = w_agent_sub.add_parser("work", help="run agent on one function or all remaining functions")
    w_agent_work.add_argument("client", nargs="?", help="client name; remembered from the last run when omitted")
    w_agent_work.add_argument("addr", nargs="?", help="single function address; omit to work all unmatched functions")
    w_agent_work.add_argument("--once", action="store_true",
                              help="work one function and stop, even when no address is given")
    w_agent_work.add_argument("--max-functions", type=int, default=0,
                              help="stop after N functions; 0 means run until all functions are matched")
    w_agent_work.add_argument("--idle-sleep", type=float, default=30.0,
                              help="seconds to wait before rechecking when every remaining function was just tried")
    w_agent_work.add_argument("--provider", default="", help="Provider ID (from workflow config)")
    w_agent_work.add_argument("--model", default="", help="Model override")
    w_agent_work.add_argument("--base-url", default="", help="Base URL override")
    w_agent_work.add_argument("--api-key", default="", help="API key override")
    w_agent_work.add_argument("--max-tokens", type=int, default=0, help="0 = use config default")
    w_agent_work.add_argument("--temperature", type=float, default=None,
                               help="unset = use config default; 0 is valid")
    w_agent_work.add_argument("--max-attempts", type=int, default=0, help="0 = use config default")
    w_agent_work.add_argument("--max-spins", type=int, default=0, help="0 = use config default")
    w_agent_work.add_argument("--request-timeout", type=float, default=None,
                              help="LLM request timeout in seconds (default: config)")
    w_agent_work.add_argument("--request-retries", type=int, default=None,
                              help="LLM request retries (default: config; 0 disables)")
    w_agent_work.add_argument("--test", action="store_true", help="Test mode: don't submit")
    w_agent_work.add_argument("--no-handoff", action="store_true",
                              help="Do not pass the previous model response to this run")
    w_agent_work.add_argument("--handoff-chars", type=int, default=0,
                              help="0 = use default 5000-char previous-response budget")
    w_agent_work.add_argument("--quiet", action="store_true")
    w_agent_work.add_argument("--debug", action="store_true", help="Debug mode: show full prompts, responses, compilation details")
    w_agent_work.set_defaults(func=cmd_agent_work)
    
    w_agent_test = w_agent_sub.add_parser("test-prompt", help="test prompt variations")
    w_agent_test.add_argument("client")
    w_agent_test.add_argument("addr")
    w_agent_test.add_argument("--prompt-file", required=True, help="JSON file with prompt templates")
    w_agent_test.add_argument("--provider", default="", help="Provider ID (from workflow config)")
    w_agent_test.add_argument("--model", default="")
    w_agent_test.add_argument("--base-url", default="")
    w_agent_test.add_argument("--api-key", default="")
    w_agent_test.add_argument("--trials", type=int, default=3)
    w_agent_test.set_defaults(func=cmd_agent_test_prompt)

    # --- pull --------------------------------------------------------------------
    from .tools.pull_toolchain import add_pull_toolchain_subparser
    pull = sub.add_parser("pull", help="pull toolchain package from server")
    pull_sub = pull.add_subparsers(dest="pull_command")
    add_pull_toolchain_subparser(pull_sub)

    # --- project catalog ----------------------------------------------------------
    project = sub.add_parser("project", help="project data and progress")
    project_sub = project.add_subparsers(dest="project_command")

    project_reconcile = project_sub.add_parser(
        "reconcile", help="align matching.db with the export manifest")
    project_reconcile.add_argument("name")
    project_reconcile.add_argument("--no-backup", action="store_true")
    project_reconcile.set_defaults(func=cmd_project_reconcile)

    project_stats = project_sub.add_parser("stats", help="show project progress")
    project_stats.add_argument("name")
    project_stats.set_defaults(func=cmd_project_stats)

    # --- portal -------------------------------------------------------------------
    web = sub.add_parser("web", help="start the public project website")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8080)
    web.add_argument("--config", default="", help="project catalog JSON")
    web.add_argument("--download-dir", default="", help="native client archives")
    web.add_argument("--allow-remote", action="store_true",
                     help="deprecated compatibility flag; the public portal is read-only")
    web.set_defaults(func=cmd_web)

    # --- server ------------------------------------------------------------------
    server = sub.add_parser("server", help="start the matching server")
    server.add_argument("--host", default="127.0.0.1")
    server.add_argument("--port", type=int, default=8766)
    transport = server.add_mutually_exclusive_group()
    transport.add_argument(
        "--http",
        action="store_true",
        help="serve plain HTTP on a loopback host (the local default)",
    )
    transport.add_argument(
        "--tls",
        action="store_true",
        help="serve HTTPS using --cert and --key",
    )
    server.add_argument("--cert", default="server.crt")
    server.add_argument("--key", default="server.key")
    server.set_defaults(func=cmd_server)

    # --- match-client ------------------------------------------------------------
    client_cmd = sub.add_parser("match-client", help="matching client commands")
    client_cmd.add_argument(
        "--verify-ssl",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="verify the matching server's TLS certificate",
    )
    client_sub = client_cmd.add_subparsers(dest="client_command")

    client_setup = client_sub.add_parser("setup", help="configure worker and LLM provider")
    client_setup.add_argument("--server", default="")
    client_setup.set_defaults(func=cmd_client_setup)

    client_work = client_sub.add_parser("work", help="pull a project and match functions")
    client_work.add_argument(
        "client",
        nargs="?",
        default="",
        help=(
            "RCR project name or eight-digit function address (project "
            "defaults to RCR_PROJECT, the saved project, then mcpe0132_ax86)"
        ),
    )
    client_work.add_argument(
        "--addr",
        default="",
        help="work only on this eight-digit function address",
    )
    client_work.add_argument("--provider", default="")
    client_work.add_argument("--model", default="")
    client_work.add_argument(
        "--username", default="",
        help="public leaderboard username; prompted on first interactive run",
    )
    client_work.add_argument("--max-attempts", type=int, default=3)
    client_work.add_argument("--max-functions", type=int, default=0)
    client_work.add_argument("--once", action="store_true")
    client_work.add_argument("--quiet", action="store_true")
    client_work.add_argument(
        "--server-side-only",
        action="store_true",
        help=(
            "skip the local NDK compiler gate and let the matching server "
            "compile and score every submission"
        ),
    )
    client_work.add_argument(
        "--debug",
        action="store_true",
        help="show the full provider prompt and response",
    )
    client_work.add_argument("--server", default="")
    client_work.set_defaults(func=cmd_client_work)

    client_register = client_sub.add_parser("register", help="register a new worker")
    client_register.add_argument("worker_id")
    client_register.add_argument("name")
    client_register.add_argument("--username", default="")
    client_register.add_argument("--capabilities", default="")
    client_register.add_argument("--server", default="")
    client_register.set_defaults(func=cmd_client_register)

    client_login = client_sub.add_parser("login", help="login with existing credentials")
    client_login.add_argument("worker_id")
    client_login.add_argument("token")
    client_login.add_argument("--name", default="")
    client_login.add_argument("--server", default="")
    client_login.set_defaults(func=cmd_client_login)

    client_select = client_sub.add_parser("select", help="select target client")
    client_select.add_argument("name")
    client_select.add_argument("--server", default="")
    client_select.set_defaults(func=cmd_client_select)

    client_stubs = client_sub.add_parser(
        "classify-stubs",
        help="skip compiler-generated trivial return stubs on the server")
    client_stubs.add_argument("client")
    client_stubs.add_argument("--server", default="")
    client_stubs.set_defaults(func=cmd_client_classify_stubs)

    client_list = client_sub.add_parser("list", help="list functions")
    client_list.add_argument("client")
    client_list.add_argument("--status", choices=["unmatched", "partial", "matched", "claimed", "skipped"])
    client_list.add_argument("--owner")
    client_list.add_argument("--band")
    client_list.add_argument("--limit", type=int, default=50)
    client_list.add_argument("--server", default="")
    client_list.set_defaults(func=cmd_client_list)

    client_get = client_sub.add_parser("get", help="get a function and its files")
    client_get.add_argument("client")
    client_get.add_argument("addr")
    client_get.add_argument("--limit", type=int, default=8000)
    client_get.add_argument("--server", default="")
    client_get.set_defaults(func=cmd_client_get)

    client_next = client_sub.add_parser("next", help="claim next available function")
    client_next.add_argument("client")
    client_next.add_argument("--status", default="unmatched")
    client_next.add_argument("--owner")
    client_next.add_argument("--band")
    client_next.add_argument("--hours", type=float, default=2.0)
    client_next.add_argument("--limit", type=int, default=20)
    client_next.add_argument("--server", default="")
    client_next.set_defaults(func=cmd_client_next)

    client_claim = client_sub.add_parser("claim", help="claim a function")
    client_claim.add_argument("client")
    client_claim.add_argument("addr")
    client_claim.add_argument("--hours", type=float, default=2.0)
    client_claim.add_argument("--server", default="")
    client_claim.set_defaults(func=cmd_client_claim)

    client_release = client_sub.add_parser("release", help="release a function")
    client_release.add_argument("client")
    client_release.add_argument("addr")
    client_release.add_argument("--reason", default="")
    client_release.add_argument("--server", default="")
    client_release.set_defaults(func=cmd_client_release)

    client_submit = client_sub.add_parser("submit", help="submit source code")
    client_submit.add_argument("client")
    client_submit.add_argument("addr")
    client_submit.add_argument("--file", help="source file path (stdin if omitted)")
    client_submit.add_argument("--score", type=float)
    client_submit.add_argument("--notes", default="")
    client_submit.add_argument("--server", default="")
    client_submit.set_defaults(func=cmd_client_submit)

    client_pull = client_sub.add_parser("pull", help="pull all function files from server")
    client_pull.add_argument("client")
    client_pull.add_argument("--server", default="")
    client_pull.set_defaults(func=cmd_client_pull)

    client_push = client_sub.add_parser("push", help="push local changes to server")
    client_push.add_argument("client")
    client_push.add_argument("--all", action="store_true", help="push pseudo/asm too")
    client_push.add_argument("--server", default="")
    client_push.set_defaults(func=cmd_client_push)

    client_verify = client_sub.add_parser("verify", help="locally verify a function")
    client_verify.add_argument("client")
    client_verify.add_argument("addr")
    client_verify.add_argument("--file", help="source file (default: local src)")
    client_verify.add_argument("--server", default="")
    client_verify.set_defaults(func=cmd_client_verify)

    client_export = client_sub.add_parser("export", help="trigger server-side export")
    client_export.add_argument("client")
    client_export.add_argument("pseudo", help="path to pseudo.jsonl export")
    client_export.add_argument("--server", default="")
    client_export.set_defaults(func=cmd_client_export)

    return parser


# Short forms for the commands used most during matching.  They expand to the
# same argparse path, so all original flags keep working unchanged.
SHORTCUTS: dict[str, list[str]] = {
    "work": ["match-client", "work"],
    "prompt": ["workflow", "agent", "test-prompt"],
    "verify": ["match", "verify", "one"],
    "verify-batch": ["match", "verify", "batch"],
    "claim": ["workflow", "claim"],
    "release": ["workflow", "release"],
    "check": ["workflow", "check"],
    "submit": ["workflow", "submit"],
    "list": ["workflow", "list"],
    "config": ["workflow", "config"],
    "model": ["workflow", "config", "--model"],
    "models": ["workflow", "config", "--list-models"],
    "focus": ["workflow", "focus"],
    "manual": ["workflow", "manual"],
}


def _expand_shortcut(argv: Sequence[str]) -> list[str]:
    args = list(argv)
    if not args or args[0].startswith("-") or args[0] not in SHORTCUTS:
        return args
    expanded = SHORTCUTS[args[0]]
    if any(a in ("-h", "--help") for a in args[1:]):
        # `model --help` would otherwise make argparse treat --help as the
        # value of --model. Show the parent command's help instead.
        return (expanded[:-1] if expanded[-1].startswith("--") else expanded) + ["--help"]
    return expanded + args[1:]


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if argv and argv[0] == "shortcuts":
        print("Short commands (python -m rcr.cli <short> ...):")
        for short, full in SHORTCUTS.items():
            print("  %-13s -> %s" % (short, " ".join(full)))
        return 0
    parser = build_parser()
    args = parser.parse_args(_expand_shortcut(argv))
    if not getattr(args, "func", None):
        parser.print_help()
        return 1
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        _say("interrupted")
        return 130


# --- matching commands ------------------------------------------------------------

def _match_db_path(name: str) -> Path:
    """Where the matching database lives.

    It sits in the export tree's directory, beside the manifest, so
    that everything about one client's matching work is in one place.
    """
    return out_dir(name) / "match" / "matching.db"

def _match_func_dir(name: str) -> Path:
    return out_dir(name) / "match_functions"

def _load_rcr_and_pseudo(args) -> tuple:
    """Open the analysis database and find the decompilation.

    The decompilation can be a JSON-lines file or a tree of one file
    per function.  When the path is not given, the largest Ghidra
    export on the machine is used, because a guess that picks the wrong
    build leaves most of the functions without a name.
    """
    conn = store.connect(args.name)
    pseudo_path = Path(args.pseudo) if args.pseudo else None
    if pseudo_path is None:
        pseudo_path = _find_decompilation()
        if pseudo_path is None:
            _say("no decompilation found; pass one with --pseudo")
            conn.close()
            return None, None
    if not pseudo_path.exists():
        _say("pseudo export not found: %s" % pseudo_path)
        conn.close()
        return None, None
    return conn, pseudo_path


def _find_decompilation() -> Path | None:
    """The largest Ghidra export on this machine.

    The export that has the most functions is the one the analysis was
    made against, so it is the one the matching database wants.
    """
    base = WORKSPACE.parent
    if not base.exists():
        return None
    best: Path | None = None
    best_count = 0
    for candidate in base.glob("*/ghidra_export"):
        functions = candidate / "functions"
        if not functions.exists():
            continue
        count = sum(1 for _ in functions.rglob("*.c"))
        if count > best_count:
            best = candidate
            best_count = count
    for candidate in base.glob("*/lib/*/ghidra_export"):
        functions = candidate / "functions"
        if not functions.exists():
            continue
        count = sum(1 for _ in functions.rglob("*.c"))
        if count > best_count:
            best = candidate
            best_count = count
    return best


def cmd_match_init(args: argparse.Namespace) -> int:
    """Build the matching database from the analysis and the decompilation."""
    from . import matching
    conn, pseudo_path = _load_rcr_and_pseudo(args)
    if conn is None:
        return 2
    db_path = _match_db_path(args.name)
    mconn = matching._connect(db_path)
    _say("initializing %s" % db_path)
    _say("decompilation: %s" % pseudo_path)
    stats = matching.init_match_db(mconn, conn, pseudo_path, args.name,
                                   log=_LOG)
    conn.close()
    mconn.close()
    for k, v in stats.items():
        _say("  %-12s %d" % (k, v))
    return 0

def cmd_match_export(args: argparse.Namespace) -> int:
    """Export function files to pseudo/, asm/, src/ folders (RoConstruct style)."""
    from . import matching
    conn, pseudo_path = _load_rcr_and_pseudo(args)
    if conn is None:
        return 2
    _say("exporting to match/ folders...")
    stats = matching.export_function_files(args.name, pseudo_path, conn,
                                           addresses=args.addr or None)
    conn.close()
    for k, v in stats.items():
        # Some counters are lists of addresses rather than integers.
        value = len(v) if isinstance(v, (list, tuple, dict, set)) else v
        _say("  %-16s %s" % (k, value))
    return 0

def cmd_match_claim(args: argparse.Namespace) -> int:
    from . import matching
    conn = store.connect(args.name)
    mconn = matching._connect(_match_db_path(args.name))
    result = matching.claim_function(mconn, args.addr, args.worker, args.hours)
    conn.close()
    mconn.close()
    _say("claimed %s by %s (lease %s, expires %.0f)" %
         (result["addr"], result["worker"], result["lease_token"], result["expires_at"]))
    return 0

def cmd_match_release(args: argparse.Namespace) -> int:
    from . import matching
    mconn = matching._connect(_match_db_path(args.name))
    matching.release_claim(mconn, args.addr, args.worker)
    mconn.close()
    _say("released %s" % args.addr)
    return 0

def cmd_match_status(args: argparse.Namespace) -> int:
    """Set a function's match status.

    The score is not set here.  The score says how close the worker's
    compiled bytes are to the target's, and only the verifier can know
    that, so ``rcr match verify`` is the only thing that writes it.
    """
    from . import matching
    mconn = matching._connect(_match_db_path(args.name))
    matching.update_status(mconn, args.addr, args.status, None, args.notes)
    mconn.close()
    _say("%s: status=%s" % (args.addr, args.status))
    return 0

def cmd_match_evidence_migrate(args: argparse.Namespace) -> int:
    """Move the cross matches into the matching database as evidence.

    The cross match confidences are not scores.  A confidence says how
    well two functions look alike; a score says how close the compiled
    bytes are.  Keeping the cross match confidences in the evidence
    column means the score column only ever holds what the verifier
    put there.
    """
    from . import matching
    from . import matching_evidence

    conn = store.connect(args.name)
    mconn = matching._connect(_match_db_path(args.name))
    result = matching_evidence.migrate_cross_matches(
        conn, mconn, log=_LOG, dry_run=args.dry_run)
    conn.close()
    mconn.close()
    _say(json.dumps(result, indent=2))
    return 0


def cmd_match_evidence_show(args: argparse.Namespace) -> int:
    """Show the evidence recorded for one function."""
    from . import matching
    from . import matching_evidence

    mconn = matching._connect(_match_db_path(args.name))
    rows = matching_evidence.evidence_for(mconn, args.addr)
    summary = matching_evidence.summary(mconn)
    mconn.close()
    if not rows:
        _say("no evidence for %s" % args.addr)
        return 1
    _say("%s has %d pieces of evidence:" % (args.addr, len(rows)))
    for row in rows:
        _say("  %-10s conf=%-7s band=%-10s %s"
             % (row.get("source", ""), row.get("confidence", 0),
                row.get("band", ""), row.get("name") or row.get("ref") or ""))
        if row.get("why"):
            _say("      why: %s" % row["why"])
    _say("")
    _say("the whole database: %s" % json.dumps(summary, indent=2))
    return 0


def cmd_match_evidence_report(args: argparse.Namespace) -> int:
    """Say how much evidence the matching database holds."""
    from . import matching
    from . import matching_evidence

    mconn = matching._connect(_match_db_path(args.name))
    summary = matching_evidence.summary(mconn)
    mconn.close()
    _say(json.dumps(summary, indent=2))
    return 0


def cmd_match_list(args: argparse.Namespace) -> int:
    from . import matching
    mconn = matching._connect(_match_db_path(args.name))
    funcs = matching.list_functions(mconn, args.status, args.owner, args.band, args.limit)
    mconn.close()
    if not funcs:
        _say("no functions match")
        return 0
    _say("%-10s %6s %-8s %-16s %-8s %.3s  %s" %
         ("addr", "size", "band", "owner", "status", "score", "name"))
    for f in funcs:
        _say("%-10s %6d %-8s %-16s %-8s %.3f  %s" %
             (f["addr"], f["size"], f["band"], f["owner"] or "-", f["status"], f["score"], f["name"] or f["ghidra_name"] or "-"))
    return 0

def cmd_match_stats(args: argparse.Namespace) -> int:
    from . import matching
    mconn = matching._connect(_match_db_path(args.name))
    s = matching.stats(mconn)
    mconn.close()
    for k, v in s.items():
        _say("  %-18s %d" % (k, v))
    return 0

def cmd_match_purge(args: argparse.Namespace) -> int:
    from . import matching
    mconn = matching._connect(_match_db_path(args.name))
    n = matching.purge_expired_claims(mconn)
    mconn.close()
    _say("purged %d expired claims" % n)
    return 0


def cmd_match_classify_stubs(args: argparse.Namespace) -> int:
    from .workflow.match import classify_trivial_stubs

    changed = classify_trivial_stubs(args.name)
    _say("skipped %d compiler-generated trivial stub(s)" % len(changed))
    for addr in changed[:20]:
        _say("  skipped %s" % addr)
    if len(changed) > 20:
        _say("  ... and %d more" % (len(changed) - 20))
    return 0


def cmd_match_verify_one(args: argparse.Namespace) -> int:
    """Verify a single function by compiling its source.

    The score is the result of compiling the worker's source and
    comparing the bytes with the target's.  It is the only thing that
    writes the score.
    """
    from . import matching
    from .verify import pipeline

    conn = store.connect(args.name)
    mconn = matching._connect(_match_db_path(args.name))

    source_file = Path(args.source) if args.source else None
    result = pipeline.verify_and_store(conn, mconn, args.addr,
                                       source_file=source_file,
                                       log=_LOG, client=args.name)
    conn.close()
    mconn.close()

    _say("addr=%s score=%d reason=%s size=%d" %
         (result.get("addr"), result.get("score", 0),
          result.get("reason", ""), result.get("size", 0)))
    if result.get("error"):
        _say("  error: %s" % result["error"])
    if result.get("compiler_output"):
        _say("  compiler said:")
        for line in result["compiler_output"].splitlines()[:20]:
            _say("    %s" % line)
    return 0 if result.get("score", 0) >= 90 else 1


def cmd_match_verify_batch(args: argparse.Namespace) -> int:
    """Verify every matched or partial function.

    Each function is compiled and compared on its own, and the score
    that comes out of that comparison is written.  The run says what it
    is doing as it goes, because a run of a few thousand compiles takes
    a while and a run that says nothing looks like a run that is stuck.
    """
    from . import matching
    from .verify import pipeline

    conn = store.connect(args.name)
    mconn = matching._connect(_match_db_path(args.name))

    status_filter = "status IN ('matched', 'partial')"
    if args.limit > 0:
        funcs = mconn.execute(
            "SELECT addr FROM match_functions WHERE %s "
            "ORDER BY updated_at LIMIT ?" % status_filter,
            (args.limit,)).fetchall()
    else:
        funcs = mconn.execute(
            "SELECT addr FROM match_functions WHERE %s" % status_filter
        ).fetchall()

    _say("verifying %d functions" % len(funcs))
    passed = 0
    failed = 0
    started = time.time()
    for index, row in enumerate(funcs):
        addr = row[0]
        result = pipeline.verify_and_store(conn, mconn, addr, client=args.name)
        score = result.get("score", 0)
        if score >= 90:
            passed += 1
        else:
            failed += 1
        if index % 25 == 0 or index + 1 == len(funcs):
            elapsed = time.time() - started
            rate = (index + 1) / elapsed if elapsed > 0 else 0
            _say("  %d/%d  passed=%d failed=%d  %.1f/s"
                 % (index + 1, len(funcs), passed, failed, rate))
        if score < 90 and args.verbose:
            _say("    %s: score=%d %s" % (addr, score, result.get("reason")))

    _say("passed=%d failed=%d in %.1fs" % (passed, failed, time.time() - started))
    conn.close()
    mconn.close()
    return 0


# ──────────────────────────────────────────────────────────────────────────────
# Server Command
# ──────────────────────────────────────────────────────────────────────────────

def cmd_web(args: argparse.Namespace) -> int:
    """Start the public project portal."""
    from .web.app import cmd_web as web_cmd
    return web_cmd(args)


def cmd_project_reconcile(args: argparse.Namespace) -> int:
    """Reconcile a project's matching database with its export manifest."""
    from .project_data import reconcile_matching_db
    result = reconcile_matching_db(
        args.name,
        backup=not args.no_backup,
    )
    _say(json.dumps(result, indent=2))
    return 0 if result.get("consistent") else 2


def cmd_project_stats(args: argparse.Namespace) -> int:
    """Show one project's progress snapshot."""
    from .project_data import progress_snapshot
    result = progress_snapshot(args.name)
    _say(json.dumps(result, indent=2))
    return 0 if result.get("consistent") else 2


def cmd_server(args: argparse.Namespace) -> int:
    """Start the matching server."""
    from .server.main import main as server_main
    import sys
    sys.argv = [
        "rcr-server",
        "--host", args.host,
        "--port", str(args.port),
        "--tls" if getattr(args, "tls", False) else "--http",
        "--cert", args.cert,
        "--key", args.key,
    ]
    server_main()
    return 0


# ──────────────────────────────────────────────────────────────────────────────
# Client Commands (thin wrappers around rcr-client)
# ──────────────────────────────────────────────────────────────────────────────

def _run_client_command(args: argparse.Namespace, cmd_parts: list,
                        *, env_extra: dict[str, str] | None = None) -> int:
    """Run rcr-client command with given arguments."""
    import subprocess
    # ``--server`` is a top-level option of rcr.client, so it has to come
    # before the subcommand; putting it last makes argparse reject it.  An
    # omitted value is left for the child to resolve from RCR_SERVER, the
    # saved setup configuration, and finally the local default.
    client_cmd = [sys.executable, "-m", "rcr.client"]
    server = str(getattr(args, "server", "") or "").strip()
    if server:
        client_cmd.extend(["--server", server])
    verify_ssl = getattr(args, "verify_ssl", None)
    if verify_ssl is not None:
        client_cmd.append("--verify-ssl" if verify_ssl else "--no-verify-ssl")
    client_cmd.extend(cmd_parts)
    environment = None
    if env_extra:
        environment = os.environ.copy()
        environment.update(env_extra)
    # Let the child inherit this process's console streams.  Capturing them
    # here hides all worker progress until a long-running ``work`` command
    # exits, making an active provider request look like a frozen process.
    result = subprocess.run(client_cmd, cwd=str(WORKSPACE), text=True,
                            env=environment)
    return result.returncode


def cmd_client_setup(args: argparse.Namespace) -> int:
    return _run_client_command(args, ["setup"])


def cmd_client_work(args: argparse.Namespace) -> int:
    from .client.main import normalize_function_address, resolve_work_target

    parts = ["work"]
    client = str(getattr(args, "client", "") or "").strip()
    address = str(getattr(args, "addr", "") or "").strip()
    try:
        _, target_address = resolve_work_target(client, address)
    except ValueError as exc:
        _say(f"Error: {exc}")
        return 2

    # A positional address is forwarded through --addr, never as a project
    # name.  Otherwise the client asks the server for a manifest named after
    # the function and receives a misleading 404.
    if client and not normalize_function_address(client):
        parts.append(client)
    if target_address:
        parts.extend(["--addr", target_address])

    provider = str(getattr(args, "provider", "") or "").strip()
    model = str(getattr(args, "model", "") or "").strip()
    # An explicit --provider or --model is authoritative.  Only an unqualified
    # interactive launch asks which model/provider to use for this one run.
    if not provider and not model:
        from .client.launch_prompt import choose_launch_overrides
        provider, model = choose_launch_overrides()
        provider = str(provider or "").strip()
        model = str(model or "").strip()
    if provider:
        parts.extend(["--provider", provider])
    if model:
        parts.extend(["--model", model])
    username = str(getattr(args, "username", "") or "").strip()
    if username:
        parts.extend(["--username", username])
    parts.extend([
        "--max-attempts", str(args.max_attempts),
        "--max-functions", str(args.max_functions),
    ])
    if args.once:
        parts.append("--once")
    if args.quiet:
        parts.append("--quiet")
    if getattr(args, "server_side_only", False):
        parts.append("--server-side-only")
    if getattr(args, "debug", False):
        parts.append("--debug")
    # The wrapper has already offered this question; the native client must
    # not ask it again.  Username setup is still handled by the child.
    return _run_client_command(
        args, parts,
        env_extra={"RCR_WORK_PROVIDER_PROMPT_DONE": "1"})


def cmd_client_register(args: argparse.Namespace) -> int:
    parts = ["register", args.worker_id, args.name]
    username = str(getattr(args, "username", "") or "").strip()
    if username:
        parts.extend(["--username", username])
    parts.extend(["--capabilities", args.capabilities])
    return _run_client_command(args, parts)


def cmd_client_login(args: argparse.Namespace) -> int:
    return _run_client_command(args, ["login", args.worker_id, args.token, "--name", args.name])


def cmd_client_select(args: argparse.Namespace) -> int:
    return _run_client_command(args, ["client", args.name])


def cmd_client_list(args: argparse.Namespace) -> int:
    parts = ["list", args.client]
    if args.status: parts += ["--status", args.status]
    if args.owner: parts += ["--owner", args.owner]
    if args.band: parts += ["--band", args.band]
    parts += ["--limit", str(args.limit)]
    return _run_client_command(args, parts)


def cmd_client_get(args: argparse.Namespace) -> int:
    parts = ["get", args.client, args.addr, "--limit", str(args.limit)]
    return _run_client_command(args, parts)


def cmd_client_classify_stubs(args: argparse.Namespace) -> int:
    return _run_client_command(
        args, ["classify-trivial-stubs", args.client])


def cmd_client_next(args: argparse.Namespace) -> int:
    parts = ["next", args.client, "--status", args.status, "--hours",
             str(args.hours), "--limit", str(args.limit)]
    if args.owner:
        parts += ["--owner", args.owner]
    if args.band:
        parts += ["--band", args.band]
    return _run_client_command(args, parts)


def cmd_client_claim(args: argparse.Namespace) -> int:
    return _run_client_command(args, ["claim", args.client, args.addr, "--hours", str(args.hours)])


def cmd_client_release(args: argparse.Namespace) -> int:
    return _run_client_command(args, ["release", args.client, args.addr, "--reason", args.reason])


def cmd_client_submit(args: argparse.Namespace) -> int:
    parts = ["submit", args.client, args.addr]
    if args.file: parts += ["--file", args.file]
    if args.score is not None: parts += ["--score", str(args.score)]
    if args.notes: parts += ["--notes", args.notes]
    return _run_client_command(args, parts)


def cmd_client_pull(args: argparse.Namespace) -> int:
    return _run_client_command(args, ["pull", args.client])


def cmd_client_push(args: argparse.Namespace) -> int:
    parts = ["push", args.client]
    if args.all: parts += ["--all"]
    return _run_client_command(args, parts)


def cmd_client_verify(args: argparse.Namespace) -> int:
    parts = ["verify", args.client, args.addr]
    if args.file: parts += ["--file", args.file]
    return _run_client_command(args, parts)


def cmd_client_export(args: argparse.Namespace) -> int:
    return _run_client_command(args, ["export", args.client, args.pseudo])


if __name__ == "__main__":
    sys.exit(main())
