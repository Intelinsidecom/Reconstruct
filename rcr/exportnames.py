"""Every name rcr knows, resolved to the address it belongs to.

The exported tree is only useful to a reconstruction worker if it says
what the function and the things it touches are called.  A disassembly
that says ``call 0x4043dc00`` makes the worker guess; one that says
``call 0x4043dc00 ; cpprest::http::client::http_client`` does not.

So the exporter asks this module for the names, once per run, and this
module gathers them from every place rcr keeps them:

* the analysis (``funcs``), which holds the best known name, the calling
  convention, the compiler flags and the addresses the function calls,
  reads and writes;
* the aligner (``alignments``), which holds the exact source symbol,
  class and file:line when the function was matched to reference source;
* the export table, the donor symbol tables, the cross matches and the
  name evidence, each of which can name a function the others cannot;
* the vtables (``vtable_slots``), which name the class a slot belongs to;
* the client's own Ghidra export, whose ``_pdb_symbols.txt`` names the
  symbols and whose ``_string_literals.txt`` maps a data address to the
  literal stored there.

Nothing here writes.  The index is read once and then answers by
address.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from .demangle import demangle, class_of, member_of
from .util import fmt_address

#: A name a tool made up.  It says where the function is, not what it
#: does, so it is only ever used when nothing better is known.
_TEMPORARY = re.compile(
    r"^(?:FUN_|fun_|sub_|SUB_|LAB_|DAT_|thunk_|nullsub_|j_|loc_|code_"
    r"|Unwind@|Catch@|__|IMAGE_|undefined|Ordinal)")

#: A data address below this is an offset, not an address.
_LOWEST_DATA_ADDRESS = 0x400000

#: How many names of one kind a file carries before the rest are cut.
MAX_ALIASES = 12
MAX_CALLS = 24
MAX_VARIABLES = 24
MAX_STRINGS = 16


def is_temporary(name: str | None) -> bool:
    """True when a name was made up by a tool."""
    return bool(name) and bool(_TEMPORARY.match(name))


def _loads(value: str | None) -> list[Any]:
    if not value:
        return []
    try:
        found = json.loads(value)
    except (TypeError, ValueError):
        return []
    return found if isinstance(found, list) else []


def _rows(conn: Any, sql: str, params: tuple = ()) -> list[Any]:
    try:
        return list(conn.execute(sql, params))
    except Exception:
        return []


def _addr(value: str | int | None) -> str:
    if value is None:
        return ""
    if isinstance(value, int):
        return fmt_address(value)
    text = str(value).strip()
    if not text:
        return ""
    try:
        return fmt_address(int(text, 16) if not text.lower().startswith("0x")
                           else int(text, 16))
    except ValueError:
        return text.lower().zfill(8)


def _int(value: str) -> int:
    try:
        return int(value, 16)
    except ValueError:
        return 0


class NameIndex:
    """The names a client knows, keyed by address."""

    def __init__(self, conn: Any = None, symbol_roots: Iterable[Path] = (),
                 log: Any = None) -> None:
        self.log = log
        self.funcs: dict[str, dict[str, Any]] = {}
        self.alignments: dict[str, dict[str, Any]] = {}
        self.ownership: dict[str, dict[str, Any]] = {}
        self.exports: dict[str, dict[str, Any]] = {}
        self.symbols: dict[str, dict[str, Any]] = {}
        self.cross: dict[str, list[dict[str, Any]]] = {}
        self.evidence: dict[str, list[dict[str, Any]]] = {}
        self.vtables: dict[str, list[dict[str, Any]]] = {}
        self.signatures: dict[tuple[int, str], tuple[str, str]] = {}
        self.labels: dict[str, str] = {}
        self.func_labels: dict[str, str] = {}
        self.literals: dict[str, str] = {}

        if conn is not None:
            self._read_database(conn)
        for root in symbol_roots:
            self._read_symbols(Path(root))
        if log is not None:
            log.step("names: %d functions, %d labels, %d literals"
                     % (len(self.funcs), len(self.labels), len(self.literals)))

    # -- reading ---------------------------------------------------------
    def _read_database(self, conn: Any) -> None:
        for row in _rows(conn,
                "SELECT f.addr, f.size, f.name, f.name_kind, f.name_source, "
                "f.cconv, f.compiler_flags, f.compiler_build, "
                "f.compiler_family, f.byte_verifiable, f.strings, "
                "f.call_targets, f.data_refs, f.global_reads, f.global_writes, "
                "f.imports, f.func_names, f.rtti "
                "FROM funcs f WHERE f.kind='code'"):
            self.funcs[_addr(row[0])] = {
                "size": row[1] or 0, "name": row[2] or "",
                "name_kind": row[3] or "", "name_source": row[4] or "",
                "cconv": row[5] or "", "flags": row[6] or "",
                "compiler_build": row[7] or 0,
                "compiler_family": row[8] or "",
                "byte_verifiable": row[9] or 0,
                "strings": _loads(row[10]), "calls": _loads(row[11]),
                "data_refs": _loads(row[12]), "reads": _loads(row[13]),
                "writes": _loads(row[14]), "imports": _loads(row[15]),
                "func_names": _loads(row[16]), "rtti": row[17] or "",
            }

        for row in _rows(conn,
                "SELECT addr, file_id, tree, rel, symbol, cls, line, conf, "
                "band FROM alignments"):
            self.alignments[_addr(row[0])] = {
                "file_id": row[1], "tree": row[2] or "", "rel": row[3] or "",
                "symbol": row[4] or "", "cls": row[5] or "",
                "line": row[6] if row[6] is not None else -1,
                "conf": row[7] or 0.0, "band": row[8] or "",
            }

        for row in _rows(conn, "SELECT addr, owner, kind FROM ownership"):
            self.ownership[_addr(row[0])] = {
                "owner": row[1] or "", "kind": row[2] or "",
            }

        for row in _rows(conn,
                "SELECT addr, name, demangled, owner FROM exports"):
            self.exports[_addr(row[0])] = {
                "name": row[1] or "", "demangled": row[2] or "",
                "owner": row[3] or "",
            }

        for row in _rows(conn,
                "SELECT addr, name, aliases, source FROM binary_symbols"):
            self.symbols[_addr(row[0])] = {
                "name": row[1] or "", "aliases": row[2] or "",
                "source": row[3] or "",
            }

        for row in _rows(conn,
                "SELECT addr, ref, ref_addr, ref_name, ref_cls, conf, band "
                "FROM cross_matches"):
            self.cross.setdefault(_addr(row[0]), []).append({
                "ref": row[1] or "", "ref_addr": _addr(row[2]),
                "name": row[3] or "", "cls": row[4] or "",
                "conf": row[5] or 0.0, "band": row[6] or "",
            })

        for row in _rows(conn,
                "SELECT addr, name, source, confidence, why FROM name_evidence"):
            self.evidence.setdefault(_addr(row[0]), []).append({
                "name": row[1] or "", "source": row[2] or "",
                "conf": row[3] or 0.0, "why": row[4] or "",
            })

        for row in _rows(conn,
                "SELECT addr, cls, slot FROM vtable_slots"):
            self.vtables.setdefault(_addr(row[0]), []).append({
                "cls": row[1] or "", "slot": row[2],
            })

        for row in _rows(conn,
                "SELECT file_id, name, params, ret FROM source_symbols "
                "WHERE params IS NOT NULL OR ret IS NOT NULL"):
            if not row[0]:
                continue
            self.signatures[(int(row[0]), row[1] or "")] = (
                row[3] or "", row[2] or "")

    def _read_symbols(self, root: Path) -> None:
        symbol_files = [root / "_pdb_symbols.txt",
                        root / "symbols" / "_pdb_symbols.txt"]
        literal_files = [root / "_string_literals.txt",
                         root / "symbols" / "_string_literals.txt"]
        for path in symbol_files:
            if path.is_file():
                self._read_symbol_table(path)
        for path in literal_files:
            if path.is_file():
                self._read_literals(path)

    def _read_symbol_table(self, path: Path) -> None:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if line.startswith("//") or "|" not in line:
                        continue
                    parts = [part.strip() for part in line.split("|")]
                    if len(parts) < 4 or parts[0].startswith("EXTERNAL"):
                        continue
                    name = parts[3]
                    if not name or is_temporary(name) or name.startswith("__"):
                        continue
                    addr = _addr(parts[0])
                    if parts[1] == "Function":
                        # A decompiler PDB names both a function and a label for the
                        # same address.  Labels still win as the generic symbol the
                        # writer uses for data addresses, but a Function with a real
                        # name is also a real name for the function itself.  Keep
                        # Function-kind names separate so they surface as a function
                        # name only when nothing better is known, without polluting
                        # function naming with data-address labels (DAT_/LAB_).
                        self.labels[addr] = name
                        self.func_labels[addr] = name
                        continue
                    self.labels[addr] = name
        except OSError:
            return

    def _read_literals(self, path: Path) -> None:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if line.startswith("//") or "|" not in line:
                        continue
                    parts = line.split("|", 2)
                    if len(parts) < 3:
                        continue
                    value = parts[2].strip()
                    if not value:
                        continue
                    self.literals[_addr(parts[0].strip())] = value
        except OSError:
            return

    # -- answers ---------------------------------------------------------
    def func(self, addr: str) -> dict[str, Any]:
        return self.funcs.get(_addr(addr), {})

    def _real_names(self, addr: str) -> list[str]:
        """Every name that is a real name, best first."""
        out: list[str] = []
        alignment = self.alignments.get(addr)
        if alignment and not is_temporary(alignment["symbol"]):
            out.append(alignment["symbol"])
        export = self.exports.get(addr)
        if export:
            for candidate in (export["demangled"], export["name"]):
                if candidate and not is_temporary(candidate):
                    out.append(candidate)
        symbol = self.symbols.get(addr)
        if symbol and not is_temporary(symbol["name"]):
            out.append(symbol["name"])
        declared = self.funcs.get(addr, {}).get("name", "")
        if declared and not is_temporary(declared):
            out.append(declared)
        for match in self.cross.get(addr, []):
            if match["name"] and not is_temporary(match["name"]):
                out.append(match["name"])
        for evidence in self.evidence.get(addr, []):
            if evidence["name"] and not is_temporary(evidence["name"]):
                out.append(evidence["name"])
        # The decompiler's own PDB symbol table is the source of truth for
        # functions the dynamic-symbol table or the analyser did not name.  Use
        # a Function-kind decomp name only when nothing better is known, so a
        # LAB_/DAT_ label never becomes the function's name.
        if not out:
            fl = self.func_labels.get(addr)
            if fl and not is_temporary(fl):
                out.append(fl)
        seen: set[str] = set()
        unique: list[str] = []
        for name in out:
            key = name.lower()
            if key in seen:
                continue
            seen.add(key)
            unique.append(name)
        return unique

    @staticmethod
    def _most_qualified(name: str, names: list[str]) -> str:
        """The fully qualified spelling of a name, when one is known.

        The demangler can return ``http_client::http_client`` where the
        binary's own export table has
        ``web::http::client::http_client::http_client``.  The longer
        spelling is the symbol a worker has to match, so it wins.
        """
        best = name
        for candidate in names:
            if candidate == best:
                continue
            if (candidate.endswith("::" + best)
                    and candidate.count("::") > best.count("::")):
                best = candidate
        return best

    def best_name(self, addr: str) -> str:
        """The name to put at the top of a file."""
        addr = _addr(addr)
        names = self._real_names(addr)
        if names:
            return self._most_qualified(names[0], names)
        func = self.funcs.get(addr, {})
        if func.get("name"):
            return func["name"]
        export = self.exports.get(addr)
        if export:
            return export["name"]
        return "sub_" + addr

    def name_for_target(self, addr: str) -> str:
        """The name of something this function calls or points at."""
        addr = _addr(addr)
        names = self._real_names(addr)
        if names:
            return self._most_qualified(names[0], names)
        func = self.funcs.get(addr, {})
        if func.get("name"):
            return func["name"]
        return ""

    def mangled_for(self, addr: str) -> str:
        addr = _addr(addr)
        export = self.exports.get(addr, {}).get("name", "")
        if export.startswith("?") or export.startswith("_Z"):
            return export
        declared = self.funcs.get(addr, {}).get("name", "")
        if declared.startswith("?") or declared.startswith("_Z"):
            return declared
        symbol = self.symbols.get(addr, {}).get("name", "")
        if symbol.startswith("?") or symbol.startswith("_Z"):
            return symbol
        return ""

    def literal_at(self, addr: str) -> str:
        return self.literals.get(_addr(addr), "")

    def label_at(self, addr: str) -> str:
        return self.labels.get(_addr(addr), "")

    def func_label_at(self, addr: str) -> str:
        return self.func_labels.get(_addr(addr), "")

    def vtable_at(self, addr: str) -> list[dict[str, Any]]:
        return self.vtables.get(_addr(addr), [])

    def aliases(self, addr: str) -> list[str]:
        addr = _addr(addr)
        best = self.best_name(addr).lower()
        out: list[str] = []
        func = self.funcs.get(addr, {})
        if func.get("name") and func["name"].lower() != best:
            source = func.get("name_source") or ""
            out.append("%s (%s)" % (func["name"], source) if source
                       else func["name"])
        export = self.exports.get(addr, {})
        if export.get("name") and export["name"].lower() != best:
            out.append("%s (export table)" % export["name"])
        symbol = self.symbols.get(addr, {})
        if symbol.get("name") and symbol["name"].lower() != best:
            out.append("%s (%s)" % (symbol["name"],
                                    symbol.get("source") or "symbol"))
        if symbol.get("aliases"):
            for alias in re.split(r"[;,]", symbol["aliases"]):
                alias = alias.strip()
                if alias and alias.lower() != best:
                    out.append(alias)
        for match in self.cross.get(addr, []):
            if not match["name"] or match["name"].lower() == best:
                continue
            out.append("%s (%s@0x%s, %s %.2f)" % (
                match["name"], match["ref"], match["ref_addr"],
                match["band"], match["conf"]))
        for evidence in self.evidence.get(addr, []):
            if not evidence["name"] or evidence["name"].lower() == best:
                continue
            out.append("%s (%s %.2f)" % (evidence["name"],
                                         evidence["source"], evidence["conf"]))
        seen: set[str] = set()
        unique: list[str] = []
        for name in out:
            # The same symbol can arrive from two tables; the note in
            # parentheses is not part of the name.
            key = name.split(" (")[0].strip().lower()
            if key in seen:
                continue
            seen.add(key)
            unique.append(name)
        return unique[:MAX_ALIASES]

    def signature_for(self, addr: str, doc: str = "") -> str:
        """The prototype of a function, from source or from the decompiler."""
        addr = _addr(addr)
        alignment = self.alignments.get(addr)
        if alignment and alignment.get("file_id") and alignment.get("symbol"):
            candidates = [alignment["symbol"], alignment.get("symbol", ""),
                          member_of(alignment.get("symbol", ""))]
            for name in candidates:
                found = self.signatures.get((int(alignment["file_id"]), name))
                if not found:
                    continue
                ret, params = found
                if ret or params:
                    return "%s %s(%s)" % (ret or "void",
                                          alignment["symbol"], params or "")
        header = _parse_header(doc)
        return header.get("prototype", "")

    def locals_for(self, addr: str, doc: str = "") -> list[str]:
        header = _parse_header(doc)
        return header.get("locals", [])

    def callers_for(self, addr: str, doc: str = "") -> list[str]:
        header = _parse_header(doc)
        return header.get("callers", [])

    def variables(self, addr: str) -> list[str]:
        """The named things this function reads or writes."""
        func = self.funcs.get(_addr(addr), {})
        addresses: list[str] = []
        for value in (list(func.get("data_refs", []))
                      + list(func.get("reads", []))
                      + list(func.get("writes", []))):
            if isinstance(value, int):
                if value < _LOWEST_DATA_ADDRESS:
                    continue
                addresses.append(fmt_address(value))
            elif isinstance(value, str):
                try:
                    if int(value, 16) < _LOWEST_DATA_ADDRESS:
                        continue
                except ValueError:
                    continue
                addresses.append(_addr(value))
        out: list[str] = []
        seen: set[str] = set()
        for value in sorted(set(addresses), key=_int):
            if value in seen:
                continue
            seen.add(value)
            literal = self.literal_at(value)
            if literal:
                out.append("0x%s  \"%s\"" % (value, _one_line(literal)))
                continue
            for slot in self.vtable_at(value):
                if slot["cls"]:
                    out.append("0x%s  vtable %s slot %s"
                               % (value, slot["cls"], slot["slot"]))
                    break
            else:
                label = self.label_at(value)
                if label:
                    out.append("0x%s  %s" % (value, label))
            if len(out) >= MAX_VARIABLES:
                break
        return out

    def calls(self, addr: str) -> list[str]:
        func = self.funcs.get(_addr(addr), {})
        out: list[str] = []
        for value in func.get("calls", []):
            target = _addr(value) if not isinstance(value, int) else fmt_address(value)
            name = self.name_for_target(target)
            out.append("0x%s  %s" % (target, name or "(unnamed)"))
            if len(out) >= MAX_CALLS:
                break
        return out

    def imports(self, addr: str) -> list[str]:
        return [str(item) for item in
                self.funcs.get(_addr(addr), {}).get("imports", [])]

    def strings(self, addr: str) -> list[str]:
        out = []
        for value in self.funcs.get(_addr(addr), {}).get("strings", []):
            text = _one_line(str(value))
            if text:
                out.append(text)
            if len(out) >= MAX_STRINGS:
                break
        return out

    def summary(self, addr: str, doc: str = "") -> dict[str, Any]:
        """Everything the writers need about one function."""
        addr = _addr(addr)
        func = self.funcs.get(addr, {})
        alignment = self.alignments.get(addr, {})
        ownership = self.ownership.get(addr, {})
        export = self.exports.get(addr, {})
        name = self.best_name(addr)
        class_name = (alignment.get("cls")
                      or export.get("owner")
                      or class_of(name))
        source = ""
        if alignment.get("tree") and alignment.get("rel"):
            source = "%s:%s" % (alignment["tree"], alignment["rel"])
            if alignment.get("line") and alignment["line"] > 0:
                source += ":%s" % alignment["line"]
        header = _parse_header(doc)
        mangled = self.mangled_for(addr)
        if not mangled:
            raw = header.get("raw_name") or header.get("demangled") or ""
            if raw and not is_temporary(raw):
                mangled = raw
        return {
            "addr": addr,
            "name": name,
            "mangled": mangled,
            "name_kind": func.get("name_kind", ""),
            "name_source": func.get("name_source", ""),
            "class": class_name,
            "owner": ownership.get("owner", ""),
            "owner_kind": ownership.get("kind", ""),
            "source": source,
            "band": alignment.get("band", ""),
            "conf": alignment.get("conf", 0.0),
            "symbol": alignment.get("symbol", ""),
            "prototype": self.signature_for(addr, doc),
            "raw_name": header.get("raw_name", ""),
            "demangled": header.get("demangled", ""),
            "cconv": func.get("cconv", ""),
            "flags": func.get("flags", ""),
            "compiler_build": func.get("compiler_build", 0),
            "compiler_family": func.get("compiler_family", ""),
            "byte_verifiable": func.get("byte_verifiable", 0),
            "locals": self.locals_for(addr, doc),
            "callers": self.callers_for(addr, doc),
            "aliases": self.aliases(addr),
            "calls": self.calls(addr),
            "imports": self.imports(addr),
            "strings": self.strings(addr),
            "variables": self.variables(addr),
            "size": func.get("size", 0),
        }

    def note_for_target(self, address: int) -> str:
        """A one-line name for an address a listing mentions."""
        addr = fmt_address(address & 0xFFFFFFFF)
        names = self._real_names(addr)
        if names:
            return names[0]
        func = self.funcs.get(addr, {})
        if func.get("name") and not is_temporary(func["name"]):
            return func["name"]
        literal = self.literal_at(addr)
        if literal:
            return '"%s"' % _one_line(literal)
        for slot in self.vtable_at(addr):
            if slot["cls"]:
                return "vtable %s slot %s" % (slot["cls"], slot["slot"])
        label = self.label_at(addr)
        if label:
            return label
        return ""


# -- rendering ------------------------------------------------------------

def _one_line(text: str, limit: int = 120) -> str:
    text = " ".join(str(text).split())
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return text


def _clip(text: str, limit: int = 220) -> str:
    """Cut a long name without rearranging the columns around it."""
    text = str(text).rstrip()
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return text


def _parse_header(doc: str) -> dict[str, Any]:
    """The fields the Ghidra export writes into a function's header."""
    out: dict[str, Any] = {"locals": [], "callers": [], "raw_name": "", "demangled": ""}
    if not doc:
        return out
    for line in doc.splitlines()[:24]:
        text = line.strip().lstrip("/* ").strip()
        if text.startswith("Prototype"):
            _, _, value = text.partition(":")
            out["prototype"] = value.strip()
        elif text.startswith("Local Vars"):
            _, _, value = text.partition(":")
            out["locals"] = [item.strip() for item in value.split(",")
                             if item.strip()]
        elif text.startswith("Called From"):
            _, _, value = text.partition(":")
            out["callers"] = [item.strip() for item in value.split(",")
                              if item.strip()]
        elif text.startswith("Raw Name"):
            _, _, value = text.partition(":")
            out["raw_name"] = value.strip()
        elif text.startswith("Demangled"):
            _, _, value = text.partition(":")
            out["demangled"] = value.strip()
    return out


def name_block(summary: dict[str, Any], prefix: str = "// ") -> list[str]:
    """The names of a function and of everything it touches, as comments."""
    lines: list[str] = []

    def add(label: str, value: Any) -> None:
        if value in (None, "", [], 0.0):
            return
        if isinstance(value, float):
            value = "%.2f" % value
        lines.append("%s%-11s %s" % (prefix, label + ":", value))

    add("name", summary["name"])
    add("mangled", summary["mangled"])
    kind = summary.get("name_kind") or ""
    source = summary.get("name_source") or ""
    if kind:
        add("name kind", kind + (" (%s)" % source if source else ""))
    add("symbol", summary.get("symbol"))
    add("class", summary.get("class"))
    owner = summary.get("owner") or ""
    if owner:
        owner_kind = summary.get("owner_kind") or ""
        add("owner", owner + (" (%s)" % owner_kind if owner_kind else ""))
    add("source", summary.get("source"))
    add("prototype", summary.get("prototype"))
    add("raw name", summary.get("raw_name"))
    add("demangled", summary.get("demangled"))
    add("cconv", summary.get("cconv"))
    add("flags", summary.get("flags"))
    if summary.get("band"):
        add("band", "%s %.2f" % (summary["band"], summary.get("conf") or 0.0))
    if summary.get("locals"):
        add("locals", ", ".join(summary["locals"]))
    if summary.get("callers"):
        add("called from", ", ".join(summary["callers"]))

    if summary.get("aliases"):
        lines.append("%saliases:" % prefix)
        for alias in summary["aliases"]:
            lines.append("%s  %s" % (prefix, _clip(alias)))
    if summary.get("calls"):
        lines.append("%scalls:" % prefix)
        for call in summary["calls"]:
            lines.append("%s  %s" % (prefix, _clip(call)))
    if summary.get("imports"):
        lines.append("%simports:" % prefix)
        for item in summary["imports"]:
            lines.append("%s  %s" % (prefix, _clip(item)))
    if summary.get("strings"):
        lines.append("%sstrings:" % prefix)
        for text in summary["strings"]:
            lines.append('%s  "%s"' % (prefix, text))
    if summary.get("variables"):
        lines.append("%svariables:" % prefix)
        for item in summary["variables"]:
            lines.append("%s  %s" % (prefix, _clip(item)))
    return lines
