"""Demangle mangled C++ names: Microsoft Visual C++ and Itanium.

A shipped binary keeps mangled names even when the PDB is gone, because
the linker needs them: the Windows export table, the Windows RTTI type
descriptors, and the ELF symbol table all carry mangled names.  Only the
part of the mangling that carries meaning for the aligner is reversed
here: the namespace, the class and the member.  That is the part that
says which library a function came from, and the part a source file can
be matched against.

The argument list is not reversed.  It says what the function takes, not
where it came from, and every build of the same function spells it the
same way, so it carries no information about identity.

Two encodings, two entry points, one output shape
--------------------------------------------------
``demangle(name)`` accepts either encoding and returns a qualified name
such as ``web::http::client::request``, ``Tile::onFertilized`` or
``AABB::clipXCollide``.  Which encoding ran is an implementation detail:
the caller only ever wants the class and the member, and both spell
those the same readable way.

Microsoft Visual C++::

    ?<member>@<scope>@<scope>...@@<argument list>
    ??<operator-code><class>@<scope>@...@@<argument list>

Itanium::

    _Z<nested-name><parameter types>
    _ZTV<...>  _ZTI<...>  _ZTS<...>  _ZTT<...>   (vtable / typeinfo)
"""

from __future__ import annotations

import re
from typing import Any

# The operator codes.  Each is the character after the two question
# marks of a special name.
OPERATORS = {
    "2": "operator new",
    "3": "operator delete",
    "4": "operator=",
    "5": "operator>>",
    "6": "operator<<",
    "7": "operator!",
    "8": "operator==",
    "9": "operator!=",
    "A": "operator[]",
    "B": "operator cast",
    "C": "operator->",
    "D": "operator*",
    "E": "operator++",
    "F": "operator--",
    "G": "operator+",
    "H": "operator-",
    "I": "operator&",
    "J": "operator->*",
    "K": "operator*",
    "L": "operator++",
    "M": "operator--",
    "N": "operator,",
    "O": "operator->",
    "P": "operator*",
    "Q": "operator?",
    "R": "operator()",
    "S": "operator^",
    "T": "operator|",
    "U": "operator&&",
    "V": "operator||",
    "W": "operator*=",
    "X": "operator+=",
    "Y": "operator-=",
    "Z": "operator/=",
}

# A scope can be a back-reference: a number that means "the scope that
# was already used".  The number counts scopes from the end of the
# chain, so ``3`` is the third scope from the end.
_BACKREF = re.compile(r"^\d+$")

# A name that is not mangled at all.
_PLAIN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _split_scopes(text: str) -> tuple[str, list[str]]:
    """Split a mangled tail into its leaf name and its scope chain.

    The chain ends at the first empty component, which is where the
    argument list starts.
    """
    parts = text.split("@")
    if not parts:
        return "", []
    name = parts[0]
    scopes: list[str] = []
    for part in parts[1:]:
        if part == "":
            break
        scopes.append(part)
    return name, scopes


def _resolve_scopes(scopes: list[str]) -> list[str]:
    """Turn back-references into the scope they stand for."""
    out: list[str] = []
    for scope in scopes:
        if _BACKREF.match(scope):
            index = len(out) - int(scope)
            if 0 <= index < len(out):
                out.append(out[index])
                continue
            # A reference to a scope that is not in the chain cannot be
            # resolved; the scope is simply left out.
            continue
        out.append(scope)
    return out


def _qualified(name: str, scopes: list[str]) -> str:
    """The namespace-qualified name of a leaf inside a scope chain."""
    chain = _resolve_scopes(scopes)
    chain.reverse()
    if name:
        chain.append(name)
    return "::".join(chain)


def demangle(name: str) -> str:
    """The readable form of a mangled name, or the name itself.

    A name that is not mangled is returned unchanged, so the caller
    does not have to know which is which.  Both encodings are accepted:
    MSVC names start with ``?`` and Itanium names with ``_Z``.
    """
    if not name:
        return name
    if name.startswith("_Z"):
        return demangle_itanium(name)
    if not name.startswith("?"):
        return name
    if name.startswith("??"):
        return _demangle_special(name)
    return _demangle_plain(name)


def _demangle_plain(mangled: str) -> str:
    text = mangled[1:]
    name, scopes = _split_scopes(text)
    if not name:
        return mangled
    return _qualified(name, scopes)


def _demangle_special(mangled: str) -> str:
    code = mangled[2:3]
    if not code:
        return mangled
    if code in ("2", "3"):
        # The global operator new and delete have no class and no scope.
        return OPERATORS[code]
    name, scopes = _split_scopes(mangled[3:])
    owner = _qualified(name, scopes)
    if not owner:
        return mangled
    if code == "0":
        # A constructor is spelled with the class's own name.
        return "%s::%s" % (owner, name)
    if code == "1":
        return "%s::~%s" % (owner, name)
    operator = OPERATORS.get(code)
    if operator is None:
        return owner
    return "%s::%s" % (owner, operator)


def namespace_of(name: str) -> str:
    """The outermost namespace a qualified name sits in.

    ``web::http::client::http_client`` is in ``web``.  A name with no
    namespace at all is in the global namespace, which is written as an
    empty string.
    """
    if not name:
        return ""
    parts = [part for part in name.split("::") if part]
    if len(parts) < 2:
        return ""
    return parts[0]


def class_of(name: str) -> str:
    """The class a qualified member name belongs to."""
    parts = [part for part in name.split("::") if part]
    if len(parts) < 2:
        return ""
    return parts[-2]


def member_of(name: str) -> str:
    """The member itself, without its class or namespace."""
    parts = [part for part in name.split("::") if part]
    if not parts:
        return ""
    return parts[-1]


# --- Itanium C++ ABI ---------------------------------------------------------------
#
# The Android build of the game is an ELF shared object built by a GCC
# compatible compiler, so every name in its symbol table is Itanium
# mangled.  The Android build is the only donor that carries live names
# for this code base, so being able to read them is what makes it usable.
#
# The subset implemented here covers what the game actually emits:
# nested names, template parameters, cv-qualifiers, operator names,
# constructors and destructors, and the standard special names (vtable,
# typeinfo, typeinfo name, VTT).  A name that uses something outside the
# subset is returned unchanged rather than guessed at.

_ITANIUM_OPERATORS = {
    "nw": "operator new",
    "na": "operator new[]",
    "dl": "operator delete",
    "da": "operator delete[]",
    "ps": "operator+",
    "ng": "operator-",
    "ad": "operator&",
    "de": "operator*",
    "co": "operator~",
    "pl": "operator+",
    "mi": "operator-",
    "ml": "operator*",
    "dv": "operator/",
    "rm": "operator%",
    "an": "operator&",
    "or": "operator|",
    "eo": "operator^",
    "aS": "operator=",
    "pL": "operator+=",
    "mI": "operator-=",
    "mL": "operator*=",
    "dV": "operator/=",
    "rM": "operator%=",
    "aN": "operator&=",
    "oR": "operator|=",
    "eO": "operator^=",
    "ls": "operator<<",
    "rs": "operator>>",
    "lS": "operator<<=",
    "rS": "operator>>=",
    "eq": "operator==",
    "ne": "operator!=",
    "lt": "operator<",
    "gt": "operator>",
    "le": "operator<=",
    "ge": "operator>=",
    "ss": "operator<=>",
    "nt": "operator!",
    "aa": "operator&&",
    "oo": "operator||",
    "pp": "operator++",
    "mm": "operator--",
    "cm": "operator,",
    "pm": "operator->*",
    "pt": "operator->",
    "cl": "operator()",
    "ix": "operator[]",
    "qu": "operator?",
}

# The special names the ABI puts in front of an ordinary one.
_ITANIUM_SPECIALS = {
    "TV": "vtable for ",
    "TT": "VTT for ",
    "TI": "typeinfo for ",
    "TS": "typeinfo name for ",
    "Th": "non-virtual thunk to ",
    "Tv": "virtual thunk to ",
    "Tc": "covariant return thunk to ",
}


class _Itanium:
    """A recursive-descent reader over one Itanium mangled name.

    Only the name is read.  The parameter types are skipped by stopping at
    the first ``(``, because the argument list says what the function
    takes and not where it came from.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.subs: list[str] = []

    # -- low level ---------------------------------------------------------
    def eof(self) -> bool:
        return self.pos >= len(self.text)

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def take(self, count: int = 1) -> str:
        out = self.text[self.pos:self.pos + count]
        self.pos += count
        return out

    def expect(self, char: str) -> bool:
        if self.peek() == char:
            self.pos += 1
            return True
        return False

    def number(self) -> int:
        start = self.pos
        while not self.eof() and self.peek().isdigit():
            self.pos += 1
        if start == self.pos:
            return -1
        return int(self.text[start:self.pos])

    # -- names -------------------------------------------------------------
    def source_name(self) -> str:
        """A length-prefixed identifier, or a template or operator name.

        Every path through this method consumes at least one character.
        That is not a nicety: the callers loop until they see ``E`` or
        the end of the text, so a method that returned without moving
        would spin forever.  A name that cannot be read is skipped one
        character at a time rather than guessed at.
        """
        char = self.peek()
        if not char:
            return ""
        if char == "L":                      # internal linkage
            self.take()
            return self.source_name()
        if char == "U":                      # unnamed type
            self.take()
            self.source_name()
            return ""
        if char in "CD":                     # constructor / destructor
            self.take()
            # ``C1``/``C2``/``C3`` and ``D0``/``D1``/``D2`` are one
            # digit, not three characters.
            if self.peek().isdigit():
                self.take()
            return ""
        if char == "I":                      # template argument list
            self.take()
            return self.template_args()
        if char == "S":                      # substitution
            return self.substitution()
        if char == "N":                      # a nested name
            return self.nested_name()
        length = self.number()
        if length < 0:
            # Not a name at all.  Consume the character so the caller
            # makes progress.
            self.take()
            return ""
        name = self.take(length)
        if self.peek() == "I":
            self.take()
            args = self.template_args()
            name = name + args
        self.subs.append(name)
        return name

    def template_args(self) -> str:
        """Template arguments, rendered as the C++ compiler renders them."""
        args: list[str] = []
        while not self.eof() and self.peek() != "E":
            before = self.pos
            args.append(self.type_name())
            if self.pos == before:
                # The type could not be read and nothing was consumed.
                # Skip a character so the loop terminates.
                self.take()
        self.expect("E")
        if not args:
            return ""
        return "<" + ", ".join(args) + ">"

    def type_name(self) -> str:
        """A type, rendered roughly the way a source file spells it."""
        char = self.peek()
        if char in "PRKO":
            self.take()
            return self.type_name()
        if char == "N":
            return self.nested_name()
        if char == "S":
            return self.substitution()
        if char.isdigit():
            return self.source_name()
        if not char:
            return ""
        self.take()
        return "?"

    def substitution(self) -> str:
        """Resolve an ``S_`` / ``S<n>_`` back-reference."""
        self.take()                          # 'S'
        if self.expect("_"):
            index = len(self.subs) - 1
        else:
            digits = ""
            while self.peek().isdigit():
                digits += self.take()
            self.expect("_")
            index = int(digits) - 1 if digits else 0
        if 0 <= index < len(self.subs):
            return self.subs[index]
        return ""

    def nested_name(self) -> str:
        """``N`` scope ``E`` -> ``A::B::C``."""
        if not self.expect("N"):
            # A plain source name at the top level.
            return self.source_name()
        parts: list[str] = []
        ctor = False
        dtor = False
        while not self.eof() and self.peek() != "E":
            before = self.pos
            char = self.peek()
            if char in "KVRr":
                self.take()
                continue
            if char == "S":
                parts.append(self.substitution())
                continue
            if char == "I":
                self.take()
                parts.append(self.template_args())
                continue
            if char == "L":
                self.take()
                parts.append(self.source_name())
                continue
            if char.isdigit():
                parts.append(self.source_name())
                continue
            if char == "C":
                # A constructor is spelled with the class name, which the
                # scope already carries.
                self.take()
                if self.peek().isdigit():
                    self.take()
                ctor = True
                continue
            if char == "D":
                # A destructor is spelled "~" plus the class name.
                self.take()
                if self.peek().isdigit():
                    self.take()
                dtor = True
                continue
            # An operator name.
            two = self.text[self.pos:self.pos + 2]
            if two in _ITANIUM_OPERATORS:
                self.take(2)
                parts.append(_ITANIUM_OPERATORS[two])
                continue
            if char in _ITANIUM_OPERATORS:
                self.take()
                parts.append(_ITANIUM_OPERATORS[char])
                continue
            self.take()
            if self.pos == before:
                # Nothing was consumed; skip the character so the loop
                # terminates.
                self.take()
        self.expect("E")
        if ctor and parts:
            parts.append(parts[-1])
        if dtor and parts:
            parts.append("~" + parts[-1])
        return "::".join(p for p in parts if p)

    def operator_name(self) -> str:
        two = self.text[self.pos:self.pos + 2]
        if two in _ITANIUM_OPERATORS:
            self.take(2)
            return _ITANIUM_OPERATORS[two]
        char = self.peek()
        if char in _ITANIUM_OPERATORS:
            self.take()
            return _ITANIUM_OPERATORS[char]
        return ""

    def unqualified_name(self) -> str:
        char = self.peek()
        if char == "C":
            self.take()
            self.take(3)
            return ""
        if char == "D":
            self.take()
            self.take(3)
            return "~"
        if char == "I":
            self.take()
            return self.template_args()
        if char == "S":
            return self.substitution()
        if char.isdigit():
            return self.source_name()
        return self.operator_name()

    def encoding(self) -> str:
        """The whole name, without the parameter list."""
        char = self.peek()
        if char == "N":
            return self.nested_name()
        return self.unqualified_name()


def _split_itanium(mangled: str) -> tuple[str, str]:
    """Split a special name into its tag and the name it wraps."""
    for tag, prefix in _ITANIUM_SPECIALS.items():
        if mangled.startswith("_Z" + tag):
            return prefix, mangled[2 + len(tag):]
    return "", mangled[2:]


def demangle_itanium(mangled: str) -> str:
    """The readable form of an Itanium mangled name.

    ``_ZN4Tile12onFertilizedEP10TileSourceiii`` is
    ``Tile::onFertilized``.  A name that cannot be read is returned
    unchanged.
    """
    if not mangled.startswith("_Z"):
        return mangled
    prefix, body = _split_itanium(mangled)
    reader = _Itanium(body)
    try:
        name = reader.encoding()
    except Exception:
        return mangled
    if not name:
        return mangled
    # A constructor and a destructor are spelled with the class name; the
    # class name is the last component of the scope, so it can be filled
    # in from the scope itself.
    parts = [p for p in name.split("::") if p]
    if parts and parts[-1] == "~":
        if len(parts) >= 2:
            parts[-1] = "~" + parts[-2]
        else:
            parts.pop()
    return prefix + "::".join(parts)


def demangle_itanium_batch(names: list[str], log: Any = None) -> dict[str, str]:
    """Demangle many names at once.

    The pure reader is used first because it is fast and dependency free.
    Whatever it cannot read cleanly is handed to ``c++filt`` in one batch,
    which is orders of magnitude faster than one process per name.
    """
    out: dict[str, str] = {}
    pending: list[str] = []
    for name in names:
        if not name.startswith("_Z"):
            out[name] = name
            continue
        text = demangle_itanium(name)
        if text != name and "?" not in text:
            out[name] = text
        else:
            pending.append(name)
    if log is not None:
        log.step("demangling: %d read in process, %d left for c++filt"
                 % (len(out), len(pending)))
    if pending:
        if log is not None:
            log.step("running c++filt on %d names (timeout 60s)" % len(pending))
        filt = _cxxfilt(pending, log=log)
        if log is not None:
            log.step("c++filt returned %d names" % len(filt))
        for name, text in filt.items():
            if text and text != name:
                out[name] = text
            elif name not in out:
                out[name] = demangle_itanium(name)
    return out


_CXXFILT: str | None = None
_CXXFILT_CHECKED = False


def _cxxfilt_path() -> str | None:
    """Locate ``c++filt`` once, and remember the answer."""
    global _CXXFILT, _CXXFILT_CHECKED
    if _CXXFILT_CHECKED:
        return _CXXFILT
    _CXXFILT_CHECKED = True
    import os
    import shutil
    found = shutil.which("c++filt")
    if not found:
        for guess in (r"C:\Strawberry\c\bin\c++filt.exe",
                      r"C:\Program Files\LLVM\bin\c++filt.exe",
                      r"C:\msys64\usr\bin\c++filt.exe"):
            if os.path.exists(guess):
                found = guess
                break
    _CXXFILT = found
    return _CXXFILT


def _cxxfilt(names: list[str], log: Any = None) -> dict[str, str]:
    """Run ``c++filt`` over a batch of names.

    The process is given its input on stdin and closed, and it is given
    a timeout: a ``c++filt`` that waits for more input never returns, and
    a run that hangs on the first name is worse than a run that leaves
    the name mangled.

    The batch is split into chunks, because Windows refuses to start a
    process whose command line is too long.  The names go in on stdin
    rather than on the command line for exactly that reason.
    """
    path = _cxxfilt_path()
    if not path or not names:
        return {}
    import subprocess
    out: dict[str, str] = {}
    chunk = 500
    for start in range(0, len(names), chunk):
        part = names[start:start + chunk]
        try:
            proc = subprocess.run([path], input="\n".join(part) + "\n",
                                  capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            if log is not None:
                log.warn("c++filt timed out on %d names; doing them one at a time"
                         % len(part))
            out.update(_cxxfilt_one_by_one(path, part))
            continue
        except Exception as exc:
            if log is not None:
                log.warn("c++filt failed: %s" % exc)
            continue
        lines = proc.stdout.splitlines()
        for name, line in zip(part, lines):
            out[name] = _strip_signature(line)
        if log is not None:
            log.progress("c++filt", min(start + chunk, len(names)), len(names),
                         every=1000,
                         extra="%d names demangled" % len(out))
    return out


def _cxxfilt_one_by_one(path: str, names: list[str],
                        log: Any = None) -> dict[str, str]:
    """Demangle names one at a time, giving up on the ones that hang."""
    import subprocess
    out: dict[str, str] = {}
    for index, name in enumerate(names):
        try:
            proc = subprocess.run([path, name], capture_output=True,
                                  text=True, timeout=5)
        except Exception:
            continue
        text = proc.stdout.strip()
        if text:
            out[name] = _strip_signature(text)
        if log is not None and index % 200 == 0:
            log.progress("c++filt (one at a time)", index, len(names), every=200)
    return out


def _strip_signature(text: str) -> str:
    """``Foo::bar(int)`` -> ``Foo::bar``; the arguments carry no identity."""
    cut = text.find("(")
    if cut < 0:
        return text
    head = text[:cut]
    return head.replace(" const", "").strip()


def demangle_many(names: list[str]) -> dict[str, str]:
    """Demangle a mixed batch of MSVC and Itanium names."""
    out: dict[str, str] = {}
    itanium: list[str] = []
    for name in names:
        if name.startswith("_Z"):
            itanium.append(name)
        else:
            out[name] = demangle(name)
    if itanium:
        out.update(demangle_itanium_batch(itanium))
    return out
