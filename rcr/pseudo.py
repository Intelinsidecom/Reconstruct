"""Decompiled-code matching.

Raw instruction shape is a brittle way to say "these are the same function".
The optimiser rewrites a function completely between compiler versions: the
target here was built with link-time code generation and profile-guided
optimisation, the reference was not, and the two agree on almost no
instruction sequence even where the logic is identical.

Decompiled C is a semantic representation.  Two builds of the same source
function decompile to the same statements, whatever the compiler did to the
machine code underneath.  That is the signal this module uses.

The catch is that two decompilations of *identical* logic are still not
the same text.  The decompiler names locals after the registers it saw, one
build knows the types and the other does not, and a struct field may come
out as ``param_1->field_0x10`` on one side and ``param_1[2]`` on the other.
So the text is normalised before it is compared:

* local and argument names become positional placeholders,
* field accesses and array indexes become one memory-access marker,
* numbers are collapsed,
* class names are lifted out of the token stream and kept as a separate
  feature, because they survive a rebuild even when the method names do not.

What survives in the token stream is the *shape of the computation*: which
operations happen, in which order, on which control-flow edges.  Two
functions whose token streams overlap heavily are the same function, whatever
the compiler did with them.

Three things are measured, because no single one is enough:

``grams``
    Overlapping windows of the token stream.  This is the precise signal
    and the one that decides.

``strings``
    The literal text in the body.  A function that prints a particular
    message is that function, whatever else changed.

``classes``
    The class names the body mentions.  A method of ``Entity`` stays a
    method of ``Entity`` across a rebuild, even when the reference build
    knows its full name and the target does not.
"""

from __future__ import annotations

import collections
import json
import re
from pathlib import Path
from typing import Any, Iterable, Iterator

# ---------------------------------------------------------------- normalising

_KEYWORDS = frozenset("""
auto break case char const continue default do double else enum extern
float for goto if inline int long register restrict return short signed
sizeof static struct switch typedef union unsigned void volatile while
_BOOL _BYTE _DWORD _QWORD _WORD _PTR _PTR64 _TCHAR
""".split())

# Names the decompiler invents for things it could not name.  They carry no
# information about the logic, so they are noise: the same local is called
# ``local_28`` in one build and ``local_10`` in another.
#
# They come in three kinds, and the three are not the same:
#
# * locals, which stand in for the source's own variables and are given a
#   positional name so that the data flow through the function still lines
#   up between two builds;
# * types, which the build without symbols writes as ``undefined8`` and the
#   build with symbols writes as ``ulonglong``;
# * everything else - globals, labels, thunks - which is a symbol in the
#   program, and so is kept as a symbol in both builds.
_LOCAL = re.compile(r"^(?:[a-z]{1,3})?_?Var\d+$")
_LOCAL_PREFIX = re.compile(
    r"^(?:local|param|extraout|in|stack|uStack|auStack|aStack|u_stack|a_stack)_",
    re.I)
_TYPE_NOISE = re.compile(r"^undefined\d*$")
_SYMBOL_NOISE = (
    "dat_", "lab_", "sub_", "unk_", "code_", "call_", "switchd",
    "switchcase", "concat", "zext", "sext", "ptradd", "fun_", "thunk_",
    "func_", "ext_", "dword_", "qword_", "word_", "byte_", "off_",
)

# A field the decompiler found in a struct, or an array index.  Which of the
# two it is depends on whether the build had the type information, so both
# become the same marker.
_FIELD = re.compile(r"(?:->|\.)(?:~?[A-Za-z_][A-Za-z0-9_]*|field_0x[0-9a-fA-F]+)"
                    r"|\[[^\[\]]*\]")
_INDEX = re.compile(r"\[[^\[\]]*\]")

# A string literal in the body.
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')

# A qualified name: ``Class::member`` or ``Class::Class::member``.
_QUALIFIED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)+")

_TOKEN = re.compile(r"""
    (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<qualified>[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)+)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<hexaddr>[0-9a-fA-F]{8,16})
  | (?P<number>0x[0-9a-fA-F]+[UuLl]*|\d+[UuLl]*)
  | (?P<punct>[^\sA-Za-z0-9_])
""", re.VERBOSE)


def _strip_comments(text: str) -> str:
    """Remove the C comments the decompiler leaves behind."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                break
            # A block comment can stand in for code the decompiler elided,
            # so it is kept as a marker.
            out.append(" ")
            i = end + 2
        elif text.startswith("//", i):
            end = text.find("\n", i)
            if end < 0:
                break
            out.append(" ")
            i = end
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _is_symbol_noise(name: str) -> bool:
    """A name the decompiler made up for a symbol in the program."""
    low = name.lower().lstrip("_")
    for noise in _SYMBOL_NOISE:
        if low.startswith(noise):
            return True
    return False


def _is_local_noise(name: str) -> bool:
    """A name the decompiler made up for a local variable."""
    if _LOCAL.match(name):
        return True
    return bool(_LOCAL_PREFIX.match(name))


_TEMPLATE_OPEN = re.compile(r"<(?:[^<>]|<[^<>]*>)*>")

# A comparison is not a template argument list.  The decompiler writes
# ``a < b`` and the reader has to know the difference, because a template
# argument list is dropped and a comparison is not.
_NOT_TEMPLATE = ("&&", "||", "==", "!=", "+", "-", "/", "%", "?", "<<", ">>")


def _collapse_templates(text: str) -> str:
    """Drop template argument lists.

    A build with symbols writes the full type of every call:
    ``std::basic_string<char, std::char_traits<char>,
    std::allocator<char> >::basic_string(...)``.  A build without symbols
    writes ``FUN_14001ceb0(...)``.  The argument list says nothing about
    the logic - it is the same list in every build - so it is dropped and
    only the name is kept.
    """
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "<" and index > 0 and (
                text[index - 1].isalnum() or text[index - 1] == "_"):
            depth = 0
            end = index
            while end < length:
                if text[end] == "<":
                    depth += 1
                elif text[end] == ">":
                    depth -= 1
                    if depth == 0:
                        break
                end += 1
            if end < length:
                inner = text[index + 1:end]
                if not any(op in inner for op in _NOT_TEMPLATE):
                    index = end + 1
                    continue
        out.append(char)
        index += 1
    return "".join(out)


def _tighten_scopes(text: str) -> str:
    """Remove the spaces the decompiler puts around ``::``.

    A long qualified name is wrapped over several lines, and the break
    often lands inside the ``::``, which would leave the reader with two
    separate words where there is one name.
    """
    return re.sub(r"\s*::\s*", "::", text)


def _is_declaration(text: str) -> bool:
    """Does this line declare a local variable?"""
    if "=" in text or "(" in text:
        return False
    if not text.endswith(";"):
        return False
    head = text[:-1].strip()
    if head in ("return", "break", "continue"):
        return False
    return True


def _strip_declarations(body: str) -> str:
    """Remove the local variable declarations from the front of a body.

    The declarations are the local variables and their types, and the
    types are what a build with symbols knows and a build without them
    does not: one build writes ``undefined8 local_20`` where the other
    writes ``_Wrap_alloc<std::allocator<std::_Tree_node<std::pair<
    int_const_, std::basic_string<char, ...> >, void *> > > local_res18
    [16]``.  The two bodies are the same function, but their declarations
    differ by hundreds of tokens, which is enough to make the functions
    look nothing alike.  The statements are what the logic is made of,
    and they are what is kept.

    The declarations are not always followed by a blank line, and a long
    type is wrapped over several lines with a blank line in the middle of
    it, so the block is found by its shape rather than by a separator.
    """
    lines = body.split("\n")
    index = 0
    while index < len(lines) and "{" not in lines[index]:
        index += 1
    index += 1
    while index < len(lines):
        stripped = lines[index].strip()
        if not stripped:
            index += 1
            continue
        if _is_declaration(stripped):
            index += 1
            continue
        if ";" not in stripped and "=" not in stripped:
            # The tail of a type that was wrapped over several lines.
            index += 1
            continue
        break
    return "\n".join(lines[index:])


def _body(code: str) -> str:
    """The body of the function, without its signature or its declarations.

    The signature carries the function's own name, which is exactly the
    thing that differs between the two builds, so it is dropped.
    """
    start = code.find("{")
    if start < 0:
        return code
    return _strip_declarations(code[start:])


def canonical_call_name(value: str) -> str:
    """The name of a called function, in a form two builds can agree on.

    The same function is called by its full name in a build with symbols
    and by an address in a build without them, so the name is reduced to
    its last two parts - the class and the method - and the template
    arguments are dropped.  ``std::basic_string<char, ...>::basic_string``
    and ``std::allocator<char>::allocate`` become
    ``std::basic_string::basic_string`` and ``std::allocator::allocate``.

    The last two parts are kept rather than the last one because the
    class is what tells two methods of the same name apart, and it is
    the one part of a name that survives a rebuild.
    """
    text = value.replace("`", "").replace("'", "")
    text = _collapse_templates(text)
    parts = [part.strip() for part in text.split("::") if part.strip()]
    if not parts:
        return ""
    if len(parts) >= 2:
        return "::".join(parts[-2:])
    return parts[-1]


_FUN_ADDRESS = re.compile(r"^FUN_([0-9a-fA-F]{1,16})$")


def normalise(code: str, callees: dict[str, str] | None = None) -> list[str]:
    """Turn decompiled C into a list of comparison tokens.

    The tokens are the operations and the control flow, in order.  Local
    names are replaced by positional placeholders so that two builds of the
    same function agree on them, and literals are collapsed so that a
    changed constant does not hide an otherwise identical function.

    ``callees`` maps the address of a function to the name it is known
    by.  When a call can be resolved, the name goes into the token stream
    in place of a plain call marker, which is what lets two builds be
    compared on *what they call* and not only on what they do.
    """
    if not code:
        return []
    text = _strip_comments(code)
    text = _body(text)
    text = _collapse_templates(text)
    text = _tighten_scopes(text)

    # Field and index accesses become one marker, because whether the
    # decompiler could name the field depends on the build, not the logic.
    text = _FIELD.sub(" m ", text)

    strings: list[str] = []
    locals_: dict[str, str] = {}
    tokens: list[str] = []
    pending: str | None = None

    def _local(name: str) -> str:
        token = locals_.get(name)
        if token is None:
            token = "v%d" % len(locals_)
            locals_[name] = token
        return token

    matches = list(_TOKEN.finditer(text))
    for index, match in enumerate(matches):
        kind = match.lastgroup
        value = match.group(0)
        if kind == "str":
            tokens.append("S" + value)
            continue
        if kind == "punct":
            if value == "(":
                # The previous identifier was a call target.
                if tokens and tokens[-1].startswith("F:"):
                    tokens[-1] = "f"
                elif tokens and tokens[-1].startswith("G:"):
                    tokens[-1] = "f"
            tokens.append(value)
            continue
        if kind == "number" or kind == "hexaddr":
            tokens.append("n")
            continue

        # An identifier of some kind.
        # Is it followed by an opening bracket?  Then it is a call.
        following = ""
        for later in matches[index + 1:]:
            if later.group(0).isspace():
                continue
            following = later.group(0)
            break
        is_call = following == "("

        if kind == "qualified":
            parts = value.split("::")
            head = parts[0]
            member = parts[-1]
            if is_call:
                tokens.append("f")
                continue
            if _is_symbol_noise(head) or _is_symbol_noise(member):
                tokens.append("g")
                continue
            # The class chain goes into the class feature, not the token
            # stream: the target build often does not know it.
            tokens.append("g")
            continue
        if kind == "ident":
            if value in _KEYWORDS:
                tokens.append(value)
                continue
            if is_call:
                # A call is a call, whatever the decompiler called it.
                # The target build says ``FUN_14001d340`` where the
                # reference build says ``Options::Option::get``, and the
                # one thing both of them agree on is that a call
                # happened here.
                tokens.append("f")
                continue
            if _TYPE_NOISE.match(value):
                tokens.append("t")
                continue
            if _is_local_noise(value):
                # A named local keeps its position, so that the data flow
                # through the function still lines up.
                tokens.append(_local(value))
                continue
            if _is_symbol_noise(value):
                tokens.append("g")
                continue
            if value in ("this", "that"):
                tokens.append(_local(value))
                continue
            if value[0].isupper():
                # A type or a class.  It goes into the class feature.
                tokens.append("t")
                continue
            tokens.append("g")
            continue
    return tokens


def signature(code: str) -> str:
    """A canonical string form of the normalised code."""
    return " ".join(normalise(code))


def features(code: str) -> collections.Counter:
    """The multiset of tokens in the code, for a looser comparison."""
    return collections.Counter(normalise(code))


def shingles(code: str, width: int = 4) -> set[str]:
    """Overlapping token windows, for a similarity that ignores order."""
    return grams_of(normalise(code), width)


def grams_of(tokens: list[str], width: int = 4) -> set[str]:
    """The overlapping windows of a token list."""
    if len(tokens) < width:
        return {" ".join(tokens)} if tokens else set()
    return {" ".join(tokens[i:i + width])
            for i in range(len(tokens) - width + 1)}


def jaccard(left: set[str], right: set[str]) -> float:
    """How much two sets overlap."""
    if not left or not right:
        return 0.0
    union = len(left | right)
    if not union:
        return 0.0
    return len(left & right) / float(union)


def containment(needle: set[str], haystack: set[str]) -> float:
    """How much of the needle is in the haystack.

    This is the useful direction when the two builds differ in size: a
    rebuilt function often has more statements in it, and the smaller
    one's content still shows up inside the larger one.
    """
    if not needle:
        return 0.0
    return len(needle & haystack) / float(len(needle))


# ------------------------------------------------------------------- features

_CLASS_TOKEN = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\b")
_QUAL_CLASS = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)::")
_STR_LIT = re.compile(r'"(?:[^"\\]|\\.)*"')

# A name the decompiler made up is not a class.  ``FUN_14001ceb0`` is the
# address of the function, and it is different in every build, so counting
# it as a class name makes two builds of the same function look as though
# they mention two different classes.
_CLASS_NOISE = re.compile(
    r"^(?:FUN|DAT|LAB|SUB|UNK|CODE|CALL|EXT|OFF)_|"
    r"^(?:thunk_|switchcase|switchD)", re.I)


def code_strings(code: str) -> list[str]:
    """The string literals in a body."""
    return [text[1:-1] for text in _STR_LIT.findall(code or "")]


def code_classes(code: str) -> list[str]:
    """The class names a body mentions.

    Two kinds count: the class part of a qualified name, and any name
    that starts with a capital, which in this code base is a type or a
    class.  The names the decompiler invented for addresses do not
    count: they say nothing about the logic and they differ between
    every build.
    """
    found: set[str] = set()
    for match in _QUAL_CLASS.finditer(code or ""):
        head = match.group(1)
        if not _is_symbol_noise(head) and head[0].isupper():
            found.add(head)
    for match in _CLASS_TOKEN.finditer(code or ""):
        name = match.group(1)
        if _CLASS_NOISE.match(name):
            continue
        found.add(name)
    return sorted(found)


# -------------------------------------------------------------------- loading

def _param_count(code: str) -> int:
    """How many parameters the function takes.

    The parameter count is one of the few things about a function that the
    optimiser cannot change: a rebuild may inline a function, reorder its
    statements and change every local name, but it cannot turn a four
    argument function into a six argument one.  Two string functions with
    the same body shape but a different number of arguments are different
    functions, and this is what tells them apart.
    """
    head = code.split("{", 1)[0]
    start = head.find("(")
    if start < 0:
        return 0
    depth = 0
    count = 1
    seen = False
    for char in head[start:]:
        if char == "(":
            depth += 1
            seen = True
        elif char == ")":
            depth -= 1
            if depth == 0:
                break
        elif char == "," and depth == 1:
            count += 1
    if not seen or count == 1 and not head[start:].split(")", 1)[0].strip():
        return 0
    return count


# The control-flow keywords.  What a function does is mostly *where* it
# branches, and that is the one thing a rebuild does not change: the
# optimiser may rewrite every statement, but it cannot turn a function
# with two loops and three branches into one with none.
_CONTROL = frozenset((
    "if", "while", "for", "do", "switch", "case", "return", "break",
    "continue", "goto",
))


class Doc:
    """One function, with its pseudocode reduced to comparable features."""

    __slots__ = ("addr", "name", "tokens", "ntok", "strings", "classes",
                 "nparams", "ncalls", "nreturns", "nloops", "nbranch",
                 "skeleton", "gram_width")

    def __init__(self, addr: str, name: str, tokens: list[str],
                 strings: list[str], classes: list[str],
                 nparams: int = 0) -> None:
        self.addr = addr
        self.name = name
        self.tokens = tokens
        self.ntok = len(tokens)
        self.strings = strings
        self.classes = classes
        self.nparams = nparams
        self.gram_width = 4
        self.ncalls = tokens.count("f")
        self.nreturns = tokens.count("return")
        self.nloops = (tokens.count("while") + tokens.count("for") +
                       tokens.count("do"))
        self.nbranch = (tokens.count("if") + tokens.count("switch") +
                        tokens.count("case"))
        self.skeleton = [token for token in tokens if token in _CONTROL]

    def grams(self) -> set[str]:
        return grams_of(self.tokens, self.gram_width)

    def bag(self) -> collections.Counter:
        return collections.Counter(self.tokens)

    def flow(self) -> set[str]:
        """The control-flow skeleton, as overlapping windows.

        Two builds of the same function branch in the same places, even
        when every statement around the branches was rewritten.
        """
        return grams_of(self.skeleton, 3)


def _doc(addr: str, name: str, code: str) -> Doc | None:
    tokens = normalise(code)
    if len(tokens) < 6:
        return None
    # The literals and the class names are read from the body, not from
    # the whole function.  The signature carries the function's own name,
    # and the name of the function is exactly what differs between the
    # two builds, so reading it as a feature would make every pair look
    # like a pair of different functions.
    body = _body(_strip_comments(code or ""))
    return Doc(addr, name or "", tokens,
               code_strings(body), code_classes(body),
               _param_count(code))


def load_dump(path: str | Path) -> list[Doc]:
    """Read a Ghidra JSONL dump written by DecompDump.java."""
    out: list[Doc] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if not row.get("ok", 1):
                continue
            addr = str(row.get("addr", "")).lower()
            if not addr:
                continue
            # rcr stores an address as the low 32 bits of the virtual
            # address, so that is what a dump is keyed by.
            try:
                key = "%08x" % (int(addr, 16) & 0xFFFFFFFF)
            except ValueError:
                continue
            doc = _doc(key, row.get("name", ""), row.get("c", ""))
            if doc is not None:
                out.append(doc)
    return out


_EXPORT_HEADER = re.compile(
    r"^[ \t]*\*?[ \t]*Address[ \t]*:[ \t]*([0-9a-fA-F]+)[ \t]*$", re.M)
_EXPORT_NAME = re.compile(r"^[ \t]*\*?[ \t]*Demangled[ \t]*:[ \t]*(.*?)[ \t]*$", re.M)
_EXPORT_RAW = re.compile(r"^[ \t]*\*?[ \t]*Raw Name[ \t]*:[ \t]*(.*?)[ \t]*$", re.M)


def _name_worth(name: str) -> int:
    """How good a symbol name is, when several share one address.

    A name that names a class is worth most: it is what the source
    aligner can use.  A name the compiler mangled is worth least,
    because the demangled spelling of the same name says more.
    """
    value = min(len(name), 96)
    if "::" in name:
        value += 24
    if name.startswith("?") or "?@" in name:
        value -= 80
    if "`" in name:
        value -= 60
    return value


# A function symbol says what the function is; a label only says where
# it is.  When both are given for one address the function symbol is
# the one worth keeping.
_KIND_RANK = {"Function": 2, "Label": 1}


def load_symbols(path: str | Path,
                 kinds: tuple[str, ...] = ("Function",)) -> dict[str, str]:
    """Read a Ghidra-exported PDB symbol table.

    The file lists one symbol per line as
    ``ADDRESS | TYPE | NAMESPACE | NAME``.  Only the symbols of the
    kinds asked for are kept, and where several symbols share one
    address the one whose name says the most is kept: a PDB often
    gives a function both a name and a label, and the label is
    sometimes the mangled spelling of the same thing.
    """
    out: dict[str, str] = {}
    best: dict[str, tuple[int, int]] = {}
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.startswith("//") or not line.strip():
                continue
            parts = [part.strip() for part in line.split("|")]
            if len(parts) < 4 or parts[1] not in kinds:
                continue
            if parts[0].startswith("EXTERNAL"):
                continue
            name = parts[3]
            if not name or name.startswith("FUN_"):
                continue
            try:
                key = "%08x" % (int(parts[0], 16) & 0xFFFFFFFF)
            except ValueError:
                continue
            rank = (_KIND_RANK.get(parts[1], 0), _name_worth(name))
            if rank > best.get(key, (-1, -10 ** 9)):
                best[key] = rank
                out[key] = name
    return out


def load_export(root: str | Path) -> list[Doc]:
    """Read a pre-existing Ghidra export folder.

    The folder holds one file per decompiled function, with the address and
    the name in the header comment and the C in the body.  The folder is
    only ever read.

    When the folder also holds a PDB symbol table, its names are preferred:
    they are the names the compiler saw, and they carry the class.
    """
    base = Path(root)
    functions = base / "functions"
    if not functions.is_dir():
        functions = base
    symbols: dict[str, str] = {}
    symbol_table = base / "_pdb_symbols.txt"
    if symbol_table.is_file():
        symbols = load_symbols(symbol_table)
    out: list[Doc] = []
    # The suffix is checked rather than globbed: on Windows a glob is
    # case-insensitive, so "*.c" would match every ".cpp" as well and the
    # same file would be read twice.
    for path in functions.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in (".c", ".cpp"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        address = _EXPORT_HEADER.search(text)
        if address is None:
            continue
        try:
            key = "%08x" % (int(address.group(1), 16) & 0xFFFFFFFF)
        except ValueError:
            continue
        name = symbols.get(key, "")
        if not name:
            name_match = _EXPORT_NAME.search(text)
            name = name_match.group(1) if name_match else ""
            if not name or name.startswith("FUN_"):
                raw = _EXPORT_RAW.search(text)
                name = raw.group(1) if raw else ""
        doc = _doc(key, name, text)
        if doc is not None:
            out.append(doc)
    return out


# ------------------------------------------------------------------- matching

# A gram this common says nothing: every comparison and every loop has it.
MAX_GRAM_DF = 60
# How many of the target's rarest grams are used to find candidates.
CANDIDATE_GRAMS = 48
# Below this much overlap the pair is not a pair.
MIN_GRAMS = 0.22


def _name_key(name: str) -> str:
    """The part of a name that says what the function is."""
    text = name.split("(")[0]
    if "::" in text:
        text = text.rsplit("::", 1)[-1]
    return text.strip().lower()


class Match:
    __slots__ = ("target", "ref", "name", "score", "why", "grams", "strings",
                 "classes")

    def __init__(self, target: str, ref: str, name: str, score: float,
                 why: list[str], grams: float, strings: float,
                 classes: float) -> None:
        self.target = target
        self.ref = ref
        self.name = name
        self.score = score
        self.why = why
        self.grams = grams
        self.strings = strings
        self.classes = classes


def match(targets: Iterable[Doc], refs: list[Doc],
          progress: Any = None) -> list[Match]:
    """Match every target function against the reference functions.

    The result is one-to-one: a reference function is claimed by at most
    one target function, so the count of matches is the count of functions
    actually identified.
    """
    say = progress or (lambda _message: None)
    target_list = list(targets)

    # The gram index over the reference side.  A gram that half the
    # reference shares cannot point at anything, so it is dropped.
    index: dict[str, list[int]] = collections.defaultdict(list)
    ref_grams: list[set[str]] = []
    ref_bags: list[collections.Counter] = []
    ref_strings: list[set[str]] = []
    ref_classes: list[set[str]] = []
    for position, doc in enumerate(refs):
        grams = doc.grams()
        ref_grams.append(grams)
        ref_bags.append(doc.bag())
        ref_strings.append(set(doc.strings))
        ref_classes.append(set(doc.classes))
        for gram in grams:
            index[gram].append(position)
    say("  indexed %d reference functions, %d distinct grams"
        % (len(refs), len(index)))
    live = {gram: posts for gram, posts in index.items()
            if len(posts) <= MAX_GRAM_DF}
    say("  %d grams are rare enough to point at something" % len(live))

    # How often each reference function is named, so that a name can be
    # preferred over an unnamed one when two candidates are otherwise equal.
    scored: list[tuple[float, int, int, dict[str, Any]]] = []
    for number, target in enumerate(target_list):
        if number and number % 5000 == 0:
            say("    scored %d target functions" % number)
        target_grams = target.grams()
        if not target_grams:
            continue
        target_bag = target.bag()
        target_strings = set(target.strings)
        target_classes = set(target.classes)

        # Find the candidates through the target's rarest grams: they are
        # the ones that say something about this particular function.
        ranked = sorted(
            (gram for gram in target_grams if gram in live),
            key=lambda gram: len(live[gram]))
        candidates: collections.Counter = collections.Counter()
        for gram in ranked[:CANDIDATE_GRAMS]:
            for position in live[gram]:
                candidates[position] += 1
        if not candidates:
            continue

        best: tuple[float, int, dict[str, Any]] | None = None
        for position, shared in candidates.most_common(24):
            grams_score = _overlap(target_grams, ref_grams[position])
            if grams_score < MIN_GRAMS:
                continue
            bag_score = _bag_similarity(target_bag, ref_bags[position])
            strings_score = jaccard(target_strings, ref_strings[position])
            classes_score = jaccard(target_classes, ref_classes[position])
            ratio = (min(target.ntok, refs[position].ntok) /
                     float(max(target.ntok, refs[position].ntok))
                     if max(target.ntok, refs[position].ntok) else 0.0)
            score = (0.42 * grams_score + 0.33 * bag_score +
                     0.15 * strings_score + 0.10 * classes_score)
            if target.ntok and refs[position].ntok:
                score = 0.92 * score + 0.08 * ratio
            if best is None or score > best[0]:
                best = (score, position, {
                    "grams": grams_score, "bag": bag_score,
                    "strings": strings_score, "classes": classes_score,
                    "ratio": ratio, "shared": shared,
                })
        if best is None:
            continue
        score, position, detail = best
        doc = refs[position]
        why = ["pseudocode=%.2f" % detail["grams"]]
        if detail["strings"]:
            why.append("strings=%.2f" % detail["strings"])
        if detail["classes"]:
            why.append("classes=%.2f" % detail["classes"])
        scored.append((score, number, position, {
            "why": why, "grams": detail["grams"],
            "strings": detail["strings"], "classes": detail["classes"],
            "name": doc.name,
        }))

    # Resolve into a one-to-one assignment: the strongest pair first, and a
    # reference function that has been claimed is not offered again.
    say("  assigning %d candidate pairs" % len(scored))
    scored.sort(key=lambda item: (-item[0], item[1]))
    taken_target: set[int] = set()
    taken_ref: set[int] = set()
    out: list[Match] = []
    target_list = list(targets)
    for score, number, position, detail in scored:
        if number in taken_target or position in taken_ref:
            continue
        taken_target.add(number)
        taken_ref.add(position)
        out.append(Match(
            target_list[number].addr, refs[position].addr,
            detail["name"], score, detail["why"], detail["grams"],
            detail["strings"], detail["classes"]))
    return out


def _bag_similarity(left: collections.Counter,
                    right: collections.Counter) -> float:
    """How much of the smaller token bag is in the larger one.

    The bags are compared by how many tokens they hold, not by how many
    *different* tokens they hold: a body that says the same thing a
    hundred times is a hundred tokens long, and a three token stub is
    three tokens long however many of them are distinct.

    The two bags are walked by hand rather than intersected with the
    ``Counter`` operator, because this is the innermost loop of the
    matcher and the operator builds a whole new counter to throw away.
    """
    if not left or not right:
        return 0.0
    left_total = sum(left.values())
    right_total = sum(right.values())
    if left_total > right_total:
        left, right = right, left
        left_total = right_total
    if not left_total:
        return 0.0
    shared = 0
    for token, count in left.items():
        other = right.get(token)
        if other:
            shared += count if count < other else other
    return shared / float(left_total)


def _overlap(left: set[str], right: set[str]) -> float:
    """How much of the smaller set is in the larger one."""
    if not left or not right:
        return 0.0
    if len(left) > len(right):
        left, right = right, left
    return len(left & right) / float(len(left))
