"""Reference source indexing.

The reference trees are read, never written and never copied. The index is a
description of them: where each file lives, what it declares, and which
string literals it contains.

What the indexer produces
-------------------------
For every C++ file in every reference tree:

  * the file itself: tree, relative path, size, hash, line count
  * the symbols it declares: namespaces, classes, structs, enums, functions
    and methods, each with the line range it occupies
  * the string literals it contains, with the line each one sits on

Why it matters
--------------
The binary says "this function came from file X, line N". The index turns
that into "this function is the method Y of class Z", because a method's own
line range is what says where the function had to sit in the source. The
literals do the same job for functions whose only evidence is the text they
print.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

SOURCE_SUFFIXES = (".cpp", ".cxx", ".cc", ".c", ".h", ".hpp", ".inl", ".mm", ".m")

KEYWORDS = {
    "if", "for", "while", "switch", "do", "else", "catch", "return", "sizeof",
    "case", "default", "try", "new", "delete", "throw", "explicit", "goto",
    "break", "continue", "and", "or", "not", "static_assert", "alignas",
    "decltype", "noexcept", "typename", "template", "throw",
    # type words: a declaration whose "name" is one of these is a type, not
    # a function.
    "void", "bool", "char", "short", "int", "long", "float", "double",
    "signed", "unsigned", "wchar_t", "char16_t", "char32_t", "auto",
    "const", "volatile", "static", "inline", "virtual", "extern",
    "constexpr", "friend", "mutable", "register", "typedef", "using",
    "namespace", "class", "struct", "union", "enum", "public", "private",
    "protected", "true", "false", "nullptr", "offsetof", "operator",
}

# The kinds that name a callable.
FUNCTION_KINDS = ("function", "method", "constructor", "destructor", "operator")

CLASS_RE = re.compile(
    r"\b(?:class|struct|union|enum(?:\s+class)?)\s+([A-Za-z_][A-Za-z0-9_]*)")
NAMESPACE_RE = re.compile(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_]*)")
IDENT_RE = re.compile(
    r"([A-Za-z_~][A-Za-z0-9_]*(?:::[A-Za-z_~][A-Za-z0-9_]*)*)\s*$")
OPERATOR_RE = re.compile(r"\boperator\s*([^\s(]+)")
# An old-style parameter declaration spells out a type and a name.  The
# type may be qualified ("const char", "unsigned int"), so the words are
# checked one at a time rather than by a pattern, which would backtrack.
TYPE_QUALIFIERS = {"const", "volatile", "unsigned", "signed", "struct",
                   "union", "enum", "long", "short"}
# Words that end a declaration rather than name a type.
NOT_A_PARAMETER_TYPE = {
    "__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall",
    "__ptr64", "__unaligned", "override", "final", "noexcept", "throw",
    "explicit", "inline", "static", "virtual", "extern", "constexpr",
    "operator", "return",
}
IDENT_ONLY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# The last identifier path in a piece of text: "web::json::value".
LAST_PATH_RE = re.compile(
    r"((?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*)\s*$")
ACCESS_RE = re.compile(r"^\s*(?:public|private|protected)\s*:\s*$")
# A preprocessor conditional.  It is skipped rather than treated as the
# end of a declaration, because it is often written in the middle of one.
CONDITIONAL_RE = re.compile(r"#\s*(?:if|ifdef|ifndef|elif|else|endif)\b")
# A name that is all capitals with an underscore in it is a macro that was
# used where a name was expected: "class RAK_DLL_EXPORT SHA1".
MACRO_NAME_RE = re.compile(r"^[A-Z][A-Z0-9]*_[A-Z0-9_]+$")

# Words that say nothing about a declaration's identity.
SPECIFIER_RE = re.compile(
    r"\b(?:static|inline|virtual|explicit|extern|constexpr|friend|"
    r"const|volatile|mutable)\b")

ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"',
           "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


@dataclass
class Symbol:
    kind: str
    name: str
    scope: str = ""
    cls: str = ""
    line: int = 0
    end_line: int = 0
    params: str = ""
    ret: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "scope": self.scope,
            "cls": self.cls,
            "line": self.line,
            "end_line": self.end_line,
            "params": self.params,
            "ret": self.ret,
        }


@dataclass
class Literal:
    line: int
    text: str
    raw: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"line": self.line, "text": self.text, "raw": self.raw}


@dataclass
class SourceFile:
    tree: str
    rel: str
    path: Path
    size: int = 0
    sha1: str = ""
    lines: int = 0
    symbols: list[Symbol] = field(default_factory=list)
    literals: list[Literal] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tree": self.tree,
            "rel": self.rel,
            "size": self.size,
            "sha1": self.sha1,
            "lines": self.lines,
            "symbols": [symbol.as_dict() for symbol in self.symbols],
            "literals": [literal.as_dict() for literal in self.literals],
        }


# --- text scanning ----------------------------------------------------------------


# One pass over a file finds every comment and literal. The alternatives are
# ordered so a comment wins over a quote inside it, and a string wins over a
# comment marker inside it, because the scan runs left to right.
TOKEN_RE = re.compile(
    r"//[^\n]*"
    r"|/\*[\s\S]*?\*/"
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'")


def strip_noise(text: str) -> tuple[str, list[Literal]]:
    """Blank out comments and string bodies, keeping every byte position.

    The returned text has the same length and the same line structure as the
    input, so a line number found in it is the line number in the file. The
    literals are collected on the way through, with their own line numbers.
    """
    literals: list[Literal] = []
    pieces: list[str] = []
    position = 0
    for match in TOKEN_RE.finditer(text):
        pieces.append(text[position:match.start()])
        token = match.group()
        position = match.end()
        if token.startswith("//"):
            pieces.append(" " * len(token))
            continue
        if token.startswith("/*"):
            pieces.append("".join("\n" if c == "\n" else " " for c in token))
            continue
        if token.startswith('"'):
            line = text.count("\n", 0, match.start()) + 1
            literals.append(Literal(line=line, text=_unescape(token), raw=token))
        pieces.append(" " * len(token))
    pieces.append(text[position:])
    return "".join(pieces), literals


def _unescape(raw: str) -> str:
    """Turn a C++ string literal into the bytes the compiler would emit."""
    body = raw
    if body.startswith("L"):
        body = body[1:]
    if len(body) >= 2 and body[0] == '"' and body[-1] == '"':
        body = body[1:-1]
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\" and index + 1 < len(body):
            nxt = body[index + 1]
            if nxt == "x":
                digits = ""
                index += 2
                while index < len(body) and len(digits) < 2 and \
                        body[index] in "0123456789abcdefABCDEF":
                    digits += body[index]
                    index += 1
                if digits:
                    out.append(chr(int(digits, 16)))
                    continue
                out.append("x")
                continue
            if nxt in ESCAPES:
                out.append(ESCAPES[nxt])
                index += 2
                continue
        out.append(char)
        index += 1
    return "".join(out)


def _paren_groups(text: str) -> list[tuple[int, int]]:
    """The spans of the parenthesis groups that sit at the outermost level.

    ``"atomic(T value = 0) : v(value)"`` has two: the parameter list and
    the initialiser. Only the first is the parameter list.
    """
    groups: list[tuple[int, int]] = []
    depth = 0
    start = -1
    for position, char in enumerate(text):
        if char == "(":
            if depth == 0:
                start = position
            depth += 1
        elif char == ")":
            if depth > 0:
                depth -= 1
                if depth == 0 and start >= 0:
                    groups.append((start, position))
                    start = -1
    return groups


def _split_class(cls: str, scope: str) -> tuple[str, str]:
    """Split a qualified class path into its class name and its namespace.

    The source may write the class with its namespace in front of it
    ("web::json::value") or on its own ("value").  The namespace in
    front of the name and the namespace block the declaration was
    written in are usually the same one; when they are not, the
    qualified path is relative to the namespace block.
    """
    parts = [part for part in (cls or "").split("::") if part]
    if not parts:
        return "", scope
    leaf = parts[-1]
    path = "::".join(parts[:-1])
    if not path:
        return leaf, scope
    if not scope:
        return leaf, path
    lower_path = path.lower()
    lower_scope = scope.lower()
    if lower_path == lower_scope or lower_path.startswith(lower_scope + "::"):
        return leaf, path
    if lower_scope.endswith("::" + lower_path):
        return leaf, scope
    return leaf, scope + "::" + path


def _classify(head: str, enclosing: str = "") -> tuple[str, str, str, str, str] | None:
    """Classify a declaration head into (kind, name, cls, params, ret)."""
    text = " ".join(head.split())
    if not text:
        return None
    if text.startswith("#"):
        return None

    if text.startswith("template"):
        # "template <typename T> void f(T x)": the template parameters say
        # nothing about the name, so they are dropped. This has to happen
        # before the class search, or the parameter name is mistaken for
        # the class name.
        depth = 0
        for position, char in enumerate(text):
            if char == "<":
                depth += 1
            elif char == ">":
                depth -= 1
                if depth == 0:
                    text = text[position + 1:].strip()
                    break
        else:
            return None

    match = CLASS_RE.search(text)
    if match and match.start() < 64:
        name = match.group(1)
        if name not in KEYWORDS and not MACRO_NAME_RE.match(name):
            kind = "class"
            if "struct" in text[:match.start()]:
                kind = "struct"
            elif "union" in text[:match.start()]:
                kind = "union"
            elif "enum" in text[:match.start()]:
                kind = "enum"
            return kind, name, "", "", ""

    match = NAMESPACE_RE.search(text)
    if match and match.start() < 64:
        return "namespace", match.group(1), "", "", ""

    if text.startswith("friend"):
        return None

    groups = _paren_groups(text)
    if not groups:
        return None
    open_at, close_at = groups[0]

    # A parameter list may be wrapped in a macro:
    #
    #     ZEXTERN int ZEXPORT deflate OF((z_streamp strm, int flush));
    #
    # The wrapper is not the function's name, and the real parameter
    # list is the one inside it.  The wrapper is recognised by the
    # double parentheses.
    prefix = text[:open_at]
    params = text[open_at + 1:close_at].strip()
    inner = params
    if inner.startswith("(") and inner.endswith(")"):
        inner_groups = _paren_groups(inner)
        if inner_groups:
            i_open, i_close = inner_groups[0]
            params = inner[i_open + 1:i_close].strip()
            open_at = open_at + 1 + i_open
            close_at = open_at + 1 + i_close
            # The wrapper's own name is the last identifier in front of
            # it; the function's name is the one before that.
            wrapper = IDENT_RE.search(prefix)
            prefix = prefix[:wrapper.start()] if wrapper else prefix

    # A constructor's member-initialiser list follows the parameter list:
    #     atomic(T value = 0) : v(value)
    # It must be cut off, or the last initialiser is mistaken for the name.
    tail = text[close_at + 1:].lstrip()
    if tail.startswith(":"):
        text = text[:close_at + 1]
        groups = _paren_groups(text)
        open_at, close_at = groups[0]
        prefix = text[:open_at]
        params = text[open_at + 1:close_at].strip()

    # An operator overload: "T operator+(const T& o) const".
    operator = OPERATOR_RE.search(prefix)
    if operator:
        head = prefix[:operator.start()]
        # The class is the qualified name right before the operator.
        # The return type is in front of it and may itself be qualified
        # ("utility::ostream_t& web::json::operator<<"), so the last
        # identifier path is the class.
        cut = head.rfind("::")
        if cut < 0:
            return "operator", "operator" + operator.group(1), "", params, \
                SPECIFIER_RE.sub(" ", head).strip()
        found = LAST_PATH_RE.search(head[:cut])
        cls = found.group(1) if found else ""
        ret = SPECIFIER_RE.sub(" ", head[:cut]).strip()
        if not cls:
            return "operator", "operator" + operator.group(1), "", params, ret
        return "operator", "operator" + operator.group(1), cls, params, ret

    match = IDENT_RE.search(prefix)
    if not match:
        return None
    qualified = match.group(1)
    if qualified in KEYWORDS:
        return None

    ret = SPECIFIER_RE.sub(" ", text[:match.start()]).strip()

    if "::" in qualified:
        cls = qualified.rsplit("::", 1)[0]
        name = qualified.rsplit("::", 1)[1]
        kind = "method"
        if name.startswith("~"):
            kind = "destructor"
        return kind, name, cls, params, ret

    name = qualified
    if name.startswith("~"):
        return "destructor", name, "", params, ""

    # No return type. That is legal for a constructor, whose name is the
    # class it belongs to, and illegal for anything else - a macro call, a
    # control-flow statement, a type alias.
    if not ret:
        if enclosing and name == enclosing:
            return "constructor", name, "", params, ""
        return None

    kind = "method" if enclosing else "function"
    if enclosing and name == enclosing:
        kind = "constructor"
    return kind, name, "", params, ret


def _is_old_style_parameter(head: str) -> bool:
    """Whether the text ends an old-style parameter declaration.

    Before ANSI C a function declared its parameters after its name::

        local block_state deflate_slow(s, flush)
            deflate_state *s;
            int flush;
        {

    By the time the parameter's type is spelled out, the name and the
    parameter list are already complete, so the semicolon ends a
    parameter and not the function.  A declaration that ends at the
    semicolon - a prototype - has nothing after its parameter list,
    and is not one of these.
    """
    groups = _paren_groups(head)
    if not groups:
        return False
    open_at, close_at = groups[0]
    rest = head[close_at + 1:].strip()
    if not rest:
        return False
    words = [word for word in re.split(r"[\s*]+", rest) if word]
    if len(words) < 2:
        return False
    for word in words:
        if not IDENT_ONLY_RE.match(word):
            return False
        if word.lower() in NOT_A_PARAMETER_TYPE:
            return False
    # The words must spell out at least one type and one name.  A type
    # may be qualified by several words, so they are taken two at a
    # time, with the qualifiers counted separately.
    index = 0
    count = len(words)
    while index < count:
        if words[index].lower() in TYPE_QUALIFIERS:
            index += 1
            continue
        index += 2
    return index >= count


def _splice_lines(clean: str) -> list[tuple[int, str]]:
    """The lines of a file, with the continuations joined into one.

    A preprocessor directive may be written over several lines, and the
    only thing that says so is a backslash at the end of each of them::

        #if (defined PNG_READ_BACKGROUND_SUPPORTED) ||\\
            (defined PNG_READ_ALPHA_MODE_SUPPORTED)

    The second line is not code, but nothing marks it except the
    backslash on the line before it.  Read on its own it is a line of
    punctuation, and it lands in the text of the declaration being
    collected, which is how a guarded function comes to be dropped.

    The line number of the joined line is the first one, so the symbol
    is recorded at the line the declaration starts on.
    """
    source: list[tuple[int, str]] = []
    for number, raw in enumerate(clean.splitlines(), 1):
        source.append((number, raw.rstrip()))
    out: list[tuple[int, str]] = []
    index = 0
    while index < len(source):
        number, text = source[index]
        while text.endswith("\\") and index + 1 < len(source):
            index += 1
            text = text[:-1].rstrip() + " " + source[index][1].strip()
        out.append((number, text))
        index += 1
    return out


def scan_symbols(clean: str) -> list[Symbol]:
    """Find the declarations in a comment-free, string-free copy of a file."""
    symbols: list[Symbol] = []
    stack: list[tuple[str, str, int, Symbol | None]] = []
    pending: list[str] = []
    pending_line = 0

    def enclosing_class() -> str:
        for entry in reversed(stack):
            if entry[0] in ("class", "struct", "union"):
                return entry[1]
        return ""

    for number, raw in _splice_lines(clean):
        text = raw.strip()
        if not text:
            continue
        if text.startswith("#"):
            if CONDITIONAL_RE.match(text):
                # A conditional is not a declaration, but it is often
                # written in the middle of one:
                #
                #     web::json::value::value() :
                #         m_value(...)
                # #ifdef ENABLE_JSON_VALUE_VISUALIZER
                #         ,m_kind(value::Null)
                # #endif
                #         { }
                #
                # Clearing the pending text here would throw the
                # declaration away, so the directive is only skipped.
                continue
            # Any other directive is not a declaration either. Leaving
            # it in the pending text would turn the next function's
            # head into nonsense.
            pending = []
            continue
        if ACCESS_RE.match(raw):
            # "public:" starts a new access region; it is not a declaration.
            pending = []
            continue
        if "{" not in text and "}" not in text and ";" not in text:
            # the common case: a plain continuation of a declaration
            if not pending:
                pending_line = number
            pending.append(text)
            continue
        index = 0
        while index < len(text):
            char = text[index]
            if char == "{":
                head = " ".join(pending)
                info = _classify(head, enclosing_class())
                symbol = None
                if info:
                    kind, name, cls, params, ret = info
                    if not cls:
                        cls = enclosing_class()
                    scopes = [entry[1] for entry in stack if entry[0] == "namespace"]
                    scope = "::".join(scopes)
                    cls, scope = _split_class(cls, scope)
                    symbol = Symbol(
                        kind=kind,
                        name=name,
                        scope=scope,
                        cls=cls,
                        line=pending_line or number,
                        end_line=number,
                        params=params,
                        ret=ret,
                    )
                    symbols.append(symbol)
                if symbol is not None:
                    stack.append((symbol.kind, symbol.name, number, symbol))
                else:
                    stack.append(("block", "", number, None))
                pending = []
                index += 1
            elif char == "}":
                if stack:
                    _kind, _name, _opened, symbol = stack.pop()
                    if symbol is not None:
                        symbol.end_line = number
                pending = []
                index += 1
            elif char == ";":
                if not _is_old_style_parameter(" ".join(pending)):
                    # The declaration is over, unless it is an old-style
                    # parameter list, which is not over yet.
                    pending = []
                index += 1
            else:
                end = index
                while end < len(text) and text[end] not in "{};":
                    end += 1
                if not pending:
                    pending_line = number
                pending.append(text[index:end])
                index = end
    return symbols


def parse_file(path: Path, tree: str, rel: str) -> SourceFile:
    """Read and index one source file."""
    raw = path.read_bytes()
    record = SourceFile(tree=tree, rel=rel, path=path, size=len(raw))
    record.sha1 = hashlib.sha1(raw).hexdigest()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    record.lines = text.count("\n") + 1
    clean, literals = strip_noise(text)
    record.symbols = scan_symbols(clean)
    record.literals = literals
    return record


# --- tree walking -----------------------------------------------------------------


def iter_sources(root: Path, tree: str,
                 exclude: Iterable[str] = ()) -> Iterator[SourceFile]:
    """Index every source file under a root, in a stable order.

    ``exclude`` holds path fragments.  A file whose relative path holds
    one of them is left out of the index.  This is how a tree that
    carries a vendored copy of a library is kept from competing with
    the library's own tree: the binary embeds zlib 1.2.7, and the tree
    it came from carries zlib 1.2.13, so the 1.2.13 copy is not the
    reference and must not be indexed as one.
    """
    root = Path(root)
    fragments = [text.lower() for text in exclude if text]
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        rel = path.relative_to(root).as_posix()
        if any(fragment in rel.lower() for fragment in fragments):
            continue
        yield parse_file(path, tree, rel)


def normalise(path: str) -> str:
    """Normalise a path for comparison: forward slashes, no drive, lower case."""
    text = str(path).replace("\\", "/")
    if len(text) > 2 and text[1] == ":":
        text = text[2:]
    text = text.lstrip("/")
    parts = [part for part in text.split("/") if part and part != "."]
    return "/".join(parts).lower()


def path_candidates(path: str) -> list[str]:
    """Every plausible tree-relative form of a path baked into a binary.

    The binary stores absolute build-machine paths such as
    ``C:\\p4v\\Branches\\WinUWP_dev\\Client\\Base\\rbx\\TaskScheduler.cpp``.
    The tree stores ``Base/rbx/TaskScheduler.cpp``. Trying the suffixes of
    the path finds the tree-relative one without hard-coding the build
    directory layout.
    """
    parts = normalise(path).split("/")
    out: list[str] = []
    for start in range(len(parts) - 1):
        out.append("/".join(parts[start:]))
    return out


# --- database ----------------------------------------------------------------------


def write_index(conn: Any, trees: Iterable[tuple[str, Path]],
                progress: Any = None,
                exclude: Iterable[str] = ()) -> dict[str, int]:
    """Index every tree into the database.

    The trees are opened read-only. Nothing is copied out of them and nothing
    in them is touched.
    """
    from ..store import insert_many

    counts = {"files": 0, "symbols": 0, "literals": 0}
    file_id = 0
    conn.execute("DELETE FROM source_files")
    conn.execute("DELETE FROM source_symbols")
    conn.execute("DELETE FROM source_literals")

    for tree, root in trees:
        root = Path(root)
        if not root.is_dir():
            continue
        file_rows: list[tuple[Any, ...]] = []
        symbol_rows: list[tuple[Any, ...]] = []
        literal_rows: list[tuple[Any, ...]] = []
        tree_files = 0
        for record in iter_sources(root, tree, exclude):
            file_id += 1
            tree_files += 1
            file_rows.append((file_id, tree, record.rel,
                              Path(record.path).suffix.lower().lstrip("."),
                              record.size, record.sha1, record.lines,
                              len(record.symbols), len(record.literals)))
            for symbol in record.symbols:
                symbol_rows.append((file_id, symbol.kind, symbol.name,
                                    symbol.scope, symbol.cls, symbol.line,
                                    symbol.end_line, symbol.params,
                                    symbol.ret, symbol.end_line - symbol.line))
            for literal in record.literals:
                literal_rows.append((file_id, literal.line, literal.text, ""))
            counts["files"] += 1
            counts["symbols"] += len(record.symbols)
            counts["literals"] += len(record.literals)
            if progress and counts["files"] % 500 == 0:
                progress("  indexed %d files" % counts["files"])
        insert_many(conn,
                    "INSERT INTO source_files(id, tree, rel, lang, size, sha1, "
                    "lines, methods, literals) VALUES(?,?,?,?,?,?,?,?,?)",
                    file_rows)
        insert_many(conn,
                    "INSERT INTO source_symbols(file_id, kind, name, scope, cls, "
                    "line, end_line, params, ret, body_len) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    symbol_rows)
        insert_many(conn,
                    "INSERT INTO source_literals(file_id, line, text, fun) "
                    "VALUES(?,?,?,?)",
                    literal_rows)
        if progress:
            progress("  tree %s: %d files" % (tree, counts["files"]))
    conn.commit()
    return counts
