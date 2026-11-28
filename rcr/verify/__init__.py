"""Verification: compile a function and compare its bytes with the target.

The score of a function says how close a worker's C++ is to the original.
It can only mean something if it is written in one place, by one rule:
the source is compiled, the resulting bytes are compared with the target's
bytes, and the score comes out of that comparison.  A score set by hand,
or carried over from a cross-build match, says nothing.

* :mod:`rcr.verify.compiler` compiles.
* :mod:`rcr.verify.score` compares and scores.
* :mod:`rcr.verify.pipeline` runs the two and writes the result.

Nothing else writes ``match_functions.score``.

The implementation modules are loaded lazily.  The lightweight portal only
needs the standard-library toolchain resolver; eagerly importing the full
pipeline would pull optional binary-analysis dependencies into that process.
"""

from __future__ import annotations

import importlib
from typing import Any


_CLASS_EXPORTS = {
    "CompileError": (".compiler", "CompileError"),
    "CompileResult": (".compiler", "CompileResult"),
    "Score": (".score", "Score"),
}


def compile_source(*args: Any, **kwargs: Any) -> Any:
    from .compiler import compile_source as implementation
    return implementation(*args, **kwargs)


def compiler_for_build(*args: Any, **kwargs: Any) -> Any:
    from .compiler import compiler_for_build as implementation
    return implementation(*args, **kwargs)


def find_compiler(*args: Any, **kwargs: Any) -> Any:
    from .compiler import find_compiler as implementation
    return implementation(*args, **kwargs)


def auto_verify(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import auto_verify as implementation
    return implementation(*args, **kwargs)


def find_source_file(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import find_source_file as implementation
    return implementation(*args, **kwargs)


def normalize(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import normalize as implementation
    return implementation(*args, **kwargs)


def source_directives(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import source_directives as implementation
    return implementation(*args, **kwargs)


def store_result(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import store_result as implementation
    return implementation(*args, **kwargs)


def target_bytes(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import target_bytes as implementation
    return implementation(*args, **kwargs)


def get_target_bytes(*args: Any, **kwargs: Any) -> Any:
    return target_bytes(*args, **kwargs)


def verify_and_store(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import verify_and_store as implementation
    return implementation(*args, **kwargs)


def verify_function(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import verify_function as implementation
    return implementation(*args, **kwargs)


def verify_source(*args: Any, **kwargs: Any) -> Any:
    from .pipeline import verify_source as implementation
    return implementation(*args, **kwargs)


def masked(*args: Any, **kwargs: Any) -> Any:
    from .score import masked as implementation
    return implementation(*args, **kwargs)


def score_bytes(*args: Any, **kwargs: Any) -> Any:
    from .score import score_bytes as implementation
    return implementation(*args, **kwargs)


def score_match(*args: Any, **kwargs: Any) -> Any:
    from .score import score_match as implementation
    return implementation(*args, **kwargs)


def similarity_ratio(*args: Any, **kwargs: Any) -> Any:
    from .score import similarity_ratio as implementation
    return implementation(*args, **kwargs)


def __getattr__(name: str) -> Any:
    """Load a public verification class only when it is first used."""
    try:
        module_name, attribute = _CLASS_EXPORTS[name]
    except KeyError as exc:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from exc
    value = getattr(importlib.import_module(module_name, __name__), attribute)
    globals()[name] = value
    return value


__all__ = [
    "CompileError", "CompileResult", "Score", "auto_verify",
    "compile_source", "compiler_for_build", "find_compiler", "find_source_file",
    "get_target_bytes", "masked", "normalize", "score_bytes", "score_match",
    "similarity_ratio", "source_directives", "store_result", "target_bytes",
    "verify_and_store", "verify_function", "verify_source",
]


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
