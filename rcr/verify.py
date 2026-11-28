"""Byte-for-byte verification.

The work is in :mod:`rcr.verify`: the compiler, the scoring and the
pipeline are separate there so each can be used on its own.  This
module keeps the old names working, because other parts of rcr and
older scripts import them from here.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, List, Optional, Tuple

from .util import as_int_address, fmt_address
from .verify.compiler import CompileError, CompileResult, compile_source, find_compiler
from .verify.pipeline import (auto_verify, find_source_file, normalize,
                               source_directives, store_result, target_bytes,
                              verify_and_store, verify_function,
                              verify_source)
from .verify.score import Score, coff_functions, score_bytes, score_match

# The exact compiler the game was built with.
DEFAULT_COMPILER = r"C:\Program Files (x86)\Microsoft Visual Studio 14.0\VC\bin\amd64\cl.exe"
DEFAULT_FLAGS = "/c /O2 /GS- /EHsc /MD /Zi /Fo"

COMPILER = find_compiler()


def _connect(db_path: Path) -> sqlite3.Connection:
    """Connect to the matching database."""
    from . import matching
    return matching._connect(db_path)


def _coff_functions(obj_data: bytes,
                    expected_name: str = "") -> List[Tuple[str, bytes, List[int]]]:
    """Extract functions from COFF .obj: [(name, code_bytes, reloc_offsets), ...]"""
    return coff_functions(obj_data, expected_name=expected_name)


def get_target_bytes(rcr_conn: sqlite3.Connection, addr: str,
                     client_name: str = "mcpe012_x64") -> Tuple[Optional[bytes], int]:
    """Get target function bytes from the database."""
    return target_bytes(rcr_conn, normalize(addr))


# ``auto_verify`` is imported from rcr.verify.pipeline: it forwards the
# client name so source lookup and target relocation lookup use the same
# client as the caller.

__all__ = [
    "CompileError", "CompileResult", "DEFAULT_COMPILER", "DEFAULT_FLAGS",
    "Score", "auto_verify", "compile_source", "find_compiler",
    "find_source_file", "get_target_bytes", "score_bytes", "score_match",
    "source_directives", "store_result", "target_bytes",
    "verify_and_store", "verify_function", "verify_source",
]
