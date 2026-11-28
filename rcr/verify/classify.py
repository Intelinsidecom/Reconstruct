"""Classification of target functions that cannot be standalone C++ units.

Some functions in a linked binary are emitted by the linker or as trivial
compiler stubs rather than by an ordinary translation unit.  Android x86 PIC
PLT thunks are the important linker example: their bytes use a GOT base held
in ``EBX`` and cannot be reproduced by a standalone C++ function under the
verifier's no-inline-assembly policy.  Return-only stubs (a bare ``ret``, an
empty ``return 0;``, and similarly trivial forms) are the compiler example:
they carry no developer-written logic to reconstruct.

This module contains only byte-level classification.  It does not assign a
match score and it does not mutate the matching database.  The matching
server decides whether a classified target is recorded as skipped.
"""

from __future__ import annotations

from typing import Union


PLT_SKIP_REASON = (
    "linker-generated PIC PLT thunk; no standalone C++ translation unit "
    "emits these object bytes"
)
PLT_VERIFY_STATE = "linker_generated_plt"

TRIVIAL_STUB_SKIP_REASON = (
    "compiler-generated trivial return stub; no developer-written C++ body "
    "is needed for this address"
)
TRIVIAL_STUB_VERIFY_STATE = "compiler_generated_trivial_stub"

# Complete byte sequences only.  A function that reads arguments or memory
# (for example `mov eax, [esp+4]; add eax, 0x40; ret`) is a real one-line
# method, not a generated stub, and must stay in the work queue.
_TRIVIAL_RETURN_STUBS = frozenset({
    "c3",              # ret
    "90c3",            # nop; ret
    "f3c3",            # rep ret
    "31c0c3",          # xor eax, eax; ret
    "33c0c3",          # xor eax, eax; ret (alternate encoding)
    "32c0c3",          # xor al, al; ret
    "b800000000c3",    # mov eax, 0; ret
    "b801000000c3",    # mov eax, 1; ret
})


def _coerce_bytes(target: Union[bytes, bytearray, memoryview, str]) -> bytes:
    if isinstance(target, str):
        text = target.strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        return bytes.fromhex(text)
    return bytes(target)


def is_android_x86_pic_plt_thunk(
    target: Union[bytes, bytearray, memoryview, str],
) -> bool:
    """Return whether *target* is an Android x86 PIC PLT thunk.

    GCC's PIC PLT has two exact forms:

    * PLT0: ``push [ebx+disp32]; jmp [ebx+disp32]`` (12 bytes)
    * PLT entry: ``jmp [ebx+disp32]`` (6 bytes)

    The complete function must have one of those lengths; a longer function
    merely containing such an instruction is ordinary code and is not
    classified as linker-generated.
    """
    try:
        data = _coerce_bytes(target)
    except (TypeError, ValueError):
        return False

    if len(data) == 6:
        return data[:2] == b"\xff\xa3"
    if len(data) == 12:
        return (data[:2] == b"\xff\xb3" and
                data[6:8] == b"\xff\xa3")
    return False


def is_android_x86_trivial_return_stub(
    target: Union[bytes, bytearray, memoryview, str],
) -> bool:
    """Return whether *target* is a compiler-generated return-only stub.

    The *complete* function must be a bare ``ret``, a zero/constant return,
    or one of their equivalent encodings.  Longer functions and functions
    that touch arguments or memory are ordinary code and are not classified.
    """
    try:
        data = _coerce_bytes(target)
    except (TypeError, ValueError):
        return False
    return data.hex() in _TRIVIAL_RETURN_STUBS


def classify_skip(
    target: Union[bytes, bytearray, memoryview, str],
) -> tuple[str, str] | None:
    """Return ``(reason, verify_state)`` for a structurally skipped target.

    ``None`` means the bytes are ordinary code and must not be skipped.
    The caller is responsible for re-proving the bytes from its own
    authoritative store before applying the result.
    """
    if is_android_x86_pic_plt_thunk(target):
        return PLT_SKIP_REASON, PLT_VERIFY_STATE
    if is_android_x86_trivial_return_stub(target):
        return TRIVIAL_STUB_SKIP_REASON, TRIVIAL_STUB_VERIFY_STATE
    return None
