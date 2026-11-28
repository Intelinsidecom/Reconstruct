"""The manual editor decodes call and GOT facts from target bytes."""

from __future__ import annotations

import sqlite3
import unittest

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_INS_CALL

from rcr.util import fmt_address
from rcr.workflow import manual

ADDR = "001fd520"
REAL_BYTES = (
    "53e8d526010081c30e1472008d6424e88d83cc060000"
    "890424e8b2e3ffff8d6424185bc3"
)
PIC_HELPER = "8b1c24c3"
PLT_THUNK = "ffa30c000000"


def make_conn(code_hex: str) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE funcs (addr TEXT PRIMARY KEY, bytes TEXT, "
        "name TEXT, kind TEXT)")
    conn.execute(
        "INSERT INTO funcs (addr, bytes, name, kind) VALUES (?,?,?,?)",
        (ADDR, code_hex, "_FINI_0", "code"))

    code = bytes.fromhex(code_hex)
    decoder = Cs(CS_ARCH_X86, CS_MODE_32)
    decoder.detail = True
    calls = 0
    for insn in decoder.disasm(code, int(ADDR, 16)):
        if insn.id != X86_INS_CALL:
            continue
        target = fmt_address(int(insn.operands[0].imm) & 0xFFFFFFFF)
        payload = "90" * 8 + PIC_HELPER if calls == 0 else PLT_THUNK
        conn.execute(
            "INSERT OR REPLACE INTO funcs (addr, bytes, name, kind) "
            "VALUES (?,?,?,?)",
            (target, payload, "FUN_%s" % target, "code"))
        calls += 1
    return conn


class ManualTargetFactsTests(unittest.TestCase):
    def test_real_fini_stub_explains_the_got_relative_lea(self) -> None:
        conn = make_conn(REAL_BYTES)
        try:
            facts = manual.target_facts(conn, ADDR)
        finally:
            conn.close()

        self.assertEqual(len(facts["calls"]), 2)
        self.assertTrue(any("PIC get-PC helper" in item
                            for item in facts["calls"]))
        self.assertTrue(any("PIC PLT thunk" in item
                            for item in facts["calls"]))
        self.assertTrue(any("lea eax" in item and
                            "GOT-relative address" in item
                            for item in facts["data"]))
        self.assertTrue(any("static or hidden" in hint
                            for hint in facts["hints"]))
        self.assertTrue(any("body is generated" in hint
                            for hint in facts["hints"]))

    def test_extern_shaped_mov_is_labelled_as_a_got_load(self) -> None:
        raw = bytearray.fromhex(REAL_BYTES)
        raw[16] = 0x8B  # lea eax,[ebx+sym] -> mov eax,[ebx+sym]
        conn = make_conn(raw.hex())
        try:
            facts = manual.target_facts(conn, ADDR)
        finally:
            conn.close()

        self.assertTrue(any("mov eax" in item and
                            "GOT load (external object)" in item
                            for item in facts["data"]))
        self.assertTrue(any("extern object" in hint
                            for hint in facts["hints"]))


if __name__ == "__main__":
    unittest.main()
