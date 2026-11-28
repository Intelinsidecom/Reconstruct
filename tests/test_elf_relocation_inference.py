"""Focused tests for ELF32 x86 relocation inference."""

from __future__ import annotations

import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import patch

from rcr.verify.asmdiff import diagnose, instruction_diff
from rcr.verify.compiler import CompileResult
from rcr.verify.elf_relocs import infer_elf32_x86_relocations
from rcr.verify.pipeline import client_is_elf, target_relocs, verify_source
from rcr.verify.score import (
    _ELF32_RELOC_WIDTHS,
    coff_functions,
    elf_functions,
    exact_match,
    score_bytes,
)


# The real 70-byte target function at 001fd4cb.  Its first call is the
# Android x86 get-PC thunk; the remaining calls are ordinary direct calls.
FIXTURE_001FD4CB = bytes.fromhex(
    "5689c653e82727010081c3601472008d6424ec891424e8daebffff"
    "8944240c8d83b9c7e5ff894424048b83c4ffffff897424088d80a8000000"
    "890424e804f2ffffe86feaffff"
)
EXPECTED_001FD4CB = {0x05, 0x0B, 0x17, 0x21, 0x2B, 0x3D, 0x42}


class SparseImage:
    """A tiny ELFImage-compatible mapped reader for focused tests."""

    base = 0

    def __init__(self, *chunks: tuple[int, bytes],
                 got_bases: tuple[int, ...] = ()) -> None:
        self.chunks = chunks
        self._got_bases = got_bases

    def is_elf32_x86(self) -> bool:
        return True

    def got_bases(self) -> tuple[int, ...]:
        return self._got_bases

    def read(self, va: int, size: int) -> bytes:
        out = bytearray(size)
        for start, data in self.chunks:
            left = max(int(start), int(va))
            right = min(int(start) + len(data), int(va) + size)
            if left >= right:
                continue
            out[left - int(va):right - int(va)] = data[left - int(start):
                                                    right - int(start)]
        return bytes(out)


def _fixture_image(function_va: int = 0x00100000) -> tuple[SparseImage,
                                                               tuple[int, ...]]:
    call_next = function_va + 9
    helper_va = call_next + 0x12727
    got_base = call_next + 0x721460
    helper = b"\x90" * 8 + bytes.fromhex("8b1c24c3")
    image = SparseImage((helper_va, helper), got_bases=(got_base,))
    return image, (got_base,)


class SymbolIdentityTests(unittest.TestCase):
    def test_coff_code_without_a_symbol_is_not_named_as_the_target(self) -> None:
        sections = [{
            "name": ".text",
            "flags": 0x20,
            "rawptr": 0,
            "rawsize": 1,
            "relptr": 0,
            "nrel": 0,
        }]
        with patch("rcr.verify.score._parse_coff_table",
                   return_value=(0x8664, sections, [])):
            functions = coff_functions(b"\x90", expected_name="sub_00100000")
        self.assertEqual(functions, [])

    def test_elf_unnamed_symbol_is_not_named_as_the_target(self) -> None:
        symbol = struct.pack("<IIIBBH", 0, 0, 1, 0x02, 0, 1)
        sections = [
            {
                "type": 0,
                "flags": 0,
                "size": 0,
                "data": b"",
                "entsize": 0,
                "link": 0,
                "info": 0,
            },
            {
                "type": 1,
                "flags": 0x6,
                "size": 1,
                "data": b"\x90",
                "entsize": 0,
                "link": 0,
                "info": 0,
            },
            {
                "type": 2,
                "flags": 0,
                "size": len(symbol),
                "data": symbol,
                "entsize": 16,
                "link": 3,
                "info": 0,
            },
            {
                "type": 3,
                "flags": 0,
                "size": 1,
                "data": b"\0",
                "entsize": 1,
                "link": 0,
                "info": 0,
            },
        ]
        with patch("rcr.verify.score._parse_elf32",
                   return_value=(sections, b"\0")):
            functions = elf_functions(b"", expected_name="sub_00100000")
        self.assertTrue(functions)
        self.assertNotIn(
            "sub_00100000", [name for name, _code, _relocs in functions])


class ELF32InferenceTests(unittest.TestCase):
    def test_actual_001fd4cb_fixture_has_the_expected_offsets(self) -> None:
        function_va = 0x00100000
        image, got_bases = _fixture_image(function_va)
        relocations = infer_elf32_x86_relocations(
            FIXTURE_001FD4CB, function_va, image, got_bases)
        self.assertEqual(set(relocations), EXPECTED_001FD4CB)
        self.assertTrue(all(width == 4 for width in relocations.values()))

    def test_e8_inside_an_immediate_is_not_a_call(self) -> None:
        # The E8 at offset 1 is part of mov eax, imm32.  Only the call at
        # offset 6 is an instruction-boundary direct rel32 call.
        code = bytes.fromhex("b8e811223344e800000000")
        relocations = infer_elf32_x86_relocations(
            code, 0x1000, SparseImage(), ())
        self.assertEqual(relocations, {7: 4})
        self.assertNotIn(1, relocations)

    def test_invalid_or_non_pic_add_is_not_masked(self) -> None:
        function_va = 0x1000
        helper_va = 0x2000
        code = bytes.fromhex(
            "53e8fa0f000081c3001000008b8378563412")

        # The helper bytes are valid and the computed EBX base is the exact
        # known GOT base, so the add and EBX field are link-time fields.
        valid_helper = SparseImage(
            (helper_va, bytes.fromhex("8b1c24c3")), got_bases=(0x2006,))
        self.assertEqual(
            infer_elf32_x86_relocations(
                code, function_va, valid_helper, (0x2006,)),
            {2: 4, 8: 4, 14: 4},
        )

        # The add would land at an interior GOT address, but that is not a
        # known GOT base and must not be accepted.
        self.assertEqual(
            infer_elf32_x86_relocations(
                code, function_va, valid_helper, (0x2007,)),
            {2: 4},
        )

        # The target is not the canonical helper, so it is not a recognized
        # PIC prologue even when the computed address is a known base.
        invalid_helper = SparseImage(
            (helper_va, bytes.fromhex("90c3")), got_bases=(0x2006,))
        self.assertEqual(
            infer_elf32_x86_relocations(
                code, function_va, invalid_helper, (0x2006,)),
            {2: 4},
        )

    def test_eax_get_pc_helper_cannot_establish_ebx(self) -> None:
        function_va = 0x1000
        helper_va = 0x2000
        code = bytes.fromhex(
            "53e8fa0f000081c3001000008b8378563412")
        image = SparseImage(
            (helper_va, bytes.fromhex("8b0424c3")), got_bases=(0x2006,))
        self.assertEqual(
            infer_elf32_x86_relocations(
                code, function_va, image, (0x2006,)),
            {2: 4},
        )

    def test_ebx_relative_field_requires_live_ebx(self) -> None:
        function_va = 0x1000
        helper_va = 0x2000
        # call helper; add ebx,0x1000; mov ebx,eax;
        # mov eax,[ebx+disp32]
        code = bytes.fromhex(
            "53e8fa0f000081c30010000089c38b8378563412")
        image = SparseImage(
            (helper_va, bytes.fromhex("8b1c24c3")), got_bases=(0x2006,))
        relocations = infer_elf32_x86_relocations(
            code, function_va, image, (0x2006,))
        self.assertEqual(relocations, {2: 4, 8: 4})
        self.assertNotIn(16, relocations)

    def test_linear_decode_stops_after_unconditional_terminator(self) -> None:
        # The second E8 is unreachable inline data, not a call.
        code = bytes.fromhex("c3e800000000")
        self.assertEqual(
            infer_elf32_x86_relocations(
                code, 0x1000, SparseImage(), ()),
            {},
        )

        code = bytes.fromhex("e800000000c3e800000000")
        self.assertEqual(
            infer_elf32_x86_relocations(
                code, 0x1000, SparseImage(), ()),
            {1: 4},
        )

    def test_i386_relocation_widths_match_the_standard(self) -> None:
        self.assertEqual(_ELF32_RELOC_WIDTHS[20], 2)  # R_386_16
        self.assertEqual(_ELF32_RELOC_WIDTHS[21], 2)  # R_386_PC16
        self.assertEqual(_ELF32_RELOC_WIDTHS[22], 1)  # R_386_8
        self.assertEqual(_ELF32_RELOC_WIDTHS[23], 1)  # R_386_PC8
        self.assertEqual(_ELF32_RELOC_WIDTHS[38], 4)  # R_386_SIZE32
        # Marker relocations do not describe a four-byte field.
        self.assertEqual(_ELF32_RELOC_WIDTHS[26], 0)  # TLS_GD_CALL
        self.assertEqual(_ELF32_RELOC_WIDTHS.get(250, 0), 0)


class StrictExactnessTests(unittest.TestCase):
    def test_candidate_relocation_at_unrelated_target_constant_is_not_exact(
            self) -> None:
        target = bytes.fromhex("b878563412")
        candidate = bytes.fromhex("b878563412")
        target_relocs: dict[int, int] = {}
        candidate_relocs = {1: 4}

        # Historical PE/authoritative union-mask behavior is unchanged.
        legacy = score_bytes(target, candidate,
                             target_relocs=target_relocs,
                             candidate_relocs=candidate_relocs)
        self.assertEqual(legacy.score, 100)
        self.assertTrue(legacy.exact)
        self.assertTrue(exact_match(target, target_relocs,
                                    candidate, candidate_relocs))

        strict = score_bytes(target, candidate,
                             target_relocs=target_relocs,
                             candidate_relocs=candidate_relocs,
                             strict_relocations=True)
        self.assertLess(strict.score, 100)
        self.assertFalse(strict.exact)
        self.assertEqual(strict.reason, "relocation-layout_mismatch")
        self.assertFalse(exact_match(target, target_relocs,
                                     candidate, candidate_relocs,
                                     strict_relocations=True))

        old_diagnosis = diagnose(target, candidate, target_relocs,
                                 candidate_relocs, "x86")
        self.assertTrue(old_diagnosis["exact"])
        strict_diagnosis = diagnose(target, candidate, target_relocs,
                                     candidate_relocs, "x86",
                                     strict_relocations=True)
        self.assertFalse(strict_diagnosis["exact"])
        self.assertEqual(strict_diagnosis["mismatch_class"],
                         "relocation-layout mismatch")
        report = instruction_diff(target, candidate, target_relocs,
                                  candidate_relocs, arch="x86",
                                  strict_relocations=True)
        self.assertFalse(report["diagnosis"]["exact"])

    def test_zero_valued_extra_relocation_is_not_exact(self) -> None:
        target = candidate = bytes.fromhex("b800000000")
        result = score_bytes(
            target,
            candidate,
            target_relocs={},
            candidate_relocs={1: 4},
            strict_relocations=True,
        )
        self.assertLess(result.score, 100)
        self.assertFalse(result.exact)
        self.assertEqual(result.reason, "relocation-layout_mismatch")

    def test_equal_relocation_layouts_are_exact(self) -> None:
        target = bytes.fromhex("b8efbeadde")
        candidate = bytes.fromhex("b800000000")
        result = score_bytes(
            target,
            candidate,
            target_relocs={1: 4},
            candidate_relocs={1: 4},
            strict_relocations=True,
        )
        self.assertEqual(result.score, 100)
        self.assertTrue(result.exact)
        self.assertEqual(result.reason, "exact_reloc")

    def test_relocation_width_must_match_exactly(self) -> None:
        target = candidate = bytes.fromhex("b800000000")
        result = score_bytes(
            target,
            candidate,
            target_relocs={1: 4},
            candidate_relocs={1: 2},
            strict_relocations=True,
        )
        self.assertLess(result.score, 100)
        self.assertFalse(result.exact)

    def test_strict_exactness_requires_equal_lengths(self) -> None:
        target = bytes.fromhex("90b878563412")
        candidate = bytes.fromhex("90b878563412cc")
        self.assertFalse(exact_match(target, {}, candidate, {},
                                     strict_relocations=True))
        result = score_bytes(target, candidate, target_relocs={},
                             candidate_relocs={}, strict_relocations=True)
        self.assertLess(result.score, 100)
        self.assertFalse(result.exact)


class PipelineRelocationTests(unittest.TestCase):
    def _database(self, path: Path, relocs: str = "[]",
                  target: bytes = FIXTURE_001FD4CB) -> sqlite3.Connection:
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE clients (name TEXT, exe TEXT, exe_path TEXT, "
                     "arch TEXT, image_base INTEGER)")
        conn.execute("CREATE TABLE funcs (addr TEXT, size INTEGER, bytes TEXT, "
                     "relocs TEXT, compiler_flags TEXT, compiler_build INTEGER)")
        conn.execute("CREATE TABLE meta (key TEXT, value TEXT)")
        conn.execute(
            "INSERT INTO clients(name, exe, exe_path, arch, image_base) "
            "VALUES (?, ?, NULL, 'x86', NULL)",
            ("android", str(path)),
        )
        conn.execute(
            "INSERT INTO funcs(addr, size, bytes, relocs, compiler_flags, "
            "compiler_build) VALUES (?, ?, ?, ?, '-O2', 0)",
            ("00100000", len(target),
             target.hex(), relocs),
        )
        conn.commit()
        return conn

    def test_elf_inference_uses_exe_when_exe_path_is_null(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.so"
            path.write_bytes(b"\x7fELF" + b"\0" * 60)
            conn = self._database(path)
            image, got_bases = _fixture_image()
            with patch("rcr.verify.pipeline.ELFImage.load",
                       return_value=image) as load:
                relocations, source = target_relocs(
                    conn, "00100000", len(FIXTURE_001FD4CB))
            conn.close()

            self.assertEqual(source, "elf32-inferred")
            self.assertEqual(set(relocations), EXPECTED_001FD4CB)
            load.assert_called_once_with(path)
            # The inference is read-only and is never persisted.
            self.assertEqual(relocations, {
                offset: 4 for offset in EXPECTED_001FD4CB
            })

    def test_nonempty_database_metadata_is_authoritative(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.so"
            path.write_bytes(b"\x7fELF" + b"\0" * 60)
            conn = self._database(path, relocs="[5, 11]")
            image, _got_bases = _fixture_image()
            with patch("rcr.verify.pipeline.ELFImage.load",
                       return_value=image):
                relocations, source = target_relocs(
                    conn, "00100000", len(FIXTURE_001FD4CB))
            conn.close()
            self.assertEqual(source, "db")
            self.assertEqual(relocations, {5: 4, 11: 4})

    def test_database_mapping_preserves_field_widths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.so"
            path.write_bytes(b"\x7fELF" + b"\0" * 60)
            conn = self._database(path, relocs='{"5": 2, "11": 1}')
            relocations, source = target_relocs(
                conn, "00100000", len(FIXTURE_001FD4CB))
            conn.close()
            self.assertEqual(source, "db")
            self.assertEqual(relocations, {5: 2, 11: 1})

    def test_malformed_database_metadata_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.so"
            path.write_bytes(b"\x7fELF" + b"\0" * 60)
            conn = self._database(path, relocs='[1, "bad"]')
            image, _got_bases = _fixture_image()
            with patch("rcr.verify.pipeline.ELFImage.load",
                       return_value=image) as load:
                relocations, source = target_relocs(
                    conn, "00100000", len(FIXTURE_001FD4CB))
                result = verify_source(
                    conn, "00100000",
                    "int sub_00100000() { return 0; }")
            conn.close()

            self.assertEqual(source, "db-invalid")
            self.assertEqual(relocations, {})
            self.assertEqual(result["score"], 0)
            self.assertEqual(result["reason"], "invalid_relocation_metadata")
            load.assert_not_called()

    def test_database_relocation_layout_is_strict(self) -> None:
        target = bytes.fromhex("b800000000")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.so"
            path.write_bytes(b"\x7fELF" + b"\0" * 60)
            conn = self._database(path, relocs="[1]", target=target)
            with patch("rcr.verify.pipeline.find_gnu_compiler",
                       return_value=""), \
                 patch("rcr.verify.pipeline.compile_source",
                       return_value=CompileResult(ok=True, obj=b"\x7fELF",
                                                   flags="-O2")), \
                 patch("rcr.verify.pipeline.elf_functions",
                       return_value=[("sub_00100000", target, {})]):
                result = verify_source(
                    conn, "00100000",
                    "int sub_00100000() { return 0; }")
            conn.close()

            self.assertEqual(result["reloc_source"], "db")
            self.assertTrue(result["strict_relocations"])
            self.assertLess(result["score"], 100)
            self.assertFalse(result["exact"])
            self.assertEqual(result["reason"], "relocation-layout_mismatch")

    def test_missing_recorded_elf_path_still_selects_the_elf_path(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-client.so"
            conn = self._database(missing)
            self.assertTrue(client_is_elf(conn))
            conn.close()

    def test_pipeline_propagates_strict_inferred_exactness(self) -> None:
        target = bytes.fromhex("b878563412")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.so"
            path.write_bytes(b"\x7fELF" + b"\0" * 60)
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE clients (name TEXT, exe TEXT, "
                         "exe_path TEXT, arch TEXT)")
            conn.execute("CREATE TABLE funcs (addr TEXT, size INTEGER, "
                         "bytes TEXT, relocs TEXT, compiler_flags TEXT, "
                         "compiler_build INTEGER)")
            conn.execute("CREATE TABLE meta (key TEXT, value TEXT)")
            conn.execute(
                "INSERT INTO clients(name, exe, exe_path, arch) "
                "VALUES (?, ?, NULL, 'x86')",
                ("android", str(path)),
            )
            conn.execute(
                "INSERT INTO funcs(addr, size, bytes, relocs, "
                "compiler_flags, compiler_build) VALUES (?, ?, ?, '[]', "
                "'-O2', 0)",
                ("00100000", len(target), target.hex()),
            )
            conn.commit()

            image, _got_bases = _fixture_image()
            with patch("rcr.verify.pipeline.ELFImage.load",
                       return_value=image), \
                     patch("rcr.verify.pipeline.find_gnu_compiler",
                           return_value=""), \
                     patch("rcr.verify.pipeline.compile_source",
                           return_value=CompileResult(ok=True, obj=b"\x7fELF",
                                                       flags="-O2")), \
                     patch("rcr.verify.pipeline.elf_functions",
                           return_value=[("sub_00100000", target, {1: 4})]):
                result = verify_source(
                    conn, "00100000",
                    "int sub_00100000() { return 0; }")
            conn.close()

            self.assertEqual(result["reloc_source"], "elf32-inferred")
            self.assertTrue(result["strict_relocations"])
            self.assertLess(result["score"], 100)
            self.assertFalse(result["exact"])
            self.assertEqual(result["mismatch_class"],
                             "relocation-layout mismatch")

    def test_missing_elf_image_fails_closed_before_compilation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-client.so"
            conn = self._database(missing)
            relocations, source = target_relocs(
                conn, "00100000", len(FIXTURE_001FD4CB))
            with mock.patch("rcr.verify.pipeline.compile_source") as compile_mock:
                result = verify_source(
                    conn, "00100000",
                    "int sub_00100000() { return 0; }")
            conn.close()

            self.assertEqual(source, "unavailable")
            self.assertEqual(relocations, {})
            self.assertEqual(result["score"], 0)
            self.assertEqual(result["reason"],
                             "unavailable_relocation_metadata")
            compile_mock.assert_not_called()

    def test_missing_pe_image_fails_closed_before_compilation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing-client.exe"
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE clients (name TEXT, exe TEXT, "
                         "exe_path TEXT, image_base INTEGER)")
            conn.execute("CREATE TABLE funcs (addr TEXT, size INTEGER, "
                         "bytes TEXT, relocs TEXT, compiler_flags TEXT, "
                         "compiler_build INTEGER)")
            conn.execute(
                "INSERT INTO clients(name, exe, exe_path, image_base) "
                "VALUES ('windows', ?, ?, 0x00400000)",
                (str(missing), str(missing)))
            conn.execute(
                "INSERT INTO funcs(addr, size, bytes, relocs) "
                "VALUES ('00401000', 4, '90909090', '[]')")
            conn.commit()
            relocations, source = target_relocs(conn, "00401000", 4)
            with mock.patch("rcr.verify.pipeline.compile_source") as compile_mock:
                result = verify_source(
                    conn, "00401000", "int sub_00401000() { return 0; }")
            conn.close()

            self.assertEqual(source, "unavailable")
            self.assertEqual(relocations, {})
            self.assertEqual(result["reason"],
                             "unavailable_relocation_metadata")
            compile_mock.assert_not_called()

    def test_pe_relocation_behavior_is_unchanged(self) -> None:
        class FakePE:
            base = 0x00400000
            reloc_widths = {0x00401002: 4}
            relocs = []

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "client.exe"
            path.write_bytes(b"MZ" + b"\0" * 60)
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE clients (name TEXT, exe TEXT, "
                         "exe_path TEXT, image_base INTEGER)")
            conn.execute("CREATE TABLE funcs (addr TEXT, size INTEGER, "
                         "bytes TEXT, relocs TEXT)")
            conn.execute("CREATE TABLE meta (key TEXT, value TEXT)")
            conn.execute(
                "INSERT INTO clients(name, exe, exe_path, image_base) "
                "VALUES (?, ?, ?, ?)",
                ("windows", str(path), str(path), 0x00400000),
            )
            conn.execute(
                "INSERT INTO funcs(addr, size, bytes, relocs) "
                "VALUES (?, ?, ?, '[]')",
                ("00401000", 4, "90909090"),
            )
            conn.commit()
            with patch("rcr.verify.pipeline._load_image",
                       return_value=FakePE()):
                relocations, source = target_relocs(
                    conn, "00401000", 4)
            conn.close()
            self.assertEqual(source, "pe")
            self.assertEqual(relocations, {2: 4})


if __name__ == "__main__":
    unittest.main()
