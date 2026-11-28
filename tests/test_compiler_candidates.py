"""Tests for trusted compiler profiles and scoped candidate selection."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rcr.verify.compiler import CompileResult
from rcr.verify.compiler_candidates import (
    CompilerCatalogError,
    CompilerMatrixError,
    ResolvedCompilerCandidate,
    load_compiler_catalog,
    resolve_compiler_candidates,
)
from rcr.verify.pipeline import (
    _verify_with_compiler_candidates,
    requested_function_name,
)


def _candidate(
    candidate_id: str,
    *,
    priority: int,
    order: int,
    baseline: bool = False,
) -> ResolvedCompilerCandidate:
    return ResolvedCompilerCandidate(
        id=candidate_id,
        package="package",
        profile="profile",
        compiler_version="4.8",
        compiler=Path(candidate_id + ".exe"),
        flags=("-O2",),
        priority=priority,
        baseline=baseline,
        order=order,
        platform="windows-x86_64",
        package_root=Path("."),
        compiler_provenance={"kind": "test"},
        flag_provenance={"kind": "test"},
    )


class CompilerCandidateTests(unittest.TestCase):
    def test_tracked_catalog_has_one_mandatory_baseline(self) -> None:
        catalog = load_compiler_catalog()
        baselines = [candidate for candidate in catalog.candidates
                     if candidate.baseline and candidate.enabled]
        self.assertEqual(len(baselines), 1)
        self.assertEqual(baselines[0].package, "android-ndk-r10e-x86-4.8")
        self.assertEqual(baselines[0].profile, "gcc48-release")
        self.assertTrue(baselines[0].matches("mcpe0132_ax86", "001fd4cb"))

        optional = catalog.candidate("r14b-gcc49-release")
        self.assertTrue(optional.matches("mcpe0132_ax86", "001fd4cb"))
        self.assertFalse(optional.matches("mcpe0132_ax86", "001fd520"))
        self.assertFalse(optional.matches("other_project", "001fd4cb"))

    def test_catalog_rejects_contradictory_and_injected_flags(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "registry.json"
            path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "package_file": "package.zip",
                        "sha256": "a" * 64,
                        "compiler_sha256": "b" * 64,
                        "runtime_files": {"compiler": "b" * 64},
                        "size_bytes": 1,
                        "compiler_profiles": [{
                            "id": "profile",
                            "compiler_version": "1",
                            "flags": {
                                "c": ["-fstrict-aliasing", "-fno-strict-aliasing"],
                                "cxx": ["-O2"],
                            },
                        }],
                    },
                },
                "compiler_candidates": [{
                    "id": "candidate",
                    "package": "package",
                    "profile": "profile",
                    "baseline": True,
                    "scopes": [{"client": "project", "addresses": ["*"]}],
                }],
            }), encoding="utf-8")
            with self.assertRaises(CompilerCatalogError):
                load_compiler_catalog(path)

            data = json.loads(path.read_text(encoding="utf-8"))
            data["packages"]["package"]["compiler_profiles"][0]["flags"]["c"] = [
                "-specs=evil"]
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(CompilerCatalogError):
                load_compiler_catalog(path)

    def test_optional_candidate_scopes_cannot_use_wildcards(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "registry.json"
            base = {
                "packages": {
                    "package": {
                        "name": "package",
                        "version": "1",
                        "platform": "windows-x86_64",
                        "package_file": "package.zip",
                        "sha256": "a" * 64,
                        "compiler_sha256": "b" * 64,
                        "runtime_files": {"compiler": "b" * 64},
                        "size_bytes": 1,
                        "compiler_path": "compiler",
                        "sysroot_path": ".",
                        "gcc_lib_path": ".",
                        "gnustl_include_path": ".",
                        "gnustl_lib_path": ".",
                        "compiler_profiles": [{
                            "id": "profile",
                            "compiler_version": "1",
                            "flags": {"c": ["-O2"], "cxx": ["-O2"]},
                        }],
                    },
                },
                "compiler_candidates": [{
                    "id": "baseline",
                    "package": "package",
                    "profile": "profile",
                    "baseline": True,
                    "scopes": [{"client": "project", "addresses": ["*"]}],
                }, {
                    "id": "optional",
                    "package": "package",
                    "profile": "profile",
                    "baseline": False,
                    "scopes": [{"client": "*", "addresses": ["*"]}],
                }],
            }
            path.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(CompilerCatalogError):
                load_compiler_catalog(path)

            base["compiler_candidates"][1]["scopes"] = [{
                "client": "project", "addresses": ["*"],
            }]
            path.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(CompilerCatalogError):
                load_compiler_catalog(path)

            base["compiler_candidates"][1]["scopes"] = [{
                "client": "project", "addresses": [],
            }]
            path.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(CompilerCatalogError):
                load_compiler_catalog(path)

            base["compiler_candidates"][1]["scopes"] = [{
                "client": "project", "addresses": ["100000000"],
            }]
            path.write_text(json.dumps(base), encoding="utf-8")
            with self.assertRaises(CompilerCatalogError):
                load_compiler_catalog(path)

    def test_resolver_requires_installed_tested_trusted_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            toolchains = root / "toolchains"
            package_root = toolchains / "package"
            package_root.mkdir(parents=True)
            compiler = package_root / "compiler"
            compiler.write_text("compiler", encoding="utf-8")
            compiler_sha = hashlib.sha256(compiler.read_bytes()).hexdigest()
            runtime = package_root / "runtime"
            runtime.write_text("runtime", encoding="utf-8")
            runtime_sha = hashlib.sha256(runtime.read_bytes()).hexdigest()
            for relative in (
                    "sysroot", "gcc", "include", "gnustl"):
                (package_root / relative).mkdir()

            catalog_path = root / "registry.json"
            catalog_path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "name": "package",
                        "version": "1",
                        "platform": "windows-x86_64",
                        "family": "gnu",
                        "description": "test",
                        "package_file": "package.zip",
                        "sha256": "a" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {
                            "compiler": compiler_sha,
                            "runtime": runtime_sha,
                        },
                        "size_bytes": 1,
                        "created_at": 0,
                        "compiler_path": "compiler",
                        "linker_path": "compiler",
                        "ar_path": "compiler",
                        "strip_path": "compiler",
                        "sysroot_path": "sysroot",
                        "gcc_lib_path": "gcc",
                        "gnustl_include_path": "include",
                        "gnustl_lib_path": "gnustl",
                        "default_c_flags": "-O2",
                        "default_cxx_flags": "-O2",
                        "default_link_flags": "",
                        "env_script": "activate.cmd",
                        "compiler_profiles": [{
                            "id": "profile",
                            "compiler_version": "1",
                            "flags": {"c": ["-O2"], "cxx": ["-O2"]},
                        }],
                    },
                },
                "compiler_candidates": [{
                    "id": "baseline",
                    "package": "package",
                    "profile": "profile",
                    "baseline": True,
                    "scopes": [{"client": "project", "addresses": ["*"]}],
                }],
            }), encoding="utf-8")
            cache_path = root / "cache.json"
            cache = {
                "packages": {
                    "package": {
                        "cache_path": str(package_root),
                        "package_file": "package.zip",
                        "sha256": "a" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                        "tested": True,
                        "platform": "windows-x86_64",
                    },
                },
            }
            cache_path.write_text(json.dumps(cache), encoding="utf-8")

            candidates = resolve_compiler_candidates(
                "project", "001fd4cb",
                catalog_path=catalog_path,
                cache_path=cache_path,
                platform="windows-x86_64",
                toolchain_root=toolchains,
            )
            self.assertEqual([candidate.id for candidate in candidates], ["baseline"])

            # Cache metadata alone cannot bless modified executable bytes.
            compiler.write_text("tampered", encoding="utf-8")
            with self.assertRaises(CompilerMatrixError) as raised:
                resolve_compiler_candidates(
                    "project", "001fd4cb",
                    catalog_path=catalog_path,
                    cache_path=cache_path,
                    platform="windows-x86_64",
                    toolchain_root=toolchains,
                )
            self.assertEqual(raised.exception.reason,
                             "compiler_digest_mismatch")
            compiler.write_text("compiler", encoding="utf-8")

            # Runtime support files are authoritative too; changing one after
            # installation must not leave the package eligible for execution.
            runtime.write_text("tampered", encoding="utf-8")
            with self.assertRaises(CompilerMatrixError) as raised:
                resolve_compiler_candidates(
                    "project", "001fd4cb",
                    catalog_path=catalog_path,
                    cache_path=cache_path,
                    platform="windows-x86_64",
                    toolchain_root=toolchains,
                )
            self.assertEqual(raised.exception.reason,
                             "runtime_digest_mismatch")
            runtime.write_text("runtime", encoding="utf-8")

            # A string is not a successful smoke-test state.
            cache["packages"]["package"]["tested"] = "false"
            cache_path.write_text(json.dumps(cache), encoding="utf-8")
            with self.assertRaises(CompilerMatrixError) as raised:
                resolve_compiler_candidates(
                    "project", "001fd4cb",
                    catalog_path=catalog_path,
                    cache_path=cache_path,
                    platform="windows-x86_64",
                    toolchain_root=toolchains,
                )
            self.assertEqual(raised.exception.reason, "package_not_tested")

            cache["packages"]["package"]["tested"] = False
            cache_path.write_text(json.dumps(cache), encoding="utf-8")
            with self.assertRaises(CompilerMatrixError) as raised:
                resolve_compiler_candidates(
                    "project", "001fd4cb",
                    catalog_path=catalog_path,
                    cache_path=cache_path,
                    platform="windows-x86_64",
                    toolchain_root=toolchains,
                )
            self.assertEqual(raised.exception.reason, "package_not_tested")

    def test_resolver_rejects_an_unsupported_host_before_execution(self) -> None:
        with self.assertRaises(CompilerMatrixError) as raised:
            resolve_compiler_candidates(
                "project", "001fd4cb",
                platform="linux-arm64",
            )
        self.assertEqual(raised.exception.reason, "unsupported_host")

    def test_resolver_rejects_package_root_outside_cache(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            toolchains = root / "toolchains"
            toolchains.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (outside / "compiler").write_text("compiler", encoding="utf-8")
            compiler_sha = hashlib.sha256(
                (outside / "compiler").read_bytes()).hexdigest()

            catalog_path = root / "registry.json"
            catalog_path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "platform": "windows-x86_64",
                        "compiler_path": "compiler",
                        "sysroot_path": ".",
                        "gcc_lib_path": ".",
                        "gnustl_include_path": ".",
                        "gnustl_lib_path": ".",
                        "sha256": "a" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                        "size_bytes": 1,
                        "package_file": "package.zip",
                        "compiler_profiles": [{
                            "id": "profile",
                            "compiler_version": "1",
                            "flags": {"c": ["-O2"], "cxx": ["-O2"]},
                        }],
                    },
                },
                "compiler_candidates": [{
                    "id": "baseline",
                    "package": "package",
                    "profile": "profile",
                    "baseline": True,
                    "scopes": [{"client": "project", "addresses": ["*"]}],
                }],
            }), encoding="utf-8")
            cache_path = root / "cache.json"
            cache_path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "cache_path": str(outside),
                        "package_file": "package.zip",
                        "sha256": "a" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                        "tested": True,
                        "platform": "windows-x86_64",
                    },
                },
            }), encoding="utf-8")
            with self.assertRaises(CompilerMatrixError) as raised:
                resolve_compiler_candidates(
                    "project", "001fd4cb",
                    catalog_path=catalog_path,
                    cache_path=cache_path,
                    platform="windows-x86_64",
                    toolchain_root=toolchains,
                )
            self.assertEqual(raised.exception.reason, "unsafe_package_path")

    def test_resolver_rejects_symlinked_package_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            toolchains = root / "toolchains"
            toolchains.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (outside / "compiler").write_text("compiler", encoding="utf-8")
            compiler_sha = hashlib.sha256(
                (outside / "compiler").read_bytes()).hexdigest()
            package_link = toolchains / "package"
            try:
                os.symlink(outside, package_link, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"directory symlinks are unavailable: {exc}")

            catalog_path = root / "registry.json"
            catalog_path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "platform": "windows-x86_64",
                        "compiler_path": "compiler",
                        "sysroot_path": ".",
                        "gcc_lib_path": ".",
                        "gnustl_include_path": ".",
                        "gnustl_lib_path": ".",
                        "sha256": "a" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                        "size_bytes": 1,
                        "package_file": "package.zip",
                        "compiler_profiles": [{
                            "id": "profile",
                            "compiler_version": "1",
                            "flags": {"c": ["-O2"], "cxx": ["-O2"]},
                        }],
                    },
                },
                "compiler_candidates": [{
                    "id": "baseline",
                    "package": "package",
                    "profile": "profile",
                    "baseline": True,
                    "scopes": [{"client": "project", "addresses": ["*"]}],
                }],
            }), encoding="utf-8")
            cache_path = root / "cache.json"
            cache_path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "cache_path": str(package_link),
                        "package_file": "package.zip",
                        "sha256": "a" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                        "tested": True,
                        "platform": "windows-x86_64",
                    },
                },
            }), encoding="utf-8")
            with self.assertRaises(CompilerMatrixError) as raised:
                resolve_compiler_candidates(
                    "project", "001fd4cb",
                    catalog_path=catalog_path,
                    cache_path=cache_path,
                    platform="windows-x86_64",
                    toolchain_root=toolchains,
                )
            self.assertEqual(raised.exception.reason, "unsafe_package_path")

    def test_apple_silicon_resolves_the_intel_macos_variant(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            toolchains = root / "toolchains"
            package_root = toolchains / "package"
            package_root.mkdir(parents=True)
            compiler = package_root / "compiler"
            compiler.write_text("compiler", encoding="utf-8")
            compiler_sha = hashlib.sha256(compiler.read_bytes()).hexdigest()
            for relative in ("sysroot", "gcc", "include", "gnustl"):
                (package_root / relative).mkdir()

            catalog_path = root / "registry.json"
            catalog_path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "name": "package",
                        "version": "1",
                        "platform": "windows-x86_64",
                        "package_file": "package.zip",
                        "sha256": "a" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                        "size_bytes": 1,
                        "compiler_path": "compiler",
                        "sysroot_path": ".",
                        "gcc_lib_path": ".",
                        "gnustl_include_path": ".",
                        "gnustl_lib_path": ".",
                        "compiler_profiles": [{
                            "id": "profile",
                            "compiler_version": "1",
                            "flags": {"c": ["-O2"], "cxx": ["-O2"]},
                        }],
                        "variants": {
                            "darwin-x86_64": {
                                "platform": "darwin-x86_64",
                                "package_file": "package-darwin.zip",
                                "sha256": "c" * 64,
                                "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                                "size_bytes": 1,
                                "compiler_path": "compiler",
                                "sysroot_path": ".",
                                "gcc_lib_path": ".",
                                "gnustl_include_path": ".",
                                "gnustl_lib_path": ".",
                            },
                        },
                    },
                },
                "compiler_candidates": [{
                    "id": "baseline",
                    "package": "package",
                    "profile": "profile",
                    "baseline": True,
                    "scopes": [{"client": "project", "addresses": ["*"]}],
                }],
            }), encoding="utf-8")
            cache_path = root / "cache.json"
            cache_path.write_text(json.dumps({
                "packages": {
                    "package": {
                        "cache_path": str(package_root),
                        "package_file": "package-darwin.zip",
                        "sha256": "c" * 64,
                        "compiler_sha256": compiler_sha,
                        "runtime_files": {"compiler": compiler_sha},
                        "tested": True,
                        "platform": "darwin-x86_64",
                    },
                },
            }), encoding="utf-8")

            candidates = resolve_compiler_candidates(
                "project", "001fd4cb",
                catalog_path=catalog_path,
                cache_path=cache_path,
                platform="darwin-arm64",
                toolchain_root=toolchains,
            )
            self.assertEqual(len(candidates), 1)
            self.assertEqual(candidates[0].platform, "darwin-x86_64")


class CompilerMatrixVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("CREATE TABLE clients (arch TEXT)")
        self.conn.execute("INSERT INTO clients (arch) VALUES ('x86')")

    def tearDown(self) -> None:
        self.conn.close()

    def _verify(self, candidates: list[ResolvedCompilerCandidate], target: bytes,
                source: str = "void sub_test() {}",
                codes: dict[str, bytes] | None = None,
                function_names: list[str] | None = None) -> dict:
        code_map = codes or {}
        names = function_names or ["sub_test"]

        def compile_side_effect(source: str, **kwargs):
            marker = Path(str(kwargs["compiler"])).stem
            if marker == "fail":
                return CompileResult(
                    ok=False, error="compile failed",
                    stderr="func.cpp(1): error C1234: broken source")
            return CompileResult(ok=True, obj=marker.encode("ascii"))

        def functions_side_effect(obj: bytes, expected_name: str = ""):
            marker = obj.decode("ascii")
            return [(name, code_map.get(marker, target), {}) for name in names]

        with mock.patch("rcr.verify.pipeline.compile_source", compile_side_effect), \
                mock.patch("rcr.verify.pipeline.elf_functions", functions_side_effect):
            return _verify_with_compiler_candidates(
                self.conn,
                "001fd4cb",
                source,
                candidates,
                target=target,
                size=len(target),
                target_relocs={},
                reloc_source="none",
                strict_relocations=False,
                expected_name="sub_test",
                lang="cpp",
            )

    def test_higher_score_optional_candidate_wins(self) -> None:
        baseline = _candidate("baseline", priority=100, order=0, baseline=True)
        optional = _candidate("optional", priority=90, order=1)
        result = self._verify(
            [baseline, optional], b"\x90\x90",
            codes={"baseline": b"\x91\x90", "optional": b"\x90\x90"})
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["selected_candidate"], "optional")
        self.assertEqual(len(result["candidate_attempts"]), 2)

    def test_baseline_wins_equal_scores(self) -> None:
        # The baseline preference is independent of numeric priority.
        baseline = _candidate("baseline", priority=1, order=0, baseline=True)
        optional = _candidate("optional", priority=100, order=1)
        result = self._verify([baseline, optional], b"\x90\x90")
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["selected_candidate"], "baseline")

    def test_failed_baseline_does_not_hide_optional_success(self) -> None:
        baseline = _candidate("fail", priority=100, order=0, baseline=True)
        optional = _candidate("optional", priority=90, order=1)
        result = self._verify([baseline, optional], b"\x90\x90")
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["selected_candidate"], "optional")
        self.assertEqual(result["candidate_attempts"][0]["reason"], "compile_failed")

    def test_only_exact_address_specific_source_names_are_accepted(self) -> None:
        self.assertEqual(
            requested_function_name(
                self.conn, "001fd4cb", "void sub_001fd4cb() {}"),
            "sub_001fd4cb")
        self.assertEqual(
            requested_function_name(
                self.conn, "001fd4cb", "void func_001fd4cb() {}"),
            "func_001fd4cb")
        self.assertEqual(
            requested_function_name(
                self.conn, "001fd4cb", "void helper_001fd4cb() {}"),
            "")

    def test_qualified_target_scope_is_preserved(self) -> None:
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE funcs (addr TEXT, name TEXT)")
        conn.execute("CREATE TABLE alignments (addr TEXT, symbol TEXT)")
        conn.execute(
            "INSERT INTO funcs(addr, name) VALUES ('00100000', 'Target::bar')")
        conn.commit()
        try:
            self.assertEqual(
                requested_function_name(
                    conn, "00100000", "void Target::bar() {}"),
                "Target::bar")
            self.assertEqual(
                requested_function_name(
                    conn, "00100000", "void Other::bar() {}"),
                "")
            self.assertEqual(
                requested_function_name(
                    conn, "00100000", "void bar() {}"),
                "")
        finally:
            conn.close()

    def test_unrelated_helper_symbol_cannot_score_the_target(self) -> None:
        baseline = _candidate("baseline", priority=100, order=0, baseline=True)
        result = self._verify(
            [baseline], b"\x90\x90",
            function_names=["unrelated_helper"])
        self.assertEqual(result["score"], 0)
        self.assertFalse(result["exact"])
        self.assertEqual(result["reason"], "requested_symbol_not_found")
        self.assertEqual(result["candidate_attempts"][0]["reason"],
                         "requested_symbol_not_found")

    def test_all_candidates_failed_is_authoritative(self) -> None:
        baseline = _candidate("fail", priority=100, order=0, baseline=True)
        result = self._verify([baseline], b"\x90\x90")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["reason"], "compile_failed")
        self.assertEqual(result["error"], "all_candidates_failed")
        self.assertIn("error C1234", result["compiler_output"])
        self.assertEqual(result["failed_candidate"], "fail")


if __name__ == "__main__":
    unittest.main()
