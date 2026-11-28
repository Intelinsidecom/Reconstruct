"""Security regressions for compiler and toolchain package execution."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi import HTTPException

from rcr.server import main as server_main
from rcr.tools import pull_toolchain as toolchain_puller
from rcr.verify import compiler as compiler_module
from rcr.verify.compiler import compile_source, find_gnu_compiler
from rcr.verify.pipeline import reject_unsafe_source
from scripts import build_toolchain_package as package_builder


class CompilerSecurityTests(unittest.TestCase):
    def test_msvc_compile_uses_argv_without_a_shell(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            compiler = Path(temporary) / "cl.exe"
            compiler.write_text("stub", encoding="utf-8")
            completed = mock.Mock(returncode=1, stdout="", stderr="failed")
            with mock.patch(
                    "rcr.verify.compiler.subprocess.run",
                    return_value=completed) as run:
                result = compile_source(
                    "int value() { return 1; }\n",
                    flags="/O2 /DVALUE=1",
                    compiler=str(compiler),
                    build=0,
                    lang="cpp",
                )
            self.assertFalse(result.ok)
            args, kwargs = run.call_args
            self.assertIsInstance(args[0], list)
            self.assertFalse(kwargs.get("shell", True))
            self.assertIn(str(compiler), args[0])
            self.assertTrue(any(str(arg).startswith("/Fo") for arg in args[0]))

    def test_sequence_flags_keep_paths_with_spaces_in_one_argument(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            compiler = Path(temporary) / "compiler.exe"
            compiler.write_text("stub", encoding="utf-8")
            sysroot = Path(temporary) / "Jane Doe" / "sysroot"
            include = Path(temporary) / "Jane Doe" / "include"
            completed = mock.Mock(returncode=1, stdout="", stderr="failed")
            with mock.patch(
                    "rcr.verify.compiler.subprocess.run",
                    return_value=completed) as run:
                compile_source(
                    "int value() { return 1; }\n",
                    flags=(f"--sysroot={sysroot}", f"-I{include}"),
                    compiler=str(compiler),
                    build=0,
                    lang="cpp",
                )
            args, _kwargs = run.call_args
            self.assertIn(f"--sysroot={sysroot}", args[0])
            self.assertIn(f"-I{include}", args[0])

    def test_cached_compiler_path_must_stay_inside_the_package(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root / "outside.exe"
            outside.write_text("stub", encoding="utf-8")
            package = {
                "compiler_path": str(outside),
                "cache_path": str(root / "package"),
            }
            with mock.patch(
                    "rcr.verify.compiler._toolchain_packages",
                    return_value={"package": package}):
                self.assertEqual(find_gnu_compiler("package"), "")

            package["compiler_path"] = "../outside.exe"
            with mock.patch(
                    "rcr.verify.compiler._toolchain_packages",
                    return_value={"package": package}):
                self.assertEqual(find_gnu_compiler("package"), "")

    def test_local_server_default_uses_plain_http_on_port_8766(self) -> None:
        with mock.patch.object(
                sys, "argv",
                ["rcr-server", "--host", "127.0.0.1", "--port", "8766"]), \
                mock.patch.object(server_main, "ensure_certificates") as ensure, \
                mock.patch.object(server_main.uvicorn, "run") as run:
            server_main.main()

        options = run.call_args.kwargs
        self.assertEqual(options["host"], "127.0.0.1")
        self.assertEqual(options["port"], 8766)
        self.assertNotIn("ssl_certfile", options)
        self.assertNotIn("ssl_keyfile", options)
        ensure.assert_not_called()

    def test_server_tls_mode_passes_certificate_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            cert = Path(temporary) / "server.crt"
            key = Path(temporary) / "server.key"
            with mock.patch.object(
                    sys, "argv",
                    ["rcr-server", "--host", "127.0.0.1", "--port", "8443",
                     "--tls", "--cert", str(cert), "--key", str(key)]), \
                    mock.patch.object(
                        server_main, "ensure_certificates") as ensure, \
                    mock.patch.object(server_main.uvicorn, "run") as run:
                server_main.main()

        options = run.call_args.kwargs
        self.assertEqual(options["ssl_certfile"], str(cert))
        self.assertEqual(options["ssl_keyfile"], str(key))
        ensure.assert_called_once()

    def test_plain_http_is_refused_for_a_non_loopback_host(self) -> None:
        with mock.patch.object(
                sys, "argv",
                ["rcr-server", "--host", "0.0.0.0", "--port", "8766"]), \
                mock.patch.object(server_main.uvicorn, "run") as run:
            with self.assertRaises(SystemExit):
                server_main.main()
        run.assert_not_called()

    def test_server_package_download_rejects_traversal(self) -> None:
        for filename in ("../outside.zip", "subdir/package.zip", "/absolute.zip"):
            with self.subTest(filename=filename):
                with self.assertRaises(HTTPException) as raised:
                    server_main._toolchain_package_path(filename)
                self.assertEqual(raised.exception.status_code, 400)

    def test_sync_paths_cannot_escape_project_directories(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary) / "project" / "match"
            for name in ("pseudo", "asm", "src"):
                (base / name).mkdir(parents=True)

            target = server_main._sync_target_path(base, "src/nested/file.cpp")
            self.assertEqual(target, (base / "src" / "nested" / "file.cpp").resolve())

            invalid = (
                "src/../../outside.cpp",
                "src/./file.cpp",
                "src//file.cpp",
                "src/file.cpp/",
                "src/C:/Windows/Temp/file.cpp",
                "src\\..\\outside.cpp",
                "/absolute.cpp",
                "C:/absolute.cpp",
                "src/file.cpp:stream",
                "other/file.cpp",
            )
            for path in invalid:
                with self.subTest(path=path):
                    with self.assertRaises(HTTPException) as raised:
                        server_main._sync_target_path(base, path)
                    self.assertEqual(raised.exception.status_code, 400)

    def test_sync_path_rejects_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / "project" / "match"
            (base / "src").mkdir(parents=True)
            outside = root / "outside"
            outside.mkdir()
            link = base / "src" / "link"
            try:
                os.symlink(outside, link, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"directory symlinks are unavailable: {exc}")
            with self.assertRaises(HTTPException) as raised:
                server_main._sync_target_path(base, "src/link/file.cpp")
            self.assertEqual(raised.exception.status_code, 400)

    def test_sync_endpoint_rejects_traversal_before_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.object(server_main, "OUT_DIR", root):
                request = server_main.SyncRequest(
                    worker_id="worker",
                    client_name="project",
                    files={"src/../../outside.cpp": "bad"},
                )
                with self.assertRaises(HTTPException) as raised:
                    asyncio.run(server_main.push_files(
                        "project", request, worker_id="worker"))
                self.assertEqual(raised.exception.status_code, 400)
            self.assertFalse((root / "outside.cpp").exists())

    def test_unsafe_includes_are_rejected_before_compilation(self) -> None:
        cases = {
            '#include "/etc/passwd"': "quoted_include_rejected",
            "#include </etc/passwd>": "unsafe_include_rejected",
            "#include <../../server/secret>": "unsafe_include_rejected",
            "#include HEADER": "unsafe_include_rejected",
            "#include_next <stdio.h>": "unsafe_include_rejected",
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(reject_unsafe_source(source), expected)
        self.assertEqual(reject_unsafe_source("#include <stdint.h>"), "")
        self.assertEqual(reject_unsafe_source("#include <asm/types.h>"), "")

        # Comments become preprocessing whitespace and must not hide an
        # unsafe include from the server-side validator.
        self.assertEqual(
            reject_unsafe_source('# /* hidden */ include "/etc/passwd"'),
            "quoted_include_rejected")
        self.assertEqual(
            reject_unsafe_source('#include /* hidden */ "/etc/passwd"'),
            "quoted_include_rejected")
        self.assertEqual(
            reject_unsafe_source('# /* hidden */ include </etc/passwd>'),
            "unsafe_include_rejected")

    def test_server_rejects_worker_codegen_shortcuts(self) -> None:
        cases = {
            'void f() { asm("nop"); }': "inline_asm_rejected",
            "void f() {} __emit(0x90);": "emitted_bytes_rejected",
            "#pragma code_seg(\".text\")": "emitted_bytes_rejected",
            "void f() __attribute__((naked)) {}": "naked_function_rejected",
            "void f() { __builtin_unreachable(); }":
                "unreachable_code_rejected",
            '#pragma GCC optimize("O3")': "compiler_directive_rejected",
            '#pragma GCC target("sse2")': "compiler_directive_rejected",
            '_Pragma("GCC optimize(\\"O3\\")")': "compiler_directive_rejected",
            'void f() __attribute__((optimize("O3"))) {}':
                "compiler_directive_rejected",
            "void f() __attribute__((always_inline)) {}":
                "compiler_directive_rejected",
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(reject_unsafe_source(source), expected)

        # Keywords in comments or string literals are not compiler input.
        self.assertEqual(
            reject_unsafe_source(
                '// asm naked __builtin_unreachable\n'
                'const char *message = "asm";'),
            "")
        self.assertEqual(
            reject_unsafe_source(
                "void f() __attribute__((regparm(3))) {}"),
            "")

    def test_package_metadata_includes_trusted_profile_and_identity(self) -> None:
        metadata = package_builder.metadata_for("windows-x86_64")
        self.assertEqual(
            metadata["package_file"],
            "android-ndk-r10e-x86-4.8-windows-x86_64.zip")
        self.assertEqual(metadata["compiler_profiles"][0]["id"], "gcc48-release")
        self.assertNotIn("sha256", metadata)

    def test_linux_package_build_keeps_windows_flat_record_consistent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            registry = root / "registry.json"
            registry.write_text("{}", encoding="utf-8")
            package = root / "android-ndk-r10e-x86-4.8-linux-x86_64.zip"
            package.write_bytes(b"package")
            metadata = package_builder.metadata_for("linux-x86_64")
            metadata["compiler_sha256"] = "a" * 64
            metadata["runtime_files"] = {"compiler": "a" * 64}
            package_builder.update_registry(registry, metadata, package)

            import json
            data = json.loads(registry.read_text(encoding="utf-8"))
            base = data["packages"]["android-ndk-r10e-x86-4.8"]
            self.assertEqual(base["env_script"], "activate.cmd")
            self.assertEqual(
                base["variants"]["linux-x86_64"]["env_script"],
                "activate.sh")
    def test_malicious_package_names_are_rejected_before_path_use(self) -> None:
        for name in (
                "", ".", "..", "../escape", "sub/package", r"C:\escape",
                "package/../other", "bad name"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    toolchain_puller._validate_package_name(name)

    def test_toolchain_json_cannot_redirect_or_tamper_runtime_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cache = root / "toolchains"
            package = cache / "package"
            package.mkdir(parents=True)
            compiler = package / "compiler.exe"
            linker = package / "linker.exe"
            compiler.write_text("compiler", encoding="utf-8")
            linker.write_text("linker", encoding="utf-8")
            for relative in ("ar.exe", "strip.exe"):
                (package / relative).write_text(relative, encoding="utf-8")
            for relative in ("sysroot", "gcc", "include", "gnustl"):
                (package / relative).mkdir()

            paths = {
                "compiler_path": "compiler.exe",
                "linker_path": "linker.exe",
                "ar_path": "ar.exe",
                "strip_path": "strip.exe",
                "sysroot_path": "sysroot",
                "gcc_lib_path": "gcc",
                "gnustl_include_path": "include",
                "gnustl_lib_path": "gnustl",
            }
            metadata = {
                "name": "package",
                "variants": {"windows-x86_64": paths},
            }
            metadata_path = package / "toolchain.json"
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
            compiler_sha = hashlib.sha256(compiler.read_bytes()).hexdigest()
            linker_sha = hashlib.sha256(linker.read_bytes()).hexdigest()
            trusted = {
                "name": "package",
                **paths,
                "compiler_sha256": compiler_sha,
                "runtime_files": {
                    "compiler.exe": compiler_sha,
                    "linker.exe": linker_sha,
                },
            }
            with mock.patch.object(toolchain_puller, "TOOLCHAIN_CACHE_DIR", cache):
                resolved = toolchain_puller.validate_installed_package(
                    package, trusted, platform="windows-x86_64")
                self.assertEqual(resolved.compiler, compiler.resolve())

                redirected = dict(paths)
                redirected["compiler_path"] = "other.exe"
                (package / "other.exe").write_text("other", encoding="utf-8")
                metadata_path.write_text(json.dumps({
                    "name": "package",
                    "variants": {"windows-x86_64": redirected},
                }), encoding="utf-8")
                with self.assertRaisesRegex(
                        ValueError, "does not match the trusted package"):
                    toolchain_puller.validate_installed_package(
                        package, trusted, platform="windows-x86_64")

                metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
                linker.write_text("tampered", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "runtime digest"):
                    toolchain_puller.validate_installed_package(
                        package, trusted, platform="windows-x86_64")

    def test_server_selects_published_r10e_variant_for_each_host(self) -> None:
        expected = {
            "windows-x86_64": (
                "android-ndk-r10e-x86-4.8-windows-x86_64.zip",
                "2bbbee20bfa0bef679284564e4a8c62b1a2fc2711fae797feaa3cffa3be129a3",
            ),
            "linux-x86_64": (
                "android-ndk-r10e-x86-4.8-linux-x86_64.zip",
                "18e1354e6f23036205e0e66623b12a93de0d0f1d76001ee03da192a725031ac8",
            ),
            "darwin-x86_64": (
                "android-ndk-r10e-x86-4.8-darwin-x86_64.zip",
                "ffa795aef9944e1fbe6bba5f1407dd1c992120af43b2f7114c8ece6e2feb8fff",
            ),
        }
        for platform, (package_file, sha256) in expected.items():
            with self.subTest(platform=platform):
                response = asyncio.run(server_main.list_toolchains(
                    platform=platform, worker_id="worker"))
                package = next(
                    item for item in response["packages"]
                    if item.name == "android-ndk-r10e-x86-4.8")
                self.assertEqual(package.platform, platform)
                self.assertEqual(package.package_file, package_file)
                self.assertEqual(package.sha256, sha256)

                selected = asyncio.run(server_main.get_toolchain(
                    "android-ndk-r10e-x86-4.8",
                    platform=platform,
                    worker_id="worker",
                ))
                self.assertEqual(selected.package_file, package_file)
                self.assertEqual(selected.sha256, sha256)

    def test_server_only_r14b_package_is_hidden_from_clients(self) -> None:
        response = asyncio.run(server_main.list_toolchains(
            platform="windows-x86_64", worker_id="worker"))
        names = {package.name for package in response["packages"]}
        self.assertIn("android-ndk-r10e-x86-4.8", names)
        self.assertNotIn("android-ndk-r14b-x86-4.9", names)
        with self.assertRaises(HTTPException) as raised:
            asyncio.run(server_main.get_toolchain(
                "android-ndk-r14b-x86-4.9",
                platform="windows-x86_64",
                worker_id="worker",
            ))
        self.assertEqual(raised.exception.status_code, 404)

    def test_server_rejects_an_unsupported_toolchain_host(self) -> None:
        with self.assertRaises(HTTPException) as raised:
            server_main._validate_toolchain_host_platform("linux-arm64")
        self.assertEqual(raised.exception.status_code, 400)

    def test_project_reads_cannot_escape_the_project_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "out"
            match = output / "demo" / "match"
            (match / "src").mkdir(parents=True)
            outside = root / "outside"
            outside.mkdir()
            (outside / "secret.cpp").write_text("secret", encoding="utf-8")

            with mock.patch.object(server_main, "OUT_DIR", output):
                base = server_main._project_match_root("demo")
                with self.assertRaises(HTTPException) as raised:
                    server_main._read_project_file(
                        base, "src/../../outside/secret.cpp")
                self.assertEqual(raised.exception.status_code, 400)

                link = match / "src" / "linked"
                try:
                    os.symlink(outside, link, target_is_directory=True)
                except OSError as exc:
                    self.skipTest(f"directory symlinks are unavailable: {exc}")
                with self.assertRaises(HTTPException) as raised:
                    server_main._read_project_file(
                        base, "src/linked/secret.cpp")
                self.assertEqual(raised.exception.status_code, 400)

                manifest_link = match / "manifest.json"
                try:
                    os.symlink(outside / "secret.cpp", manifest_link)
                except OSError as exc:
                    self.skipTest(f"file symlinks are unavailable: {exc}")
                with self.assertRaises(HTTPException) as raised:
                    server_main._project_manifest_path("demo")
                self.assertEqual(raised.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
