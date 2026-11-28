"""Tests for client TLS and shared cache-root configuration."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from rcr.cli import (
    _expand_shortcut,
    _run_client_command,
    build_parser as build_cli_parser,
    cmd_client_work,
)
from rcr.client.main import (
    DEFAULT_PROJECT,
    DEFAULT_SERVER,
    FunctionInfo,
    MatchingClient,
    WorkerConfig,
    cmd_list,
    ensure_client_identity,
    build_parser as build_client_parser,
    normalize_function_address,
    resolve_project_name,
    resolve_server_url,
    resolve_work_target,
    valid_public_username,
)
from rcr.util import env_bool, toolchain_root


class ClientConfigurationTests(unittest.TestCase):
    def test_environment_boolean_values(self) -> None:
        with mock.patch.dict(os.environ, {"RCR_TEST_FLAG": "yes"}, clear=False):
            self.assertTrue(env_bool("RCR_TEST_FLAG"))
        with mock.patch.dict(os.environ, {"RCR_TEST_FLAG": "off"}, clear=False):
            self.assertFalse(env_bool("RCR_TEST_FLAG"))
        with mock.patch.dict(os.environ, {"RCR_TEST_FLAG": "unexpected"}, clear=False):
            self.assertTrue(env_bool("RCR_TEST_FLAG", True))

    def test_matching_client_honors_tls_environment_and_override(self) -> None:
        with mock.patch.dict(
            os.environ, {"RCR_VERIFY_SSL": "true"}, clear=False
        ):
            client = MatchingClient("https://example.invalid")
            self.assertTrue(client.verify_ssl)
            self.assertTrue(client.session.verify)

        with mock.patch.dict(
            os.environ, {"RCR_VERIFY_SSL": "false"}, clear=False
        ):
            client = MatchingClient("https://example.invalid")
            self.assertFalse(client.verify_ssl)
            self.assertFalse(client.session.verify)
            client.set_verify_ssl(True)
            self.assertTrue(client.session.verify)

    def test_server_url_precedence_is_explicit_environment_saved_default(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "client_config.json"
            config.write_text(json.dumps({
                "server_url": "https://saved.example:8443",
            }), encoding="utf-8")
            with mock.patch("rcr.client.main.CONFIG_FILE", config):
                with mock.patch.dict(
                    os.environ,
                    {"RCR_SERVER": "https://environment.example:8443"},
                    clear=True,
                ):
                    self.assertEqual(
                        resolve_server_url("https://explicit.example:8443"),
                        "https://explicit.example:8443",
                    )
                    self.assertEqual(
                        resolve_server_url(),
                        "https://environment.example:8443",
                    )
                with mock.patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(
                        resolve_server_url(),
                        "https://saved.example:8443",
                    )

    def test_public_server_default_is_https(self) -> None:
        with mock.patch(
                "rcr.client.main.CONFIG_FILE",
                Path("does-not-exist-client-config.json"),), \
                mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(resolve_server_url(), DEFAULT_SERVER)
        self.assertEqual(DEFAULT_SERVER, "https://rcrserver.freblx.com:443")

    def test_list_handles_unclaimed_function_without_score(self) -> None:
        class FakeClient:
            def set_client(self, client_name: str) -> None:
                self.client_name = client_name

            def list_functions(self, *args, **kwargs):
                return [FunctionInfo(
                    addr="00211e80", size=8, band="residual", owner=None,
                    status="partial", score=None, name="getScreenWidth")]

        args = Namespace(
            server=None, verify_ssl=None, client="mcpe0132_ax86",
            status=None, owner=None, band=None, limit=1)
        output = io.StringIO()
        with mock.patch("rcr.client.main.load_or_create_client",
                        return_value=FakeClient()), redirect_stdout(output):
            cmd_list(args)
        rendered = output.getvalue()
        self.assertIn("00211e80", rendered)
        self.assertIn("getScreenWidth", rendered)
        self.assertNotIn("None", rendered)

    def test_project_name_precedence_is_explicit_environment_saved_default(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "client_config.json"
            config.write_text(json.dumps({
                "client_name": "saved-project",
            }), encoding="utf-8")
            with mock.patch("rcr.client.main.CONFIG_FILE", config):
                with mock.patch.dict(
                    os.environ,
                    {"RCR_PROJECT": "environment-project"},
                    clear=True,
                ):
                    self.assertEqual(
                        resolve_project_name("explicit-project"),
                        "explicit-project",
                    )
                    self.assertEqual(
                        resolve_project_name(),
                        "environment-project",
                    )
                with mock.patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(
                        resolve_project_name(),
                        "saved-project",
                    )

        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "rcr.client.main.CONFIG_FILE",
            Path("does-not-exist-client-config.json"),
        ):
            self.assertEqual(resolve_project_name(), DEFAULT_PROJECT)

        # Older clients could save an address as the selected project when a
        # targeted command was mistaken for a project name.  Never reuse
        # that corrupt selection as a project.
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "client_config.json"
            config.write_text(json.dumps({
                "client_name": "001fd4cb",
            }), encoding="utf-8")
            with mock.patch("rcr.client.main.CONFIG_FILE", config), \
                    mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(resolve_project_name(), DEFAULT_PROJECT)

    def test_server_cli_defaults_to_local_http_port_8766(self) -> None:
        args = build_cli_parser().parse_args(["server"])
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 8766)
        self.assertFalse(args.http)
        self.assertFalse(args.tls)

    def test_work_target_distinguishes_a_function_address(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            config = Path(temporary) / "client_config.json"
            config.write_text(json.dumps({
                "client_name": "saved-project",
            }), encoding="utf-8")
            with mock.patch("rcr.client.main.CONFIG_FILE", config), \
                    mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(
                    resolve_work_target("001FD4CB"),
                    ("saved-project", "001fd4cb"),
                )
                self.assertEqual(
                    resolve_work_target("explicit-project", "001fd4cb"),
                    ("explicit-project", "001fd4cb"),
                )

        self.assertEqual(normalize_function_address("0x001fd4cb"), "001fd4cb")
        self.assertEqual(normalize_function_address("mcpe0132_ax86"), "")
        with self.assertRaises(ValueError):
            resolve_work_target("mcpe0132_ax86", "not-an-address")

    def test_work_commands_accept_the_default_project(self) -> None:
        cli_args = build_cli_parser().parse_args(["match-client", "work"])
        self.assertEqual(cli_args.client, "")

        client_args = build_client_parser().parse_args(["work"])
        self.assertEqual(client_args.client, "")

    def test_work_commands_accept_debug(self) -> None:
        cli_args = build_cli_parser().parse_args([
            "match-client", "work", "--debug", "--once"])
        self.assertTrue(cli_args.debug)

        client_args = build_client_parser().parse_args([
            "work", "--debug", "--once"])
        self.assertTrue(client_args.debug)

    def test_work_commands_accept_server_side_only(self) -> None:
        cli_args = build_cli_parser().parse_args([
            "match-client", "work", "--server-side-only"])
        self.assertTrue(cli_args.server_side_only)

        client_args = build_client_parser().parse_args([
            "work", "--server-side-only"])
        self.assertTrue(client_args.server_side_only)

    def test_work_commands_accept_a_target_address(self) -> None:
        cli_args = build_cli_parser().parse_args([
            "match-client", "work", "--addr", "001fd4cb"])
        self.assertEqual(cli_args.addr, "001fd4cb")

        client_args = build_client_parser().parse_args([
            "work", "001fd4cb"])
        self.assertEqual(client_args.client, "001fd4cb")

    def test_work_shortcut_uses_server_backed_client(self) -> None:
        self.assertEqual(
            _expand_shortcut(["work", "mcpe0132_ax86", "--once"]),
            ["match-client", "work", "mcpe0132_ax86", "--once"],
        )

    def test_source_wrapper_omits_an_empty_project(self) -> None:
        args = Namespace(
            client="",
            provider="",
            model="",
            max_attempts=3,
            max_functions=0,
            once=False,
            quiet=False,
            debug=True,
            server="",
            verify_ssl=None,
        )
        with mock.patch(
            "rcr.client.launch_prompt.choose_launch_overrides",
            return_value=("", ""),
        ), mock.patch(
            "rcr.cli._run_client_command", return_value=0
        ) as run:
            self.assertEqual(cmd_client_work(args), 0)
        parts = run.call_args.args[1]
        self.assertEqual(parts[0], "work")
        self.assertEqual(parts[1], "--max-attempts")
        self.assertIn("--debug", parts)

    def test_source_wrapper_forwards_an_address_as_a_function_target(self) -> None:
        args = Namespace(
            client="001fd4cb",
            addr="",
            provider="",
            model="",
            max_attempts=3,
            max_functions=0,
            once=False,
            quiet=False,
            debug=False,
            server="",
            verify_ssl=None,
        )
        with mock.patch(
            "rcr.client.launch_prompt.choose_launch_overrides",
            return_value=("", ""),
        ), mock.patch(
            "rcr.cli._run_client_command", return_value=0
        ) as run:
            self.assertEqual(cmd_client_work(args), 0)
        parts = run.call_args.args[1]
        self.assertEqual(parts[:3], ["work", "--addr", "001fd4cb"])

    def _work_args(self, provider: str = "", model: str = "") -> Namespace:
        return Namespace(
            client="",
            addr="",
            provider=provider,
            model=model,
            max_attempts=3,
            max_functions=0,
            once=False,
            quiet=False,
            debug=False,
            server="",
            verify_ssl=None,
        )

    def test_interactive_launch_overrides_are_forwarded(self) -> None:
        with mock.patch(
            "rcr.client.launch_prompt.choose_launch_overrides",
            return_value=("anthropic", "custom-claude"),
        ) as prompt, mock.patch(
            "rcr.cli._run_client_command", return_value=0
        ) as run:
            self.assertEqual(cmd_client_work(self._work_args()), 0)
        prompt.assert_called_once_with()
        self.assertEqual(run.call_args.args[1], [
            "work",
            "--provider", "anthropic",
            "--model", "custom-claude",
            "--max-attempts", "3",
            "--max-functions", "0",
        ])
        self.assertEqual(
            run.call_args.kwargs["env_extra"],
            {"RCR_WORK_PROVIDER_PROMPT_DONE": "1"})

    def test_explicit_provider_or_model_skips_the_launch_prompt(self) -> None:
        with mock.patch(
            "rcr.client.launch_prompt.choose_launch_overrides",
            side_effect=AssertionError,
        ) as prompt, mock.patch(
            "rcr.cli._run_client_command", return_value=0
        ) as run:
            args = self._work_args("openai", "gpt-4o-mini")
            self.assertEqual(cmd_client_work(args), 0)
        prompt.assert_not_called()
        parts = run.call_args.args[1]
        self.assertEqual(parts[1:5], [
            "--provider", "openai", "--model", "gpt-4o-mini"])

    def test_source_wrapper_forwards_server_side_only(self) -> None:
        args = self._work_args()
        args.server_side_only = True
        with mock.patch(
            "rcr.client.launch_prompt.choose_launch_overrides",
            return_value=("", ""),
        ), mock.patch(
            "rcr.cli._run_client_command", return_value=0
        ) as run:
            self.assertEqual(cmd_client_work(args), 0)
        self.assertIn("--server-side-only", run.call_args.args[1])

    def test_client_wrapper_streams_child_output(self) -> None:
        args = Namespace(server="", verify_ssl=None)
        completed = mock.Mock(returncode=0)
        with mock.patch("subprocess.run", return_value=completed) as run:
            self.assertEqual(_run_client_command(args, ["work"]), 0)
        self.assertNotIn("capture_output", run.call_args.kwargs)
        self.assertNotIn("stdout", run.call_args.kwargs)
        self.assertNotIn("stderr", run.call_args.kwargs)

    def test_toolchain_cache_alias_has_one_precedence(self) -> None:
        primary = Path.cwd() / "primary-toolchains"
        legacy = Path.cwd() / "legacy-toolchains"
        with mock.patch.dict(
            os.environ,
            {
                "RCR_TOOLCHAINS": str(primary),
                "RCR_TOOLCHAIN_CACHE": str(legacy),
            },
            clear=False,
        ):
            self.assertEqual(toolchain_root(), primary.resolve())
        with mock.patch.dict(
            os.environ,
            {"RCR_TOOLCHAIN_CACHE": str(legacy)},
            clear=True,
        ):
            self.assertEqual(toolchain_root(), legacy.resolve())

    def test_legacy_display_names_get_a_valid_public_fallback(self) -> None:
        self.assertEqual(valid_public_username("Good Name-1"), "Good Name-1")
        fallback = valid_public_username("RCR client on some-very-long-hostname")
        self.assertTrue(fallback.startswith("anon-"))
        self.assertLessEqual(len(fallback), 32)
        self.assertRegex(fallback, r"^[A-Za-z0-9][A-Za-z0-9 _-]{1,30}[A-Za-z0-9]$")

    def test_legacy_identity_prompts_for_a_chosen_username(self) -> None:
        client = mock.Mock()
        client.worker = WorkerConfig(
            worker_id="legacy-worker",
            token="saved-token",
            server_url="https://example.invalid:443",
            name="Integration",
            username="Integration",
        )
        client.register_worker.return_value = WorkerConfig(
            worker_id="legacy-worker",
            token="saved-token",
            server_url="https://example.invalid:443",
            name="reserved",
            username="reserved",
            username_chosen=True,
        )
        with mock.patch("builtins.input", return_value="reserved") as prompt:
            worker = ensure_client_identity(client, interactive=True)
        prompt.assert_called_once()
        client.register_worker.assert_called_once_with(
            "legacy-worker", "reserved", token="saved-token",
            username="reserved", chosen=True,
        )
        self.assertTrue(worker.username_chosen)

        client.worker = worker
        client.register_worker.reset_mock()
        with mock.patch("builtins.input", side_effect=AssertionError):
            self.assertIs(
                ensure_client_identity(client, interactive=True), worker)
        client.register_worker.assert_not_called()

    def test_username_and_token_survive_a_client_config_round_trip(self) -> None:
        legacy = WorkerConfig.from_dict({
            "worker_id": "legacy-worker",
            "token": "legacy-token",
            "server_url": "https://example.invalid:443",
            "name": "Legacy name",
        })
        self.assertEqual(legacy.username, "")
        self.assertFalse(legacy.username_chosen)

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            config = directory / "client_config.json"
            with mock.patch("rcr.client.main.CONFIG_DIR", directory), \
                    mock.patch("rcr.client.main.CONFIG_FILE", config):
                client = MatchingClient("https://example.invalid:443")
                client.worker = WorkerConfig(
                    worker_id="persisted-worker",
                    token="saved-token",
                    server_url=client.server_url,
                    name="Alice",
                    username="Alice",
                    username_chosen=True,
                )
                client._save_config()

                saved = json.loads(config.read_text(encoding="utf-8"))
                self.assertEqual(saved["username"], "Alice")
                self.assertTrue(saved["username_chosen"])
                self.assertEqual(saved["token"], "saved-token")

                restored = MatchingClient("https://example.invalid:443")
                self.assertTrue(restored.load_config())
                self.assertEqual(restored.worker.username, "Alice")
                self.assertEqual(restored.worker.name, "Alice")
                self.assertEqual(restored.worker.token, "saved-token")
                self.assertTrue(restored.worker.username_chosen)


if __name__ == "__main__":
    unittest.main()
