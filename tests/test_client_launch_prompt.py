"""Tests for the interactive work-launch provider/model prompt."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rcr.client import main as client_main
from rcr.client.launch_prompt import choose_launch_overrides
from rcr.client.worker import RemoteMatchingWorker
from rcr.workflow.config import (
    BUILTIN_PROVIDERS,
    ProviderConfig,
    WorkflowConfig,
    save_config,
)


class LaunchPromptTests(unittest.TestCase):
    def _config(self) -> WorkflowConfig:
        return WorkflowConfig(
            default_provider="openai-2",
            providers={
                "openai-2": ProviderConfig(
                    name="OpenAI",
                    base_url="https://api.openai.com/v1",
                    api_key="key-two",
                    model="gpt-4o",
                    provider="openai",
                ),
            },
        )

    def _choose(self, answers: list[str], *, interactive: bool = True,
                environment: dict | None = None,
                menu: tuple[str, str] = ("openai-2", "gpt-4o-mini")) -> tuple:
        output = io.StringIO()
        environment = environment or {}
        with mock.patch(
            "rcr.client.launch_prompt._interactive", return_value=interactive
        ), mock.patch(
            "rcr.client.launch_prompt.load_config", return_value=self._config()
        ), mock.patch(
            "rcr.client.launch_prompt.select_provider_and_model",
            return_value=menu,
        ) as selector, mock.patch.dict(
            os.environ, environment, clear=False
        ), mock.patch(
            "builtins.input", side_effect=answers
        ), redirect_stdout(output):
            result = choose_launch_overrides()
        return result[0], result[1], output.getvalue(), selector

    def test_non_interactive_runs_are_never_prompted(self) -> None:
        with mock.patch(
            "rcr.client.launch_prompt._interactive", return_value=False
        ), mock.patch("builtins.input", side_effect=AssertionError):
            self.assertEqual(choose_launch_overrides(), ("", ""))

    def test_opt_out_environment_disables_the_prompt(self) -> None:
        with mock.patch(
            "rcr.client.launch_prompt._interactive", return_value=True
        ), mock.patch.dict(os.environ, {"RCR_WORK_NO_PROMPT": "1"}), mock.patch(
            "builtins.input", side_effect=AssertionError
        ):
            self.assertEqual(choose_launch_overrides(), ("", ""))

    def test_wrapper_sentinel_disables_the_prompt(self) -> None:
        with mock.patch(
            "rcr.client.launch_prompt._interactive", return_value=True
        ), mock.patch.dict(
            os.environ, {"RCR_WORK_PROVIDER_PROMPT_DONE": "1"}
        ), mock.patch("builtins.input", side_effect=AssertionError):
            self.assertEqual(choose_launch_overrides(), ("", ""))

    def test_answering_no_keeps_the_configured_values(self) -> None:
        provider, model, output, selector = self._choose(["n"])
        self.assertEqual((provider, model), ("", ""))
        selector.assert_not_called()
        self.assertIn("Configured provider/model: openai-2 / gpt-4o", output)

    def test_yes_uses_the_shared_provider_and_model_menus(self) -> None:
        provider, model, output, selector = self._choose(["yes"])
        self.assertEqual((provider, model), ("openai-2", "gpt-4o-mini"))
        selector.assert_called_once()
        self.assertEqual(selector.call_args.kwargs, {
            "allow_add": True, "save": False})
        self.assertIn("This run: provider=openai-2 model=gpt-4o-mini", output)

    def test_cancelling_the_provider_menu_keeps_the_configured_values(self) -> None:
        provider, model, _, _ = self._choose(
            ["y"], menu=("", ""))
        self.assertEqual((provider, model), ("", ""))


class NativeClientWorkPromptTests(unittest.TestCase):
    @staticmethod
    @contextmanager
    def _console():
        yield True

    @staticmethod
    def _work_args(provider: str = "", model: str = "") -> SimpleNamespace:
        return SimpleNamespace(
            client="mcpe0132_ax86",
            addr="",
            server="https://matching.example.test",
            verify_ssl=None,
            provider=provider,
            model=model,
            username="",
            max_attempts=3,
            max_functions=0,
            once=False,
            quiet=False,
            debug=False,
            server_side_only=False,
        )

    def _run_work(self, args: SimpleNamespace, prompt: mock.Mock):
        with mock.patch.object(
            client_main, "resolve_work_target",
            return_value=("mcpe0132_ax86", ""),
        ), mock.patch.object(
            client_main, "MatchingClient"
        ) as client_class, mock.patch.object(
            client_main, "ensure_client_identity"
        ) as identity, mock.patch(
            "rcr.client.launch_prompt.interactive_stdin",
            side_effect=self._console,
        ), mock.patch(
            "rcr.client.launch_prompt.choose_launch_overrides", prompt
        ), mock.patch(
            "rcr.client.worker.RemoteMatchingWorker"
        ) as worker_class:
            client_class.return_value.load_config.return_value = False
            worker_class.return_value.run.return_value = SimpleNamespace(
                processed=0, matched=0, partial=0, failed=0, skipped=0,
                submitted=0, server_validated=0, submit_errors=0, stopped=True)
            result = client_main.cmd_work(args)
        return result, client_class.return_value, identity, worker_class

    def test_native_work_offers_the_shared_provider_prompt(self) -> None:
        prompt = mock.Mock(return_value=("anthropic", "custom-claude"))
        result, client, identity, worker_class = self._run_work(
            self._work_args(), prompt)
        self.assertEqual(result, 0)
        prompt.assert_called_once_with()
        identity.assert_called_once_with(client, "", interactive=True)
        self.assertEqual(worker_class.call_args.kwargs["provider"], "anthropic")
        self.assertEqual(worker_class.call_args.kwargs["model"], "custom-claude")

    def test_native_work_honors_explicit_provider_and_model(self) -> None:
        prompt = mock.Mock(side_effect=AssertionError)
        result, _, _, worker_class = self._run_work(
            self._work_args("openai", "gpt-4o-mini"), prompt)
        self.assertEqual(result, 0)
        prompt.assert_not_called()
        self.assertEqual(worker_class.call_args.kwargs["provider"], "openai")
        self.assertEqual(worker_class.call_args.kwargs["model"], "gpt-4o-mini")


class WorkerProviderOverrideTests(unittest.TestCase):
    def test_provider_override_selects_its_endpoint_and_model(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_file = root / "workflow_config.json"
            providers_file = root / "providers.json"
            with mock.patch(
                "rcr.workflow.config.CONFIG_FILE", config_file
            ), mock.patch(
                "rcr.workflow.config.PROVIDERS_FILE", providers_file
            ), mock.patch.dict(os.environ, {}, clear=True), mock.patch(
                "rcr.workflow.agent.AgentWorker"
            ) as agent_worker:
                worker = RemoteMatchingWorker(
                    None, "demo", provider="anthropic", model="custom-claude")
                worker._build_agent()

        config = agent_worker.call_args.args[0]
        self.assertEqual(config.provider, "anthropic")
        self.assertEqual(config.model, "custom-claude")
        self.assertEqual(
            config.base_url, BUILTIN_PROVIDERS["anthropic"]["base_url"])

    def test_profile_override_selects_that_saved_api_key(self) -> None:
        config = WorkflowConfig(
            default_provider="openai",
            providers={
                "openai": ProviderConfig(
                    name="OpenAI", base_url="https://one.test/v1",
                    api_key="key-one", model="gpt-4o", provider="openai"),
                "openai-2": ProviderConfig(
                    name="OpenAI", base_url="https://two.test/v1",
                    api_key="key-two", model="gpt-4o-mini", provider="openai"),
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            config_file = Path(temporary) / "workflow_config.json"
            providers_file = Path(temporary) / "providers.json"
            with mock.patch(
                "rcr.workflow.config.CONFIG_FILE", config_file
            ), mock.patch(
                "rcr.workflow.config.PROVIDERS_FILE", providers_file
            ), mock.patch.dict(os.environ, {}, clear=True):
                save_config(config)
                with mock.patch("rcr.workflow.agent.AgentWorker") as agent_worker:
                    worker = RemoteMatchingWorker(
                        None, "demo", provider="openai-2", model="custom-model")
                    worker._build_agent()

        selected = agent_worker.call_args.args[0]
        self.assertEqual(selected.provider, "openai")
        self.assertEqual(selected.api_key, "key-two")
        self.assertEqual(selected.base_url, "https://two.test/v1")
        self.assertEqual(selected.model, "custom-model")


if __name__ == "__main__":
    unittest.main()
