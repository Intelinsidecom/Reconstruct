"""Tests for stacked saved provider configurations and their shared menus."""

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

from rcr.workflow import config as config_module
from rcr.workflow.config import (
    BUILTIN_PROVIDERS,
    ProviderConfig,
    WorkflowConfig,
    add_provider_profile,
    agent_provider_kind,
    cmd_workflow_config,
    create_agent_config_from_workflow,
    fetch_models,
    get_provider_config,
    load_config,
    save_config,
    select_provider_and_model,
)


class _FakeResponse:
    def __init__(self, payload: dict):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


class ProviderProfileTests(unittest.TestCase):
    def test_two_profiles_can_use_the_same_provider_with_different_keys(self) -> None:
        config = WorkflowConfig()
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "rcr.workflow.config.get_all_providers",
            return_value=BUILTIN_PROVIDERS,
        ), mock.patch("rcr.workflow.config.save_config"), mock.patch(
            "builtins.input", side_effect=["1", "", "key-one"]
        ):
            first = add_provider_profile(config)
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "rcr.workflow.config.get_all_providers",
            return_value=BUILTIN_PROVIDERS,
        ), mock.patch("rcr.workflow.config.save_config"), mock.patch(
            "builtins.input", side_effect=["1", "", "key-two"]
        ):
            second = add_provider_profile(config)

        self.assertEqual((first, second), ("openai", "openai-2"))
        self.assertEqual(list(config.providers), ["openai", "openai-2"])
        self.assertEqual(config.providers["openai"].provider, "openai")
        self.assertEqual(config.providers["openai-2"].provider, "openai")
        self.assertEqual(config.providers["openai"].api_key, "key-one")
        self.assertEqual(config.providers["openai-2"].api_key, "key-two")
        self.assertEqual(config.default_provider, "openai")

    def test_add_then_choose_then_model_uses_the_shared_menus(self) -> None:
        config = WorkflowConfig()
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "rcr.workflow.config.get_all_providers",
            return_value=BUILTIN_PROVIDERS,
        ), mock.patch("rcr.workflow.config.save_config"), mock.patch(
            "rcr.workflow.config._choose_model", return_value="gpt-4o-mini"
        ), mock.patch(
            "builtins.input", side_effect=["a", "1", "", "key-one", "1"]
        ):
            profile_id, model = select_provider_and_model(
                config, allow_add=True, save=False)

        self.assertEqual((profile_id, model), ("openai", "gpt-4o-mini"))
        self.assertEqual(config.providers["openai"].api_key, "key-one")
        self.assertEqual(config.providers["openai"].model, "gpt-4o")

    def test_interactive_config_command_uses_the_shared_menus(self) -> None:
        config = WorkflowConfig()
        with mock.patch(
            "rcr.workflow.config.load_config", return_value=config
        ), mock.patch("rcr.workflow.config.save_config"), mock.patch(
            "rcr.workflow.config.select_provider_and_model",
            return_value=("openai-2", "new-model"),
        ) as selector:
            rc = cmd_workflow_config(Namespace(
                show=False, list_models=False, provider="", model=""))
        self.assertEqual(rc, 0)
        selector.assert_called_once()
        self.assertEqual(selector.call_args.kwargs, {
            "allow_add": True, "save": True})

    def test_show_and_model_flags_address_a_specific_profile(self) -> None:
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
            with mock.patch.object(config_module, "CONFIG_FILE", config_file), \
                    mock.patch.object(config_module, "PROVIDERS_FILE", providers_file):
                save_config(config)
                output = io.StringIO()
                with redirect_stdout(output):
                    rc = cmd_workflow_config(Namespace(
                        show=True, list_models=False, provider="", model=""))
                self.assertEqual(rc, 0)
                shown = json.loads(output.getvalue())
                self.assertNotIn("key-one", json.dumps(shown))
                self.assertNotIn("key-two", json.dumps(shown))
                self.assertEqual(shown["providers"]["openai-2"]["provider"], "openai")

                rc = cmd_workflow_config(Namespace(
                    show=False, list_models=False, provider="openai-2",
                    model="custom/model"))
                self.assertEqual(rc, 0)
                loaded = load_config()
                self.assertEqual(loaded.providers["openai"].model, "gpt-4o")
                self.assertEqual(loaded.providers["openai-2"].model, "custom/model")
                kind, selected = get_provider_config("openai-2")
                self.assertEqual(kind, "openai")
                self.assertEqual(selected.api_key, "key-two")

    def test_duplicate_profile_with_same_endpoint_and_key_is_ignored(self) -> None:
        config = WorkflowConfig(
            default_provider="openai",
            providers={
                "openai": ProviderConfig(
                    name="OpenAI", base_url="https://one.test/v1",
                    api_key="key-one", model="gpt-4o", provider="openai"),
            },
        )
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "rcr.workflow.config.get_all_providers",
            return_value=BUILTIN_PROVIDERS,
        ), mock.patch("rcr.workflow.config.save_config") as save, mock.patch(
            "builtins.input",
            side_effect=["1", "https://one.test/v1/", "key-one"],
        ):
            profile_id = add_provider_profile(config)

        self.assertEqual(profile_id, "openai")
        self.assertEqual(list(config.providers), ["openai"])
        save.assert_not_called()

    def test_environment_reference_matches_an_existing_literal_key(self) -> None:
        config = WorkflowConfig(
            default_provider="openai",
            providers={
                "openai": ProviderConfig(
                    name="OpenAI",
                    base_url=BUILTIN_PROVIDERS["openai"]["base_url"],
                    api_key="key-one", model="gpt-4o", provider="openai"),
            },
        )
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "key-one"}, clear=True), \
                mock.patch(
                    "rcr.workflow.config.get_all_providers",
                    return_value=BUILTIN_PROVIDERS,
                ), mock.patch("rcr.workflow.config.save_config") as save, \
                mock.patch("builtins.input", side_effect=["1", "", "n", "key-one"]):
            profile_id = add_provider_profile(config)

        self.assertEqual(profile_id, "openai")
        self.assertEqual(len(config.providers), 1)
        save.assert_not_called()

    def test_api_key_cannot_be_empty(self) -> None:
        config = WorkflowConfig()
        output = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch(
            "rcr.workflow.config.get_all_providers",
            return_value=BUILTIN_PROVIDERS,
        ), mock.patch("rcr.workflow.config.save_config"), mock.patch(
            "builtins.input", side_effect=["1", "", "", "key-one"]
        ), redirect_stdout(output):
            profile_id = add_provider_profile(config)

        self.assertEqual(profile_id, "openai")
        self.assertEqual(config.providers["openai"].api_key, "key-one")
        self.assertIn("API key is required.", output.getvalue())

    def test_fetch_models_uses_provider_specific_endpoints(self) -> None:
        seen: list[tuple[str, dict]] = []

        def fake_urlopen(request, timeout=None):
            seen.append((request.full_url, {
                key.lower(): value
                for key, value in dict(request.headers).items()
            }))
            if "anthropic.com" in request.full_url:
                return _FakeResponse({"data": [{"id": "claude-test"}]})
            if "x.ai" in request.full_url:
                return _FakeResponse({"data": [{
                    "id": "latest", "aliases": ["grok-4.7"],
                }]})
            return _FakeResponse({"data": [{"id": "gemini-4-hydrogen"}]})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            anthropic = fetch_models(
                BUILTIN_PROVIDERS["anthropic"]["base_url"], "secret", "anthropic")
            xai = fetch_models(
                BUILTIN_PROVIDERS["xai"]["base_url"], "secret", "xai")
            gemini = fetch_models(
                BUILTIN_PROVIDERS["gemini"]["base_url"], "secret", "gemini")

        self.assertEqual(anthropic, ["claude-test"])
        self.assertEqual(xai, ["grok-4.7", "latest"])
        self.assertEqual(gemini, ["gemini-4-hydrogen"])
        self.assertEqual(seen[0][0], "https://api.anthropic.com/v1/models")
        self.assertEqual(seen[0][1]["x-api-key"], "secret")
        self.assertEqual(seen[0][1]["anthropic-version"], "2023-06-01")
        self.assertNotIn("authorization", seen[0][1])
        self.assertEqual(seen[1][0], "https://api.x.ai/v1/models")
        self.assertEqual(
            seen[2][0],
            "https://generativelanguage.googleapis.com/v1beta/openai/models")
        self.assertEqual(seen[2][1]["authorization"], "Bearer secret")

    def test_new_providers_use_supported_agent_transports(self) -> None:
        self.assertEqual(agent_provider_kind("anthropic"), "anthropic")
        self.assertEqual(agent_provider_kind("ollama"), "ollama")
        for provider_id in (
            "deepseek", "mistral", "xai", "perplexity", "cerebras",
            "gemini", "amd", "nvidia-nim",
        ):
            with self.subTest(provider_id=provider_id):
                self.assertEqual(agent_provider_kind(provider_id), "openai")

        config = WorkflowConfig(
            default_provider="deepseek",
            providers={
                "deepseek": ProviderConfig(
                    name="DeepSeek",
                    base_url=BUILTIN_PROVIDERS["deepseek"]["base_url"],
                    api_key="key-one", model="deepseek-flash",
                    provider="deepseek"),
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            config_file = Path(temporary) / "workflow_config.json"
            providers_file = Path(temporary) / "providers.json"
            with mock.patch.object(config_module, "CONFIG_FILE", config_file), \
                    mock.patch.object(config_module, "PROVIDERS_FILE", providers_file):
                save_config(config)
                selected = create_agent_config_from_workflow()

        self.assertEqual(selected.provider, "openai")
        self.assertEqual(selected.base_url, "https://api.deepseek.com")
        self.assertEqual(selected.api_key, "key-one")

    def test_amd_radeon_cloud_provider_is_openai_compatible(self) -> None:
        info = BUILTIN_PROVIDERS["amd"]
        self.assertEqual(
            info["base_url"], "https://developer.amd.com.cn/radeon/api/v1")
        self.assertEqual(info["env_var"], "RADEON_API_KEY")
        self.assertEqual(agent_provider_kind("amd"), "openai")

        seen: list[tuple[str, dict]] = []

        def fake_urlopen(request, timeout=None):
            seen.append((request.full_url, {
                key.lower(): value
                for key, value in dict(request.headers).items()
            }))
            return _FakeResponse({"data": [{
                "id": "DeepSeek-V4-Flash",
                "aliases": ["deepseek-v4-flash"],
            }]})

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            models = fetch_models(
                info["base_url"], "rc-secret", "amd")

        self.assertEqual(models, ["DeepSeek-V4-Flash", "deepseek-v4-flash"])
        self.assertEqual(seen[0][0], info["base_url"] + "/models")
        self.assertEqual(seen[0][1]["authorization"], "Bearer rc-secret")

        config = WorkflowConfig(
            default_provider="amd",
            providers={
                "amd": ProviderConfig(
                    name=info["name"],
                    base_url=info["base_url"],
                    api_key="rc-secret",
                    model="DeepSeek-V4-Flash",
                    provider="amd",
                ),
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            config_file = Path(temporary) / "workflow_config.json"
            providers_file = Path(temporary) / "providers.json"
            with mock.patch.object(config_module, "CONFIG_FILE", config_file), \
                    mock.patch.object(config_module, "PROVIDERS_FILE", providers_file):
                save_config(config)
                selected = create_agent_config_from_workflow()

        self.assertEqual(selected.provider, "openai")
        self.assertEqual(selected.base_url, info["base_url"])
        self.assertEqual(selected.api_key, "rc-secret")
        self.assertEqual(selected.model, "DeepSeek-V4-Flash")


if __name__ == "__main__":
    unittest.main()
