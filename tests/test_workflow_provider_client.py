"""Tests for the standard-library LLM provider transports."""

from __future__ import annotations

import io
import json
import unittest
from unittest import mock
from urllib.error import HTTPError

from rcr.workflow.agent import _finish_reason, _response_usage
from rcr.workflow.config import _test_provider_connection
from rcr.workflow.provider_client import (
    ProviderHTTPError, create_provider_client,
)


class _FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class PortableProviderClientTests(unittest.TestCase):
    def _client(self, provider: str, **overrides):
        values = {
            "provider": provider,
            "model": "test-model",
            "base_url": "",
            "api_key": "secret",
            "timeout": 12,
            "max_retries": 0,
            "max_tokens": 64,
            "temperature": 0.25,
        }
        values.update(overrides)
        return create_provider_client(**values)

    def test_openai_compatible_chat_completion(self) -> None:
        seen = {}

        def fake_urlopen(request, timeout=None):
            seen["url"] = request.full_url
            seen["method"] = request.get_method()
            seen["headers"] = {
                key.lower(): value
                for key, value in dict(request.headers).items()
            }
            seen["payload"] = json.loads(request.data.decode("utf-8"))
            seen["timeout"] = timeout
            return _FakeResponse({"choices": [{"message": {"content": "ok"}}]})

        client = self._client(
            "openai", base_url="https://api.openai.com/v1")
        with mock.patch(
            "rcr.workflow.provider_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ):
            response = client.complete("hello")

        self.assertEqual(
            seen["url"], "https://api.openai.com/v1/chat/completions")
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["timeout"], 12)
        self.assertEqual(seen["headers"]["authorization"], "Bearer secret")
        self.assertEqual(seen["payload"]["model"], "test-model")
        self.assertEqual(seen["payload"]["messages"], [
            {"role": "user", "content": "hello"}])
        self.assertEqual(seen["payload"]["max_tokens"], 64)
        self.assertEqual(seen["payload"]["temperature"], 0.25)
        self.assertEqual(response["choices"][0]["message"]["content"], "ok")

    def test_openai_base_url_without_v1_is_supported(self) -> None:
        seen = {}

        def fake_urlopen(request, timeout=None):
            seen["url"] = request.full_url
            return _FakeResponse({"choices": []})

        client = self._client("nvidia-nim", base_url="https://models.example.test")
        with mock.patch(
            "rcr.workflow.provider_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ):
            client.complete("hello")
        self.assertEqual(
            seen["url"], "https://models.example.test/v1/chat/completions")

    def test_anthropic_messages_use_the_native_api(self) -> None:
        seen = {}
        payload = {
            "content": [{"type": "text", "text": "draft"}],
            "stop_reason": "max_tokens",
            "usage": {"input_tokens": 11, "output_tokens": 7},
        }

        def fake_urlopen(request, timeout=None):
            seen["url"] = request.full_url
            seen["headers"] = {
                key.lower(): value
                for key, value in dict(request.headers).items()
            }
            seen["payload"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse(payload)

        client = self._client("anthropic")
        with mock.patch(
            "rcr.workflow.provider_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ):
            response = client.complete("hello")

        self.assertEqual(seen["url"], "https://api.anthropic.com/v1/messages")
        self.assertEqual(seen["headers"]["x-api-key"], "secret")
        self.assertEqual(seen["headers"]["anthropic-version"], "2023-06-01")
        self.assertNotIn("authorization", seen["headers"])
        self.assertEqual(seen["payload"]["max_tokens"], 64)
        self.assertEqual(seen["payload"]["messages"], [
            {"role": "user", "content": "hello"}])
        self.assertEqual(response, payload)
        self.assertEqual(_finish_reason(response), "length")
        self.assertEqual(_response_usage(response)["prompt_tokens"], 11)
        self.assertEqual(_response_usage(response)["completion_tokens"], 7)

    def test_ollama_chat_needs_no_api_key(self) -> None:
        seen = {}

        def fake_urlopen(request, timeout=None):
            seen["url"] = request.full_url
            seen["headers"] = {
                key.lower(): value
                for key, value in dict(request.headers).items()
            }
            seen["payload"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse({"message": {"content": "local"}})

        client = self._client(
            "ollama", base_url="http://127.0.0.1:11434", api_key="")
        with mock.patch(
            "rcr.workflow.provider_client.urllib.request.urlopen",
            side_effect=fake_urlopen,
        ):
            response = client.complete("hello")

        self.assertEqual(seen["url"], "http://127.0.0.1:11434/api/chat")
        self.assertNotIn("authorization", seen["headers"])
        self.assertFalse(seen["payload"]["stream"])
        self.assertEqual(seen["payload"]["options"]["num_predict"], 64)
        self.assertEqual(response["message"]["content"], "local")

    def test_http_errors_include_the_provider_message(self) -> None:
        error = HTTPError(
            "https://api.openai.com/v1/chat/completions", 401,
            "Unauthorized", {}, io.BytesIO(b'{"error":"bad key"}'))
        client = self._client("openai", base_url="https://api.openai.com/v1")
        with mock.patch(
            "rcr.workflow.provider_client.urllib.request.urlopen",
            side_effect=error,
        ):
            with self.assertRaisesRegex(ProviderHTTPError, "bad key"):
                client.complete("hello")

    def test_retryable_http_error_is_retried(self) -> None:
        error = HTTPError(
            "https://api.openai.com/v1/chat/completions", 503,
            "Unavailable", {}, io.BytesIO(b"later"))
        responses = [error, _FakeResponse({"choices": []})]
        client = self._client(
            "openai", base_url="https://api.openai.com/v1", max_retries=1)
        with mock.patch(
            "rcr.workflow.provider_client.urllib.request.urlopen",
            side_effect=responses,
        ) as urlopen, mock.patch(
            "rcr.workflow.provider_client.time.sleep"
        ) as sleep:
            response = client.complete("hello")

        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(1)
        self.assertEqual(response, {"choices": []})

    def test_unknown_provider_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "Unknown provider"):
            self._client("mystery")


class PortableConnectionTestTests(unittest.TestCase):
    def test_setup_test_uses_the_portable_client(self) -> None:
        client = mock.Mock()
        with mock.patch(
            "rcr.workflow.provider_client.create_provider_client",
            return_value=client,
        ) as factory:
            result = _test_provider_connection(
                "anthropic", {"base_url": "https://api.example.test"},
                "secret", "claude-test")

        self.assertTrue(result)
        factory.assert_called_once_with(
            provider="anthropic", model="claude-test",
            base_url="https://api.example.test", api_key="secret",
            timeout=15, max_retries=0, max_tokens=16, temperature=0.0)
        client.complete.assert_called_once_with("test")


if __name__ == "__main__":
    unittest.main()
