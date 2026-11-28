"""Portable HTTP transports for the workflow's LLM providers.

The workflow used to depend on provider SDKs.  Some of those SDKs pull compiled
wheels that are unavailable on Termux/Android (for example ``jiter`` for the
Anthropic SDK), so the worker talks to the documented provider REST APIs with
the Python standard library instead.

Three request shapes are supported, matching ``rcr.agent.providers``:

* OpenAI-compatible chat completions, which covers every hosted provider that
  exposes a Bearer-authenticated ``/v1/chat/completions`` endpoint;
* Anthropic messages;
* Ollama chat for a local, key-free server.

Responses are returned as plain dictionaries.  ``workflow.agent`` already has
helpers that understand both SDK objects and dictionaries.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_OPENAI_URL = "https://api.openai.com"
DEFAULT_ANTHROPIC_URL = "https://api.anthropic.com"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
ANTHROPIC_VERSION = "2023-06-01"
_RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}


@dataclass(frozen=True)
class ProviderRequest:
    """Everything needed to send one provider request."""

    provider: str
    model: str
    base_url: str = ""
    api_key: str = ""
    timeout: float = 600.0
    max_retries: int = 0
    max_tokens: int = 8192
    temperature: float = 0.0


class ProviderHTTPError(RuntimeError):
    """A provider returned an HTTP error or an unusable response."""


class PortableProviderClient:
    """One HTTP client with the provider APIs the workflow supports."""

    def __init__(self, settings: ProviderRequest):
        self.settings = settings

    @property
    def provider(self) -> str:
        return self.settings.provider

    def complete(self, prompt: str) -> dict[str, Any]:
        """Send *prompt* and return the provider's JSON response."""
        if self.provider == "anthropic":
            return self._complete_anthropic(prompt)
        if self.provider == "ollama":
            return self._complete_ollama(prompt)
        return self._complete_openai(prompt)

    def _complete_openai(self, prompt: str) -> dict[str, Any]:
        base = (self.settings.base_url or DEFAULT_OPENAI_URL).rstrip("/")
        if base.endswith("/chat/completions"):
            url = base
        elif base.endswith("/v1"):
            url = base + "/chat/completions"
        else:
            url = base + "/v1/chat/completions"
        payload: dict[str, Any] = {
            "model": self.settings.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": int(self.settings.max_tokens),
            "temperature": float(self.settings.temperature),
        }
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json"}
        if self.settings.api_key:
            headers["Authorization"] = "Bearer %s" % self.settings.api_key
        return self._post(url, payload, headers)

    def _complete_anthropic(self, prompt: str) -> dict[str, Any]:
        base = (self.settings.base_url or DEFAULT_ANTHROPIC_URL).rstrip("/")
        if base.endswith("/v1/messages"):
            url = base
        elif base.endswith("/v1"):
            url = base + "/messages"
        else:
            url = base + "/v1/messages"
        payload: dict[str, Any] = {
            "model": self.settings.model,
            "max_tokens": int(self.settings.max_tokens),
            "temperature": float(self.settings.temperature),
            "messages": [{"role": "user", "content": prompt}],
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-api-key": self.settings.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
        }
        return self._post(url, payload, headers)

    def _complete_ollama(self, prompt: str) -> dict[str, Any]:
        base = (self.settings.base_url or DEFAULT_OLLAMA_URL).rstrip("/")
        if base.endswith("/api/chat"):
            url = base
        elif base.endswith("/api"):
            url = base + "/chat"
        else:
            url = base + "/api/chat"
        payload: dict[str, Any] = {
            "model": self.settings.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "options": {
                "temperature": float(self.settings.temperature),
                "num_predict": int(self.settings.max_tokens),
            },
        }
        return self._post(url, payload, {"Content-Type": "application/json",
                                         "Accept": "application/json"})

    def _post(self, url: str, payload: dict[str, Any],
              headers: dict[str, str]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=body, headers=headers, method="POST")
        attempts = max(1, int(self.settings.max_retries or 0) + 1)
        timeout = float(self.settings.timeout or 600)
        last_error: RuntimeError | None = None

        for attempt in range(attempts):
            try:
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    raw = response.read().decode("utf-8", errors="replace")
                if not raw.strip():
                    raise ProviderHTTPError("empty response from %s" % url)
                parsed = json.loads(raw)
                if not isinstance(parsed, dict):
                    raise ProviderHTTPError(
                        "provider response was not a JSON object: %s" % url)
                return parsed
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace").strip()
                last_error = ProviderHTTPError(
                    "HTTP %s from %s: %s" % (
                        exc.code, url, (detail[:500] or exc.reason)))
                if exc.code not in _RETRYABLE_STATUS or attempt + 1 >= attempts:
                    raise last_error from exc
            except urllib.error.URLError as exc:
                last_error = ProviderHTTPError(
                    "cannot reach %s: %s" % (url, exc.reason))
                if attempt + 1 >= attempts:
                    raise last_error from exc
            except ValueError as exc:
                raise ProviderHTTPError(
                    "invalid JSON from %s: %s" % (url, exc)) from exc

            if attempt + 1 < attempts:
                time.sleep(min(2 ** attempt, 8))

        raise last_error or ProviderHTTPError("provider request failed: %s" % url)


_SUPPORTED_PROVIDERS = {"openai", "nvidia-nim", "anthropic", "ollama"}


def create_provider_client(*, provider: str, model: str, base_url: str = "",
                           api_key: str = "", timeout: float = 600.0,
                           max_retries: int = 0, max_tokens: int = 8192,
                           temperature: float = 0.0) -> PortableProviderClient:
    """Build the portable client for one normalized agent provider kind."""
    kind = str(provider or "openai").strip()
    if kind not in _SUPPORTED_PROVIDERS:
        raise ValueError("Unknown provider: %s" % provider)
    return PortableProviderClient(ProviderRequest(
        provider=kind,
        model=str(model or ""),
        base_url=str(base_url or ""),
        api_key=str(api_key or ""),
        timeout=timeout,
        max_retries=max_retries,
        max_tokens=max_tokens,
        temperature=temperature,
    ))
