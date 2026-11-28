"""Model providers for the reconstruction agent.

Three shapes of provider, one interface:

  openai     any OpenAI-compatible endpoint, which covers most hosted models
             and a good many local servers
  anthropic  the Anthropic messages API
  ollama     a local Ollama server, which needs no key and no network

Nothing here is required for milestone one. It exists so that the agent
side of the tool can be driven by whatever model is actually available,
including one running on the machine itself.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"


@dataclass
class Provider:
    """One way of talking to a model."""

    kind: str = "openai"
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    temperature: float = 0.0
    max_tokens: int = 8192
    timeout: int = 600
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_env(cls, kind: str | None = None, model: str | None = None,
                 base_url: str | None = None) -> "Provider":
        """Build a provider from the environment.

        RCR_MODEL, RCR_MODEL_KIND, RCR_BASE_URL and RCR_API_KEY are the
        knobs. An Ollama server is the default when no key is present.
        """
        kind = kind or os.environ.get("RCR_MODEL_KIND") or ""
        model = model or os.environ.get("RCR_MODEL") or ""
        base_url = base_url or os.environ.get("RCR_BASE_URL") or ""
        api_key = os.environ.get("RCR_API_KEY") or ""
        if not kind:
            kind = "ollama" if not api_key else "openai"
        if kind == "ollama" and not base_url:
            base_url = DEFAULT_OLLAMA_URL
        if kind == "anthropic" and not base_url:
            base_url = "https://api.anthropic.com"
        return cls(kind=kind, model=model, base_url=base_url, api_key=api_key)

    # --- transport -------------------------------------------------------------

    def _post(self, url: str, payload: dict[str, Any],
              headers: dict[str, str]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        for name, value in headers.items():
            if value:
                request.add_header(name, value)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")[:2000]
            raise RuntimeError("%s returned %s: %s"
                               % (url, error.code, detail)) from error
        except urllib.error.URLError as error:
            raise RuntimeError("cannot reach %s: %s" % (url, error.reason)) from error

    # --- the three shapes ------------------------------------------------------

    def complete(self, prompt: str, system: str = "") -> str:
        """Send one prompt and return the model's text."""
        if self.kind == "anthropic":
            return self._anthropic(prompt, system)
        if self.kind == "ollama":
            return self._ollama(prompt, system)
        return self._openai(prompt, system)

    def _openai(self, prompt: str, system: str) -> str:
        base = (self.base_url or "https://api.openai.com").rstrip("/")
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        payload.update(self.extra)
        headers = {"Authorization": "Bearer %s" % self.api_key}
        data = self._post(base + "/v1/chat/completions", payload, headers)
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("no choices in response: %s" % json.dumps(data)[:500])
        return (choices[0].get("message") or {}).get("content") or ""

    def _anthropic(self, prompt: str, system: str) -> str:
        base = (self.base_url or "https://api.anthropic.com").rstrip("/")
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system:
            payload["system"] = system
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        data = self._post(base + "/v1/messages", payload, headers)
        blocks = data.get("content") or []
        return "".join(block.get("text", "") for block in blocks)

    def _ollama(self, prompt: str, system: str) -> str:
        base = (self.base_url or DEFAULT_OLLAMA_URL).rstrip("/")
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": self.temperature},
        }
        payload.update(self.extra)
        data = self._post(base + "/api/chat", payload, {})
        return (data.get("message") or {}).get("content") or ""

    def available(self) -> bool:
        """Can this provider actually be reached right now?"""
        if not self.model:
            return False
        try:
            if self.kind == "ollama":
                url = (self.base_url or DEFAULT_OLLAMA_URL).rstrip("/") + "/api/tags"
                with urllib.request.urlopen(url, timeout=10) as response:
                    data = json.loads(response.read().decode("utf-8"))
                names = [item.get("name", "") for item in data.get("models", [])]
                return any(self.model in name for name in names)
            return bool(self.api_key)
        except Exception:
            return False


def available_providers() -> list[Provider]:
    """The providers that can be reached from this machine right now."""
    out: list[Provider] = []
    for kind in ("openai", "anthropic", "ollama"):
        provider = Provider.from_env(kind=kind)
        if provider.model and provider.available():
            out.append(provider)
    return out
