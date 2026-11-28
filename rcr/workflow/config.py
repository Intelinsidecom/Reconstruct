"""Interactive configuration for LLM providers and models."""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Optional

from ..util import CONFIG_HOME

# ──────────────────────────────────────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────────────────────────────────────

CONFIG_DIR = Path(
    os.environ.get("RCR_CONFIG_DIR", str(CONFIG_HOME))).expanduser().resolve()
CONFIG_FILE = CONFIG_DIR / "workflow_config.json"
PROVIDERS_FILE = CONFIG_DIR / "providers.json"

# Built-in provider definitions.  ``models_path``, ``models_key`` and
# ``model_id_field`` drive live model discovery; ``agent_provider`` is the
# transport shape used by the agent (nearly always OpenAI-compatible).
BUILTIN_PROVIDERS = {
    "openai": {
        "name": "OpenAI",
        "env_var": "OPENAI_API_KEY",
        "base_url": "https://api.openai.com/v1",
        "models": [
            "gpt-4o",
            "gpt-4o-mini",
            "gpt-4-turbo",
            "gpt-4",
            "gpt-3.5-turbo",
        ],
        "default_model": "gpt-4o",
        "supports_temperature": True,
        "supports_reasoning": False,
        "agent_provider": "openai",
    },
    "anthropic": {
        "name": "Anthropic (Claude)",
        "env_var": "ANTHROPIC_API_KEY",
        "base_url": "https://api.anthropic.com",
        "models": [
            "claude-3-5-sonnet-20241022",
            "claude-3-5-haiku-20241022",
            "claude-3-opus-20240229",
            "claude-3-sonnet-20240229",
            "claude-3-haiku-20240307",
        ],
        "default_model": "claude-3-5-sonnet-20241022",
        "supports_temperature": True,
        "supports_reasoning": False,
        "agent_provider": "anthropic",
        "models_path": "/v1/models",
        "auth_style": "anthropic",
    },
    "ollama": {
        "name": "Ollama (Local)",
        "env_var": "",
        "base_url": "http://localhost:11434",
        "models": [
            "qwen2.5-coder:32b",
            "qwen2.5-coder:14b",
            "qwen2.5-coder:7b",
            "qwen2.5-coder:3b",
            "codellama:34b",
            "codellama:13b",
            "codellama:7b",
            "deepseek-coder:33b",
            "deepseek-coder:6.7b",
            "llama3.1:70b",
            "llama3.1:8b",
        ],
        "default_model": "qwen2.5-coder:14b",
        "supports_temperature": True,
        "supports_reasoning": False,
        "agent_provider": "ollama",
        "models_path": "/api/tags",
        "models_key": "models",
        "model_id_field": "name",
        "auth_style": "none",
    },
    "openrouter": {
        "name": "OpenRouter",
        "env_var": "OPENROUTER_API_KEY",
        "base_url": "https://openrouter.ai/api/v1",
        "models": [
            "anthropic/claude-3.5-sonnet",
            "openai/gpt-4o",
            "google/gemini-pro-1.5",
            "meta-llama/llama-3.1-405b",
            "qwen/qwen-2.5-coder-32b",
            "deepseek/deepseek-coder",
        ],
        "default_model": "anthropic/claude-3.5-sonnet",
        "supports_temperature": True,
        "supports_reasoning": False,
        "agent_provider": "openai",
    },
    "together": {
        "name": "Together AI",
        "env_var": "TOGETHER_API_KEY",
        "base_url": "https://api.together.xyz/v1",
        "models": [
            "meta-llama/Meta-Llama-3.1-405B-Instruct-Turbo",
            "meta-llama/Meta-Llama-3.1-70B-Instruct-Turbo",
            "Qwen/Qwen2.5-Coder-32B-Instruct",
            "deepseek-ai/DeepSeek-Coder-V2-Lite-Instruct",
            "codellama/CodeLlama-34b-Instruct-hf",
        ],
        "default_model": "meta-llama/Meta-Llama-3.1-70B-Instruct-Turbo",
        "supports_temperature": True,
        "supports_reasoning": False,
        "agent_provider": "openai",
    },
    "groq": {
        "name": "Groq",
        "env_var": "GROQ_API_KEY",
        "base_url": "https://api.groq.com/openai/v1",
        "models": [
            "llama-3.1-70b-versatile",
            "llama-3.1-8b-instant",
            "mixtral-8x7b-32768",
            "gemma2-9b-it",
        ],
        "default_model": "llama-3.1-70b-versatile",
        "supports_temperature": True,
        "supports_reasoning": False,
        "agent_provider": "openai",
    },
    "nvidia-nim": {
        "name": "NVIDIA NIM",
        "env_var": "NVIDIA_NIM_API_KEY",
        "base_url": "https://integrate.api.nvidia.com/v1",
        "models": [
            "nvidia/nemotron-3-ultra",
            "nvidia/nemotron-3-ultra-550b-a55b",
            "nvidia/nemotron-4-340b",
            "meta/llama-3.1-405b-instruct",
            "meta/llama-3.1-70b-instruct",
            "meta/llama-3.1-8b-instruct",
            "google/gemma-2-27b-it",
            "google/gemma-2-9b-it",
            "qwen/qwen2.5-coder-32b-instruct",
            "deepseek-ai/deepseek-coder-v2",
            "nvidia/nv-embedqa-e5-v5",
        ],
        "default_model": "nvidia/nemotron-3-ultra",
        "supports_temperature": True,
        "supports_reasoning": False,
        "agent_provider": "openai",
    },
    "deepseek": {
        "name": "DeepSeek",
        "env_var": "DEEPSEEK_API_KEY",
        "base_url": "https://api.deepseek.com",
        "models": ["deepseek-flash", "deepseek-v4-pro"],
        "default_model": "deepseek-flash",
        "supports_temperature": True,
        "supports_reasoning": True,
        "agent_provider": "openai",
    },
    "mistral": {
        "name": "Mistral AI",
        "env_var": "MISTRAL_API_KEY",
        "base_url": "https://api.mistral.ai/v1",
        "models": [
            "mistral-large-latest",
            "mistral-medium-latest",
            "mistral-small-latest",
            "codestral-latest",
        ],
        "default_model": "mistral-large-latest",
        "supports_temperature": True,
        "supports_reasoning": True,
        "agent_provider": "openai",
    },
    "xai": {
        "name": "xAI (Grok)",
        "env_var": "XAI_API_KEY",
        "base_url": "https://api.x.ai/v1",
        "models": ["grok-4.7", "grok-4", "latest"],
        "default_model": "grok-4.7",
        "supports_temperature": True,
        "supports_reasoning": True,
        "agent_provider": "openai",
        "model_aliases_field": "aliases",
    },
    "perplexity": {
        "name": "Perplexity (Orchestrator)",
        "env_var": "PERPLEXITY_API_KEY",
        "base_url": "https://api.perplexity.ai/orchestrator/v1",
        "models": ["perplexity/glm-5.3", "perplexity/auto"],
        "default_model": "perplexity/glm-5.3",
        "supports_temperature": True,
        "supports_reasoning": True,
        "agent_provider": "openai",
    },
    "cerebras": {
        "name": "Cerebras Inference",
        "env_var": "CEREBRAS_API_KEY",
        "base_url": "https://api.cerebras.ai/v1",
        "models": ["qwen-3.8-27b", "gpt-oss-120b"],
        "default_model": "qwen-3.8-27b",
        "supports_temperature": True,
        "supports_reasoning": True,
        "agent_provider": "openai",
    },
    "gemini": {
        "name": "Google Gemini (OpenAI-compatible)",
        "env_var": "GEMINI_API_KEY",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "models": ["gemini-4-hydrogen", "gemini-3.8-flash", "gemini-2.5-flash"],
        "default_model": "gemini-4-hydrogen",
        "supports_temperature": True,
        "supports_reasoning": True,
        "agent_provider": "openai",
    },
    # AMD Radeon Cloud Token Factory is OpenAI-compatible.  Its model list is
    # key-authenticated and includes aliases, which are usable as model IDs.
    "amd": {
        "name": "AMD Radeon Cloud (Token Factory)",
        "env_var": "RADEON_API_KEY",
        "base_url": "https://developer.amd.com.cn/radeon/api/v1",
        "models": [
            "DeepSeek-V4-Flash",
            "DeepSeek-V4.1-Flash",
            "Qwen3.8-27B",
            "GLM-5.3-Flash",
            "MiMo-V2.6-Flash",
            "Gemma-4-31B-IT",
            "d3",
            "d3-flash",
        ],
        "default_model": "DeepSeek-V4-Flash",
        "supports_temperature": True,
        "supports_reasoning": True,
        "agent_provider": "openai",
        "model_aliases_field": "aliases",
    },
}


# ──────────────────────────────────────────────────────────────────────────────
# Data Classes
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class ProviderConfig:
    """One saved provider configuration (a profile).

    ``provider`` is the built-in provider type.  It is stored separately from
    the dictionary key so several configurations can use the same provider
    with different API keys or endpoints.
    """

    name: str
    base_url: str
    api_key: str
    model: str
    enabled: bool = True
    provider: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "ProviderConfig":
        return cls(**data)


@dataclass
class WorkflowConfig:
    """Main workflow configuration."""
    default_provider: str = ""
    providers: dict[str, ProviderConfig] = None
    default_max_tokens: int = 1048576  # Hosted NIM hard ceiling; ~4 MB of text
    default_temperature: float = 0.6
    default_max_attempts: int = 5
    default_max_spins: int = 3
    default_request_timeout: float = 300.0  # Seconds per LLM request
    default_request_retries: int = 1
    last_client: str = ""  # Client name remembered by `workflow agent work`

    def __post_init__(self):
        if self.providers is None:
            self.providers = {}

    def to_dict(self) -> dict:
        return {
            "default_provider": self.default_provider,
            "providers": {k: v.to_dict() for k, v in self.providers.items()},
            "default_max_tokens": self.default_max_tokens,
            "default_temperature": self.default_temperature,
            "default_max_attempts": self.default_max_attempts,
            "default_max_spins": self.default_max_spins,
            "default_request_timeout": self.default_request_timeout,
            "default_request_retries": self.default_request_retries,
            "last_client": self.last_client,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "WorkflowConfig":
        providers = {}
        for k, v in data.get("providers", {}).items():
            providers[k] = ProviderConfig.from_dict(v)
        return cls(
            default_provider=data.get("default_provider", ""),
            providers=providers,
            default_max_tokens=data.get("default_max_tokens", 1048576),
            default_temperature=data.get("default_temperature", 0.6),
            default_max_attempts=data.get("default_max_attempts", 5),
            default_max_spins=data.get("default_max_spins", 3),
            default_request_timeout=float(data.get("default_request_timeout", 300.0)),
            default_request_retries=int(data.get("default_request_retries", 1)),
            last_client=str(data.get("last_client") or ""),
        )


# ──────────────────────────────────────────────────────────────────────────────
# Config Management
# ──────────────────────────────────────────────────────────────────────────────

def ensure_config_dir() -> Path:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    return CONFIG_DIR


def load_config() -> WorkflowConfig:
    if CONFIG_FILE.exists():
        try:
            data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            return WorkflowConfig.from_dict(data)
        except (json.JSONDecodeError, KeyError):
            pass
    return WorkflowConfig()


def save_config(config: WorkflowConfig) -> None:
    ensure_config_dir()
    CONFIG_FILE.write_text(json.dumps(config.to_dict(), indent=2), encoding="utf-8")
    print(f"Configuration saved to {CONFIG_FILE}")


def set_last_client(client: str) -> None:
    """Remember the last project/client used by the agent work command."""
    client = str(client or "").strip()
    if not client:
        return
    config = load_config()
    if config.last_client == client:
        return
    config.last_client = client
    ensure_config_dir()
    CONFIG_FILE.write_text(json.dumps(config.to_dict(), indent=2), encoding="utf-8")


def load_providers() -> dict:
    """Load custom provider definitions."""
    if PROVIDERS_FILE.exists():
        try:
            return json.loads(PROVIDERS_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {}


def save_providers(providers: dict) -> None:
    ensure_config_dir()
    PROVIDERS_FILE.write_text(json.dumps(providers, indent=2), encoding="utf-8")


def get_all_providers() -> dict:
    """Get merged built-in + custom providers."""
    providers = dict(BUILTIN_PROVIDERS)
    custom = load_providers()
    providers.update(custom)
    return providers


def _provider_kind(profile_id: str, pcfg: ProviderConfig) -> str:
    """The built-in provider type behind a saved configuration."""
    return str(pcfg.provider or profile_id)


def _mask_api_key(api_key: str) -> str:
    key = str(api_key or "")
    if not key:
        return "no key"
    if key.lower().startswith("env:"):
        return key
    return key[:7] + "***" + key[-4:] if len(key) > 12 else "***"


def _profile_label(profile_id: str, pcfg: ProviderConfig) -> str:
    kind = _provider_kind(profile_id, pcfg)
    info = get_all_providers().get(kind) or BUILTIN_PROVIDERS.get(kind) or {}
    name = str(pcfg.name or info.get("name") or kind)
    key = _mask_api_key(_resolve_api_key(pcfg.api_key))
    return "%s (%s) - %s - %s" % (
        name, profile_id, pcfg.model or "no model", key)


def resolve_profile(config: WorkflowConfig,
                    provider_id: str) -> tuple[str, Optional[ProviderConfig]]:
    """Resolve a profile ID or a provider type to a saved configuration."""
    provider_id = str(provider_id or "").strip()
    if not provider_id:
        return "", None
    pcfg = config.providers.get(provider_id)
    if pcfg is not None:
        return provider_id, pcfg
    for saved_id, saved in config.providers.items():
        if _provider_kind(saved_id, saved) == provider_id and saved.enabled:
            return saved_id, saved
    return "", None


def _next_profile_id(provider_id: str, config: WorkflowConfig) -> str:
    provider_id = str(provider_id or "").strip() or "provider"
    if provider_id not in config.providers:
        return provider_id
    number = 2
    while "%s-%d" % (provider_id, number) in config.providers:
        number += 1
    return "%s-%d" % (provider_id, number)


def _resolve_api_key(api_key: str) -> str:
    """Resolve an ``env:NAME`` reference, leaving literal keys untouched."""
    text = str(api_key or "").strip()
    if text.lower().startswith("env:"):
        return os.environ.get(text[4:].strip(), "")
    return text


def _normalize_base_url(base_url: str) -> str:
    """Base URLs that differ only by trailing slash identify one endpoint."""
    return str(base_url or "").strip().rstrip("/")


def _find_duplicate_profile(config: WorkflowConfig, provider_id: str,
                            base_url: str, api_key: str) -> str:
    """Find a saved profile with the same type, endpoint, and API key."""
    wanted_kind = str(provider_id or "").strip()
    wanted_url = _normalize_base_url(base_url)
    wanted_key = _resolve_api_key(api_key)
    for profile_id, saved in config.providers.items():
        if _provider_kind(profile_id, saved) != wanted_kind:
            continue
        if _normalize_base_url(saved.base_url) != wanted_url:
            continue
        if _resolve_api_key(saved.api_key) != wanted_key:
            continue
        return profile_id
    return ""


def agent_provider_kind(provider_id: str) -> str:
    """Translate a catalog provider ID into the agent's transport kind."""
    provider_id = str(provider_id or "").strip()
    info = get_all_providers().get(provider_id) or BUILTIN_PROVIDERS.get(provider_id) or {}
    return str(info.get("agent_provider") or provider_id)


# ──────────────────────────────────────────────────────────────────────────────
# Interactive Setup
# ──────────────────────────────────────────────────────────────────────────────

def _prompt(prompt: str, default: str = "") -> str:
    """Prompt user with default."""
    if default:
        result = input(f"{prompt} [{default}]: ").strip()
        return result or default
    while True:
        result = input(f"{prompt}: ").strip()
        if result:
            return result
        print("  This field is required.")


def _prompt_yes_no(prompt: str, default: bool = False) -> bool:
    """Prompt yes/no question."""
    suffix = " [Y/n]: " if default else " [y/N]: "
    while True:
        result = input(f"{prompt}{suffix}").strip().lower()
        if not result:
            return default
        if result in ("y", "yes"):
            return True
        if result in ("n", "no"):
            return False
        print("  Please answer y or n.")


def _select_from_list(prompt: str, options: list[str], default_idx: int = 0,
                      default_value: str | None = None,
                      allow_custom: bool = False,
                      custom_prompt: str = "Custom value") -> str:
    """Select one option from a list, optionally accepting a custom value."""
    if default_value is not None and default_value in options:
        default_idx = options.index(default_value)
    print(f"\n{prompt}")
    for i, opt in enumerate(options):
        marker = " ->" if i == default_idx else ""
        print(f"  {i+1}) {opt}{marker}")
    if allow_custom:
        print("  c) Enter a custom value")
    while True:
        hint = "%d" % (default_idx + 1) if options else "c"
        choice = input(f"Choice [1-{len(options)} or c] [{hint}]: ").strip()
        if not choice:
            if options:
                return options[default_idx]
            if allow_custom:
                return _prompt(custom_prompt)
        if allow_custom and choice.lower() in {"c", "custom"}:
            return _prompt(custom_prompt)
        if choice.isdigit():
            idx = int(choice) - 1
            if 0 <= idx < len(options):
                return options[idx]
        print(f"  Please enter a number 1-{len(options)}"
              + (" or c" if allow_custom else "") + ".")


def fetch_models(base_url: str, api_key: str, provider_id: str = "",
                 timeout: float = 15.0) -> list[str]:
    """Fetch the live model list for one provider.

    Most hosted providers expose ``GET /models`` with a Bearer key.  Anthropic
    needs ``x-api-key`` and ``GET /v1/models``; Ollama uses ``GET /api/tags``
    with no key.  xAI models also publish usable aliases.  Any failure returns
    an empty list so callers can fall back to the built-in names.
    """
    base = (base_url or "").rstrip("/")
    if not base:
        return []
    info = (get_all_providers().get(provider_id)
            or BUILTIN_PROVIDERS.get(provider_id) or {})
    path = str(info.get("models_path") or "/models")
    auth_style = str(info.get("auth_style") or "bearer")
    entries_key = str(info.get("models_key") or "data")
    id_field = str(info.get("model_id_field") or "id")
    aliases_field = str(info.get("model_aliases_field") or "")

    headers: dict[str, str] = {}
    if api_key:
        if auth_style == "anthropic":
            headers = {
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            }
        elif auth_style == "bearer":
            headers = {"Authorization": "Bearer " + api_key}

    try:
        from urllib.request import Request, urlopen
        with urlopen(Request(base + path, headers=headers),
                     timeout=timeout) as resp:
            data = json.load(resp)
        if isinstance(data, list):
            entries: Any = data
        elif isinstance(data, dict):
            entries = data.get(entries_key) or []
        else:
            entries = []
        if not isinstance(entries, list):
            return []
        models: list[str] = []
        seen: set[str] = set()
        for entry in entries:
            candidates: list[str] = []
            if isinstance(entry, str):
                candidates.append(entry)
            elif isinstance(entry, dict):
                model_id = entry.get(id_field)
                if model_id:
                    candidates.append(str(model_id))
                if aliases_field:
                    for alias in entry.get(aliases_field) or []:
                        if alias:
                            candidates.append(str(alias))
            for model_id in candidates:
                if model_id and model_id not in seen:
                    seen.add(model_id)
                    models.append(model_id)
        return sorted(models)
    except Exception as exc:
        print(f"  Could not fetch model list from {base}: {exc}")
        return []


def _choose_model(prompt: str, provider_id: str, base_url: str, api_key: str,
                  builtin: list[str], current: str | None = None,
                  allow_custom: bool = True) -> str:
    """Pick a model from the provider's live list, falling back to built-ins."""
    live = fetch_models(base_url, api_key, provider_id)
    if live:
        print(f"  Fetched {len(live)} models from the provider API")
        models = list(live)
    else:
        print("  Using built-in model list (live list unavailable)")
        models = list(builtin)
    if current and current not in models:
        models.insert(0, current)
    if not models:
        return _prompt("Model ID", current or "")
    return _select_from_list(prompt, models, default_value=current,
                             allow_custom=allow_custom,
                             custom_prompt="Custom model ID")


def _test_provider_connection(provider_id: str, provider_config: dict,
                              api_key: str, model: str) -> bool:
    """Test a provider with the same portable client the worker uses.

    No provider SDK is imported here.  That keeps interactive setup working on
    Termux, where SDK dependencies such as ``jiter`` need an unsupported Rust
    target.
    """
    from .provider_client import create_provider_client

    kind = agent_provider_kind(provider_id)
    try:
        client = create_provider_client(
            provider=kind,
            model=model,
            base_url=str(provider_config.get("base_url") or ""),
            api_key=api_key,
            timeout=15,
            max_retries=0,
            max_tokens=16,
            temperature=0.0,
        )
        client.complete("test")
        return True
    except Exception as exc:
        print("  Connection test failed: %s" % exc)
        return False


def add_provider_profile(config: WorkflowConfig) -> str:
    """Add a saved provider configuration and return its profile ID.

    Several profiles may use the same built-in provider, which is how one
    machine can keep multiple API keys for that provider.
    """
    catalog = get_all_providers()
    provider_ids = list(catalog.keys())
    if not provider_ids:
        raise ValueError("No provider types are available.")
    provider_id = _select_from_list("Select provider to add", provider_ids)
    info = catalog[provider_id]
    base_url = _prompt("Base URL", str(info.get("base_url") or ""))

    api_key = ""
    env_var = str(info.get("env_var") or "")
    env_key = os.environ.get(env_var, "") if env_var else ""
    if env_key and _prompt_yes_no("Use %s from the environment?" % env_var, True):
        api_key = "env:" + env_var
    if not api_key and provider_id != "ollama":
        while True:
            api_key = input("API key (or env:VARIABLE): ").strip()
            if not api_key:
                print("  API key is required.")
                continue
            if (api_key.lower().startswith("env:")
                    and not _resolve_api_key(api_key)):
                print("  Environment variable %s is not set."
                      % api_key[4:].strip())
                continue
            break

    duplicate_id = _find_duplicate_profile(
        config, provider_id, base_url, api_key)
    if duplicate_id:
        print("Ignored duplicate %s configuration; already saved as %s."
              % (provider_id, duplicate_id))
        return duplicate_id

    profile_id = _next_profile_id(provider_id, config)
    config.providers[profile_id] = ProviderConfig(
        name=str(info.get("name") or provider_id),
        base_url=base_url,
        api_key=api_key,
        model=str(info.get("default_model") or ""),
        enabled=True,
        provider=provider_id,
    )
    if not config.default_provider:
        config.default_provider = profile_id
    save_config(config)
    print("Added provider configuration %s (%s)." % (profile_id, provider_id))
    return profile_id


def _remove_provider_profile(config: WorkflowConfig) -> None:
    profile_ids = list(config.providers.keys())
    if not profile_ids:
        print("No saved provider configurations to remove.")
        return
    labels = [
        "%s: %s" % (profile_id, _profile_label(profile_id, config.providers[profile_id]))
        for profile_id in profile_ids
    ]
    selected = _select_from_list("Select saved configuration to remove", labels)
    profile_id = profile_ids[labels.index(selected)]
    del config.providers[profile_id]
    if config.default_provider == profile_id:
        config.default_provider = next(iter(config.providers), "")
    save_config(config)
    print("Removed provider configuration %s." % profile_id)


def _general_settings(config: WorkflowConfig) -> None:
    print("\n--- General Settings ---")
    config.default_max_tokens = int(_prompt(
        "Default max tokens", str(config.default_max_tokens)))
    config.default_temperature = float(_prompt(
        "Default temperature", str(config.default_temperature)))
    config.default_max_attempts = int(_prompt(
        "Default max attempts per function", str(config.default_max_attempts)))
    config.default_max_spins = int(_prompt(
        "Default max spins (re-tests)", str(config.default_max_spins)))
    save_config(config)
    print("General settings saved.")


def select_saved_provider(config: WorkflowConfig,
                          *, allow_add: bool = True) -> tuple[str, Optional[ProviderConfig]]:
    """Show the saved-provider menu used by setup and by ``rcr work``."""
    while True:
        profile_ids = list(config.providers.keys())
        print("\nSaved provider configurations:")
        for index, profile_id in enumerate(profile_ids, 1):
            pcfg = config.providers[profile_id]
            marker = " (current)" if profile_id == config.default_provider else ""
            print("  %d) %s%s" % (
                index, _profile_label(profile_id, pcfg), marker))
        if not profile_ids:
            print("  (none yet)")
        if allow_add:
            print("  a) Add a new provider configuration")
            print("  r) Remove a saved configuration")
        print("  g) General settings")
        print("  d) Done")

        choice = input("Select provider configuration [number/a/r/g/d]: ").strip().lower()
        if allow_add and choice in {"a", "add"}:
            add_provider_profile(config)
            continue
        if allow_add and choice in {"r", "remove"}:
            _remove_provider_profile(config)
            continue
        if choice in {"g", "general"}:
            _general_settings(config)
            continue
        if choice in {"d", "done", ""}:
            return "", None
        if choice.isdigit():
            index = int(choice) - 1
            if 0 <= index < len(profile_ids):
                profile_id = profile_ids[index]
                config.default_provider = profile_id
                return profile_id, config.providers[profile_id]
        print("  Invalid selection. Choose a saved provider, a/r/g, or d.")


def choose_profile_model(profile_id: str, pcfg: ProviderConfig,
                         current: str | None = None) -> str:
    """Show the model menu for one saved provider configuration."""
    kind = _provider_kind(profile_id, pcfg)
    info = get_all_providers().get(kind) or BUILTIN_PROVIDERS.get(kind) or {}
    return _choose_model(
        "Available models for %s" % (pcfg.name or kind),
        kind,
        pcfg.base_url,
        _resolve_api_key(pcfg.api_key),
        list(info.get("models") or []),
        current or pcfg.model,
        allow_custom=True,
    )


def select_provider_and_model(config: WorkflowConfig,
                              *, allow_add: bool = True,
                              save: bool = False) -> tuple[str, str]:
    """Shared saved-provider then model menu for setup and work launches."""
    profile_id, pcfg = select_saved_provider(config, allow_add=allow_add)
    if not profile_id or pcfg is None:
        return "", ""
    model = choose_profile_model(profile_id, pcfg)
    if save:
        config.default_provider = profile_id
        pcfg.model = model
        save_config(config)
    return profile_id, model


def interactive_setup() -> WorkflowConfig:
    """Run interactive configuration setup."""
    print("=" * 60)
    print("         RCR Workflow - LLM Provider Setup")
    print("=" * 60)
    print("Press 'a' on the saved-provider screen to add another configuration "
          "for the same provider with a different API key.")
    config = load_config()
    profile_id, model = select_provider_and_model(config, allow_add=True, save=True)
    if profile_id:
        print("Default provider configuration: %s" % profile_id)
        print("Default model: %s" % model)
    print("\nOK Configuration complete!")
    print("Config saved to: %s" % CONFIG_FILE)
    return config

def get_provider_config(provider_id: Optional[str] = None) -> tuple[str, ProviderConfig]:
    """Resolve a saved configuration by profile ID or provider type.

    The first returned value is the catalog provider *type*, not necessarily
    the saved profile ID.  ``create_agent_config_from_workflow`` translates it
    into the agent's transport kind.
    """
    config = load_config()
    all_providers = get_all_providers()

    if provider_id is None:
        provider_id = config.default_provider

    if not provider_id:
        raise ValueError(
            "No provider specified and no default configured. "
            "Run 'rcr config' to set up, or specify --provider."
        )

    saved_id, pcfg = resolve_profile(config, str(provider_id))
    if pcfg is not None:
        if not pcfg.enabled:
            raise ValueError("Provider configuration '%s' is disabled." % saved_id)
        pcfg.api_key = _resolve_api_key(pcfg.api_key)
        return _provider_kind(saved_id, pcfg), pcfg

    # Fall back to a built-in provider definition that has not been saved.
    if provider_id in all_providers:
        pinfo = all_providers[provider_id]
        pcfg = ProviderConfig(
            name=str(pinfo.get("name") or provider_id),
            base_url=str(pinfo.get("base_url") or ""),
            api_key="",
            model=str(pinfo.get("default_model") or ""),
            enabled=True,
            provider=str(provider_id),
        )
        return str(provider_id), pcfg

    raise ValueError(
        "Unknown provider '%s'. Available: %s. "
        "Run 'rcr config' to add a provider configuration."
        % (provider_id, ", ".join(all_providers.keys()))
    )


def create_agent_config_from_workflow(
    provider_id: Optional[str] = None,
    **overrides
) -> "AgentConfig":
    """Create AgentConfig from workflow config.

    ``0`` is a meaningful value for ``temperature`` and for the attempt
    limits, so the overrides are checked against ``None`` rather than
    being combined with ``or`` (which silently replaced a zero
    temperature with the configured default).
    """
    from .agent import AgentConfig

    pid, pcfg = get_provider_config(provider_id)
    config = load_config()

    provider_override = overrides.get("provider")
    provider = agent_provider_kind(pid)
    if provider_override is not None:
        override_id, override_profile = resolve_profile(
            config, str(provider_override))
        override_kind = (_provider_kind(override_id, override_profile)
                         if override_profile is not None
                         else str(provider_override))
        provider = agent_provider_kind(override_kind)

    def pick(key: str, fallback):
        value = overrides.get(key)
        return fallback if value is None else value

    return AgentConfig(
        model=pick("model", pcfg.model),
        provider=provider,
        base_url=pick("base_url", pcfg.base_url),
        api_key=_resolve_api_key(pick("api_key", pcfg.api_key)),
        max_tokens=pick("max_tokens", config.default_max_tokens),
        temperature=pick("temperature", config.default_temperature),
        max_attempts_per_function=pick("max_attempts", config.default_max_attempts),
        max_spins=pick("max_spins", config.default_max_spins),
        request_timeout=pick("request_timeout", config.default_request_timeout),
        request_retries=pick("request_retries", config.default_request_retries),
        test_mode=overrides.get("test_mode", False),
        verbose=overrides.get("verbose", True),
        debug=overrides.get("debug", False),
        use_handoff=pick("use_handoff", False),
        handoff_chars=pick("handoff_chars", 5000),
    )


# CLI command
def _masked_config_dict(config: WorkflowConfig) -> dict:
    """Config for display, with API keys redacted."""
    data = config.to_dict()
    for pcfg in data.get("providers", {}).values():
        key = pcfg.get("api_key") or ""
        if key:
            pcfg["api_key"] = (key[:7] + "***" + key[-4:]
                               if len(key) > 12 else "***")
    return data


def cmd_workflow_config(args) -> int:
    """Show config, list live models, set a model, or configure interactively."""
    config = load_config()
    provider_id = getattr(args, "provider", "") or ""

    if getattr(args, "show", False):
        print(json.dumps(_masked_config_dict(config), indent=2))
        return 0

    if getattr(args, "list_models", False):
        selected_id, pcfg = resolve_profile(
            config, provider_id or config.default_provider)
        if pcfg is None:
            print(f"No configured provider: {provider_id or '(none)'}")
            return 1
        kind = _provider_kind(selected_id, pcfg)
        models = fetch_models(pcfg.base_url, _resolve_api_key(pcfg.api_key), kind)
        if not models:
            print("Provider returned no models")
            return 1
        for mid in models:
            print(mid)
        return 0

    model = getattr(args, "model", "")
    if model:
        selected_id, pcfg = resolve_profile(
            config, provider_id or config.default_provider)
        if pcfg is None:
            print(f"No configured provider: {provider_id or '(none)'}")
            return 1
        pcfg.model = model
        save_config(config)
        print("%s model set to %s" % (selected_id, model))
        return 0

    interactive_setup()
    return 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(prog="rcr workflow config")
    parser.add_argument("--show", action="store_true", help="Show current config")
    parser.add_argument("--provider", default="", help="Provider for --model/--list-models")
    parser.add_argument("--model", default="", help="Set this provider's model without re-adding it")
    parser.add_argument("--list-models", action="store_true",
                        help="List models from the provider's live API")
    args = parser.parse_args()
    raise SystemExit(cmd_workflow_config(args))