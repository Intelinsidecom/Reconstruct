"""Interactive launch choices for an interactive ``work`` launch.

Both ``rcr work`` and the native ``rcr-client.exe work`` command use these
helpers.  Before handing off to the server-backed client, the prompt lets that
one run use a different saved provider configuration or model without editing
the default.  Protocol launches also use this path so a website link can ask
for a provider, model, and leaderboard username on a fresh machine.  The same
saved-provider and model menus are used by ``rcr config``.

Non-interactive runs are never prompted, so scripts, tests and CI keep working
unchanged.  ``rcr work`` sets ``RCR_WORK_PROVIDER_PROMPT_DONE`` for its child so
the native client does not ask the same question twice.
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from typing import Iterator, Optional, TextIO

from ..workflow.config import load_config, select_provider_and_model


_NO_PROMPT_ENV = "RCR_WORK_NO_PROMPT"
_PROMPT_DONE_ENV = "RCR_WORK_PROVIDER_PROMPT_DONE"
_TRUE_VALUES = {"1", "true", "yes", "on"}


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


def _is_tty(stream: Optional[TextIO]) -> bool:
    try:
        return bool(stream is not None and stream.isatty())
    except Exception:
        return False


def _interactive() -> bool:
    """Whether a human is attached to this process's current stdin."""
    return _is_tty(sys.stdin)


def prompts_disabled() -> bool:
    """Whether ``RCR_WORK_NO_PROMPT`` suppresses interactive questions."""
    return _env_flag(_NO_PROMPT_ENV)


def prompting_enabled() -> bool:
    """Whether a work launch may ask the operator for input."""
    return not prompts_disabled()


def provider_prompt_done() -> bool:
    """Whether an outer wrapper already asked the provider/model question."""
    return _env_flag(_PROMPT_DONE_ENV)


@contextmanager
def interactive_stdin() -> Iterator[bool]:
    """Yield whether an interactive console is available.

    Browser-driven protocol launches may not have ``sys.stdin`` connected to
    the console even though the native client is a console program.  On Windows
    ``CONIN$`` and on POSIX ``/dev/tty`` provide a reliable fallback.  While
    the context is active, ``input()`` reads from that console stream.
    """
    original = sys.stdin
    if _is_tty(original):
        yield True
        return

    opened: Optional[TextIO] = None
    try:
        candidates = ["CONIN$"] if os.name == "nt" else ["/dev/tty"]
        for candidate in candidates:
            try:
                stream: TextIO = open(candidate, "r")
            except OSError:
                continue
            if _is_tty(stream):
                opened = stream
                sys.stdin = stream
                yield True
                return
            stream.close()
    finally:
        sys.stdin = original
        if opened is not None:
            opened.close()
    yield False


def choose_launch_overrides() -> tuple[str, str]:
    """Return ``(provider profile ID, model)`` overrides for this one run.

    Empty strings mean "use whatever setup stored".  The prompt is opt-in per
    run: answering no or pressing Enter keeps the configured values.
    """
    if not _interactive() or prompts_disabled() or provider_prompt_done():
        return "", ""

    config = load_config()
    current_id = str(config.default_provider or "")
    current = config.providers.get(current_id)
    print("[RCR] Configured provider/model: %s / %s" % (
        current_id or "(none)", (current.model if current else "") or "(none)"))
    answer = input("Change provider or model for this run? [y/N]: ").strip().lower()
    if answer not in {"y", "yes"}:
        return "", ""

    provider, model = select_provider_and_model(
        config, allow_add=True, save=False)
    if provider or model:
        print("[RCR] This run: provider=%s model=%s" % (
            provider or "(configured)", model or "(configured)"))
    return provider, model
