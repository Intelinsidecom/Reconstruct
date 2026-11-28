#!/usr/bin/env bash
# Start the server-backed RCR matching client in the foreground.
# Any arguments are forwarded to "rcr work", for example:
#   ./start_working.sh --debug --once
#   ./start_working.sh mcpe0132_ax86
# An interactive console is asked whether to change the provider or model
# for this run. Pass --provider/--model or set RCR_WORK_NO_PROMPT=1 to skip.
# Override RCR_PYTHON or RCR_SERVER if needed.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [[ -z "${RCR_PYTHON:-}" ]]; then
    if [[ -x "$ROOT/.venv/bin/python" ]]; then
        RCR_PYTHON="$ROOT/.venv/bin/python"
    else
        RCR_PYTHON="python3"
    fi
fi
if ! "$RCR_PYTHON" -c 'import requests, rcr.client' >/dev/null 2>&1; then
    echo '[RCR] Client dependencies are missing.' >&2
    echo "[RCR] Install them with: \"$RCR_PYTHON\" -m pip install -e ." >&2
    exit 1
fi

if [[ -n "${RCR_SERVER:-}" ]]; then
    echo "[RCR] Starting work through $RCR_SERVER"
    echo '[RCR] Press Ctrl+C to stop.'
    exec "$RCR_PYTHON" -m rcr work --server "$RCR_SERVER" "$@"
fi

echo '[RCR] Starting work through the saved or default matching server'
echo '[RCR] Press Ctrl+C to stop.'
exec "$RCR_PYTHON" -m rcr work "$@"
