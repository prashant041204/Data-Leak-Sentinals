#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="$ROOT_DIR/.venv/bin/python"

if [[ ! -x "$PYTHON" ]]; then
    echo "[ERROR] Dependencies not installed. Run ./install.sh first."
    exit 1
fi

exec "$PYTHON" "$ROOT_DIR/sentinel.py" "$@"
