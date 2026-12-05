#!/usr/bin/env bash
# One-command macOS / Linux installer & launcher for Loom Fabric Enterprise Network App
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$REPO_DIR/.venv"
PORT="${LOOM_PORT:-8087}"
SEED_URL="${1:-}"

echo "[Loom App] Installing into $REPO_DIR..."
if [ ! -x "$VENV_DIR/bin/python" ]; then
  python3 -m venv "$VENV_DIR"
fi

"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/python" -m pip install -e "$REPO_DIR"

if [ -n "$SEED_URL" ]; then
  exec "$VENV_DIR/bin/python" -m loom_enterprise.app_launcher --port "$PORT" --join "$SEED_URL"
else
  exec "$VENV_DIR/bin/python" -m loom_enterprise.app_launcher --port "$PORT"
fi
