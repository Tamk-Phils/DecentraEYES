#!/usr/bin/env bash
set -euo pipefail

HUB_URL="${1:-http://127.0.0.1:8000}"
shift || true

echo "Installing DecentraEYES package in editable mode..."
python3 -m pip install --no-build-isolation --no-deps --break-system-packages -e . 2>/dev/null || \
  python3 -m pip install --no-build-isolation --no-deps -e .

echo "Connecting this machine to Hub: $HUB_URL"
exec python3 -m decentraeyes.agents.connect --hub "$HUB_URL" "$@"
