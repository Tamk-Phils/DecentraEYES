#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
pyinstaller --noconfirm --clean packaging/decentraeyes_desktop.spec
pyinstaller --noconfirm --clean packaging/decentraeyes_agent.spec
echo "Built Linux executables:"
echo "  - dist/DecentraEYES"
echo "  - dist/decentraeyes-connect"
