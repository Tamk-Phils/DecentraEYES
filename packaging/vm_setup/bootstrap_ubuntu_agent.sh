#!/usr/bin/env bash
set -euo pipefail

BACKEND_URL="${1:-http://10.0.2.2:8000}"
ENROLL_TOKEN="${2:?Usage: $0 <BACKEND_URL> <ENROLL_TOKEN> [AGENT_ID]}"
AGENT_ID="${3:-ubuntu-vm-01}"

export DECENTRAEYES_BACKEND_URL="$BACKEND_URL"
export DECENTRAEYES_WATCH_PATHS="/etc/passwd,/etc/hosts,/etc/ssh/sshd_config"

python3 -m decentraeyes.agents.endpoint_linux \
  --agent-id "$AGENT_ID" \
  --enroll-token "$ENROLL_TOKEN" \
  --interval 5
