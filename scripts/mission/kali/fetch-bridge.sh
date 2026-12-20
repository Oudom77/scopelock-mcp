#!/usr/bin/env bash
# exec the pinned mcp-server-fetch stdio bridge INSIDE the lab namespace.
# Usage: fetch-bridge.sh <state_dir>
set -euo pipefail

CACHE_ROOT="${SCOPELOCK_KALI_CACHE:-$(getent passwd "$(id -u)" | cut -d: -f6)/.cache/scopelock-lab/kali}"
VENV="$CACHE_ROOT/venv"

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "usage: $0 <state_dir>" >&2
  exit 2
fi
STATE_DIR="$1"
[[ -f "$STATE_DIR/ns.pid" ]] || {
  echo "fetch-bridge: missing $STATE_DIR/ns.pid; run lab-up.sh <state_dir> first" >&2
  exit 1
}
NS_PID="$(cat "$STATE_DIR/ns.pid")"

if [[ -x "$VENV/bin/mcp-server-fetch" ]]; then
  exec nsenter -t "$NS_PID" -U -n --preserve-credentials "$VENV/bin/mcp-server-fetch"
fi
exec nsenter -t "$NS_PID" -U -n --preserve-credentials uvx mcp-server-fetch
