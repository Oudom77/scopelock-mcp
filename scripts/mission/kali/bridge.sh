#!/usr/bin/env bash
# exec the upstream MCP-Kali-Server stdio client INSIDE the lab namespace.
# Usage: bridge.sh <state_dir>
# ScopeLock: --stdio "scripts/mission/kali/bridge.sh <state_dir>"
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/mission/kali/upstream-pin.sh
source "$SCRIPT_DIR/upstream-pin.sh"

CACHE_ROOT="${SCOPELOCK_KALI_CACHE:-$(getent passwd "$(id -u)" | cut -d: -f6)/.cache/scopelock-lab/kali}"
SRC="$CACHE_ROOT/src"
VENV="$CACHE_ROOT/venv"

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "usage: $0 <state_dir>" >&2
  exit 2
fi
STATE_DIR="$1"
[[ -f "$STATE_DIR/ns.pid" ]] || {
  echo "bridge: missing $STATE_DIR/ns.pid; run lab-up.sh <state_dir> first" >&2
  exit 1
}
NS_PID="$(cat "$STATE_DIR/ns.pid")"

verify_kali_upstream "$SRC" "bridge" || exit 1

exec nsenter -t "$NS_PID" -U -n --preserve-credentials \
  "$VENV/bin/python" "$SRC/client.py" --server http://127.0.0.1:5000
