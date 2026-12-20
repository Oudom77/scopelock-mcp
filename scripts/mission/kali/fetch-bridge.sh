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

# --allow-private-ips is safe only because this bridge runs inside the lab
# network namespace with no outside network, and ScopeLock constrains url to
# http://127.0.0.1:18200/.
# PATH is limited to the venv so readabilipy cannot see node/npm and run a
# hanging, unpinned `npm install` inside the offline namespace; without node it
# uses its Python extraction: no npm, no network, no unpinned packages.
if [[ -x "$VENV/bin/mcp-server-fetch" ]]; then
  exec nsenter -t "$NS_PID" -U -n --preserve-credentials /usr/bin/env PATH="$VENV/bin" "$VENV/bin/mcp-server-fetch" --allow-private-ips
fi
# Fallback only; uvx is not the supported path (it resolves packages at run time).
exec nsenter -t "$NS_PID" -U -n --preserve-credentials uvx mcp-server-fetch --allow-private-ips
