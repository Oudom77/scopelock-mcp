#!/usr/bin/env bash
# exec the upstream MCP-Kali-Server stdio client INSIDE the lab namespace.
# Usage: bridge.sh <state_dir>
# ScopeLock: --stdio "scripts/mission/kali/bridge.sh <state_dir>"
set -euo pipefail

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

PIN_FULL="00154c053845b2ec4c3eef49ad09dd9bb2d3b7aa"
if [[ ! -d "$SRC/.git" ]]; then
  echo "bridge: missing cached upstream checkout $SRC; run $SCRIPT_DIR/install.sh first" >&2
  exit 1
fi
if ! HEAD_FULL="$(git -C "$SRC" rev-parse HEAD 2>/dev/null)"; then
  echo "bridge: cannot read HEAD of cached upstream checkout $SRC; refusing to start" >&2
  exit 1
fi
if [[ "$HEAD_FULL" != "$PIN_FULL" ]]; then
  echo "bridge: cached upstream HEAD $HEAD_FULL does not match pinned $PIN_FULL; run $SCRIPT_DIR/install.sh" >&2
  exit 1
fi
if ! UPSTREAM_STATUS="$(git -C "$SRC" status --porcelain 2>/dev/null)"; then
  echo "bridge: cannot check status of cached upstream checkout $SRC; refusing to start" >&2
  exit 1
fi
if [[ -n "$UPSTREAM_STATUS" ]]; then
  echo "bridge: cached upstream checkout $SRC is not clean (git status --porcelain is non-empty); refusing to start" >&2
  exit 1
fi

exec nsenter -t "$NS_PID" -U -n --preserve-credentials \
  "$VENV/bin/python" "$SRC/client.py" --server http://127.0.0.1:5000
