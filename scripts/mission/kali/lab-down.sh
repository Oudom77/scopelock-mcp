#!/usr/bin/env bash
# Stop the isolated Kali lab namespace. Kills only PIDs recorded by lab-up.sh
# in <state_dir> (and only if the process still looks like the one we started).
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "usage: $0 <state_dir>" >&2
  exit 2
fi
STATE_DIR="$1"
[[ -d "$STATE_DIR" ]] || exit 0

kill_recorded() {
  local pidfile="$1" needle="$2"
  local pid=""
  [[ -f "$pidfile" ]] || return 0
  pid="$(cat "$pidfile" 2>/dev/null || true)"
  [[ "$pid" =~ ^[0-9]+$ ]] || { rm -f "$pidfile"; return 0; }
  if kill -0 "$pid" 2>/dev/null; then
    local cmdline=""
    cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || true)"
    if [[ -n "$needle" && "$cmdline" != *"$needle"* ]]; then
      # PID was reused by an unrelated process; do not kill it.
      rm -f "$pidfile"
      return 0
    fi
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.05
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$pidfile"
}

kill_recorded "$STATE_DIR/kali-api.pid" "server.py"
kill_recorded "$STATE_DIR/canary.pid" "canary-http.py"
kill_recorded "$STATE_DIR/lab-app.pid" "lab-app.py"
# Holder first (unshare parent), then its sleep-child.
kill_recorded "$STATE_DIR/ns.pid" "unshare"
kill_recorded "$STATE_DIR/ns.child.pid" "sleep infinity"

echo "lab-down: stopped recorded PIDs in $STATE_DIR"
