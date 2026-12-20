#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$REPO_ROOT/scripts/lib-lab-paths.sh"

REMOVE_LAB=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --remove-lab)
      REMOVE_LAB=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: scripts/mission/mission-down.sh [--remove-lab]

Stop the recorded ScopeLock PID and the isolated Kali lab namespace.
By default the mission directory is left unchanged. With --remove-lab, owner
write permission is restored recursively and the mission directory is removed.
EOF
      exit 0
      ;;
    *)
      echo "mission-down: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

lab_validate_root "${SCOPELOCK_MISSION_DIR:-$HOME/.cache/scopelock-mission}" "$REPO_ROOT" 0
WS_DIR="$LAB_ROOT/ws"
[[ -e "$LAB_ROOT" || -L "$LAB_ROOT" ]] || exit 0
lab_check_root_dir "$LAB_ROOT"

status=0

remove_lab() {
  lab_check_root_dir "$LAB_ROOT" || return 1
  # The wordlist directory is read-only while the mission runs; restore owner
  # write recursively so rm -rf can delete the mission tree.
  chmod -R u+w -- "$LAB_ROOT" || return 1
  rm -rf -- "$LAB_ROOT" || return 1
}

finish_down() {
  local rc="$1"
  if [[ "$REMOVE_LAB" -eq 1 ]]; then
    if [[ "$rc" -ne 0 ]]; then
      echo "mission-down: not removing $LAB_ROOT because stopping had errors" >&2
    else
      remove_lab || rc=$?
    fi
  fi
  exit "$rc"
}

if [[ ! -e "$WS_DIR" && ! -L "$WS_DIR" ]]; then
  finish_down "$status"
fi
lab_check_root_dir "$WS_DIR"

STATE_DIR="$WS_DIR/state"
if [[ ! -e "$STATE_DIR" && ! -L "$STATE_DIR" ]]; then
  finish_down "$status"
fi
lab_check_root_dir "$STATE_DIR"

PID_DIR="$STATE_DIR/pids"
if [[ -e "$PID_DIR" || -L "$PID_DIR" ]]; then
  lab_check_root_dir "$PID_DIR"
  # Use the demo's <pid>:<starttime>:scopelock record to verify process identity.
  python3 - "$WS_DIR" "$PID_DIR/scopelock.pid" <<'PY' || status=$?
import os
import re
import select
import signal
import sys
from pathlib import Path

workspace = Path(sys.argv[1]).resolve()
record = Path(sys.argv[2])
if record.is_symlink():
    sys.exit(f"mission-down: refusing symlinked PID record {record}")
if not record.exists():
    sys.exit(0)
if not record.is_file():
    sys.exit(f"mission-down: invalid PID record {record}")

entry = re.fullmatch(r"([1-9][0-9]{0,9}):([0-9]+):scopelock", record.read_text().strip())
if entry is None:
    sys.exit(f"mission-down: invalid PID record {record}")

pid = int(entry[1])
proc = Path(f"/proc/{pid}")
try:
    pidfd = os.pidfd_open(pid)
except ProcessLookupError:
    sys.exit(0)

try:
    if proc.stat().st_uid != os.getuid() or (proc / "cwd").resolve(strict=True) != workspace:
        sys.exit(0)
    argv0 = (proc / "cmdline").read_bytes().split(b"\x00", 1)[0]
    stat = (proc / "stat").read_text()
    starttime = stat.rsplit(")", 1)[1].split()[19]
    if os.path.basename(argv0) != b"scopelock" or starttime != entry[2]:
        sys.exit(0)

    signal.pidfd_send_signal(pidfd, signal.SIGTERM)
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if not poller.poll(10_000):
        sys.exit(f"mission-down: ScopeLock PID {pid} did not stop within 10 seconds")
except (FileNotFoundError, ProcessLookupError):
    pass
finally:
    os.close(pidfd)
PY
fi

KALI_STATE="$STATE_DIR/kali"
if [[ -e "$KALI_STATE" || -L "$KALI_STATE" ]]; then
  lab_check_root_dir "$KALI_STATE"
  "$SCRIPT_DIR/kali/lab-down.sh" "$KALI_STATE" || status=$?
fi

finish_down "$status"
