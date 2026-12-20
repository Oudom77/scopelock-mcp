#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$REPO_ROOT/scripts/lib-lab-paths.sh"

lab_validate_root "${SCOPELOCK_MISSION_DIR:-$HOME/.cache/scopelock-mission}" "$REPO_ROOT" 0
WS_DIR="$LAB_ROOT/ws"
[[ -e "$LAB_ROOT" || -L "$LAB_ROOT" ]] || exit 0
lab_check_root_dir "$LAB_ROOT"

status=0

# The wordlist directory is read-only while the mission runs; restore owner
# write before the workspace check so the mission root can still be deleted
# afterwards with rm -rf even if workspace creation never finished.
WORDLISTS_DIR="$LAB_ROOT/lab/wordlists"
if [[ -e "$WORDLISTS_DIR" || -L "$WORDLISTS_DIR" ]]; then
  if [[ ! -L "$WORDLISTS_DIR" && -d "$WORDLISTS_DIR" ]]; then
    chmod u+w -- "$WORDLISTS_DIR" || status=$?
    if [[ -f "$WORDLISTS_DIR/common.txt" && ! -L "$WORDLISTS_DIR/common.txt" ]]; then
      chmod u+w -- "$WORDLISTS_DIR/common.txt" || status=$?
    fi
  fi
fi

[[ -e "$WS_DIR" || -L "$WS_DIR" ]] || exit 0
lab_check_root_dir "$WS_DIR"

STATE_DIR="$WS_DIR/state"
[[ -e "$STATE_DIR" || -L "$STATE_DIR" ]] || exit 0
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

exit "$status"
