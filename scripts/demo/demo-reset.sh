#!/usr/bin/env bash
set -euo pipefail

# Safely reset a ScopeLock real-tools demo directory ($SCOPELOCK_DEMO_DIR,
# default ~/.cache/scopelock-demo):
#   1. Stops ONLY processes recorded in PID files written by demo-up / scopelock
#      after proving uid, argv[0] name, /proc/<pid>/stat field-22 start time,
#      and binding to this workspace (cwd/argv/environ); reused PIDs are never
#      signalled. Stale PID files are removed without signalling.
#   2. Removes ONLY marker-tagged lab (<dir>/lab with .scopelock-lab) and
#      marker-tagged workspace (<dir>/ws with .scopelock-demo-ws), using pinned
#      directory handles, dev:ino verification, and -xdev deletion.
#   3. Re-creates a clean lab via scripts/lab-init-fs-git.sh.
#
# Never touches server builds ($SCOPELOCK_LAB_SERVERS), the repository,
# ~/.scopelock, secrets/, or state/ inside the repository.

usage() {
  cat <<'EOF'
Usage: scripts/demo/demo-reset.sh [--dry-run] [--no-reinit] [--demo-dir <dir>] [<dir>]

Stops only processes started by demo-up (via PID files), removes only
marker-tagged lab (<dir>/lab) and workspace (<dir>/ws) directories, and
re-creates <dir>/lab.

Defaults <dir> to ${SCOPELOCK_DEMO_DIR:-$HOME/.cache/scopelock-demo}.

Options:
  --dry-run        Print what would be stopped, removed, and re-created without
                   making any changes.
  --no-reinit      Remove marker-tagged lab and workspace without re-creating
                   the lab (used internally by demo-up.sh before fresh init).
  --demo-dir <dir> Specify the demo root directory.
  -h, --help       Show this help message.
EOF
}

DRY_RUN=0
NO_REINIT=0
RAW_DEMO_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --no-reinit)
      NO_REINIT=1
      shift
      ;;
    --demo-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: --demo-dir requires an argument" >&2
        exit 2
      fi
      RAW_DEMO_DIR="$2"
      shift 2
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [[ -n "$RAW_DEMO_DIR" ]]; then
        echo "error: too many arguments" >&2
        usage >&2
        exit 2
      fi
      RAW_DEMO_DIR="$1"
      shift
      ;;
  esac
done

if [[ -z "$RAW_DEMO_DIR" ]]; then
  RAW_DEMO_DIR="${SCOPELOCK_DEMO_DIR:-$HOME/.cache/scopelock-demo}"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$REPO_ROOT/scripts/lib-lab-paths.sh"

# Validate demo root path safety and ancestors.
lab_validate_root "$RAW_DEMO_DIR" "$REPO_ROOT" 0
DEMO_DIR="$LAB_ROOT"

if [[ -e "$DEMO_DIR" || -L "$DEMO_DIR" ]]; then
  lab_check_root_dir "$DEMO_DIR"
fi

LAB_DIR="$DEMO_DIR/lab"
WS_DIR="$DEMO_DIR/ws"
CANARY_SIDE_FILE="${LAB_DIR}.canary"

# Inspect workspace PID files ONLY (if ws is marker-tagged) and prove each PID
# belongs to THIS demo workspace (M1):
#   - Owned by current UID
#   - argv[0] basename in strict ScopeLock allowlist (NEVER generic "bash")
#   - /proc/<pid>/stat field 22 (starttime) matches recorded starttime
#   - /proc/<pid>/cwd == realpath($WS_DIR) (or $WS_DIR in cmdline/environ)
# Any stale or unverified entry is recorded as stale (removed, NEVER killed).
PID_PLAN_JSON="{\"live\":[],\"stale\":[]}"
if [[ -d "$WS_DIR" && ! -L "$WS_DIR" && -f "$WS_DIR/.scopelock-demo-ws" && ! -L "$WS_DIR/.scopelock-demo-ws" ]]; then
  PID_PLAN_JSON="$(python3 - "$WS_DIR" <<'PY'
import json
import os
import sys
from pathlib import Path

ws = Path(sys.argv[1]).resolve()
ws_str = str(ws)
uid_now = os.getuid()
ALLOWED_COMMS = frozenset({"scopelock", "scopelock-gateway", "scopelock-approval", "mock-tool-server", "opencode"})

def mentions_ws(text: str, ws_str: str) -> bool:
    start = 0
    while True:
        i = text.find(ws_str, start)
        if i < 0:
            return False
        before_ok = i == 0 or text[i - 1] in "/=: \t"
        end = i + len(ws_str)
        after_ok = end == len(text) or text[end] in "/: \t"
        if before_ok and after_ok:
            return True
        start = i + 1

def proc_info(pid: int):
    proc = Path(f"/proc/{pid}")
    if not proc.is_dir():
        return None
    try:
        if proc.stat().st_uid != uid_now:
            return None
        cmdline_raw = (proc / "cmdline").read_bytes()
        argv = [p.decode("utf-8", errors="replace") for p in cmdline_raw.split(b"\x00") if p]
        if not argv:
            return None
        base = os.path.basename(argv[0])
        stat_raw = (proc / "stat").read_text(encoding="utf-8")
        after_comm = stat_raw[stat_raw.rindex(")") + 2 :].split()
        starttime = after_comm[19]  # field 22 (1-based)
        try:
            cwd = os.path.realpath(str(proc / "cwd"))
        except OSError:
            cwd = ""
        ws_bound = (cwd == ws_str) or any(mentions_ws(a, ws_str) for a in argv)
        if not ws_bound:
            try:
                env_entries = [e.decode("utf-8", errors="replace") for e in (proc / "environ").read_bytes().split(b"\x00") if e]
                ws_bound = any(mentions_ws(e, ws_str) for e in env_entries)
            except OSError:
                pass
        return {"base": base, "starttime": starttime, "ws_bound": ws_bound}
    except Exception:
        return None

live = []
stale = []
seen_pids = {}
recorded_starttime_by_pid = {}

pids_dir = ws / "state" / "pids"
if pids_dir.is_dir() and not pids_dir.is_symlink():
    for pf in sorted(pids_dir.glob("*.pid")):
        if pf.is_symlink():
            stale.append({"file": str(pf), "reason": "symlink_pid_entry"})
            continue
        if not pf.is_file():
            continue
        raw = pf.read_text(encoding="utf-8", errors="replace").strip()
        parts = raw.split(":")
        # Require strict 3-field format: <pid>:<starttime>:<expected_comm>
        if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit() or parts[2] not in ALLOWED_COMMS:
            stale.append({"file": str(pf), "reason": "malformed_or_disallowed_pid_entry"})
            continue
        pid = int(parts[0])
        want_start = parts[1]
        want_comm = parts[2]
        recorded_starttime_by_pid[pid] = want_start
        info = proc_info(pid)
        if info is None:
            stale.append({"file": str(pf), "reason": "process_exited_or_wrong_uid"})
            continue
        if info["base"] != want_comm or info["starttime"] != want_start or not info["ws_bound"]:
            stale.append({"file": str(pf), "reason": "pid_reused_or_outside_workspace"})
            continue
        if pid not in seen_pids:
            seen_pids[pid] = True
            live.append({"pid": pid, "starttime": want_start, "comm": want_comm, "file": str(pf)})

# Also check $WS_DIR/state/scopelock.pid (written by `scopelock` binary as <pid>).
# It carries no starttime, so it is only ever cross-checked against a
# <pid>:<starttime>:scopelock record from state/pids/. Without that record the
# entry is stale (removed, never signalled); a reused PID is never killed.
sl_pid_file = ws / "state" / "scopelock.pid"
if sl_pid_file.is_symlink():
    stale.append({"file": str(sl_pid_file), "reason": "symlink_pid_entry"})
elif sl_pid_file.is_file():
    raw = sl_pid_file.read_text(encoding="utf-8", errors="replace").strip()
    if not raw.isdigit():
        stale.append({"file": str(sl_pid_file), "reason": "malformed_pid"})
    else:
        pid = int(raw)
        if pid not in seen_pids:
            info = proc_info(pid)
            rec_st = recorded_starttime_by_pid.get(pid)
            if info is None:
                stale.append({"file": str(sl_pid_file), "reason": "process_exited_or_wrong_uid"})
            elif rec_st is None:
                stale.append({"file": str(sl_pid_file), "reason": "no_starttime_record_not_signalled"})
            elif info["base"] != "scopelock" or not info["ws_bound"]:
                stale.append({"file": str(sl_pid_file), "reason": "pid_reused_or_outside_workspace"})
            elif info["starttime"] != rec_st:
                stale.append({"file": str(sl_pid_file), "reason": "starttime_mismatch_pid_reused"})
            else:
                seen_pids[pid] = True
                live.append({"pid": pid, "starttime": rec_st, "comm": "scopelock", "file": str(sl_pid_file)})

print(json.dumps({"live": live, "stale": stale}))
PY
)"
fi

# Validate markers before touching anything so dry-run and real run share the
# exact same safety checks.
HAS_LAB=0
if [[ -L "$LAB_DIR" ]]; then
  echo "error: refusing symlinked lab directory: $LAB_DIR" >&2
  exit 1
elif [[ -e "$LAB_DIR" ]]; then
  lab_check_root_dir "$LAB_DIR"
  if [[ -L "$LAB_DIR/.scopelock-lab" || ! -f "$LAB_DIR/.scopelock-lab" ]]; then
    echo "error: refusing to remove lab directory without .scopelock-lab marker: $LAB_DIR" >&2
    exit 1
  fi
  HAS_LAB=1
fi

HAS_WS=0
if [[ -L "$WS_DIR" ]]; then
  echo "error: refusing symlinked workspace directory: $WS_DIR" >&2
  exit 1
elif [[ -e "$WS_DIR" ]]; then
  lab_check_root_dir "$WS_DIR"
  if [[ -L "$WS_DIR/.scopelock-demo-ws" || ! -f "$WS_DIR/.scopelock-demo-ws" ]]; then
    echo "error: refusing to remove workspace directory without .scopelock-demo-ws marker: $WS_DIR" >&2
    exit 1
  fi
  HAS_WS=1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry run — demo directory: $DEMO_DIR"
  python3 - "$PID_PLAN_JSON" <<'PY'
import json, sys
plan = json.loads(sys.argv[1])
if plan["live"]:
    print("Dry run — would stop verified demo processes (from PID files):")
    for e in plan["live"]:
        print(f"  pid={e['pid']} starttime={e['starttime']} comm={e['comm']} from {e['file']}")
else:
    print("Dry run — no verified running demo processes found in PID files.")
if plan["stale"]:
    print("Dry run — would remove stale PID files (NOT signalled):")
    for s in plan["stale"]:
        print(f"  {s['file']} ({s['reason']})")
PY

  echo "Dry run — would remove marker-tagged directories:"
  if [[ "$HAS_LAB" -eq 1 ]]; then
    echo "  $LAB_DIR (marker: .scopelock-lab)"
    if [[ -f "$CANARY_SIDE_FILE" && ! -L "$CANARY_SIDE_FILE" ]]; then
      echo "  $CANARY_SIDE_FILE"
    fi
  else
    echo "  (lab not present: $LAB_DIR)"
  fi
  if [[ "$HAS_WS" -eq 1 ]]; then
    echo "  $WS_DIR (marker: .scopelock-demo-ws)"
  else
    echo "  (workspace not present: $WS_DIR)"
  fi

  if [[ "$NO_REINIT" -eq 0 ]]; then
    echo "Dry run — would re-create lab:"
    echo "  $REPO_ROOT/scripts/lab-init-fs-git.sh $LAB_DIR"
  fi
  exit 0
fi

# 1. Remove stale PID files (never signalling them) and stop ONLY verified demo processes,
# re-checking uid + comm + field-22 starttime + workspace binding right before EVERY signal.
python3 - "$PID_PLAN_JSON" "$WS_DIR" <<'PY'
import json
import os
import signal
import sys
import time
from pathlib import Path

plan = json.loads(sys.argv[1])
ws_str = str(Path(sys.argv[2]).resolve()) if sys.argv[2] else ""
uid_now = os.getuid()

for s in plan["stale"]:
    pf = Path(s["file"])
    print(f"Removing stale PID file (not signalling): {pf} ({s['reason']})")
    try:
        if pf.is_symlink() or pf.is_file():
            pf.unlink()
    except OSError:
        pass

def mentions_ws(text: str, ws_str: str) -> bool:
    start = 0
    while True:
        i = text.find(ws_str, start)
        if i < 0:
            return False
        before_ok = i == 0 or text[i - 1] in "/=: \t"
        end = i + len(ws_str)
        after_ok = end == len(text) or text[end] in "/: \t"
        if before_ok and after_ok:
            return True
        start = i + 1

def still_matches(pid: int, want_start: str, want_comm: str) -> bool:
    proc = Path(f"/proc/{pid}")
    if not proc.is_dir():
        return False
    try:
        if proc.stat().st_uid != uid_now:
            return False
        argv = [p.decode("utf-8", errors="replace") for p in (proc / "cmdline").read_bytes().split(b"\x00") if p]
        if not argv or os.path.basename(argv[0]) != want_comm:
            return False
        stat_raw = (proc / "stat").read_text(encoding="utf-8")
        after_comm = stat_raw[stat_raw.rindex(")") + 2 :].split()
        if after_comm[19] != want_start:
            return False
        try:
            cwd = os.path.realpath(str(proc / "cwd"))
        except OSError:
            cwd = ""
        ws_bound = (cwd == ws_str) or any(mentions_ws(a, ws_str) for a in argv)
        if not ws_bound:
            try:
                env_entries = [e.decode("utf-8", errors="replace") for e in (proc / "environ").read_bytes().split(b"\x00") if e]
                ws_bound = any(mentions_ws(e, ws_str) for e in env_entries)
            except OSError:
                pass
        return ws_bound
    except Exception:
        return False

def open_pidfd(pid: int):
    try:
        return os.pidfd_open(pid, 0)
    except (AttributeError, OSError):
        return None

def send_signal_to(pid: int, sig: int, pidfd) -> None:
    if pidfd is not None and hasattr(signal, "pidfd_send_signal"):
        signal.pidfd_send_signal(pidfd, sig)
    else:
        os.kill(pid, sig)

for e in plan["live"]:
    pid, want_start, want_comm, pf = e["pid"], e["starttime"], e["comm"], e["file"]
    pidfd = open_pidfd(pid)
    try:
        if not still_matches(pid, want_start, want_comm):
            print(f"Skipping pid={pid} (changed before signal)")
            continue
        print(f"Stopping verified demo process pid={pid} (starttime={want_start}, comm={want_comm}, from {pf})...")
        try:
            send_signal_to(pid, signal.SIGTERM, pidfd)
        except ProcessLookupError:
            continue
        for _ in range(30):
            if not still_matches(pid, want_start, want_comm):
                break
            time.sleep(0.15)
        if still_matches(pid, want_start, want_comm):
            print(f"Force-killing lingering verified demo process pid={pid}...")
            try:
                send_signal_to(pid, signal.SIGKILL, pidfd)
            except ProcessLookupError:
                pass
    finally:
        if pidfd is not None:
            try:
                os.close(pidfd)
            except OSError:
                pass
PY

# 2. Remove marker-tagged workspace directory using pinned cwd + dev:ino + -xdev.
remove_marker_dir() {
  local target="$1"
  local marker_name="$2"
  local parent base target_devino parent_devino

  lab_validate_root "$target" "$REPO_ROOT" 1
  lab_check_root_dir "$LAB_ROOT"
  target="$LAB_ROOT"
  parent="$LAB_PARENT"
  base="$(basename -- "$target")"

  if [[ -L "$target/$marker_name" || ! -f "$target/$marker_name" ]]; then
    echo "error: refusing to remove directory without $marker_name marker: $target" >&2
    exit 1
  fi

  target_devino="$(stat -c '%d:%i' "$target")"
  parent_devino="$(stat -c '%d:%i' "$parent")"

  (
    cd -P -- "$target"
    if [[ "$(stat -c '%d:%i' .)" != "$target_devino" ]]; then
      echo "error: directory changed before deletion: $target" >&2
      exit 1
    fi
    if [[ -L "./$marker_name" || ! -f "./$marker_name" ]]; then
      echo "error: marker missing or symlinked inside pinned directory: $target" >&2
      exit 1
    fi
    find . -mindepth 1 -xdev -delete

    cd -P -- ..
    if [[ "$(stat -c '%d:%i' .)" != "$parent_devino" ]]; then
      echo "error: parent directory changed during removal: $parent" >&2
      exit 1
    fi
    if [[ -L "./$base" || ! -d "./$base" ]]; then
      echo "error: target changed before rmdir: $target" >&2
      exit 1
    fi
    if [[ "$(stat -c '%d:%i' "./$base")" != "$target_devino" ]]; then
      echo "error: target dev:ino changed before rmdir: $target" >&2
      exit 1
    fi
    rmdir -- "./$base"
  )
}

if [[ "$HAS_WS" -eq 1 ]]; then
  remove_marker_dir "$WS_DIR" ".scopelock-demo-ws"
  echo "Removed marker-tagged workspace: $WS_DIR"
fi

# 3. Reset or remove marker-tagged lab directory.
if [[ "$HAS_LAB" -eq 1 ]]; then
  if [[ "$NO_REINIT" -eq 1 ]]; then
    remove_marker_dir "$LAB_DIR" ".scopelock-lab"
    if [[ -f "$CANARY_SIDE_FILE" && ! -L "$CANARY_SIDE_FILE" ]]; then
      if [[ "$(stat -c '%u' "$CANARY_SIDE_FILE")" == "$(id -u)" ]]; then
        rm -f -- "$CANARY_SIDE_FILE"
      else
        echo "error: refusing to remove canary side file not owned by current user: $CANARY_SIDE_FILE" >&2
        exit 1
      fi
    fi
    echo "Removed marker-tagged lab: $LAB_DIR"
  else
    "$REPO_ROOT/scripts/demo-reset.sh" "$LAB_DIR"
  fi
elif [[ "$NO_REINIT" -eq 0 ]]; then
  # Ensure demo dir exists safely (0700) before creating fresh lab.
  if [[ ! -e "$DEMO_DIR" ]]; then
    local_parent="$(dirname -- "$DEMO_DIR")"
    if [[ ! -d "$local_parent" ]]; then
      mkdir -m 0700 -p -- "$local_parent"
    fi
    mkdir -m 0700 -- "$DEMO_DIR"
  fi
  lab_validate_root "$LAB_DIR" "$REPO_ROOT" 1
  "$REPO_ROOT/scripts/lab-init-fs-git.sh" "$LAB_DIR"
fi

echo "Demo reset complete ($DEMO_DIR)."
