#!/usr/bin/env bash
set -euo pipefail

# Safely reset a ScopeLock real-tools demo directory ($SCOPELOCK_DEMO_DIR,
# default ~/.cache/scopelock-demo):
#   1. Stops ONLY processes recorded in PID files written by demo-up / scopelock
#      (after verifying the PID's process name so reused PIDs are never killed).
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

# Verify a PID matches an expected demo-started binary name so a stale PID
# reused by an unrelated process (or llama-server) is never signalled.
pid_matches_demo() {
  local pid="$1"
  local expected="${2:-}"
  if [[ ! "$pid" =~ ^[0-9]+$ ]] || (( pid <= 1 )); then
    return 1
  fi
  if ! kill -0 "$pid" 2>/dev/null; then
    return 1
  fi
  local argv0=""
  if [[ -r "/proc/$pid/cmdline" ]]; then
    argv0="$(tr '\0' '\n' <"/proc/$pid/cmdline" 2>/dev/null | head -n 1 || true)"
  else
    argv0="$(ps -p "$pid" -o comm= 2>/dev/null | awk '{print $1}' || true)"
  fi
  local base
  base="$(basename -- "$argv0")"
  if [[ -n "$expected" ]]; then
    [[ "$base" == "$expected" ]]
    return $?
  fi
  case "$base" in
    scopelock|scopelock-gateway|scopelock-approval|mock-tool-server|opencode)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# Collect PID entries from workspace PID files ONLY (if ws is marker-tagged).
declare -a PID_ENTRIES=()
if [[ -d "$WS_DIR" && ! -L "$WS_DIR" && -f "$WS_DIR/.scopelock-demo-ws" && ! -L "$WS_DIR/.scopelock-demo-ws" ]]; then
  collect_pid_file() {
    local pf="$1"
    local expected="${2:-}"
    [[ -f "$pf" && ! -L "$pf" ]] || return 0
    local raw pid
    raw="$(tr -d ' \r\t\n' <"$pf" 2>/dev/null || true)"
    pid="${raw%%:*}"
    if [[ "$raw" == *:* && -z "$expected" ]]; then
      expected="${raw#*:}"
    fi
    if pid_matches_demo "$pid" "$expected"; then
      PID_ENTRIES+=("${pid}:${expected}:${pf}")
    fi
  }

  collect_pid_file "$WS_DIR/state/scopelock.pid" "scopelock"
  if [[ -d "$WS_DIR/state/pids" && ! -L "$WS_DIR/state/pids" ]]; then
    shopt -s nullglob
    for pf in "$WS_DIR/state/pids"/*.pid; do
      collect_pid_file "$pf" ""
    done
    shopt -u nullglob
  fi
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
  if [[ "${#PID_ENTRIES[@]}" -gt 0 ]]; then
    echo "Dry run — would stop demo-started processes (from PID files):"
    for entry in "${PID_ENTRIES[@]}"; do
      pid="${entry%%:*}"
      rest="${entry#*:}"
      exp="${rest%%:*}"
      pf="${rest#*:}"
      echo "  pid=$pid (${exp:-demo}) from $pf"
    done
  else
    echo "Dry run — no running demo-started processes found in PID files."
  fi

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

# 1. Stop only processes recorded in demo PID files.
stop_pid() {
  local pid="$1"
  local expected="$2"
  local pf="$3"
  if ! pid_matches_demo "$pid" "$expected"; then
    return 0
  fi
  echo "Stopping demo process pid=$pid (${expected:-demo}, from $pf)..."
  kill -TERM "$pid" 2>/dev/null || true
  local i
  for i in $(seq 1 30); do
    if ! pid_matches_demo "$pid" "$expected"; then
      return 0
    fi
    sleep 0.15
  done
  if pid_matches_demo "$pid" "$expected"; then
    echo "Force-killing lingering demo process pid=$pid..."
    kill -KILL "$pid" 2>/dev/null || true
  fi
}

if [[ "${#PID_ENTRIES[@]}" -gt 0 ]]; then
  for entry in "${PID_ENTRIES[@]}"; do
    pid="${entry%%:*}"
    rest="${entry#*:}"
    exp="${rest%%:*}"
    pf="${rest#*:}"
    stop_pid "$pid" "$exp" "$pf"
  done
fi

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
