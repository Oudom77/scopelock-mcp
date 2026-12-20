#!/usr/bin/env bash
# Stop the "before" baseline lab namespace started by baseline-up.sh.
# Only the recorded namespace PIDs under <root>/baseline/state/kali are stopped
# (via scripts/mission/kali/lab-down.sh).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$REPO_ROOT/scripts/lib-lab-paths.sh"

lab_validate_root "${SCOPELOCK_MISSION_DIR:-$HOME/.cache/scopelock-mission}" "$REPO_ROOT" 0
MISSION_DIR="$LAB_ROOT"
BASELINE_DIR="$MISSION_DIR/baseline"

[[ -e "$BASELINE_DIR" || -L "$BASELINE_DIR" ]] || exit 0
lab_check_root_dir "$BASELINE_DIR"

STATE_PARENT="$BASELINE_DIR/state"
[[ -e "$STATE_PARENT" || -L "$STATE_PARENT" ]] || exit 0
lab_check_root_dir "$STATE_PARENT"

STATE_DIR="$STATE_PARENT/kali"
[[ -e "$STATE_DIR" || -L "$STATE_DIR" ]] || exit 0
lab_check_root_dir "$STATE_DIR"

"$SCRIPT_DIR/kali/lab-down.sh" "$STATE_DIR"
