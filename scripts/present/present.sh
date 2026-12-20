#!/usr/bin/env bash
set -euo pipefail

present_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
mission_scripts="$present_dir/../mission"
keep=0
demo_args=()
for arg in "$@"; do
  case "$arg" in
    --auto-approve|--offline|--nmap) demo_args+=("$arg") ;;
    --keep) keep=1 ;;
    -h|--help)
      echo 'Usage: scripts/present/present.sh [--auto-approve] [--offline] [--nmap] [--keep]'
      echo 'The timed demo uses Gobuster. --nmap runs the longer nmap demo outside the 60-second budget.'
      echo 'With --keep, retain the isolated Kali lab and its evidence after the demo.'
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

umask 077
# Use a new workspace each time so cleanup cannot affect another mission.
SCOPELOCK_MISSION_DIR="$(mktemp -d /tmp/scopelock-present.XXXXXX)"
export SCOPELOCK_MISSION_DIR
cleanup() {
  local status=$?
  if (( keep )); then
    printf '\nLab and evidence retained in %s\n' "$SCOPELOCK_MISSION_DIR"
    printf 'Clean up with: SCOPELOCK_MISSION_DIR=%q %q --remove-lab\n' \
      "$SCOPELOCK_MISSION_DIR" "$mission_scripts/mission-down.sh"
  elif ! "$mission_scripts/mission-down.sh" --remove-lab; then
    printf 'Cleanup failed. Workspace retained in %s\n' "$SCOPELOCK_MISSION_DIR" >&2
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

python3 -B -u "$present_dir/present.py" "${demo_args[@]}"
