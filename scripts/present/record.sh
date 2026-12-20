#!/usr/bin/env bash
set -euo pipefail

if (( $# )); then
  echo 'Usage: scripts/present/record.sh'
  [[ $# -eq 1 && ( $1 == -h || $1 == --help ) ]] && exit 0
  exit 2
fi

present_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export SCOPELOCK_PRESENT_ENTRY="$present_dir/present.sh"

umask 077
recordings="${XDG_CACHE_HOME:-$HOME/.cache}/scopelock-present/recordings"
mkdir -p -- "$recordings"
recording="$(mktemp -d "$recordings/$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
timing="$recording/timing"
typescript="$recording/typescript"
if SHELL=/bin/bash script -q -e -T "$timing" -c 'exec "$SCOPELOCK_PRESENT_ENTRY" --auto-approve' "$typescript" </dev/null; then
  printf '\nReplay the recording with:\n  scriptreplay -m 2 %q %q\n' "$timing" "$typescript"
else
  status=$?
  printf '\nRecording failed (exit %s). Diagnostic output is in %s\n' "$status" "$recording" >&2
  exit "$status"
fi
