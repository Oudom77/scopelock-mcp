#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
log="$(mktemp)"
trap 'rm -f -- "$log"' EXIT

status=0
SCOPELOCK_MISSION_OFFLINE=1 go test -v -count=1 -run TestMissionOfflineAttenuationKali ./tests/realtools/ >"$log" 2>&1 || status=$?
cat -- "$log"
awk '
    $1 == "---" && $3 ~ /^TestMissionOfflineAttenuationKali\// {
        sub(/:$/, "", $2)
        sub(/^[^/]+\//, "", $3)
        print $2, $3
    }
' "$log"
exit "$status"
