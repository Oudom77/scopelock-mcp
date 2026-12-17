#!/usr/bin/env bash
# Run for the GitHub integration PR, with its base branch or commit as $1.
# Keep this diff check separate from future, unrelated Go test runs.
set -euo pipefail
cd "$(dirname "$0")/../.."
base=$(git merge-base "${1:-generic}" HEAD)
paths=$(mktemp)
trap 'rm -f "$paths"' EXIT

# Include committed, staged, unstaged and untracked files. Check both sides
# of renames, including moves from core into an otherwise allowed directory.
git diff --no-renames --name-only -z "$base" -- >"$paths"
git ls-files --others --exclude-standard -z >>"$paths"
status=0
while IFS= read -r -d '' path; do
    case "$path" in
        configs/tools/github/*.json|cmd/mock-github-server/*|docs/*|tests/*) ;;
        *)
            printf 'Unexpected GitHub integration change: %q\n' "$path" >&2
            status=1
            ;;
    esac
done <"$paths"
exit "$status"
