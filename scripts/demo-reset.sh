#!/usr/bin/env bash
set -euo pipefail

# Reset a ScopeLock demo lab directory created by scripts/lab-init-fs-git.sh.
# Only acts on a directory containing the .scopelock-lab marker file whose
# ancestor chain AND root directory satisfy the lab path invariants
# (see scripts/lib-lab-paths.sh).
# Never touches server builds, the repository, ~/.scopelock, secrets/, or state/.

usage() {
  cat <<'EOF'
Usage: scripts/demo-reset.sh [--dry-run] [<root>]

Removes an initialized lab directory (identified by <root>/.scopelock-lab)
and its <root>.canary side file, then re-runs scripts/lab-init-fs-git.sh.
Defaults <root> to $SCOPELOCK_LAB_DIR if omitted.

Options:
  --dry-run   List what would be removed without making any changes.
EOF
}

DRY_RUN=0
RAW_ROOT=""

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
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [[ -n "$RAW_ROOT" ]]; then
        echo "error: too many arguments" >&2
        usage >&2
        exit 2
      fi
      RAW_ROOT="$1"
      shift
      ;;
  esac
done

if [[ -z "$RAW_ROOT" ]]; then
  RAW_ROOT="${SCOPELOCK_LAB_DIR:-}"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$SCRIPT_DIR/lib-lab-paths.sh"

# Validate path safety and every ancestor from base (exclusive) to parent (inclusive).
lab_validate_root "$RAW_ROOT" "$REPO_ROOT" 1
ROOT="$LAB_ROOT"
PARENT="$LAB_PARENT"

# Require the root itself to be a real directory owned by the current uid with
# no group/other write before cd -P.
lab_check_root_dir "$ROOT"

MARKER="$ROOT/.scopelock-lab"
if [[ -L "$MARKER" || ! -f "$MARKER" ]]; then
  echo "error: refusing to reset directory without .scopelock-lab marker: $ROOT" >&2
  exit 1
fi

UID_NOW="$(id -u)"
PINNED_ROOT_DEVINO="$(stat -c '%d:%i' "$ROOT")"
PINNED_PARENT_DEVINO="$(stat -c '%d:%i' "$PARENT")"
ROOT_BASE="$(basename "$ROOT")"
CANARY_BASE="${ROOT_BASE}.canary"
CANARY_SIDE_FILE="$PARENT/$CANARY_BASE"

HAS_CANARY=0
if [[ -L "$CANARY_SIDE_FILE" ]]; then
  echo "error: refusing symlink canary side file: $CANARY_SIDE_FILE" >&2
  exit 1
fi
if [[ -e "$CANARY_SIDE_FILE" ]]; then
  if [[ ! -f "$CANARY_SIDE_FILE" ]]; then
    echo "error: refusing non-regular canary side file: $CANARY_SIDE_FILE" >&2
    exit 1
  fi
  if [[ "$(stat -c '%u' "$CANARY_SIDE_FILE")" != "$UID_NOW" ]]; then
    echo "error: refusing canary side file not owned by current user: $CANARY_SIDE_FILE" >&2
    exit 1
  fi
  HAS_CANARY=1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry run — would remove:"
  echo "  $ROOT"
  if [[ "$HAS_CANARY" -eq 1 ]]; then
    echo "  $CANARY_SIDE_FILE"
  fi
  echo "Dry run — would re-run:"
  echo "  $SCRIPT_DIR/lab-init-fs-git.sh $ROOT"
  exit 0
fi

# Pin the lab root as cwd, verify its dev:ino and marker relative to '.', and
# remove contents relative to '.' without crossing mount points (-xdev).
cd -P -- "$ROOT"
CUR_DEVINO="$(stat -c '%d:%i' .)"
if [[ "$CUR_DEVINO" != "$PINNED_ROOT_DEVINO" ]]; then
  echo "error: lab root changed before deletion (expected $PINNED_ROOT_DEVINO, got $CUR_DEVINO)" >&2
  exit 1
fi
if [[ ! -f ./.scopelock-lab || -L ./.scopelock-lab ]]; then
  echo "error: .scopelock-lab marker missing or symlinked inside pinned lab root" >&2
  exit 1
fi

find . -mindepth 1 -xdev -delete

# Return to the parent directory, verify it matches the pinned parent dev:ino,
# re-check the basename dev:ino, and rmdir the now-empty lab root.
cd -P -- ..
CUR_PARENT_DEVINO="$(stat -c '%d:%i' .)"
if [[ "$CUR_PARENT_DEVINO" != "$PINNED_PARENT_DEVINO" ]]; then
  echo "error: parent directory changed during reset (expected $PINNED_PARENT_DEVINO, got $CUR_PARENT_DEVINO)" >&2
  exit 1
fi
if [[ -L "./$ROOT_BASE" || ! -d "./$ROOT_BASE" ]]; then
  echo "error: lab root entry changed to symlink or non-directory before rmdir: $ROOT_BASE" >&2
  exit 1
fi
BASE_DEVINO="$(stat -c '%d:%i' "./$ROOT_BASE")"
if [[ "$BASE_DEVINO" != "$PINNED_ROOT_DEVINO" ]]; then
  echo "error: lab root dev:ino changed before rmdir (expected $PINNED_ROOT_DEVINO, got $BASE_DEVINO)" >&2
  exit 1
fi
rmdir -- "./$ROOT_BASE"

# Remove canary side file only if it is a regular file (not a symlink), owned by
# the current user, in the same pinned parent directory.
refuse_canary_after_rmdir() {
  local reason="$1"
  echo "error: $reason: $CANARY_SIDE_FILE" >&2
  echo "note: lab directory $ROOT was already removed; inspect/remove $CANARY_SIDE_FILE manually, then re-initialize with:" >&2
  echo "  $SCRIPT_DIR/lab-init-fs-git.sh $ROOT" >&2
  exit 1
}

if [[ -L "./$CANARY_BASE" ]]; then
  refuse_canary_after_rmdir "refusing to remove symlink canary side file"
fi
if [[ -e "./$CANARY_BASE" ]]; then
  if [[ ! -f "./$CANARY_BASE" ]]; then
    refuse_canary_after_rmdir "refusing to remove non-regular canary side file"
  fi
  if [[ "$(stat -c '%u' "./$CANARY_BASE")" != "$UID_NOW" ]]; then
    refuse_canary_after_rmdir "refusing to remove canary side file not owned by current user"
  fi
  rm -f -- "./$CANARY_BASE"
fi

exec "$SCRIPT_DIR/lab-init-fs-git.sh" "$ROOT"
