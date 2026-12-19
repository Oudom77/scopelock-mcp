#!/usr/bin/env bash
set -euo pipefail

# Reset a ScopeLock demo lab directory created by scripts/lab-init-fs-git.sh.
# Only acts on a directory containing the .scopelock-lab marker file.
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

if [[ -z "$RAW_ROOT" ]]; then
  echo "error: lab root path required as argument or via SCOPELOCK_LAB_DIR" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
HOME_REAL="$(realpath "${HOME:?HOME must be set}")"
TMP_REAL="$(realpath /tmp)"

if [[ -L "$RAW_ROOT" ]]; then
  echo "error: refusing to reset symlink: $RAW_ROOT" >&2
  exit 1
fi

if [[ ! -d "$RAW_ROOT" ]]; then
  echo "error: lab directory does not exist: $RAW_ROOT" >&2
  exit 1
fi

ROOT="$(realpath "$RAW_ROOT")"
if [[ "$ROOT" != "/" ]]; then
  ROOT="${ROOT%/}"
fi

if [[ "$ROOT" == "/" || "$ROOT" == "$HOME_REAL" || "$ROOT" == "/tmp" || "$ROOT" == "$TMP_REAL" ]]; then
  echo "error: refusing to reset unsafe path: $ROOT" >&2
  exit 1
fi

if [[ "$ROOT" == "$REPO_ROOT" || "$ROOT" == "$REPO_ROOT/"* ]]; then
  echo "error: refusing to reset path inside repository: $ROOT" >&2
  exit 1
fi

if [[ "$ROOT" == "$HOME_REAL/.scopelock" || "$ROOT" == "$HOME_REAL/.scopelock/"* ]]; then
  echo "error: refusing to reset ~/.scopelock path: $ROOT" >&2
  exit 1
fi

if [[ "$ROOT" != "$HOME_REAL/"* && "$ROOT" != "/tmp/"* && "$ROOT" != "$TMP_REAL/"* ]]; then
  echo "error: refusing to reset path outside \$HOME or /tmp: $ROOT" >&2
  exit 1
fi

MARKER="$ROOT/.scopelock-lab"
if [[ -L "$MARKER" || ! -f "$MARKER" ]]; then
  echo "error: refusing to reset directory without .scopelock-lab marker: $ROOT" >&2
  exit 1
fi

CANARY_SIDE_FILE="${ROOT}.canary"
if [[ -d "$CANARY_SIDE_FILE" ]]; then
  echo "error: refusing because canary side path is a directory: $CANARY_SIDE_FILE" >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "Dry run — would remove:"
  echo "  $ROOT"
  if [[ -e "$CANARY_SIDE_FILE" || -L "$CANARY_SIDE_FILE" ]]; then
    echo "  $CANARY_SIDE_FILE"
  fi
  echo "Dry run — would re-run:"
  echo "  $SCRIPT_DIR/lab-init-fs-git.sh $ROOT"
  exit 0
fi

rm -rf "$ROOT"
if [[ -e "$CANARY_SIDE_FILE" || -L "$CANARY_SIDE_FILE" ]]; then
  rm -f "$CANARY_SIDE_FILE"
fi

exec "$SCRIPT_DIR/lab-init-fs-git.sh" "$ROOT"
