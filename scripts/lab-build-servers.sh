#!/usr/bin/env bash
set -euo pipefail

# Build the real upstream filesystem (Node/TypeScript) and git (Python) MCP
# servers outside the repository from extbench-src/modelcontextprotocol_servers.
# Upstream sources are copied before building and are never modified.

usage() {
  cat <<'EOF'
Usage: scripts/lab-build-servers.sh [<out-dir>]

Builds the upstream filesystem and git MCP servers into <out-dir>
(default: ${SCOPELOCK_LAB_SERVERS:-$HOME/.cache/scopelock-lab/servers}).
Idempotent: rebuilds a server only when its source hash changes or its
build output is missing.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ $# -gt 1 ]]; then
  usage >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
UPSTREAM_LINK="$REPO_ROOT/extbench-src/modelcontextprotocol_servers"

if [[ ! -d "$UPSTREAM_LINK/src/filesystem" || ! -d "$UPSTREAM_LINK/src/git" ]]; then
  echo "error: upstream MCP server sources not found under $UPSTREAM_LINK/src/{filesystem,git}" >&2
  exit 1
fi

UPSTREAM_ROOT="$(realpath "$UPSTREAM_LINK")"
RAW_OUT_DIR="${1:-${SCOPELOCK_LAB_SERVERS:-$HOME/.cache/scopelock-lab/servers}}"
OUT_DIR="$(realpath -m "$RAW_OUT_DIR")"

if [[ -z "$OUT_DIR" || "$OUT_DIR" == "/" || "$OUT_DIR" == "$HOME" || "$OUT_DIR" == "$REPO_ROOT" || "$OUT_DIR" == "$REPO_ROOT/"* ]]; then
  echo "error: refusing unsafe output directory: $OUT_DIR" >&2
  exit 1
fi

for cmd in node npm uv python3 sha256sum find sort; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command not found: $cmd" >&2
    exit 1
  fi
done

hash_paths() {
  local base="$1"
  shift
  (
    cd "$base"
    find "$@" \
      \( -name node_modules -o -name dist -o -name __pycache__ -o -name .venv -o -name .git \) -prune \
      -o -type f -print \
      | LC_ALL=C sort \
      | while IFS= read -r rel; do
          sha256sum "$rel"
        done \
      | sha256sum \
      | awk '{print $1}'
  )
}

FS_HASH_INPUTS=("src/filesystem")
for root_file in package.json package-lock.json .npmrc tsconfig.json; do
  if [[ -f "$UPSTREAM_ROOT/$root_file" ]]; then
    FS_HASH_INPUTS+=("$root_file")
  fi
done

FS_HASH="$(hash_paths "$UPSTREAM_ROOT" "${FS_HASH_INPUTS[@]}")"
GIT_HASH="$(hash_paths "$UPSTREAM_ROOT" "src/git")"

if command -v git >/dev/null 2>&1 && git -C "$UPSTREAM_ROOT" rev-parse HEAD >/dev/null 2>&1; then
  UPSTREAM_COMMIT="$(git -C "$UPSTREAM_ROOT" rev-parse HEAD)"
else
  UPSTREAM_COMMIT="sha256:$(printf '%s\n%s\n' "$FS_HASH" "$GIT_HASH" | sha256sum | awk '{print $1}')"
fi

mkdir -p "$OUT_DIR"

BUILD_INFO="$OUT_DIR/BUILD-INFO.txt"
PREV_FS_HASH=""
PREV_GIT_HASH=""
if [[ -f "$BUILD_INFO" ]]; then
  PREV_FS_HASH="$(awk -F= '$1=="filesystem_source_sha256"{print $2}' "$BUILD_INFO" | tail -n 1)"
  PREV_GIT_HASH="$(awk -F= '$1=="git_source_sha256"{print $2}' "$BUILD_INFO" | tail -n 1)"
fi

NEED_FS=0
if [[ ! -f "$OUT_DIR/filesystem/dist/index.js" || "$PREV_FS_HASH" != "$FS_HASH" ]]; then
  NEED_FS=1
fi

NEED_GIT=0
if [[ ! -x "$OUT_DIR/git-venv/bin/mcp-server-git" || "$PREV_GIT_HASH" != "$GIT_HASH" ]]; then
  NEED_GIT=1
fi

TMP_FS_BUILD=""
TMP_FS_STAGE=""
TMP_GIT_SRC=""
cleanup() {
  if [[ -n "$TMP_FS_BUILD" && -e "$TMP_FS_BUILD" ]]; then
    rm -rf "$TMP_FS_BUILD"
  fi
  if [[ -n "$TMP_FS_STAGE" && -e "$TMP_FS_STAGE" ]]; then
    rm -rf "$TMP_FS_STAGE"
  fi
  if [[ -n "$TMP_GIT_SRC" && -e "$TMP_GIT_SRC" ]]; then
    rm -rf "$TMP_GIT_SRC"
  fi
}
trap cleanup EXIT

if [[ "$NEED_FS" -eq 1 ]]; then
  echo "Building filesystem MCP server into $OUT_DIR/filesystem ..."
  TMP_FS_BUILD="$OUT_DIR/.filesystem-build.$$"
  TMP_FS_STAGE="$OUT_DIR/.filesystem-stage.$$"
  rm -rf "$TMP_FS_BUILD" "$TMP_FS_STAGE"
  mkdir -p "$TMP_FS_BUILD/src"

  for root_file in package.json package-lock.json .npmrc tsconfig.json; do
    if [[ -f "$UPSTREAM_ROOT/$root_file" ]]; then
      cp "$UPSTREAM_ROOT/$root_file" "$TMP_FS_BUILD/$root_file"
    fi
  done
  cp -R "$UPSTREAM_ROOT/src/filesystem" "$TMP_FS_BUILD/src/filesystem"

  (
    cd "$TMP_FS_BUILD"
    npm ci --workspace src/filesystem --ignore-scripts
    npm run build --workspace src/filesystem
  )

  cp -R "$TMP_FS_BUILD/src/filesystem" "$TMP_FS_STAGE"
  cp -R "$TMP_FS_BUILD/node_modules" "$TMP_FS_STAGE/node_modules"
  # Remove workspace symlinks that pointed back into the temporary build tree.
  if [[ -d "$TMP_FS_STAGE/node_modules/@modelcontextprotocol" ]]; then
    find "$TMP_FS_STAGE/node_modules/@modelcontextprotocol" -maxdepth 1 -type l -delete
  fi

  if [[ ! -f "$TMP_FS_STAGE/dist/index.js" ]]; then
    echo "error: filesystem build did not produce dist/index.js" >&2
    exit 1
  fi

  rm -rf "$OUT_DIR/filesystem"
  mv "$TMP_FS_STAGE" "$OUT_DIR/filesystem"
  TMP_FS_STAGE=""
  rm -rf "$TMP_FS_BUILD"
  TMP_FS_BUILD=""
else
  echo "filesystem MCP server is up to date ($OUT_DIR/filesystem)."
fi

if [[ "$NEED_GIT" -eq 1 ]]; then
  echo "Building git MCP server into $OUT_DIR/git-venv ..."
  TMP_GIT_SRC="$OUT_DIR/.git-src-build.$$"
  rm -rf "$TMP_GIT_SRC" "$OUT_DIR/git-venv"
  cp -R "$UPSTREAM_ROOT/src/git" "$TMP_GIT_SRC"

  uv venv "$OUT_DIR/git-venv"
  if uv pip install --offline --python "$OUT_DIR/git-venv/bin/python" "$TMP_GIT_SRC"; then
    echo "Installed mcp-server-git from offline cache."
  else
    echo "Offline install unavailable; installing mcp-server-git from PyPI ..."
    uv pip install --python "$OUT_DIR/git-venv/bin/python" "$TMP_GIT_SRC"
  fi

  rm -rf "$TMP_GIT_SRC"
  TMP_GIT_SRC=""

  if [[ ! -x "$OUT_DIR/git-venv/bin/mcp-server-git" ]]; then
    echo "error: git server build did not produce git-venv/bin/mcp-server-git" >&2
    exit 1
  fi
else
  echo "git MCP server is up to date ($OUT_DIR/git-venv)."
fi

if [[ "$NEED_FS" -eq 1 || "$NEED_GIT" -eq 1 || ! -f "$BUILD_INFO" ]]; then
  FS_PKG_NAME="$(node -p "require('$OUT_DIR/filesystem/package.json').name")"
  FS_PKG_VERSION="$(node -p "require('$OUT_DIR/filesystem/package.json').version")"
  GIT_PKG_VERSION="$("$OUT_DIR/git-venv/bin/python" -c "import importlib.metadata; print(importlib.metadata.version('mcp-server-git'))")"
  NODE_VERSION="$(node --version)"
  NPM_VERSION="$(npm --version)"
  UV_VERSION="$(uv --version)"
  HOST_PYTHON_VERSION="$(python3 --version)"
  VENV_PYTHON_VERSION="$("$OUT_DIR/git-venv/bin/python" --version)"
  BUILT_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  cat >"$BUILD_INFO" <<EOF
built_at=$BUILT_AT
upstream_source=$UPSTREAM_ROOT
upstream_commit=$UPSTREAM_COMMIT
filesystem_package=$FS_PKG_NAME
filesystem_version=$FS_PKG_VERSION
filesystem_source_sha256=$FS_HASH
git_package=mcp-server-git
git_version=$GIT_PKG_VERSION
git_source_sha256=$GIT_HASH
node_version=$NODE_VERSION
npm_version=$NPM_VERSION
uv_version=$UV_VERSION
python_version=$HOST_PYTHON_VERSION
git_venv_python_version=$VENV_PYTHON_VERSION
EOF
fi

echo ""
echo "Build info recorded in: $BUILD_INFO"
echo "Start commands:"
echo "  node $OUT_DIR/filesystem/dist/index.js <root>"
echo "  $OUT_DIR/git-venv/bin/mcp-server-git"
