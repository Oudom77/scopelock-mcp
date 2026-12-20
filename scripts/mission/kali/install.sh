#!/usr/bin/env bash
# Install the real upstream MCP-Kali-Server (pinned commit) plus a pinned venv.
# Never modifies the upstream files; everything lives under ~/.cache/scopelock-lab/kali.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CACHE_ROOT="${SCOPELOCK_KALI_CACHE:-$(getent passwd "$(id -u)" | cut -d: -f6)/.cache/scopelock-lab/kali}"
REPO_URL="https://github.com/Wh0am123/MCP-Kali-Server.git"
PIN_SHORT="00154c0"
PIN_FULL="00154c053845b2ec4c3eef49ad09dd9bb2d3b7aa"

SRC="$CACHE_ROOT/src"
VENV="$CACHE_ROOT/venv"

mkdir -p "$CACHE_ROOT"

if [[ ! -d "$SRC/.git" ]]; then
  rm -rf "$SRC"
  git clone --quiet "$REPO_URL" "$SRC"
fi

git -C "$SRC" fetch --quiet origin "$PIN_SHORT" 2>/dev/null || true
if ! git -C "$SRC" cat-file -e "${PIN_FULL}^{commit}" 2>/dev/null; then
  git -C "$SRC" fetch --quiet origin "+refs/heads/*:refs/remotes/origin/*" || true
fi
git -C "$SRC" checkout --quiet --detach "$PIN_SHORT" 2>/dev/null \
  || git -C "$SRC" checkout --quiet --detach "$PIN_FULL"
HEAD_FULL="$(git -C "$SRC" rev-parse HEAD)"
if [[ "$HEAD_FULL" != "$PIN_FULL" ]]; then
  echo "install.sh: HEAD $HEAD_FULL does not match pinned $PIN_FULL" >&2
  exit 1
fi
if ! UPSTREAM_STATUS="$(git -C "$SRC" status --porcelain)"; then
  echo "install.sh: cannot check status of cached upstream checkout $SRC" >&2
  exit 1
fi
if [[ -n "$UPSTREAM_STATUS" ]]; then
  echo "install.sh: cached upstream checkout $SRC is not clean (git status --porcelain is non-empty); refusing to continue" >&2
  exit 1
fi
echo "$HEAD_FULL" > "$CACHE_ROOT/UPSTREAM_COMMIT"
echo "upstream commit: $HEAD_FULL"

if [[ ! -x "$VENV/bin/python" ]]; then
  python3 -m venv "$VENV"
fi

"$VENV/bin/pip" install --quiet --disable-pip-version-check --require-hashes \
  --requirement "$SCRIPT_DIR/requirements.lock"

"$VENV/bin/python" -c 'import importlib.metadata as m; import flask, mcp, requests; from mcp.server.fastmcp import FastMCP; print("venv ok:", m.version("flask"), m.version("requests"), m.version("mcp"))'
echo "installed: $SRC ($HEAD_FULL), venv: $VENV"
