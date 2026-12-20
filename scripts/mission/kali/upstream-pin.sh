#!/usr/bin/env bash
# Shared pin verification for the cached upstream MCP-Kali-Server checkout.
# Source this file; it defines verify_kali_upstream <src_dir> <label>.

KALI_UPSTREAM_PIN_FULL="00154c053845b2ec4c3eef49ad09dd9bb2d3b7aa"
_KALI_UPSTREAM_HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

# Return 0 only when <src_dir> is a git checkout at exactly the pinned commit
# with a clean working tree (git status --porcelain empty).
verify_kali_upstream() {
  local src="$1"
  local label="$2"
  local head_full=""
  local upstream_status=""

  if [[ ! -d "$src/.git" ]]; then
    echo "$label: missing cached upstream checkout $src; run $_KALI_UPSTREAM_HELPER_DIR/install.sh first" >&2
    return 1
  fi
  if ! head_full="$(git -C "$src" rev-parse HEAD 2>/dev/null)"; then
    echo "$label: cannot read HEAD of cached upstream checkout $src; refusing to start" >&2
    return 1
  fi
  if [[ "$head_full" != "$KALI_UPSTREAM_PIN_FULL" ]]; then
    echo "$label: cached upstream HEAD $head_full does not match pinned $KALI_UPSTREAM_PIN_FULL; run $_KALI_UPSTREAM_HELPER_DIR/install.sh" >&2
    return 1
  fi
  if ! upstream_status="$(git -C "$src" status --porcelain 2>/dev/null)"; then
    echo "$label: cannot check status of cached upstream checkout $src; refusing to start" >&2
    return 1
  fi
  if [[ -n "$upstream_status" ]]; then
    echo "$label: cached upstream checkout $src is not clean (git status --porcelain is non-empty); refusing to start" >&2
    return 1
  fi
  return 0
}
