#!/usr/bin/env bash
# Shared path safety and ancestor validation helpers for ScopeLock demo lab scripts.
#
# Threat model note:
# Every directory from the allowed base ($HOME or /tmp, exclusive) down to the
# lab root's parent must be a real directory (not a symlink), owned by the
# current user, and neither group- nor world-writable; /tmp itself must have
# the sticky bit set. With this invariant, no other OS user can swap an
# ancestor directory between validation and use. Same-user concurrent tampering
# (the same OS user racing against their own reset/init script) is outside the
# threat model.

# Normalize a raw lab root lexically (without resolving symlinks), verify it is
# under $HOME or /tmp and not an unsafe/repository path, and check all ancestor
# directories from the base (exclusive) down to the root's parent (inclusive).
#
# Usage:
#   lab_validate_root <raw_root> <repo_root> <require_existing_ancestors:0|1>
#
# Sets on success:
#   LAB_ROOT        Lexically normalized absolute path of the lab root (no trailing /)
#   LAB_PARENT      Parent directory of LAB_ROOT
#   LAB_BASE        Matched base directory ($HOME realpath or /tmp)
lab_validate_root() {
  local raw_root="$1"
  local repo_root="$2"
  local require_existing="${3:-1}"

  if [[ -z "$raw_root" ]]; then
    echo "error: lab root path required as argument or via SCOPELOCK_LAB_DIR" >&2
    return 1
  fi

  # Reject '..' path traversal segments before any lexical normalization so
  # symlinked components followed by '..' cannot hide behind lexical collapse.
  if [[ "$raw_root" == ".." || "$raw_root" == "../"* || "$raw_root" == *"/.." || "$raw_root" == *"/../"* ]]; then
    echo "error: refusing lab root containing '..' path traversal: $raw_root" >&2
    return 1
  fi

  local abs_raw="$raw_root"
  if [[ "$abs_raw" != /* ]]; then
    abs_raw="$(pwd -P)/$abs_raw"
  fi

  # Lexical normalization only (-s does not resolve symlinks).
  local lex_root
  lex_root="$(realpath -s -m "$abs_raw")"
  if [[ "$lex_root" != "/" ]]; then
    lex_root="${lex_root%/}"
  fi

  local home_raw="${HOME:?HOME must be set}"
  local home_real
  home_real="$(realpath "$home_raw")"
  local home_clean="${home_raw%/}"
  local tmp_real
  tmp_real="$(realpath /tmp)"

  # Refuse unsafe exact paths.
  if [[ "$lex_root" == "/" || "$lex_root" == "$home_real" || "$lex_root" == "$home_clean" || "$lex_root" == "/tmp" || "$lex_root" == "$tmp_real" ]]; then
    echo "error: refusing unsafe lab root: $lex_root" >&2
    return 1
  fi

  # Refuse repository root and anything inside it.
  if [[ "$lex_root" == "$repo_root" || "$lex_root" == "$repo_root/"* ]]; then
    echo "error: refusing lab root inside repository: $lex_root" >&2
    return 1
  fi

  # Refuse ~/.scopelock and anything inside it.
  if [[ "$lex_root" == "$home_real/.scopelock" || "$lex_root" == "$home_real/.scopelock/"* || "$lex_root" == "$home_clean/.scopelock" || "$lex_root" == "$home_clean/.scopelock/"* ]]; then
    echo "error: refusing ~/.scopelock path: $lex_root" >&2
    return 1
  fi

  # Determine base ($HOME or /tmp).
  local base=""
  local is_tmp_base=0
  if [[ "$lex_root" == "$home_real/"* ]]; then
    base="$home_real"
  elif [[ -n "$home_clean" && "$lex_root" == "$home_clean/"* ]]; then
    # If $HOME itself is a symlink, verify prefix matches cleanly without hiding
    # any symlink below $HOME.
    base="$home_clean"
  elif [[ "$lex_root" == "/tmp/"* ]]; then
    base="/tmp"
    is_tmp_base=1
  elif [[ "$lex_root" == "$tmp_real/"* ]]; then
    base="$tmp_real"
    is_tmp_base=1
  else
    echo "error: refusing lab root outside \$HOME or /tmp: $lex_root" >&2
    return 1
  fi

  # /tmp itself must have the sticky bit set.
  if [[ "$is_tmp_base" -eq 1 ]]; then
    local tmp_mode
    tmp_mode="$(stat -L -c '%a' "$base")"
    if [[ ! "$tmp_mode" =~ ^[0-7]+$ ]] || (( (8#$tmp_mode & 8#1000) == 0 )); then
      echo "error: refusing lab under $base: sticky bit is not set (mode $tmp_mode)" >&2
      return 1
    fi
  fi

  local parent
  parent="$(dirname "$lex_root")"

  # Walk every directory from base (exclusive) down to parent (inclusive).
  if [[ "$parent" != "$base" ]]; then
    local rel="${parent#"$base"/}"
    local cur="$base"
    local uid
    uid="$(id -u)"
    local IFS='/'
    local -a parts
    read -r -a parts <<<"$rel"
    local comp
    for comp in "${parts[@]}"; do
      [[ -z "$comp" ]] && continue
      cur="$cur/$comp"
      if [[ -L "$cur" ]]; then
        echo "error: refusing symlinked ancestor directory: $cur" >&2
        return 1
      fi
      if [[ ! -e "$cur" ]]; then
        if [[ "$require_existing" -eq 1 ]]; then
          echo "error: ancestor directory does not exist: $cur" >&2
          return 1
        fi
        # Remaining components do not exist yet; caller will create and re-check.
        break
      fi
      if [[ ! -d "$cur" ]]; then
        echo "error: ancestor path is not a directory: $cur" >&2
        return 1
      fi
      local owner mode
      owner="$(stat -c '%u' "$cur")"
      mode="$(stat -c '%a' "$cur")"
      if [[ "$owner" != "$uid" ]]; then
        echo "error: refusing ancestor directory not owned by current user (uid $uid, owner $owner): $cur" >&2
        return 1
      fi
      if [[ ! "$mode" =~ ^[0-7]+$ ]] || (( (8#$mode & 8#022) != 0 )); then
        echo "error: refusing group- or world-writable ancestor directory (mode $mode): $cur" >&2
        return 1
      fi
    done
  fi

  LAB_ROOT="$lex_root"
  LAB_PARENT="$parent"
  LAB_BASE="$base"
  return 0
}

# Create any missing ancestor directories from LAB_BASE (exclusive) down to
# LAB_PARENT (inclusive) with mode 0755 (never following symlinks), then
# re-validate the entire ancestor chain with require_existing=1.
lab_ensure_ancestors() {
  local repo_root="$1"
  if [[ "$LAB_PARENT" != "$LAB_BASE" ]]; then
    local rel="${LAB_PARENT#"$LAB_BASE"/}"
    local cur="$LAB_BASE"
    local IFS='/'
    local -a parts
    read -r -a parts <<<"$rel"
    local comp
    for comp in "${parts[@]}"; do
      [[ -z "$comp" ]] && continue
      cur="$cur/$comp"
      if [[ -L "$cur" ]]; then
        echo "error: refusing symlinked ancestor directory: $cur" >&2
        return 1
      fi
      if [[ ! -e "$cur" ]]; then
        mkdir -m 0755 -- "$cur"
      fi
    done
  fi
  lab_validate_root "$LAB_ROOT" "$repo_root" 1
}
