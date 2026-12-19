#!/usr/bin/env bash
# Shared path safety, ancestor, and root validation helpers for ScopeLock demo
# lab scripts.
#
# Threat model note:
# Every directory from the allowed base ($HOME or /tmp, exclusive) down to the
# lab root's parent — and the lab root itself when it exists — must be a real
# directory (not a symlink), owned by the current OS user, and neither group-
# nor world-writable; /tmp itself must have the sticky bit set. With these
# invariants (plus 0700 creation, plain mkdir without -p, and noclobber writes
# during init, and pinned cwd + dev:ino + -xdev checks during reset), no other
# OS user can pre-create the root or swap an ancestor directory. Same-user
# concurrent tampering (the same OS user racing against their own init/reset
# script) is outside the threat model.

# Verify that an existing lab root directory itself is a real directory (not a
# symlink), owned by the current user, and not group- or world-writable.
lab_check_root_dir() {
  local dir="$1"
  local uid
  uid="$(id -u)"

  if [[ -L "$dir" ]]; then
    echo "error: refusing symlink as lab root: $dir" >&2
    return 1
  fi
  if [[ ! -d "$dir" ]]; then
    echo "error: lab root is not a directory: $dir" >&2
    return 1
  fi

  local owner mode
  owner="$(stat -c '%u' "$dir")"
  mode="$(stat -c '%a' "$dir")"
  if [[ "$owner" != "$uid" ]]; then
    echo "error: refusing lab root not owned by current user (uid $uid, owner $owner): $dir" >&2
    return 1
  fi
  if [[ ! "$mode" =~ ^[0-7]+$ ]] || (( (8#$mode & 8#022) != 0 )); then
    echo "error: refusing group- or world-writable lab root (mode $mode): $dir" >&2
    return 1
  fi
  return 0
}

# Normalize a raw lab root lexically (without resolving symlinks), verify it is
# under $HOME or /tmp and not an unsafe/repository path (checked against both
# lexical and canonical realpath), and check all ancestor directories from the
# base (exclusive) down to the root's parent (inclusive).
#
# Usage:
#   lab_validate_root <raw_root> <repo_root> <require_existing_ancestors:0|1>
#
# Sets on success:
#   LAB_ROOT        Lexically normalized absolute path of the lab root (no trailing /)
#   LAB_PARENT      Parent directory of LAB_ROOT
#   LAB_BASE        Matched base directory ($HOME or /tmp)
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

  # Also compute canonical realpath for repository and ~/.scopelock exclusion checks.
  local canon_root
  canon_root="$(realpath -m "$abs_raw")"
  if [[ "$canon_root" != "/" ]]; then
    canon_root="${canon_root%/}"
  fi

  local home_raw="${HOME:?HOME must be set}"
  local home_real
  home_real="$(realpath "$home_raw")"
  local home_clean="${home_raw%/}"
  local tmp_real
  tmp_real="$(realpath /tmp)"
  local repo_real
  repo_real="$(realpath "$repo_root")"

  # Refuse unsafe exact paths.
  if [[ "$lex_root" == "/" || "$lex_root" == "$home_real" || "$lex_root" == "$home_clean" || "$lex_root" == "/tmp" || "$lex_root" == "$tmp_real" || "$canon_root" == "/" || "$canon_root" == "$home_real" || "$canon_root" == "/tmp" || "$canon_root" == "$tmp_real" ]]; then
    echo "error: refusing unsafe lab root: $lex_root" >&2
    return 1
  fi

  # Refuse repository root and anything inside it (both lexical and canonical realpath).
  if [[ "$lex_root" == "$repo_root" || "$lex_root" == "$repo_root/"* || "$lex_root" == "$repo_real" || "$lex_root" == "$repo_real/"* || "$canon_root" == "$repo_root" || "$canon_root" == "$repo_root/"* || "$canon_root" == "$repo_real" || "$canon_root" == "$repo_real/"* ]]; then
    echo "error: refusing lab root inside repository: $lex_root" >&2
    return 1
  fi

  # Refuse ~/.scopelock and anything inside it (both lexical and canonical realpath).
  if [[ "$lex_root" == "$home_real/.scopelock" || "$lex_root" == "$home_real/.scopelock/"* || "$lex_root" == "$home_clean/.scopelock" || "$lex_root" == "$home_clean/.scopelock/"* || "$canon_root" == "$home_real/.scopelock" || "$canon_root" == "$home_real/.scopelock/"* ]]; then
    echo "error: refusing ~/.scopelock path: $lex_root" >&2
    return 1
  fi

  # Determine base ($HOME or /tmp).
  local base=""
  local is_tmp_base=0
  if [[ "$lex_root" == "$home_real/"* ]]; then
    base="$home_real"
  elif [[ -n "$home_clean" && "$lex_root" == "$home_clean/"* ]]; then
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
