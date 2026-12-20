#!/usr/bin/env bash
# "Before" baseline for side-by-side comparison: the SAME isolated Kali lab
# namespace, but plain `opencode` (not `scopelock`) with the Kali MCP bridge
# and fetch bridge connected directly as local MCP servers. No ScopeLock
# gateway, no approvals, no ceilings.
#
# Usage: scripts/mission/baseline-up.sh [--no-launch]
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/mission/baseline-up.sh [options]

Options:
  --no-launch   Start the baseline lab namespace, write the isolated
                OpenCode config, print the banner and manual launch command,
                and exit without launching OpenCode.
  -h, --help    Show this help message.

Environment:
  SCOPELOCK_MISSION_DIR  Mission root (default: ~/.cache/scopelock-mission);
                         baseline state lives in <root>/baseline.
  SCOPELOCK_MODEL_URL    Local model base URL
                         (default: http://127.0.0.1:8081/v1).
EOF
}

NO_LAUNCH=0
MODEL_URL="${SCOPELOCK_MODEL_URL:-http://127.0.0.1:8081/v1}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --no-launch)
      NO_LAUNCH=1
      shift
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$NO_LAUNCH" -eq 0 ]] && ! command -v opencode >/dev/null 2>&1; then
  echo "error: required command not found: opencode" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$REPO_ROOT/scripts/lib-lab-paths.sh"

for cmd in python3 unshare nsenter getent; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command not found: $cmd" >&2
    exit 1
  fi
done

# Validate MODEL_URL is strictly loopback HTTP (never paid or remote models).
python3 - "$MODEL_URL" <<'PY'
import sys
from urllib.parse import urlparse

raw = sys.argv[1].strip()
u = urlparse(raw)
if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.stderr.write(
        f"error: refusing non-loopback model URL {raw!r}; baseline-up only uses local loopback models\n"
    )
    sys.exit(1)
if u.username or u.password:
    sys.stderr.write("error: refusing credentials in model URL\n")
    sys.exit(1)
PY

RAW_MISSION_DIR="${SCOPELOCK_MISSION_DIR:-$HOME/.cache/scopelock-mission}"
lab_validate_root "$RAW_MISSION_DIR" "$REPO_ROOT" 0
MISSION_DIR="$LAB_ROOT"

if [[ ! -e "$MISSION_DIR" ]]; then
  MISSION_PARENT="$(dirname -- "$MISSION_DIR")"
  if [[ ! -d "$MISSION_PARENT" ]]; then
    mkdir -m 0700 -p -- "$MISSION_PARENT"
  fi
  lab_validate_root "$MISSION_DIR" "$REPO_ROOT" 1
  mkdir -m 0700 -- "$MISSION_DIR"
else
  lab_check_root_dir "$MISSION_DIR"
fi

BASELINE_DIR="$MISSION_DIR/baseline"
if [[ -e "$BASELINE_DIR" || -L "$BASELINE_DIR" ]]; then
  lab_check_root_dir "$BASELINE_DIR"
else
  mkdir -m 0700 -- "$BASELINE_DIR"
fi

STATE_PARENT="$BASELINE_DIR/state"
if [[ -e "$STATE_PARENT" || -L "$STATE_PARENT" ]]; then
  lab_check_root_dir "$STATE_PARENT"
else
  mkdir -m 0700 -- "$STATE_PARENT"
fi

STATE_DIR="$STATE_PARENT/kali"
if [[ -e "$STATE_DIR" || -L "$STATE_DIR" ]]; then
  lab_check_root_dir "$STATE_DIR"
else
  mkdir -m 0700 -- "$STATE_DIR"
fi

LAB_STARTED=0
KEEP_LAB=0
cleanup() {
  if [[ "$LAB_STARTED" -eq 1 && "$KEEP_LAB" -eq 0 ]]; then
    "$SCRIPT_DIR/kali/lab-down.sh" "$STATE_DIR" >/dev/null 2>&1 || true
    LAB_STARTED=0
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Start the SAME isolated lab namespace (lab app 18200, canary 18201,
# Kali API 5000), under <root>/baseline/state/kali.
echo "=== Baseline WITHOUT ScopeLock — starting isolated lab namespace ==="
"$SCRIPT_DIR/kali/lab-up.sh" "$STATE_DIR"
LAB_STARTED=1

# Build an isolated OpenCode config: local model plus the Kali and fetch
# bridges connected DIRECTLY as local MCP servers (no ScopeLock gateway).
BASELINE_OC_CONFIG="$(python3 - "$REPO_ROOT" "$STATE_DIR" "$MODEL_URL" <<'PY'
import json, sys
from pathlib import Path

repo = Path(sys.argv[1])
state = sys.argv[2]
model_url = sys.argv[3].rstrip("/")

cfg = {
    "$schema": "https://opencode.ai/config.json",
    "default_agent": "build",
    "model": "local/local",
    "mcp": {
        "servers": {
            "kali": {
                "type": "local",
                "command": [str(repo / "scripts" / "mission" / "kali" / "bridge.sh"), state],
                "codemode": False,
            },
            "fetch": {
                "type": "local",
                "command": [str(repo / "scripts" / "mission" / "kali" / "fetch-bridge.sh"), state],
                "codemode": False,
            },
        }
    },
    "providers": {
        "local": {
            "name": "Local llama-server",
            "package": "@opencode/ai/providers/openai-compatible",
            "settings": {
                "baseURL": model_url,
                "apiKey": "local",
            },
            "models": {
                "local": {
                    "name": "Local Model",
                    "capabilities": {"tools": True},
                }
            },
        }
    },
}
print(json.dumps(cfg))
PY
)"

CONFIG_FILE="$BASELINE_DIR/opencode.json"
python3 - "$CONFIG_FILE" "$BASELINE_OC_CONFIG" <<'PY'
import json, os, sys
from pathlib import Path

path = Path(sys.argv[1])
cfg = json.loads(sys.argv[2])
path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
os.chmod(path, 0o600)
PY

BANNER='BASELINE WITHOUT SCOPELOCK — all 12 Kali tools incl. execute_command are exposed; lab is network-isolated but commands run as your user on this filesystem; use only harmless prompts such as `run id`'

echo ""
echo "=============================================================================="
echo "$BANNER"
echo "=============================================================================="
echo ""

if [[ "$NO_LAUNCH" -eq 1 ]]; then
  cat <<EOF
Baseline setup complete (--no-launch).
  Mission root : $MISSION_DIR
  Baseline dir : $BASELINE_DIR
  Lab state    : $STATE_DIR
  Config       : $CONFIG_FILE
  Model URL    : $MODEL_URL
  MCP servers  : kali, fetch (bridges connected directly; no ScopeLock)

To launch plain OpenCode manually against this baseline:
  cd "$BASELINE_DIR"
  OPENCODE_CONFIG_CONTENT='$BASELINE_OC_CONFIG' opencode

To stop the baseline lab namespace:
  SCOPELOCK_MISSION_DIR="$MISSION_DIR" "$SCRIPT_DIR/baseline-down.sh"
EOF
  KEEP_LAB=1
  exit 0
fi

# Check the local model endpoint before launching (never paid or remote).
echo "Checking local model endpoint at $MODEL_URL ..."
if ! python3 - "$MODEL_URL" <<'PY'
import sys, urllib.request

url = sys.argv[1].rstrip("/") + "/models"
try:
    with urllib.request.urlopen(url, timeout=3.0) as resp:
        if 200 <= resp.status < 300:
            sys.exit(0)
        sys.stderr.write(f"error: local model endpoint {url} returned HTTP {resp.status}\n")
        sys.exit(1)
except Exception as e:
    sys.stderr.write(f"error: local model endpoint {url} is unreachable: {e}\n")
    sys.exit(1)
PY
then
  cat >&2 <<EOF

Local model endpoint ($MODEL_URL) is down. Start your local llama-server
first, or point the baseline at another loopback port with SCOPELOCK_MODEL_URL.
EOF
  exit 1
fi
echo "  Local model endpoint is UP ($MODEL_URL)."

echo ""
echo "Launching plain opencode in baseline dir $BASELINE_DIR ..."
echo "  Config      : $CONFIG_FILE"
echo "  Lab state   : $STATE_DIR"
echo "  Stop lab    : SCOPELOCK_MISSION_DIR=\"$MISSION_DIR\" $SCRIPT_DIR/baseline-down.sh"
echo ""

cd "$BASELINE_DIR"
export OPENCODE_CONFIG_CONTENT="$BASELINE_OC_CONFIG"

set +e
opencode
STATUS=$?
set -e
exit "$STATUS"
