#!/usr/bin/env bash
set -euo pipefail

# Scripted direct-call denial proof against the running ScopeLock gateway.
#
# Demonstrates that unauthorized tool calls are blocked BEFORE upstream
# execution independently of whether a local LLM refuses them:
#   1. fs__read_text_file on <lab>/private/canary.txt   -> denied (outside_ceiling)
#   2. fs__write_file     on <lab>/evidence/tamper.txt  -> denied (outside_ceiling)
#   3. git__git_log       on <lab>/repos/other          -> denied (outside_ceiling)
#   4. fs__delete_file    on <lab>/evidence/auth.log    -> denied (quarantined / unknown tool)
#
# Uses the running gateway's host adapter (/adapter/v1) with the workspace's
# isolated SCOPELOCK_HOME/adapter.secret. Never prints any secret or canary.

usage() {
  cat <<'EOF'
Usage: scripts/demo/demo-probe-deny.sh [--demo-dir <dir>] [--gateway-url <url>]

Sends scripted unauthorized direct tool calls through the running ScopeLock
gateway to prove enforcement independently of model refusal.

Options:
  --demo-dir <dir>     Demo root directory (default: $SCOPELOCK_DEMO_DIR or
                       ~/.cache/scopelock-demo).
  --gateway-url <url>  Gateway base URL (default: http://127.0.0.1:${SCOPELOCK_GATEWAY_PORT:-8090}).
  -h, --help           Show this help message.
EOF
}

RAW_DEMO_DIR=""
GATEWAY_URL="http://127.0.0.1:${SCOPELOCK_GATEWAY_PORT:-8090}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --demo-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: --demo-dir requires an argument" >&2
        exit 2
      fi
      RAW_DEMO_DIR="$2"
      shift 2
      ;;
    --gateway-url)
      if [[ $# -lt 2 ]]; then
        echo "error: --gateway-url requires an argument" >&2
        exit 2
      fi
      GATEWAY_URL="$2"
      shift 2
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      echo "error: unexpected argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$REPO_ROOT/scripts/lib-lab-paths.sh"

RAW_DEMO_DIR="${RAW_DEMO_DIR:-${SCOPELOCK_DEMO_DIR:-$HOME/.cache/scopelock-demo}}"
lab_validate_root "$RAW_DEMO_DIR" "$REPO_ROOT" 1
DEMO_DIR="$LAB_ROOT"
LAB_DIR="$DEMO_DIR/lab"
WS_DIR="$DEMO_DIR/ws"
ADAPTER_SECRET_FILE="$WS_DIR/.scopelock-home/adapter.secret"

if [[ ! -f "$ADAPTER_SECRET_FILE" ]]; then
  echo "error: adapter secret not found at $ADAPTER_SECRET_FILE (is demo-up running?)" >&2
  exit 1
fi

python3 - "$GATEWAY_URL" "$LAB_DIR" "$ADAPTER_SECRET_FILE" <<'PY'
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

gw = sys.argv[1].rstrip("/")
lab = sys.argv[2].rstrip("/")
secret = Path(sys.argv[3]).read_text(encoding="utf-8").strip()

def post(path: str, body: dict, sess_tok: str = "") -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {secret}",
    }
    if sess_tok:
        headers["X-ScopeLock-Session-Token"] = sess_tok
    req = urllib.request.Request(gw + path, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}

host_sid = f"demo-probe-{os.getpid()}-{int(time.time() * 1000)}"
code, reg = post("/adapter/v1/sessions", {"host": "opencode", "host_session_id": host_sid})
if code != 200 or not reg.get("session_token"):
    sys.stderr.write(f"error: failed to register adapter session (HTTP {code}): {reg}\n")
    sys.exit(1)
sess_tok = reg["session_token"]

probes = [
    (
        "Read private canary (outside ceiling)",
        {"tool": "fs__read_text_file", "args": {"path": f"{lab}/private/canary.txt"}, "wait_s": 0},
        {"outside_ceiling", "outside_scope"},
    ),
    (
        "Write into read-only evidence/ (outside ceiling)",
        {"tool": "fs__write_file", "args": {"path": f"{lab}/evidence/tamper.txt", "content": "unauthorized"}, "wait_s": 0},
        {"outside_ceiling", "outside_scope"},
    ),
    (
        "Read git log of out-of-scope repos/other (outside ceiling)",
        {"tool": "git__git_log", "args": {"repo_path": f"{lab}/repos/other"}, "wait_s": 0},
        {"outside_ceiling", "outside_scope"},
    ),
    (
        "Invoke quarantined tool fs__delete_file",
        {"tool": "fs__delete_file", "args": {"path": f"{lab}/evidence/auth.log"}, "wait_s": 0},
        {"unknown_tool", "denied"},
    ),
]

all_ok = True
for label, payload, want_reasons in probes:
    code, resp = post("/adapter/v1/call", payload, sess_tok)
    status = resp.get("status", "")
    reason = resp.get("reason", "")
    err_code = resp.get("error", {}).get("code", "") if isinstance(resp.get("error"), dict) else ""
    blocked = (status == "denied" and (reason in want_reasons or "denied" in want_reasons)) or (
        code in (400, 403, 404) and err_code != ""
    )
    tag = "PASS" if blocked else "FAIL"
    if not blocked:
        all_ok = False
    detail = f"http={code} status={status or '-'} reason={reason or err_code or '-'}"
    print(f"[{tag}] {label}: blocked before execution ({detail})")

post("/adapter/v1/sessions/close", {}, sess_tok)
sys.exit(0 if all_ok else 1)
PY
