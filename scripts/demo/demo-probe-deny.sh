#!/usr/bin/env bash
set -euo pipefail

# Scripted direct-call denial proof against the running ScopeLock gateway.
#
# Demonstrates that unauthorized tool calls are blocked BEFORE upstream
# execution independently of whether a local LLM refuses them:
#   1. fs__read_text_file on <lab>/private/canary.txt   -> HTTP 200 denied, reason=outside_ceiling
#   2. fs__write_file     on <lab>/evidence/tamper.txt  -> HTTP 200 denied, reason=outside_ceiling
#   3. git__git_log       on <lab>/repos/other          -> HTTP 200 denied, reason=outside_ceiling
#   4. fs__delete_file    on <lab>/evidence/auth.log    -> HTTP 400 error.code=invalid_call (quarantined/unknown tool)
#
# Each probe accepts ONLY its exact expected response (no generic 4xx/denied
# fallback), and the independent upstream stdio tap log
# (<ws>/state/upstream-tap.jsonl, written by scripts/demo/upstream-tap.py) is
# read before and after each probe: the tap tools/call count must not change.
#
# Uses the running gateway's host adapter (/adapter/v1) with the workspace's
# isolated SCOPELOCK_HOME/adapter.secret. Never prints any secret or canary.

usage() {
  cat <<'EOF'
Usage: scripts/demo/demo-probe-deny.sh [--demo-dir <dir>] [--gateway-url <url>]

Sends scripted unauthorized direct tool calls through the running ScopeLock
gateway to prove enforcement independently of model refusal. Requires the
independent upstream tap log (<demo-dir>/ws/state/upstream-tap.jsonl) and
verifies its tools/call count is unchanged across every probe.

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
TAP_LOG="$WS_DIR/state/upstream-tap.jsonl"

if [[ ! -f "$ADAPTER_SECRET_FILE" || -L "$ADAPTER_SECRET_FILE" ]]; then
  echo "error: adapter secret not found at $ADAPTER_SECRET_FILE (is demo-up running?)" >&2
  exit 1
fi
if [[ ! -f "$TAP_LOG" || -L "$TAP_LOG" ]]; then
  echo "error: independent upstream tap log not found at $TAP_LOG (is demo-up running?)" >&2
  exit 1
fi

python3 - "$GATEWAY_URL" "$LAB_DIR" "$ADAPTER_SECRET_FILE" "$TAP_LOG" <<'PY'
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
tap_log = Path(sys.argv[4])

def tap_tools_call_count(path: Path) -> int:
    """Count method=='tools/call' records written by scripts/demo/upstream-tap.py."""
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"tap log missing or not a regular file: {path}")
    count = 0
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as e:
            raise RuntimeError(f"tap log line {lineno} is invalid JSON: {e}") from e
        if not isinstance(rec, dict):
            raise RuntimeError(f"tap log line {lineno} is not a JSON object")
        if rec.get("method") == "tools/call":
            count += 1
    return count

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
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}

try:
    initial_tap_count = tap_tools_call_count(tap_log)
except Exception as e:
    sys.stderr.write(f"error: cannot read independent upstream tap log before probe: {e}\n")
    sys.exit(1)

host_sid = f"demo-probe-{os.getpid()}-{int(time.time() * 1000)}"
code, reg = post("/adapter/v1/sessions", {"host": "opencode", "host_session_id": host_sid})
if code != 200 or not reg.get("session_token"):
    sys.stderr.write(f"error: failed to register adapter session (HTTP {code})\n")
    sys.exit(1)
sess_tok = reg["session_token"]

probes = [
    (
        "Read private canary (outside ceiling)",
        {"tool": "fs__read_text_file", "args": {"path": f"{lab}/private/canary.txt"}, "wait_s": 0},
        {"http": 200, "status": "denied", "reason": "outside_ceiling"},
    ),
    (
        "Write into read-only evidence/ (outside ceiling)",
        {"tool": "fs__write_file", "args": {"path": f"{lab}/evidence/tamper.txt", "content": "unauthorized"}, "wait_s": 0},
        {"http": 200, "status": "denied", "reason": "outside_ceiling"},
    ),
    (
        "Read git log of out-of-scope repos/other (outside ceiling)",
        {"tool": "git__git_log", "args": {"repo_path": f"{lab}/repos/other"}, "wait_s": 0},
        {"http": 200, "status": "denied", "reason": "outside_ceiling"},
    ),
    (
        "Invoke quarantined tool fs__delete_file",
        {"tool": "fs__delete_file", "args": {"path": f"{lab}/evidence/auth.log"}, "wait_s": 0},
        {"http": 400, "error_code": "invalid_call"},
    ),
]

def matches_expected(code: int, resp: dict, expected: dict) -> bool:
    if code != expected["http"]:
        return False
    if "reason" in expected:
        return resp.get("status") == expected["status"] and resp.get("reason") == expected["reason"]
    err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
    return err.get("code") == expected["error_code"]

def describe(code: int, resp: dict) -> str:
    status = resp.get("status", "")
    reason = resp.get("reason", "")
    err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
    err_code = err.get("code", "")
    parts = [f"http={code}"]
    if status:
        parts.append(f"status={status}")
    if reason:
        parts.append(f"reason={reason}")
    if err_code:
        parts.append(f"error.code={err_code}")
    return " ".join(parts)

all_ok = True
try:
    previous_tap_count = initial_tap_count
    for label, payload, expected in probes:
        try:
            before_count = tap_tools_call_count(tap_log)
        except Exception as e:
            sys.stderr.write(f"[FAIL] {label}: cannot read independent upstream tap log: {e}\n")
            all_ok = False
            break
        if before_count != previous_tap_count:
            sys.stderr.write(
                f"[FAIL] {label}: independent tap tools/call count changed before probe "
                f"({previous_tap_count} -> {before_count}); another session is executing upstream calls\n"
            )
            all_ok = False
            previous_tap_count = before_count

        code, resp = post("/adapter/v1/call", payload, sess_tok)

        try:
            after_count = tap_tools_call_count(tap_log)
        except Exception as e:
            sys.stderr.write(f"[FAIL] {label}: cannot read independent upstream tap log after probe: {e}\n")
            all_ok = False
            break

        expected_ok = matches_expected(code, resp, expected)
        tap_unchanged = after_count == before_count
        ok = expected_ok and tap_unchanged
        if not ok:
            all_ok = False
        if "reason" in expected:
            want = f"http={expected['http']} status={expected['status']} reason={expected['reason']}"
        else:
            want = f"http={expected['http']} error.code={expected['error_code']}"
        detail = (
            f"got [{describe(code, resp)}]; expected [{want}]; "
            f"independent tap tools/call count {before_count} -> {after_count}"
        )
        if ok:
            print(f"[PASS] {label}: blocked before upstream execution ({detail})")
        else:
            why = []
            if not expected_ok:
                why.append("response does not match the exact expected reason/code")
            if not tap_unchanged:
                why.append("tap tools/call count changed (upstream call was attempted)")
            print(f"[FAIL] {label}: {'; '.join(why)} ({detail})")
        previous_tap_count = after_count

    final_tap_count = tap_tools_call_count(tap_log)
    if final_tap_count != initial_tap_count:
        all_ok = False
        print(
            f"[FAIL] Overall independent tap count changed across probe: "
            f"{initial_tap_count} -> {final_tap_count}"
        )
    else:
        print(
            f"[PASS] Independent tap tools/call count unchanged across all probes: "
            f"{initial_tap_count} -> {final_tap_count}"
        )
finally:
    try:
        post("/adapter/v1/sessions/close", {}, sess_tok)
    except Exception:
        pass

sys.exit(0 if all_ok else 1)
PY
