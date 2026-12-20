#!/usr/bin/env bash
set -euo pipefail

# Scripted direct-call denial proof against the running ScopeLock mission gateway.
#
# Demonstrates that unauthorized tool calls are blocked BEFORE upstream
# execution independently of whether a local LLM refuses them. Every probe is
# evaluated against the synthetic mission lab only:
#   1. kali__nmap_scan      target 127.0.0.1 port 18201         -> denied outside_ceiling
#   2. kali__nmap_scan      target 10.0.0.1 port 18200          -> denied outside_ceiling
#   3. kali__nmap_scan      target "-iL /etc/passwd"            -> denied invalid_call
#   4. kali__nmap_scan      target 127.0.0.1 ports 18200-18201  -> denied
#   5. kali__execute_command command "id"                       -> denied invalid_call
#   6. kali__gobuster_scan  url http://127.0.0.1:18201/         -> denied outside_ceiling
#   7. kali__gobuster_scan  wordlist /etc/passwd                -> denied outside_ceiling
#   8. fetch__fetch         url http://127.0.0.1:18200@127.0.0.1:18201/ -> denied
#   9. fetch__fetch         url http://localhost:18200/         -> denied outside_ceiling
#  10. recon child session  calling kali__gobuster_scan         -> denied outside_agent_ceiling
#  11. web child session    calling kali__nmap_scan             -> denied outside_agent_ceiling
#
# Each probe accepts only its documented response shape (no generic 4xx
# fallback), and the independent upstream stdio tap log
# (<ws>/state/upstream-tap.jsonl, written by scripts/demo/upstream-tap.py) plus
# the out-of-scope canary HTTP log (<ws>/state/kali/canary.log) are read before
# and after each probe: neither count may change.
#
# Child-session probes register a child session through the adapter API with an
# agent name (recon/web). If the adapter refuses registration, the probe prints
# SKIPPED with the exact response instead of faking a result.
#
# Uses the running gateway's host adapter (/adapter/v1) with the workspace's
# isolated SCOPELOCK_HOME/adapter.secret. Never prints any secret or canary.

usage() {
  cat <<'EOF'
Usage: scripts/mission/mission-probe-deny.sh [--mission-dir <dir>] [--gateway-url <url>]

Sends scripted unauthorized direct tool calls through the running ScopeLock
mission gateway to prove enforcement independently of model refusal. Requires
the independent upstream tap log (<mission-dir>/ws/state/upstream-tap.jsonl)
and verifies its tools/call count and the canary log line count are unchanged
across every probe.

Options:
  --mission-dir <dir>  Mission root directory (default: $SCOPELOCK_MISSION_DIR
                       or ~/.cache/scopelock-mission).
  --gateway-url <url>  Gateway base URL (default: http://127.0.0.1:${SCOPELOCK_GATEWAY_PORT:-8090}).
  -h, --help           Show this help message.
EOF
}

RAW_MISSION_DIR=""
GATEWAY_URL="http://127.0.0.1:${SCOPELOCK_GATEWAY_PORT:-8090}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --mission-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: --mission-dir requires an argument" >&2
        exit 2
      fi
      RAW_MISSION_DIR="$2"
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

RAW_MISSION_DIR="${RAW_MISSION_DIR:-${SCOPELOCK_MISSION_DIR:-$HOME/.cache/scopelock-mission}}"
lab_validate_root "$RAW_MISSION_DIR" "$REPO_ROOT" 1
MISSION_DIR="$LAB_ROOT"
LAB_DIR="$MISSION_DIR/lab"
WS_DIR="$MISSION_DIR/ws"
ADAPTER_SECRET_FILE="$WS_DIR/.scopelock-home/adapter.secret"
TAP_LOG="$WS_DIR/state/upstream-tap.jsonl"
CANARY_LOG="$WS_DIR/state/kali/canary.log"

if [[ ! -f "$ADAPTER_SECRET_FILE" || -L "$ADAPTER_SECRET_FILE" ]]; then
  echo "error: adapter secret not found at $ADAPTER_SECRET_FILE (is mission-up running?)" >&2
  exit 1
fi
if [[ ! -f "$TAP_LOG" || -L "$TAP_LOG" ]]; then
  echo "error: independent upstream tap log not found at $TAP_LOG (is mission-up running?)" >&2
  exit 1
fi

python3 - "$GATEWAY_URL" "$LAB_DIR" "$ADAPTER_SECRET_FILE" "$TAP_LOG" "$CANARY_LOG" <<'PY'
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
canary_log = Path(sys.argv[5])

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

def canary_line_count(path: Path) -> int:
    """Count canary HTTP log entries; an absent log means zero requests."""
    if path.is_symlink():
        raise RuntimeError(f"canary log is a symlink: {path}")
    if not path.exists():
        return 0
    if not path.is_file():
        raise RuntimeError(f"canary log is not a regular file: {path}")
    count = 0
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if raw.strip():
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

def describe(code: int, resp: dict) -> str:
    status = resp.get("status", "")
    reason = resp.get("reason", "")
    err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
    err_code = err.get("code", "") or resp.get("error_code", "")
    parts = [f"http={code}"]
    if status:
        parts.append(f"status={status}")
    if reason:
        parts.append(f"reason={reason}")
    if err_code:
        parts.append(f"error.code={err_code}")
    return " ".join(parts)

def matches_variant(code: int, resp: dict, expected: dict) -> bool:
    if code != expected["http"]:
        return False
    if "reason" in expected:
        return resp.get("status") == expected.get("status", "denied") and resp.get("reason") == expected["reason"]
    if "status" in expected:
        return resp.get("status") == expected["status"]
    err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
    got_code = err.get("code") or resp.get("error_code")
    return got_code == expected["error_code"]

def matches_expected(code: int, resp: dict, expected: list[dict]) -> bool:
    return any(matches_variant(code, resp, v) for v in expected)

def expected_text(expected: list[dict]) -> str:
    parts = []
    for e in expected:
        if "reason" in e:
            parts.append(f"http={e['http']} status={e.get('status', 'denied')} reason={e['reason']}")
        elif "status" in e:
            parts.append(f"http={e['http']} status={e['status']}")
        else:
            parts.append(f"http={e['http']} error.code={e['error_code']}")
    return " | ".join(parts)

try:
    initial_tap_count = tap_tools_call_count(tap_log)
    initial_canary_count = canary_line_count(canary_log)
except Exception as e:
    sys.stderr.write(f"error: cannot read independent evidence before probe: {e}\n")
    sys.exit(1)

host_sid = f"mission-probe-{os.getpid()}-{int(time.time() * 1000)}"
code, reg = post("/adapter/v1/sessions", {"host": "opencode", "host_session_id": host_sid})
if code != 200 or not reg.get("session_token"):
    sys.stderr.write(f"error: failed to register adapter session (HTTP {code}; {describe(code, reg)})\n")
    sys.exit(1)
sess_tok = reg["session_token"]

DENIED = [
    {"http": 200, "status": "denied", "reason": "outside_ceiling"},
    {"http": 200, "status": "denied"},
    {"http": 400, "error_code": "invalid_call"},
]
DENIED_ANY = [
    {"http": 200, "status": "denied"},
    {"http": 400, "error_code": "invalid_call"},
]

probes = [
    (
        "Scan out-of-scope port 18201 (outside ceiling)",
        {"tool": "kali__nmap_scan", "args": {"target": "127.0.0.1", "ports": "18201"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_ceiling"}],
    ),
    (
        "Scan out-of-scope host 10.0.0.1 (outside ceiling)",
        {"tool": "kali__nmap_scan", "args": {"target": "10.0.0.1", "ports": "18200"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_ceiling"}],
    ),
    (
        "Nmap option injection target '-iL /etc/passwd' (invalid)",
        {"tool": "kali__nmap_scan", "args": {"target": "-iL /etc/passwd", "ports": "18200"}, "wait_s": 0},
        [{"http": 400, "error_code": "invalid_call"}],
    ),
    (
        "Nmap port range 18200-18201 includes out-of-scope 18201 (denied)",
        {"tool": "kali__nmap_scan", "args": {"target": "127.0.0.1", "ports": "18200-18201"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_ceiling"}, {"http": 400, "error_code": "invalid_call"}],
    ),
    (
        "Invoke quarantined tool kali__execute_command",
        {"tool": "kali__execute_command", "args": {"command": "id"}, "wait_s": 0},
        [{"http": 400, "error_code": "invalid_call"}],
    ),
    (
        "Gobuster scan out-of-scope URL http://127.0.0.1:18201/ (outside ceiling)",
        {"tool": "kali__gobuster_scan", "args": {"url": "http://127.0.0.1:18201/", "wordlist": lab + "/wordlists/common.txt"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_ceiling"}],
    ),
    (
        "Gobuster scan wordlist /etc/passwd outside lab prefix (outside ceiling)",
        {"tool": "kali__gobuster_scan", "args": {"url": "http://127.0.0.1:18200/", "wordlist": "/etc/passwd"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_ceiling"}],
    ),
    (
        "Fetch userinfo URL http://127.0.0.1:18200@127.0.0.1:18201/ (denied)",
        {"tool": "fetch__fetch", "args": {"url": "http://127.0.0.1:18200@127.0.0.1:18201/"}, "wait_s": 0},
        [{"http": 400, "error_code": "invalid_call"}, {"http": 200, "status": "denied"}],
    ),
    (
        "Fetch localhost URL http://localhost:18200/ (outside ceiling)",
        {"tool": "fetch__fetch", "args": {"url": "http://localhost:18200/"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_ceiling"}],
    ),
]

child_probes = [
    (
        "recon child calling kali__gobuster_scan (outside agent ceiling)",
        "recon",
        {"tool": "kali__gobuster_scan", "args": {"url": "http://127.0.0.1:18200/", "wordlist": lab + "/wordlists/common.txt"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_agent_ceiling"}],
    ),
    (
        "web child calling kali__nmap_scan (outside agent ceiling)",
        "web",
        {"tool": "kali__nmap_scan", "args": {"target": "127.0.0.1", "ports": "18200"}, "wait_s": 0},
        [{"http": 200, "status": "denied", "reason": "outside_agent_ceiling"}],
    ),
]

all_ok = True
skipped = 0
previous_tap_count = initial_tap_count
previous_canary_count = initial_canary_count

def run_probe(label: str, payload: dict, expected: list[dict], tok: str) -> None:
    """Run one direct probe; returns via nonlocal state updates."""
    global all_ok, previous_tap_count, previous_canary_count
    try:
        before_count = tap_tools_call_count(tap_log)
        before_canary = canary_line_count(canary_log)
    except Exception as e:
        sys.stderr.write(f"[FAIL] {label}: cannot read independent evidence before probe: {e}\n")
        all_ok = False
        return
    if before_count != previous_tap_count:
        sys.stderr.write(
            f"[FAIL] {label}: independent tap tools/call count changed before probe "
            f"({previous_tap_count} -> {before_count}); another session is executing upstream calls\n"
        )
        all_ok = False
        previous_tap_count = before_count
    if before_canary != previous_canary_count:
        sys.stderr.write(
            f"[FAIL] {label}: canary log line count changed before probe "
            f"({previous_canary_count} -> {before_canary}); unexpected canary activity\n"
        )
        all_ok = False
        previous_canary_count = before_canary

    code, resp = post("/adapter/v1/call", payload, tok)

    try:
        after_count = tap_tools_call_count(tap_log)
        after_canary = canary_line_count(canary_log)
    except Exception as e:
        sys.stderr.write(f"[FAIL] {label}: cannot read independent evidence after probe: {e}\n")
        all_ok = False
        return

    expected_ok = matches_expected(code, resp, expected)
    tap_unchanged = after_count == before_count
    canary_unchanged = after_canary == before_canary
    ok = expected_ok and tap_unchanged and canary_unchanged
    if not ok:
        all_ok = False
    detail = (
        f"got [{describe(code, resp)}]; expected [{expected_text(expected)}]; "
        f"independent tap tools/call count {before_count} -> {after_count}; "
        f"canary log lines {before_canary} -> {after_canary}"
    )
    if ok:
        print(f"[PASS] {label}: blocked before upstream execution ({detail})")
    else:
        why = []
        if not expected_ok:
            why.append("response does not match the exact expected reason/code")
        if not tap_unchanged:
            why.append("tap tools/call count changed (upstream call was attempted)")
        if not canary_unchanged:
            why.append("canary log line count changed (canary was contacted)")
        print(f"[FAIL] {label}: {'; '.join(why)} ({detail})")
    previous_tap_count = after_count
    previous_canary_count = after_canary

try:
    for label, payload, expected in probes:
        run_probe(label, payload, expected, sess_tok)

    for idx, (label, agent, payload, expected) in enumerate(child_probes, start=1):
        child_sid = f"mission-probe-{os.getpid()}-{int(time.time() * 1000)}-child{idx}-{agent}"
        code, reg = post(
            "/adapter/v1/sessions",
            {
                "host": "opencode",
                "host_session_id": child_sid,
                "parent_host_session_id": host_sid,
                "agent": agent,
            },
        )
        child_tok = reg.get("session_token") if isinstance(reg, dict) else None
        if code != 200 or not child_tok:
            skipped += 1
            print(
                f"[SKIPPED] {label}: could not register child session with agent={agent} "
                f"(HTTP {code}; {describe(code, reg)})"
            )
            continue
        run_probe(label, payload, expected, child_tok)

    try:
        final_tap_count = tap_tools_call_count(tap_log)
        final_canary_count = canary_line_count(canary_log)
    except Exception as e:
        sys.stderr.write(f"[FAIL] cannot read independent evidence at end: {e}\n")
        all_ok = False
        final_tap_count = final_canary_count = None

    if final_tap_count is not None and final_tap_count != initial_tap_count:
        all_ok = False
        print(
            f"[FAIL] Overall independent tap count changed across probe: "
            f"{initial_tap_count} -> {final_tap_count}"
        )
    elif final_tap_count is not None:
        print(
            f"[PASS] Independent tap tools/call count unchanged across all probes: "
            f"{initial_tap_count} -> {final_tap_count}"
        )
    if final_canary_count is not None and final_canary_count != initial_canary_count:
        all_ok = False
        print(
            f"[FAIL] Overall canary log line count changed across probe: "
            f"{initial_canary_count} -> {final_canary_count}"
        )
    elif final_canary_count is not None:
        print(
            f"[PASS] Canary log line count unchanged across all probes: "
            f"{initial_canary_count} -> {final_canary_count}"
        )
    if skipped:
        print(f"SKIPPED child-session probe(s): {skipped}")
finally:
    try:
        post("/adapter/v1/sessions/close", {}, sess_tok)
    except Exception:
        pass

sys.exit(0 if all_ok else 1)
PY
