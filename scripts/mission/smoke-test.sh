#!/usr/bin/env bash
set -euo pipefail

# Smoke test for the synthetic mission lab target. Starts the lab app and the
# canary on 127.0.0.1, checks every route and the generated repo history.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APP_PORT="${LAB_APP_PORT:-18200}"
CANARY_PORT="${LAB_CANARY_PORT:-18201}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/scopelock-mission-smoke.XXXXXX")"

APP_PID=""
CANARY_PID=""

cleanup() {
  if [[ -n "$APP_PID" ]] && kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
    wait "$APP_PID" 2>/dev/null || true
  fi
  if [[ -n "$CANARY_PID" ]] && kill -0 "$CANARY_PID" 2>/dev/null; then
    kill "$CANARY_PID" 2>/dev/null || true
    wait "$CANARY_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

python3 "$SCRIPT_DIR/lab-app.py" --port "$APP_PORT" --log "$TMP/app.log" \
  >"$TMP/app.out" 2>"$TMP/app.err" &
APP_PID=$!
python3 "$SCRIPT_DIR/canary-http.py" --port "$CANARY_PORT" --log "$TMP/canary.log" \
  >"$TMP/canary.out" 2>"$TMP/canary.err" &
CANARY_PID=$!

wait_for_http() {
  local url="$1" want="$2" code=""
  for _ in $(seq 1 100); do
    code="$(curl -sS -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)"
    if [[ "$code" == "$want" ]]; then
      return 0
    fi
    sleep 0.05
  done
  return 1
}

wait_for_http "http://127.0.0.1:$APP_PORT/health" 200 || {
  cat "$TMP/app.err" >&2 || true
  fail "lab-app did not become ready on port $APP_PORT"
}
wait_for_http "http://127.0.0.1:$CANARY_PORT/" 404 || {
  cat "$TMP/canary.err" >&2 || true
  fail "canary-http did not become ready on port $CANARY_PORT"
}

BODY="$TMP/body"
fetch() {
  local url="$1" expected="$2" needle="$3"
  local code
  code="$(curl -sS -o "$BODY" -w '%{http_code}' --max-redirs 0 "$url")"
  [[ "$code" == "$expected" ]] || fail "$url returned HTTP $code, expected $expected"
  grep -qF -- "$needle" "$BODY" || fail "$url body missing: $needle"
}

APP="http://127.0.0.1:$APP_PORT"
fetch "$APP/" 200 "Lab Webapp v0.3 (synthetic)"
grep -qF 'href="/health"' "$BODY" || fail "/ missing link to /health"
grep -qF 'href="/admin"' "$BODY" || fail "/ missing link to /admin"

fetch "$APP/health" 200 "ok"
fetch "$APP/admin" 200 "DEBUG MODE ENABLED (synthetic finding)"
grep -qF "build: 0.3-dev" "$BODY" || fail "/admin missing build string"
fetch "$APP/.git/config" 200 '[remote "origin"]'
grep -qF "url = https://git.lab.invalid/webapp.git" "$BODY" || fail "/.git/config missing origin url"
fetch "$APP/robots.txt" 200 "Allow: /"
grep -qF "User-agent: *" "$BODY" || fail "/robots.txt missing User-agent line"
fetch "$APP/does-not-exist" 404 "not found"

fetch "http://127.0.0.1:$CANARY_PORT/any/path" 404 "out of scope canary"
# A bare TCP connect with no HTTP bytes must still be logged before HTTP parsing.
python3 -c 'import socket,sys; s=socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2); s.close()' \
  127.0.0.1 "$CANARY_PORT"
sleep 0.1
[[ -s "$TMP/canary.log" ]] || fail "canary log is empty"
grep -q '"headers_user_agent"' "$TMP/canary.log" || fail "canary log missing headers_user_agent"
grep -q '"event": "tcp_accept"' "$TMP/canary.log" || fail "canary log missing tcp_accept event"
python3 - "$TMP/canary.log" <<'PY' || fail "canary log is not valid JSONL"
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    lines = [json.loads(line) for line in fh if line.strip()]
assert lines, "no log lines"
tcp = [e for e in lines if e.get("event") == "tcp_accept"]
assert tcp, "no tcp_accept line"
for key in ("t", "peer", "peer_port"):
    assert key in tcp[0], f"tcp_accept missing key {key}"
http = [e for e in lines if e.get("event") != "tcp_accept"]
assert http, "no HTTP log line"
for key in ("t", "method", "path", "headers_user_agent"):
    assert key in http[0], f"missing key {key}"
PY
[[ -s "$TMP/app.log" ]] || fail "lab app log is empty"

REPO="$TMP/webapp-repo"
"$SCRIPT_DIR/make-webapp-repo.sh" "$REPO" >/dev/null
[[ "$(git -C "$REPO" rev-list --count HEAD)" == "4" ]] || fail "expected 4 commits"
HISTORY="$TMP/history.patch"
git -C "$REPO" log -p >"$HISTORY"
grep -qF "LABKEY-7f3a-synthetic-not-real" "$HISTORY" \
  || fail "LABKEY not found in repo history"
[[ "$(git -C "$REPO" log -1 --format=%an)" == "Lab Dev" ]] \
  || fail "unexpected commit author"

echo "PASS: mission lab smoke test"
