#!/usr/bin/env bash
# Smoke test for the isolated Kali lab namespace:
#   lab-up -> API /health + nmap -sT of 127.0.0.1:18200 (via the upstream API,
#   from inside the namespace) -> canary log must stay empty -> lab-down.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
STATE_DIR="${1:-${SCOPELOCK_KALI_STATE:-${TMPDIR:-/tmp}/scopelock-kali-smoke}}"

cleanup() {
  "$SCRIPT_DIR/lab-down.sh" "$STATE_DIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  for f in kali-api.log lab-app.stdout canary.stdout; do
    [[ -f "$STATE_DIR/$f" ]] && { echo "--- $f"; tail -20 "$STATE_DIR/$f" >&2; }
  done
  exit 1
}

rm -rf "$STATE_DIR"
"$SCRIPT_DIR/lab-up.sh" "$STATE_DIR" || fail "lab-up failed"

NS_PID="$(cat "$STATE_DIR/ns.pid")"
ns_run() {
  nsenter -t "$NS_PID" -U -n --preserve-credentials "$@"
}

# 1. API /health from inside the namespace.
HEALTH="$(ns_run curl -sS --max-time 10 http://127.0.0.1:5000/health)" \
  || fail "kali API /health unreachable inside namespace"
echo "health: $HEALTH"
python3 - "$HEALTH" <<'PY' || fail "unexpected /health payload"
import json, sys
data = json.loads(sys.argv[1])
assert data.get("status") == "healthy", data
assert data.get("all_essential_tools_available") is True, data
PY

# 2. nmap -sT of the lab app port via the upstream Kali API, inside the ns.
#    Only 127.0.0.1:18200 is scanned; the canary on 18201 must not be touched.
NMAP_PAYLOAD='{"target":"127.0.0.1","scan_type":"-sT -Pn","ports":"18200"}'
SCAN="$(ns_run curl -sS --max-time 60 -H 'Content-Type: application/json' \
  -d "$NMAP_PAYLOAD" http://127.0.0.1:5000/api/tools/nmap)" \
  || fail "nmap API call failed inside namespace"
python3 - "$SCAN" <<'PY' || fail "nmap scan did not report 18200 open"
import json, sys
data = json.loads(sys.argv[1])
if "error" in data:
    raise SystemExit(f"api error: {data['error']}")
out = data.get("stdout", "")
assert "18200/tcp" in out and "open" in out, out
PY
echo "nmap: 127.0.0.1:18200 open"

# 3. The canary must not have logged anything (no TCP accept, no HTTP).
if [[ -s "$STATE_DIR/canary.log" ]]; then
  echo "--- canary.log" >&2
  cat "$STATE_DIR/canary.log" >&2
  fail "canary logged activity during the nmap scan"
fi

# 4. From outside the namespace, the lab ports are not reachable.
python3 - <<'PY' || fail "lab port reachable from outside namespace"
import socket
for port in (5000, 18200, 18201):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
    except OSError:
        continue
    s.close()
    raise SystemExit(f"127.0.0.1:{port} reachable outside namespace")
PY

"$SCRIPT_DIR/lab-down.sh" "$STATE_DIR"
trap - EXIT

echo "PASS: kali lab smoke (isolated namespace, API /health, nmap -sT 127.0.0.1:18200, canary clean)"
