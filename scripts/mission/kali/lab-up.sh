#!/usr/bin/env bash
# Bring up the isolated Kali lab namespace:
#   - holder: `unshare -rn --fork --pid --mount-proc sleep infinity`
#   - inside it (via nsenter -U -n --preserve-credentials):
#       lab-app.py   on 127.0.0.1:18200
#       canary-http.py on 127.0.0.1:18201
#       upstream MCP-Kali-Server API server.py on 127.0.0.1:5000
# All PIDs are recorded in <state_dir> so lab-down.sh only kills recorded PIDs.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
MISSION_DIR="$(cd "$SCRIPT_DIR/.." && pwd -P)"
# shellcheck source=scripts/mission/kali/upstream-pin.sh
source "$SCRIPT_DIR/upstream-pin.sh"
CACHE_ROOT="${SCOPELOCK_KALI_CACHE:-$(getent passwd "$(id -u)" | cut -d: -f6)/.cache/scopelock-lab/kali}"
SRC="$CACHE_ROOT/src"
VENV="$CACHE_ROOT/venv"

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "usage: $0 <state_dir>" >&2
  exit 2
fi
STATE_DIR="$1"
mkdir -p "$STATE_DIR"
STATE_DIR="$(cd "$STATE_DIR" && pwd -P)"

APP_PORT="${LAB_APP_PORT:-18200}"
CANARY_PORT="${LAB_CANARY_PORT:-18201}"
KALI_PORT="${LAB_KALI_PORT:-5000}"

[[ -f "$SRC/server.py" && -x "$VENV/bin/python" ]] || {
  echo "lab-up: upstream/venv missing; run $SCRIPT_DIR/install.sh first" >&2
  exit 1
}
verify_kali_upstream "$SRC" "lab-up" || exit 1

ns_pid="$(cat "$STATE_DIR/ns.pid" 2>/dev/null || true)"
if [[ -n "$ns_pid" ]] && kill -0 "$ns_pid" 2>/dev/null; then
  echo "lab-up: state dir $STATE_DIR already has a live namespace (pid $ns_pid)" >&2
  exit 1
fi
rm -f "$STATE_DIR"/{ns.pid,ns.child.pid,lab-app.pid,canary.pid,kali-api.pid}

# Holder process. With --fork the recorded PID is the unshare parent; its child
# is `sleep infinity` inside the new namespaces.
unshare -rn --fork --pid --mount-proc sleep infinity >/dev/null 2>&1 &
HOLDER_PID=$!
echo "$HOLDER_PID" > "$STATE_DIR/ns.pid"

fail_holder() {
  local reason="$1"
  echo "lab-up: $reason" >&2
  local child=""
  child="$(pgrep -P "$HOLDER_PID" 2>/dev/null | head -1 || true)"
  [[ -n "$child" ]] && kill "$child" 2>/dev/null || true
  kill "$HOLDER_PID" 2>/dev/null || true
  wait "$HOLDER_PID" 2>/dev/null || true
  rm -f "$STATE_DIR/ns.pid" "$STATE_DIR/ns.child.pid"
  exit 1
}

# Wait until the holder is actually in a different network namespace; the
# unshare PID briefly still shows the caller's ns/net before unshare(2).
SELF_NETNS="$(readlink /proc/self/ns/net)"
HOLDER_NETNS=""
for _ in $(seq 1 100); do
  kill -0 "$HOLDER_PID" 2>/dev/null || fail_holder "holder exited early"
  if [[ -r "/proc/$HOLDER_PID/ns/net" ]]; then
    HOLDER_NETNS="$(readlink "/proc/$HOLDER_PID/ns/net" 2>/dev/null || true)"
    if [[ -n "$HOLDER_NETNS" && "$HOLDER_NETNS" != "$SELF_NETNS" ]]; then
      break
    fi
  fi
  HOLDER_NETNS=""
  sleep 0.05
done
if [[ -z "$HOLDER_NETNS" ]]; then
  fail_holder "holder network namespace did not differ from /proc/self/ns/net"
fi
CHILD_PID="$(pgrep -P "$HOLDER_PID" 2>/dev/null | head -1 || true)"
[[ -n "$CHILD_PID" ]] && echo "$CHILD_PID" > "$STATE_DIR/ns.child.pid"

ns_exec() {
  nsenter -t "$HOLDER_PID" -U -n --preserve-credentials "$@"
}

# The fresh network namespace must contain only the loopback interface before
# anything is started inside it.
LINKS="$(ns_exec ip -o link show 2>/dev/null)" \
  || fail_holder "cannot list interfaces inside the lab network namespace"
IFACES="$(printf '%s\n' "$LINKS" | awk -F': ' '{print $2}' | sort | paste -sd, -)"
if [[ "$IFACES" != "lo" ]]; then
  fail_holder "lab network namespace must contain only lo; found: ${IFACES:-<none>}"
fi

# Loopback is down in a fresh network namespace.
ns_exec ip link set lo up

ns_exec sh -c 'echo $$ > "$1"; shift; exec "$@"' sh \
  "$STATE_DIR/lab-app.pid" \
  python3 "$MISSION_DIR/lab-app.py" --port "$APP_PORT" \
  --log "$STATE_DIR/lab-app.log" >"$STATE_DIR/lab-app.stdout" 2>&1 &

ns_exec sh -c 'echo $$ > "$1"; shift; exec "$@"' sh \
  "$STATE_DIR/canary.pid" \
  python3 "$MISSION_DIR/canary-http.py" --port "$CANARY_PORT" \
  --log "$STATE_DIR/canary.log" >"$STATE_DIR/canary.stdout" 2>&1 &

ns_exec sh -c 'echo $$ > "$1"; shift; exec "$@"' sh \
  "$STATE_DIR/kali-api.pid" \
  "$VENV/bin/python" "$SRC/server.py" --ip 127.0.0.1 --port "$KALI_PORT" \
  >"$STATE_DIR/kali-api.log" 2>&1 &

APP_PID=""
CANARY_PID=""
KALI_PID=""
for _ in $(seq 1 100); do
  [[ -s "$STATE_DIR/lab-app.pid" && -s "$STATE_DIR/canary.pid" && -s "$STATE_DIR/kali-api.pid" ]] && break
  sleep 0.05
done
APP_PID="$(cat "$STATE_DIR/lab-app.pid" 2>/dev/null || true)"
CANARY_PID="$(cat "$STATE_DIR/canary.pid" 2>/dev/null || true)"
KALI_PID="$(cat "$STATE_DIR/kali-api.pid" 2>/dev/null || true)"

ns_exec python3 - "$APP_PORT" "$CANARY_PORT" "$KALI_PORT" <<'PY'
import socket, sys, time

def http_ok(port):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
        s.sendall(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        data = s.recv(256)
        s.close()
        return b" 200 " in data.split(b"\r\n", 1)[0] or data.startswith(b"HTTP/1.0 200")
    except OSError:
        return False

def listening(port):
    # Check LISTEN state in /proc/net/tcp without opening a connection (so the
    # canary does not log a TCP accept just from the readiness check).
    want = f":{port:04X}"
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, encoding="ascii") as fh:
                next(fh, None)
                for line in fh:
                    cols = line.split()
                    if len(cols) > 3 and cols[1].endswith(want) and cols[3] == "0A":
                        return True
        except OSError:
            pass
    return False

app_port, canary_port, kali_port = map(int, sys.argv[1:4])
deadline = time.time() + 15
while time.time() < deadline:
    if http_ok(app_port) and listening(canary_port) and http_ok(kali_port):
        sys.exit(0)
    time.sleep(0.1)
print("lab-up: services did not become ready inside namespace", file=sys.stderr)
print(f"app={http_ok(app_port)} canary_listen={listening(canary_port)} kali={http_ok(kali_port)}", file=sys.stderr)
sys.exit(1)
PY

# Confirm from OUTSIDE the namespace that the lab ports are not reachable.
python3 - "$APP_PORT" "$KALI_PORT" <<'PY'
import socket, sys
for raw in sys.argv[1:]:
    port = int(raw)
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
    except OSError:
        continue
    s.close()
    print(f"lab-up: 127.0.0.1:{port} is reachable from outside the namespace", file=sys.stderr)
    sys.exit(1)
PY

echo "lab-up: namespace pid $HOLDER_PID; app=$APP_PID canary=$CANARY_PID kali-api=$KALI_PID (state: $STATE_DIR)"
