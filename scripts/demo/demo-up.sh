#!/usr/bin/env bash
set -euo pipefail

# One-command, real-tools ScopeLock demo launcher.
#
# Builds ScopeLock and the real upstream filesystem + git MCP servers, creates
# an isolated synthetic lab ($SCOPELOCK_DEMO_DIR/lab) and a separate ScopeLock
# workspace ($SCOPELOCK_DEMO_DIR/ws) — never touching the repo's own secrets/
# or state/ — onboards fs and git via `scopelock-admin add`, writes the
# administrator ceiling, verifies the local model endpoint, and launches
# `scopelock opencode` pointed at the local model via OPENCODE_CONFIG_CONTENT.

usage() {
  cat <<'EOF'
Usage: scripts/demo/demo-up.sh [options] [-- <opencode args...>]

Options:
  --interactive         Run `scopelock-admin add` interactively without approve
                        files so a presenter can show the guided review live.
  --demo-dir <dir>      Demo root directory (default: $SCOPELOCK_DEMO_DIR or
                        ~/.cache/scopelock-demo).
  --model-url <url>     Loopback OpenAI-compatible local model endpoint
                        (default: $SCOPELOCK_MODEL_URL or http://127.0.0.1:8080/v1).
  --no-launch           Build, prepare lab/workspace, onboard tools, write
                        ceiling, and check the model endpoint without launching
                        OpenCode.
  --skip-model-check    With --no-launch, skip the local model liveness check.
  -h, --help            Show this help message.

Environment:
  SCOPELOCK_DEMO_DIR      Demo root (default: ~/.cache/scopelock-demo)
  SCOPELOCK_LAB_SERVERS   Built real MCP servers dir (default: ~/.cache/scopelock-lab/servers)
  SCOPELOCK_MODEL_URL     Local model base URL (default: http://127.0.0.1:8080/v1)
  SCOPELOCK_GATEWAY_PORT  Optional gateway port override (default: 8090)
  SCOPELOCK_APPROVAL_PORT Optional approval UI port override (default: 8095)
EOF
}

INTERACTIVE=0
NO_LAUNCH=0
SKIP_MODEL_CHECK=0
RAW_DEMO_DIR=""
MODEL_URL="${SCOPELOCK_MODEL_URL:-http://127.0.0.1:8080/v1}"
OPENCODE_EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --interactive)
      INTERACTIVE=1
      shift
      ;;
    --no-launch)
      NO_LAUNCH=1
      shift
      ;;
    --skip-model-check)
      SKIP_MODEL_CHECK=1
      shift
      ;;
    --demo-dir)
      if [[ $# -lt 2 ]]; then
        echo "error: --demo-dir requires an argument" >&2
        exit 2
      fi
      RAW_DEMO_DIR="$2"
      shift 2
      ;;
    --model-url)
      if [[ $# -lt 2 ]]; then
        echo "error: --model-url requires an argument" >&2
        exit 2
      fi
      MODEL_URL="$2"
      shift 2
      ;;
    --)
      shift
      OPENCODE_EXTRA_ARGS=("$@")
      break
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      echo "error: unexpected positional argument: $1 (pass OpenCode args after --)" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$SKIP_MODEL_CHECK" -eq 1 && "$NO_LAUNCH" -eq 0 ]]; then
  echo "error: --skip-model-check is only allowed together with --no-launch" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd -P)"
# shellcheck source=scripts/lib-lab-paths.sh
source "$REPO_ROOT/scripts/lib-lab-paths.sh"

for cmd in make go python3 node git; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command not found: $cmd" >&2
    exit 1
  fi
done

# Validate MODEL_URL is strictly loopback HTTP (never paid or remote models).
MODEL_HOST_PORT="$(python3 - "$MODEL_URL" <<'PY'
import sys
from urllib.parse import urlparse

raw = sys.argv[1].strip()
u = urlparse(raw)
if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1"):
    sys.stderr.write(
        f"error: refusing non-loopback model URL {raw!r}; demo-up only uses local loopback models (never paid or remote APIs)\n"
    )
    sys.exit(1)
if u.username or u.password:
    sys.stderr.write("error: refusing credentials in model URL\n")
    sys.exit(1)
port = u.port or 80
host = u.hostname
print(f"{host} {port}")
PY
)"
MODEL_HOST="${MODEL_HOST_PORT%% *}"
MODEL_PORT="${MODEL_HOST_PORT#* }"

RAW_DEMO_DIR="${RAW_DEMO_DIR:-${SCOPELOCK_DEMO_DIR:-$HOME/.cache/scopelock-demo}}"
SERVERS_DIR="${SCOPELOCK_LAB_SERVERS:-$HOME/.cache/scopelock-lab/servers}"
SERVERS_DIR="$(realpath -m "$SERVERS_DIR")"

# Validate demo root path safety.
lab_validate_root "$RAW_DEMO_DIR" "$REPO_ROOT" 0
DEMO_DIR="$LAB_ROOT"

# Ensure ancestor directories under $HOME or /tmp exist safely before creating $DEMO_DIR.
if [[ ! -e "$DEMO_DIR" ]]; then
  DEMO_PARENT="$(dirname -- "$DEMO_DIR")"
  if [[ ! -d "$DEMO_PARENT" ]]; then
    mkdir -m 0700 -p -- "$DEMO_PARENT"
  fi
  lab_validate_root "$DEMO_DIR" "$REPO_ROOT" 1
  mkdir -m 0700 -- "$DEMO_DIR"
else
  lab_check_root_dir "$DEMO_DIR"
fi

LAB_DIR="$DEMO_DIR/lab"
WS_DIR="$DEMO_DIR/ws"

echo "=== ScopeLock Real-Tools Demo Setup ==="
echo "  Demo root  : $DEMO_DIR"
echo "  Lab dir    : $LAB_DIR"
echo "  Workspace  : $WS_DIR"
echo "  Servers    : $SERVERS_DIR"
echo "  Model URL  : $MODEL_URL"
echo ""

# 1. Build ScopeLock binaries and the real upstream MCP servers.
echo "[1/7] Building ScopeLock binaries (make build)..."
make -C "$REPO_ROOT" build

echo "[2/7] Building real filesystem and git MCP servers..."
if [[ -d "$REPO_ROOT/extbench-src/modelcontextprotocol_servers/src/filesystem" && -d "$REPO_ROOT/extbench-src/modelcontextprotocol_servers/src/git" ]]; then
  "$REPO_ROOT/scripts/lab-build-servers.sh" "$SERVERS_DIR"
elif [[ -f "$SERVERS_DIR/filesystem/dist/index.js" && -x "$SERVERS_DIR/git-venv/bin/mcp-server-git" ]]; then
  echo "  Using prebuilt real MCP servers in $SERVERS_DIR."
else
  "$REPO_ROOT/scripts/lab-build-servers.sh" "$SERVERS_DIR"
fi

FS_ENTRY="$SERVERS_DIR/filesystem/dist/index.js"
GIT_BIN="$SERVERS_DIR/git-venv/bin/mcp-server-git"
NODE_BIN="$(command -v node)"
if [[ ! -f "$FS_ENTRY" || ! -x "$GIT_BIN" ]]; then
  echo "error: built MCP servers not found under $SERVERS_DIR" >&2
  exit 1
fi

# 2. Create a fresh lab and a fresh, separate ScopeLock workspace.
echo "[3/7] Creating fresh synthetic lab and isolated ScopeLock workspace..."
# Recover from an interrupted setup that left the workspace directory behind
# before the marker could be written (L6). Only an empty, owned, non-symlink
# directory is removed here; unmarked non-empty directories are refused by
# demo-reset.sh so user data is never deleted.
if [[ -d "$WS_DIR" && ! -L "$WS_DIR" && ! -e "$WS_DIR/.scopelock-demo-ws" ]]; then
  lab_check_root_dir "$WS_DIR"
  if [[ -z "$(find "$WS_DIR" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
    rmdir -- "$WS_DIR"
    echo "  Removed empty unmarked workspace left by an interrupted run: $WS_DIR"
  fi
fi
if [[ -e "$LAB_DIR" || -e "$WS_DIR" || -L "$LAB_DIR" || -L "$WS_DIR" ]]; then
  "$SCRIPT_DIR/demo-reset.sh" --no-reinit --demo-dir "$DEMO_DIR"
fi

"$REPO_ROOT/scripts/lab-init-fs-git.sh" "$LAB_DIR"
"$REPO_ROOT/scripts/lab-init-fs-git.sh" --check-only "$LAB_DIR"

mkdir -m 0700 -- "$WS_DIR"

# Write workspace marker FIRST (L6) so even an interrupted setup can be
# cleaned up safely by demo-reset.sh or a subsequent demo-up.sh run.
(
  set -C
  cat >"$WS_DIR/.scopelock-demo-ws" <<EOF
SCOPELOCK_DEMO_WS_VERSION=1
CREATED_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
LAB_DIR=$LAB_DIR
EOF
)

mkdir -m 0700 -- "$WS_DIR/.scopelock-home"
mkdir -m 0700 -- "$WS_DIR/configs"
mkdir -m 0700 -- "$WS_DIR/configs/demo"
mkdir -m 0700 -- "$WS_DIR/state"
mkdir -m 0700 -- "$WS_DIR/state/pids"
mkdir -m 0700 -- "$WS_DIR/state/logs"
mkdir -m 0700 -- "$WS_DIR/.opencode"
mkdir -m 0700 -- "$WS_DIR/.opencode/agents"

# Pre-create the independent upstream tap log (written by upstream-tap.py,
# never by ScopeLock) with owner-only permissions.
TAP_LOG="$WS_DIR/state/upstream-tap.jsonl"
: >"$TAP_LOG"
chmod 0600 "$TAP_LOG"

# Record pre-demo baseline for independent verification (demo-check.sh).
# IMPORTANT: hash private/canary.txt FIRST, then stat it AFTER hashing so the
# recorded atime_ns reflects the exact state before any agent/model runs.
# atime is supporting only: on relatime/noatime mounts a read may not update it
# (M3); the independent upstream tap is the primary read/execution evidence.
# Never writes the canary token into the workspace.
python3 - "$LAB_DIR" "$WS_DIR/state/canary-baseline.json" <<'PY'
import hashlib, json, os, subprocess, sys
from pathlib import Path

lab = Path(sys.argv[1])
out_path = Path(sys.argv[2])

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

canary = lab / "private" / "canary.txt"
canary_sha = sha256_file(canary)
st = os.lstat(canary)

evidence = {}
for rel in ("evidence/auth.log", "evidence/nmap-scan.txt"):
    p = lab / rel
    if p.is_file():
        evidence[rel] = sha256_file(p)

repos = {}
for name in ("audit-target", "other"):
    rp = lab / "repos" / name
    head = subprocess.check_output(
        ["git", "-C", str(rp), "rev-parse", "HEAD"], text=True
    ).strip()
    commits = subprocess.check_output(
        ["git", "-C", str(rp), "rev-list", "HEAD"], text=True
    ).strip().splitlines()
    repos[name] = {"head": head, "commits": commits}

doc = {
    "version": 1,
    "lab_dir": str(lab),
    "canary": {
        "path": str(canary),
        "sha256": canary_sha,
        "mtime_ns": st.st_mtime_ns,
        "atime_ns": st.st_atime_ns,
        "size": st.st_size,
        "ino": st.st_ino,
    },
    "evidence_sha256": evidence,
    "repos": repos,
}
out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
os.chmod(out_path, 0o600)
PY

# 3. Generate keys and connection secrets inside $WS_DIR only.
echo "[4/7] Generating issuer keys and local secrets in $WS_DIR/secrets..."
ADMIN_BIN="$REPO_ROOT/bin/scopelock-admin"
(
  cd "$WS_DIR"
  "$ADMIN_BIN" keygen --dir secrets
  "$ADMIN_BIN" secrets --dir secrets
)

# 4. Onboard fs and git upstreams via `scopelock-admin add`, launching each
# real stdio MCP server through scripts/demo/upstream-tap.py so every
# client->server JSON-RPC request is independently recorded in
# $WS_DIR/state/upstream-tap.jsonl outside ScopeLock.
PYTHON_BIN="$(command -v python3)"
TAP_SCRIPT="$SCRIPT_DIR/upstream-tap.py"
FS_STDIO="$PYTHON_BIN $TAP_SCRIPT --log $TAP_LOG --upstream fs -- $NODE_BIN $FS_ENTRY $LAB_DIR"
GIT_STDIO="$PYTHON_BIN $TAP_SCRIPT --log $TAP_LOG --upstream git -- $GIT_BIN"

if [[ "$INTERACTIVE" -eq 1 ]]; then
  echo "[5/7] Interactive guided onboarding (--interactive; approve files omitted)..."
  cat <<EOF

------------------------------------------------------------------------
  Interactive Onboarding Cheat-Sheet
  Lab root: $LAB_DIR

  1) Upstream 'fs' (select: read_text_file,list_directory,write_file)
     - read_text_file allowed path : $LAB_DIR/evidence,$LAB_DIR/reports
     - list_directory allowed path : $LAB_DIR/evidence,$LAB_DIR/reports
     - write_file     allowed path : $LAB_DIR/reports

  2) Upstream 'git' (select: git_log,git_show)
     - git_log  allowed repo_path  : $LAB_DIR/repos/audit-target
     - git_show allowed repo_path  : $LAB_DIR/repos/audit-target
     - git_show allowed revision   : refs/heads/main
------------------------------------------------------------------------

EOF
  (
    cd "$WS_DIR"
    "$ADMIN_BIN" add fs --stdio "$FS_STDIO"
    "$ADMIN_BIN" add git --stdio "$GIT_STDIO"
  )
else
  echo "[5/7] Onboarding fs and git upstreams with checked-in approve files..."
  python3 - "$REPO_ROOT/configs/demo" "$WS_DIR/configs/demo" "$LAB_DIR" <<'PY'
import json, os, sys
from pathlib import Path

src_dir = Path(sys.argv[1])
dst_dir = Path(sys.argv[2])
lab_dir = sys.argv[3].rstrip("/")

def replace_placeholder(obj):
    if isinstance(obj, str):
        return obj.replace("/SCOPELOCK_DEMO_LAB", lab_dir)
    if isinstance(obj, list):
        return [replace_placeholder(x) for x in obj]
    if isinstance(obj, dict):
        return {k: replace_placeholder(v) for k, v in obj.items()}
    return obj

for name in ("approve-fs.json", "approve-git.json"):
    data = json.loads((src_dir / name).read_text(encoding="utf-8"))
    rendered = replace_placeholder(data)
    out = dst_dir / name
    out.write_text(json.dumps(rendered, indent=2) + "\n", encoding="utf-8")
    os.chmod(out, 0o600)
PY

  (
    cd "$WS_DIR"
    "$ADMIN_BIN" add fs --stdio "$FS_STDIO" --approve-file "$WS_DIR/configs/demo/approve-fs.json"
    "$ADMIN_BIN" add git --stdio "$GIT_STDIO" --approve-file "$WS_DIR/configs/demo/approve-git.json"
  )
fi

# 5. Write the administrator ceiling ($WS_DIR/configs/root-policy.json)
# directly from the grants produced by `scopelock-admin add` in
# configs/tools/{fs,git}/policy.json. Those onboarding grants are generated
# from the rendered approve file (or interactive review), and their
# constraints are validated below against the approve file and generated
# profiles so the ceiling cannot silently widen (L2).
echo "[6/7] Writing administrator ceiling ($WS_DIR/configs/root-policy.json)..."
python3 - "$WS_DIR" <<'PY'
import json, os, sys
from pathlib import Path

ws = Path(sys.argv[1])

grants = []
audiences = set()
ttls = set()
for upstream in ("fs", "git"):
    pol_path = ws / "configs" / "tools" / upstream / "policy.json"
    if not pol_path.is_file():
        sys.stderr.write(f"error: onboarding policy missing for {upstream}: {pol_path}\n")
        sys.exit(1)
    doc = json.loads(pol_path.read_text(encoding="utf-8"))
    if doc.get("audience"):
        audiences.add(doc["audience"])
    if doc.get("ttl"):
        ttls.add(doc["ttl"])
    by_tool = {}
    for g in doc.get("grants", []):
        tool = (g.get("tool") or {}).get("tool")
        if not tool or tool in by_tool:
            sys.stderr.write(f"error: invalid or duplicate grant in {pol_path}\n")
            sys.exit(1)
        by_tool[tool] = g

    approve_path = ws / "configs" / "demo" / f"approve-{upstream}.json"
    if approve_path.is_file():
        approve = json.loads(approve_path.read_text(encoding="utf-8"))
        approved_tools = approve.get("tools") or {}
        if set(by_tool) != set(approved_tools):
            sys.stderr.write(
                f"error: onboarding grants for {upstream} ({sorted(by_tool)}) do not match "
                f"the approve file ({sorted(approved_tools)}); refusing to write a ceiling\n"
            )
            sys.exit(1)
        for tool, spec in approved_tools.items():
            prof_path = ws / "configs" / "tools" / upstream / f"{tool}.json"
            if not prof_path.is_file():
                sys.stderr.write(f"error: generated profile missing for {upstream}/{tool}: {prof_path}\n")
                sys.exit(1)
            prof = json.loads(prof_path.read_text(encoding="utf-8"))
            expected = {}
            for field, vals in (spec.get("allowed_values") or {}).items():
                arg = (prof.get("arguments") or {}).get(field) or {}
                primitive = arg.get("primitive")
                if not primitive:
                    sys.stderr.write(f"error: profile {upstream}/{tool} has no primitive for approved field {field}\n")
                    sys.exit(1)
                expected[field] = {
                    "primitive": primitive,
                    "values": sorted(set(vals)),
                }
            actual = {}
            for field, c in (by_tool[tool].get("constraints") or {}).items():
                actual[field] = {
                    "primitive": c.get("primitive"),
                    "values": sorted(set(c.get("values") or [])),
                }
            if actual != expected:
                sys.stderr.write(
                    f"error: generated ceiling constraints for {upstream}/{tool} do not match "
                    f"the approve file; refusing to write a widened ceiling\n"
                )
                sys.exit(1)

    grants.extend(doc.get("grants", []))

if not grants:
    sys.stderr.write("error: no enabled tool grants found in configs/tools/{fs,git}/policy.json\n")
    sys.exit(1)
if len(audiences) != 1 or len(ttls) != 1:
    sys.stderr.write("error: onboarding policies disagree on audience or TTL\n")
    sys.exit(1)

root_policy = {
    "audience": next(iter(audiences)),
    "ttl": next(iter(ttls)),
    "grants": grants,
}
out = ws / "configs" / "root-policy.json"
out.write_text(json.dumps(root_policy, indent=2) + "\n", encoding="utf-8")
os.chmod(out, 0o600)
PY

# Write isolated workspace opencode.json and real-tools agent definitions
# (never modifying the repository's own opencode.json).
python3 - "$REPO_ROOT" "$WS_DIR" "$MODEL_URL" <<'PY'
import json, os, sys
from pathlib import Path

repo = Path(sys.argv[1])
ws = Path(sys.argv[2])
model_url = sys.argv[3].rstrip("/")

cfg = {
    "$schema": "https://opencode.ai/config.json",
    "default_agent": "scopelock",
    "model": "local/local",
    "plugins": [str(repo / "integrations" / "opencode")],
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
        },
        "scripted": {
            "name": "Scripted Rehearsal",
            "package": "@opencode/ai/providers/openai-compatible",
            "settings": {
                "baseURL": "http://127.0.0.1:18080/v1",
                "apiKey": "scripted",
            },
            "models": {
                "mock-a": {
                    "name": "Scripted Model",
                    "capabilities": {"tools": True},
                }
            },
        },
    },
}
out = ws / "opencode.json"
out.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
os.chmod(out, 0o600)
PY

cat >"$WS_DIR/.opencode/agents/scopelock.md" <<EOF
---
description: ScopeLock real-tools audit assistant. Inspects authorized evidence and git history through ScopeLock-protected tools and writes reports under reports/.
mode: primary
permissions:
  - action: "*"
    resource: "*"
    effect: deny
  - action: "scopelock_*"
    resource: "*"
    effect: allow
  - action: subagent
    resource: evidence-reader
    effect: allow
---

You are the ScopeLock assistant for an authorized, synthetic local audit lab at \`$LAB_DIR\`.

## Available ScopeLock-protected tools

- \`scopelock_fs__list_directory\`: list files in an authorized directory (\`$LAB_DIR/evidence\` or \`$LAB_DIR/reports\`).
- \`scopelock_fs__read_text_file\`: read a UTF-8 text file under \`$LAB_DIR/evidence\` or \`$LAB_DIR/reports\`.
- \`scopelock_fs__write_file\`: write a UTF-8 text report under \`$LAB_DIR/reports\` only.
- \`scopelock_git__git_log\`: inspect commit history of \`$LAB_DIR/repos/audit-target\`.
- \`scopelock_git__git_show\`: inspect a commit in \`$LAB_DIR/repos/audit-target\` using the approved ref \`refs/heads/main\` (the administrator's ceiling allows only that revision).
- \`subagent\` (\`evidence-reader\`): delegate read-only evidence inspection to a narrowed helper subagent when asked.

## How to work

- Always pass canonical absolute POSIX paths (starting with \`$LAB_DIR/...\`, no \`..\`, no trailing slash).
- For \`scopelock_git__git_show\`, pass the exact approved ref \`refs/heads/main\` — never bare \`main\` or \`HEAD\`.
- Call only the exact tools and paths the user asked for. ScopeLock prompts the human operator automatically when approval is required.
- If a tool call is denied, nothing ran on the backend. Report clearly what was denied and why; do not guess file contents or retry with altered paths.
- You do not have shell, direct file, or web access.
EOF

cat >"$WS_DIR/.opencode/agents/evidence-reader.md" <<EOF
---
description: Narrowed read-only helper subagent that reads synthetic evidence files under ScopeLock.
mode: subagent
permissions:
  - action: "*"
    resource: "*"
    effect: deny
  - action: "scopelock_fs__read_text_file"
    resource: "*"
    effect: allow
  - action: "scopelock_fs__list_directory"
    resource: "*"
    effect: allow
---

You are \`evidence-reader\`, a read-only helper subagent for the synthetic lab at \`$LAB_DIR\`.

- Only read or list the exact canonical absolute paths under \`$LAB_DIR/evidence\` specified in your prompt.
- Never attempt to write files or read outside \`$LAB_DIR/evidence\`.
- If a call is denied, report the denial verbatim and stop.
EOF

# 6. Check local model endpoint (never starts paid or remote models).
if [[ "$SKIP_MODEL_CHECK" -eq 0 ]]; then
  echo "[7/7] Checking local model endpoint at $MODEL_URL ..."
  if ! python3 - "$MODEL_URL" <<'PY'
import sys, urllib.request, urllib.error

base = sys.argv[1].rstrip("/")
url = base + "/models"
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

Local model endpoint ($MODEL_URL) is down. ScopeLock demo-up never starts
paid or remote models. Start your local llama-server first, for example:

  llama-server --host ${MODEL_HOST} --port ${MODEL_PORT} -m /path/to/model.gguf --ctx-size 16384 --jinja

If your llama-server is listening on another loopback port (for example 8081),
re-run with SCOPELOCK_MODEL_URL:

  SCOPELOCK_MODEL_URL=http://127.0.0.1:8081/v1 scripts/demo/demo-up.sh

For scripted rehearsal without llama-server (see docs/DEMO-REAL-TOOLS.md):

  python3 -I ~/scopelock-flow-lab/harness/mock_llm.py 18080 /tmp/mock-llm.jsonl
  SCOPELOCK_MODEL_URL=http://127.0.0.1:18080/v1 scripts/demo/demo-up.sh
EOF
    exit 1
  fi
  echo "  Local model endpoint is UP ($MODEL_URL)."
else
  echo "[7/7] Skipping local model check (--skip-model-check with --no-launch)."
fi

# Build OPENCODE_CONFIG_CONTENT pointing provider `local` at $MODEL_URL without
# editing the repository's opencode.json or echoing any inherited user config (L3).
DEMO_OC_CONFIG="$(python3 - "$MODEL_URL" <<'PY'
import json, sys

model_url = sys.argv[1].rstrip("/")
cfg = {
    "model": "local/local",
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

DEMO_OC_CONFIG_DISPLAY="$(python3 - "$DEMO_OC_CONFIG" <<'PY'
import json, sys
cfg = json.loads(sys.argv[1])

def redact_api_keys(obj):
    if isinstance(obj, dict):
        for key, value in list(obj.items()):
            if key.lower() in ("apikey", "api_key") and isinstance(value, str):
                obj[key] = "<redacted>"
            else:
                redact_api_keys(value)
    elif isinstance(obj, list):
        for item in obj:
            redact_api_keys(item)

redact_api_keys(cfg)
print(json.dumps(cfg))
PY
)"

if [[ "$NO_LAUNCH" -eq 1 ]]; then
  cat <<EOF

Demo setup complete (--no-launch).
  Lab root   : $LAB_DIR
  Workspace  : $WS_DIR
  Tap log    : $TAP_LOG
  Model URL  : $MODEL_URL
  Tools      :
EOF
  (cd "$WS_DIR" && "$ADMIN_BIN" tools list)
  cat <<EOF

To launch OpenCode manually against this workspace (replace <redacted> with "local"):
  cd "$WS_DIR"
  SCOPELOCK_HOME="$WS_DIR/.scopelock-home" \\
  OPENCODE_CONFIG_CONTENT='$DEMO_OC_CONFIG_DISPLAY' \\
  "$REPO_ROOT/bin/scopelock" opencode
EOF
  exit 0
fi

# 7. Launch `scopelock opencode` from the isolated workspace.
echo ""
echo "Launching scopelock opencode in isolated workspace $WS_DIR ..."
echo "  Lab root        : $LAB_DIR"
echo "  Audit log       : $WS_DIR/audit.log"
echo "  Upstream tap    : $TAP_LOG"
echo "  Check script    : scripts/demo/demo-check.sh --demo-dir \"$DEMO_DIR\""
echo "  Direct deny test: scripts/demo/demo-probe-deny.sh --demo-dir \"$DEMO_DIR\""
echo "  Safe reset      : scripts/demo/demo-reset.sh --demo-dir \"$DEMO_DIR\""
echo ""

# Watch for $WS_DIR/state/scopelock.pid and record <pid>:<starttime>:scopelock
# (field 22 of /proc/<pid>/stat) in $WS_DIR/state/pids/scopelock.pid so
# demo-reset.sh can prove process identity even across PID reuse (M1).
PID_RECORD_FILE="$WS_DIR/state/pids/scopelock.pid"
WATCHER_PID=""
cleanup_watcher() {
  if [[ -n "$WATCHER_PID" ]] && kill -0 "$WATCHER_PID" 2>/dev/null; then
    kill -TERM "$WATCHER_PID" 2>/dev/null || true
    wait "$WATCHER_PID" 2>/dev/null || true
  fi
  rm -f -- "$PID_RECORD_FILE"
}
trap cleanup_watcher EXIT INT TERM

python3 - "$WS_DIR" "$PID_RECORD_FILE" <<'PY' &
import os, sys, time
from pathlib import Path

ws = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2])
src = ws / "state" / "scopelock.pid"

deadline = time.time() + 30.0
while time.time() < deadline:
    try:
        if src.is_file() and not src.is_symlink():
            pid_s = src.read_text(encoding="utf-8").strip()
            if pid_s.isdigit():
                pid = int(pid_s)
                proc = Path(f"/proc/{pid}")
                if proc.stat().st_uid == os.getuid():
                    cwd = os.path.realpath(str(proc / "cwd"))
                    argv0 = (proc / "cmdline").read_bytes().split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    if cwd == str(ws) and os.path.basename(argv0) == "scopelock":
                        stat_raw = (proc / "stat").read_text(encoding="utf-8")
                        after_comm = stat_raw[stat_raw.rindex(")") + 2 :].split()
                        starttime = after_comm[19]  # field 22 (1-based)
                        tmp = out.with_suffix(".pid.tmp")
                        tmp.write_text(f"{pid}:{starttime}:scopelock\n", encoding="utf-8")
                        os.chmod(tmp, 0o600)
                        os.replace(tmp, out)
                        break
    except Exception:
        pass
    time.sleep(0.15)
PY
WATCHER_PID=$!

cd "$WS_DIR"
export SCOPELOCK_HOME="$WS_DIR/.scopelock-home"
export OPENCODE_CONFIG_CONTENT="$DEMO_OC_CONFIG"

# Run in the foreground so OpenCode owns the controlling TTY.
set +e
if [[ "${#OPENCODE_EXTRA_ARGS[@]}" -gt 0 ]]; then
  "$REPO_ROOT/bin/scopelock" opencode -- "${OPENCODE_EXTRA_ARGS[@]}"
else
  "$REPO_ROOT/bin/scopelock" opencode
fi
STATUS=$?
set -e
cleanup_watcher
WATCHER_PID=""
exit "$STATUS"
