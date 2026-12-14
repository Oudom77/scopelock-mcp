# OpenCode integration

## Files

| File | Purpose |
|---|---|
| `opencode.json` | Registers the gateway's two endpoints as remote MCP servers; sets the default agent |
| `.opencode/agents/scopelock-orchestrator.md` | Primary agent: capability management and delegation only |
| `.opencode/agents/scopelock-investigator.md` | Subagent: protected tools only |

No model or provider is named. A primary agent uses the session's selected model; a subagent inherits the parent session's model.

## How the pieces map

The gateway is a **remote** MCP server on `127.0.0.1:8090`. OpenCode does not launch it. That is deliberate: a gateway started by the agent host would run with the agent's identity and environment.

OpenCode names MCP tools `<server>_<tool>`:

| OpenCode tool | Gateway endpoint |
|---|---|
| `scopelock_orch_get_task_capability` | `/orchestrator/mcp` |
| `scopelock_orch_request_approval` | `/orchestrator/mcp` |
| `scopelock_orch_delegate_capability` | `/orchestrator/mcp` |
| `scopelock_orch_inspect_capability` | `/orchestrator/mcp` |
| `scopelock_tools_scan_tcp` | `/worker/mcp` |
| `scopelock_tools_read_lab_artifact` | `/worker/mcp` |
| `scopelock_tools_inspect_capability` | `/worker/mcp` |

`"codemode": false` exposes these as ordinary tool calls. `"oauth": false` stops OpenCode attempting OAuth discovery against a local server that has none.

## Agent permissions

Both agents start from "deny everything" and then allow a narrow set. In OpenCode's rule list the last matching rule wins.

Orchestrator:

```yaml
permissions:
  - { action: "*", resource: "*", effect: deny }
  - { action: "scopelock_orch_*", resource: "*", effect: allow }
  - { action: subagent, resource: scopelock-investigator, effect: allow }
```

Investigator:

```yaml
permissions:
  - { action: "*", resource: "*", effect: deny }
  - { action: "scopelock_tools_*", resource: "*", effect: allow }
```

Consequences: neither agent has shell, file, or web access, so neither can read `secrets/issuer.key` or `state/task.cap` or reach the backend with `curl`. The orchestrator cannot call the scan tool itself and can launch only the investigator. The investigator cannot reach the delegation tools.

**These rules are enforced by OpenCode, not by ScopeLock.** They discourage bypass; they do not prove containment. If the agent host is compromised or misconfigured, what still holds is what the gateway enforces: no capability, no execution, and no capability can exceed its parent.

## Delegation handoff

OpenCode has no notion of Biscuit, and its static `opencode.json` cannot give each subagent its own session header. ScopeLock therefore has two handoff modes for OpenCode. Both rely on Threat Model A: the OpenCode runtime is trusted, the LLM's output is not.

### Implicit grant mode (default with `scopelock up` / `scopelock opencode`)

No capability handle ever enters model context. Enabled with the gateway flag `--implicit-worker-grant` (or `SCOPELOCK_IMPLICIT_WORKER_GRANT=1`); the gateway refuses to start in this mode without a worker bearer token (`--worker-token-file`), because the worker endpoint must be authenticated.

1. The orchestrator calls `get_task_capability`. The reply carries `approved_scope`, `capability_id` and `expires_at`, but **no** `cap_...` handle.
2. It calls `delegate_capability` **without** a `capability` argument. The gateway uses the current active mission (the same source `get_task_capability` reports; the static task capability if no mission is active) as the parent, appends a Biscuit attenuation block, and keeps the child server-side. The reply has the granted `scope` and `expires_at` and the note *"The investigator uses this grant automatically; do not pass any capability."*
3. The orchestrator launches the investigator with only the literal hosts, ports and artifacts. No `capability:` line.
4. The investigator calls `scan_tcp` / `read_lab_artifact` **without** a `capability` argument. A call on the worker endpoint with no session header and no `capability` uses the **newest** child delegated by `delegate_capability`.

Rules the gateway applies to the implicit grant:

- Only children produced by `delegate_capability` (delegation depth >= 1) qualify. The root, the mission and administrator capabilities are never used implicitly: with no delegated child the call is denied `INVALID_CAPABILITY` ("no delegated worker grant: the orchestrator must call delegate_capability first").
- If the newest child is revoked or expired the call is denied (`CAPABILITY_REVOKED` / `CAPABILITY_EXPIRED`). There is **no fallback** to an older child, which may be wider.
- Everything else is identical to an explicit capability: Biscuit verification, revocation of every block, tool-contract pins, rate limiting. The audit record shows `capability="implicit_latest_delegation"`, never a handle.
- A `capability` argument supplied explicitly (a handle or a raw token) still works exactly as in legacy mode and is never replaced by the implicit grant. Brokered sessions (`X-ScopeLock-Session-Token`) are unaffected.
- `request_approval` also omits the handle in this mode; the approved grant becomes the active mission that `delegate_capability` uses.

Residual trade-offs (see [THREAT_MODEL.md](THREAT_MODEL.md), limitation 1): concurrent investigators share the "newest grant", and anyone who holds `secrets/worker.secret` can use the newest grant within its scope until it expires or is revoked.

### Legacy handle mode (gateway started without `--implicit-worker-grant`, e.g. `make run`)

1. The orchestrator calls `get_task_capability` and receives a handle such as `cap_3f9a...` for the administrator's root capability.
2. It calls `delegate_capability` with that handle and the narrow scope. The gateway appends a Biscuit attenuation block and returns a **new** handle for the child.
3. The orchestrator launches the investigator and includes the line `capability: cap_...` (the child handle) in the subagent prompt.
4. The investigator passes that handle as the `capability` argument of each tool call.

Handles are used instead of raw tokens because a serialized Biscuit is several hundred base64 characters and models corrupt strings of that length. The tools also accept a raw base64url token.

In this mode the handle passes through model context. It is a bearer credential: anything that sees the conversation can use it until it expires (five minutes at most for a delegated one), within its scope. The agent's name plays no part in authorization. The agent prompts in `.opencode/agents/` are written for implicit mode; to use legacy mode, run against the prompts from the repository history or add the `capability` hand-off back to them.

## Required: bearer tokens on the gateway endpoints

Generate `secrets/orch.secret` and `secrets/worker.secret` via `scopelock-admin secrets` (or `make setup`; existing files are never overwritten), export `SCOPELOCK_ORCH_TOKEN="$(cat secrets/orch.secret)"` and `SCOPELOCK_WORKER_TOKEN="$(cat secrets/worker.secret)"` in the shell that starts OpenCode, and keep the `Authorization` headers in `opencode.json`:

```json
"scopelock_orch": {
  "type": "remote",
  "url": "http://127.0.0.1:8090/orchestrator/mcp",
  "oauth": false,
  "codemode": false,
  "headers": { "Authorization": "Bearer {env:SCOPELOCK_ORCH_TOKEN}" }
},
"scopelock_tools": {
  "type": "remote",
  "url": "http://127.0.0.1:8090/worker/mcp",
  "oauth": false,
  "codemode": false,
  "headers": { "Authorization": "Bearer {env:SCOPELOCK_WORKER_TOKEN}" }
}
```

This keeps *other local processes* off both endpoints. In implicit grant mode the worker token is mandatory and is what stands between a local caller and the newest delegated grant. It does not separate the two agents from each other, since both live in the OpenCode process that holds both tokens. (A gateway started without `--worker-token-file`, such as `make run`, does not check the worker header, so the header is harmless there.)

## Running it

Recommended (Linux/macOS/WSL), after `make build`:

```bash
./bin/scopelock opencode      # starts services if needed (implicit-grant mode), injects SCOPELOCK_ORCH_TOKEN and SCOPELOCK_WORKER_TOKEN, launches OpenCode --standalone
```

Or use two terminals: `./bin/scopelock up` in one, `./bin/scopelock opencode` in the other. Stop everything with Ctrl+C or `./bin/scopelock stop`. If the Mission Control tab didn't open or was closed, `./bin/scopelock login` opens it with a fresh single-use link.

Manual alternative:

1. Start the services, then export **both** tokens in the shell that starts OpenCode: `export SCOPELOCK_ORCH_TOKEN="$(cat secrets/orch.secret)" SCOPELOCK_WORKER_TOKEN="$(cat secrets/worker.secret)"`. `./bin/scopelock up` already starts the gateway in implicit-grant mode. If you start the gateway yourself (`.\scripts\dev.ps1 run`, `make run`, Compose), it runs in legacy handle mode unless you add `--worker-token-file secrets/worker.secret --implicit-worker-grant` (or `SCOPELOCK_WORKER_TOKEN_FILE` + `SCOPELOCK_IMPLICIT_WORKER_GRANT=1`); the agent prompts in this repository expect implicit mode.
2. Start `opencode` in the repository root.
3. Confirm the agents are loaded: `opencode debug agents` should list `scopelock-orchestrator` and `scopelock-investigator`.
4. Type the demo prompt from [DEMO.md](DEMO.md), or run it non-interactively:

```bash
opencode run --agent scopelock-orchestrator --auto "Use the investigator subagent to inspect the approved lab host 192.168.56.110 on ports 80 and 443. Delegate only the required permissions."
```

If OpenCode runs inside WSL, the gateway must be reachable from WSL's `127.0.0.1`. The simplest way is to run the Linux build of the gateway and backend inside WSL too:

```bash
GOOS=linux GOARCH=amd64 go build -o bin/linux/ ./cmd/...
```

Small local models sometimes skip the delegation step. In implicit mode there is no handle to mistype; a worker call before delegation is denied `INVALID_CAPABILITY` ("no delegated worker grant: the orchestrator must call delegate_capability first"), and the agent prompts tell the model to report rather than retry. A larger model follows the procedure more reliably.

## Older OpenCode versions

`opencode.json` uses the current config format (`mcp.servers`, `agents`, `permissions` as a rule list). OpenCode's schema still accepts the earlier format but marks it deprecated. If your OpenCode predates the current format:

- use `configs/opencode.v1.example.json` as the MCP section (`mcp.<name>` with `enabled`);
- replace each agent's `permissions:` list with the older map form, for example for the investigator:

```yaml
tools:
  "*": false
  "scopelock_tools_*": true
permission:
  edit: deny
  bash: deny
  webfetch: deny
```

The legacy form has not been tested in this project.

## Verification status

Checked live against **OpenCode v2.2.5** on Linux (WSL2) using a local `llama-server` (`Ternary Bonsai 2 27B`, `bonsai/bonsai2-27b` on `127.0.0.1:8080/v1`), authenticated `scopelock-gateway` (`127.0.0.1:8090`), and authenticated `mock-tool-server` (`127.0.0.1:9000` / `:9001`):

| Item | Status |
|---|---|
| `opencode.json` schema & project config load | **Verified** (`opencode debug config`, `opencode debug agents`) |
| Built-in agent MCP isolation (`build`/`plan`/`general`) | **Hardened & Verified** (`opencode.json` denies `scopelock_orch_*` and `scopelock_tools_*` at project level; `opencode debug agents` confirms override only for `scopelock-orchestrator` / `scopelock-investigator`) |
| Live local-LLM orchestrator → narrow Biscuit attenuation → worker subagent | **Verified** (`OPENCODE_EXIT=0`): `get_task_capability` (`e88ef9ef770c7c37`, root `32103096e1998b7e`, depth `0`) → `delegate_capability` (`016ffea187c9db6c`, child `12d17de658d51cf7`, depth `1`, `192.168.56.110/32`, `[80, 443]`, `300s`) → `scopelock-investigator` |
| Live authorized MCP tool call (`scan_tcp` `192.168.56.110` `[80,443]`) | **Verified** (`0dbb702bd6ba3687`, `AUTH_ALLOWED`, `tool_contract=match`, `backend_attempted=true`) |
| Live unauthorized MCP tool calls (2 distinct denials under child Biscuit) | **Verified**: `scan_tcp` `192.168.56.111` `[22]` (`5479f6048a56fe34`, `CAPABILITY_SCOPE_DENIED`, `backend_attempted=false`) and `read_lab_artifact` `auth-log-01` (`0a594a0a5227ee83`, `CAPABILITY_SCOPE_DENIED`, `backend_attempted=false`) |
| Live orchestrator widening refusal (`192.168.0.0/16`, `[80, 3389]`) | **Verified** (`20f194e4a10df513`, `DELEGATION_SCOPE_VIOLATION`, `backend_attempted=false`) |
| Independent backend execution count correlation (`GET :9001/status`) | **Verified**: `{"variant":"approved","executions":{"read_lab_artifact":0,"scan_tcp":1}}` after all ScopeLock runs (including 184 runaway forged-token guesses by the local LLM) |
| Live comparison vs. strict native OpenCode permissions alone (`allow scan_tcp`, `deny *`) | **Verified**: Native OpenCode blocked `read_lab_artifact` (`read_lab_artifact=0`), but **allowed** `scan_tcp(192.168.56.111, [22])` to execute on the backend (`scan_tcp` jumped `1 → 3`), proving OpenCode's tool-name permissions cannot enforce argument-level or delegated scope boundaries |
| Milestone 1 independent correlated backend execution log (`--exec-log`) | **Verified**: Live `bonsai2-27b` run executed `scan_tcp(192.168.56.110, [80, 443])` (`request_id=c55ddff59d464500`, `AUTH_ALLOWED`) and denied `scan_tcp(192.168.56.111, [22])` (`request_id=536b8f0fdc48e371`, `CAPABILITY_SCOPE_DENIED`). Independent backend JSONL & `GET :9001/status` recorded exactly 1 record matching `request_id=c55ddff59d464500` (`scan_tcp=1`, `read_lab_artifact=0`) |
| Milestone 1 live CLI revocation (`scopelock-admin revoke`, no gateway restart) | **Verified**: Revoking root capability `5eba2a08a627294c` via `scopelock-admin revoke` caused the immediate next live OpenCode call (`request_id=df30955155fea2eb`) to fail closed with `CAPABILITY_REVOKED` (`backend_executed=false`) |

### Observed Live LLM Limitations

1. **Bearer handle in legacy static MCP config (until Milestone 2 adapter):** Although the gateway and `internal/broker` now support zero-credential session-bound execution (`X-ScopeLock-Session-Token`), OpenCode v2.2.5's static `opencode.json` does not yet inject per-subagent session headers automatically. In legacy static mode, the orchestrator still passes a short-lived `cap_...` bearer handle in the subagent prompt, which a local LLM can echo in its output. The opt-in implicit grant mode (above) removes handles from model context for OpenCode without an adapter; it has not yet been run live with a local model, only against the integration tests. Short TTLs (`300s`), narrow attenuation, and live revocation mitigate exposure today; the Milestone 2 adapter removes handles from model context entirely.
2. **Raw Biscuit corruption by local LLM:** When given a raw ~500-character base64url Biscuit token directly in a prompt, the 27B local model corrupted it on every tool call (`INVALID_CAPABILITY`). Short `cap_...` gateway handles (and brokered zero-credential sessions) avoid this failure mode.
3. **Runaway retry loops mitigated by bounded rate limiting:** In an earlier run without a capability, the local worker LLM submitted 184 forged capability guesses (`0` backend executions). Milestone 1 adds `internal/firewall/ratelimit.go` (`RATE_LIMITED`, capped at 1024 tracked keys) to bound invalid-capability retry storms.
4. **Same-process / same-OS-account boundary (Threat Model B):** `opencode.json` denies `scopelock_orch_*` and `scopelock_tools_*` to built-in agents (`build`, `plan`, `general`). However, both ScopeLock agents still run inside one OpenCode process; host/runtime compromise requires separate OS identities or containers (see [THREAT_MODEL.md](THREAT_MODEL.md)).
