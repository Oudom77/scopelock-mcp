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

OpenCode has no notion of Biscuit. The handoff works like this:

1. The orchestrator calls `get_task_capability` and receives a handle such as `cap_3f9a...` for the administrator's root capability.
2. It calls `delegate_capability` with that handle and the narrow scope. The gateway appends a Biscuit attenuation block and returns a **new** handle for the child.
3. The orchestrator launches the investigator and includes the line `capability: cap_...` (the child handle) in the subagent prompt.
4. The investigator passes that handle as the `capability` argument of each tool call.

Handles are used instead of raw tokens because a serialized Biscuit is several hundred base64 characters and models corrupt strings of that length. The tools also accept a raw base64url token.

The handle passes through model context. It is a bearer credential: anything that sees the conversation can use it until it expires (five minutes at most for a delegated one), within its scope. The agent's name plays no part in authorization.

## Required: bearer token on the orchestrator endpoint

Generate `secrets/orch.secret` via `scopelock-admin secrets` (or `make setup`), export `SCOPELOCK_ORCH_TOKEN="$(cat secrets/orch.secret)"` in the shell that starts OpenCode, and keep the `Authorization` header on `scopelock_orch` in `opencode.json`:

```json
"scopelock_orch": {
  "type": "remote",
  "url": "http://127.0.0.1:8090/orchestrator/mcp",
  "oauth": false,
  "codemode": false,
  "headers": { "Authorization": "Bearer {env:SCOPELOCK_ORCH_TOKEN}" }
}
```

This keeps *other local processes* off the orchestrator endpoint. It does not separate the two agents from each other, since both live in the OpenCode process that holds the token.

## Running it

1. Start the services: `.\scripts\dev.ps1 run` (or `make run`, or the Compose deployment).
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

Small local models sometimes skip the delegation step or mistype the handle. The gateway's reply tells the model what went wrong (`INVALID_CAPABILITY`, `unknown or expired capability handle`), and the agent prompts tell it to report rather than retry. A larger model follows the procedure more reliably.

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

1. **Bearer handle in legacy static MCP config (until Milestone 2 adapter):** Although the gateway and `internal/broker` now support zero-credential session-bound execution (`X-ScopeLock-Session-Token`), OpenCode v2.2.5's static `opencode.json` does not yet inject per-subagent session headers automatically. In static mode, the orchestrator still passes a short-lived `cap_...` bearer handle in the subagent prompt, which a local LLM can echo in its output. Short TTLs (`300s`), narrow attenuation, and live revocation mitigate exposure today; the Milestone 2 adapter removes handles from model context entirely.
2. **Raw Biscuit corruption by local LLM:** When given a raw ~500-character base64url Biscuit token directly in a prompt, the 27B local model corrupted it on every tool call (`INVALID_CAPABILITY`). Short `cap_...` gateway handles (and brokered zero-credential sessions) avoid this failure mode.
3. **Runaway retry loops mitigated by bounded rate limiting:** In an earlier run without a capability, the local worker LLM submitted 184 forged capability guesses (`0` backend executions). Milestone 1 adds `internal/firewall/ratelimit.go` (`RATE_LIMITED`, capped at 1024 tracked keys) to bound invalid-capability retry storms.
4. **Same-process / same-OS-account boundary (Threat Model B):** `opencode.json` denies `scopelock_orch_*` and `scopelock_tools_*` to built-in agents (`build`, `plan`, `general`). However, both ScopeLock agents still run inside one OpenCode process; host/runtime compromise requires separate OS identities or containers (see [THREAT_MODEL.md](THREAT_MODEL.md)).
