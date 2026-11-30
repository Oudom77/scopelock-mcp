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

Checked against OpenCode v2.2.5 on Linux (WSL2):

| Item | Status |
|---|---|
| `opencode.json` conforms to the published schema at `https://opencode.ai/config.json` | Verified (keys and shapes compared against the schema) |
| OpenCode loads the project config | Verified (`opencode debug config` shows the document) |
| OpenCode loads both agents with their permission rules | Verified (`opencode debug agents`) |
| OpenCode connects to both gateway endpoints and discovers the tools | Verified (OpenCode log: `mcp connected server=scopelock_orch tools=3`, `mcp connected server=scopelock_tools tools=3`) |
| A model-driven orchestrator-to-investigator run | **Not verified.** The attempt stopped with OpenCode's "Free usage limit reached" before any model output. No local model server was reachable on the test machine, and paid providers were not used. |
| `opencode mcp list` | Printed "No MCP servers configured" even though the log shows both servers connected for the project directory. Unexplained; treat the log and a real session as the source of truth. |

Until a model-driven run has been observed, the live agent workflow should be described as configured and connected, not as demonstrated. The gateway behaviour that such a run would exercise is covered by `scopelock-demo` and the integration tests, which make the same MCP calls.
