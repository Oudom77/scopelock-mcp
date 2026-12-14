# Classroom demonstration

> For the new in-OpenCode experience (mission cards, Mission Control), see [DEMO-FLOW.md](DEMO-FLOW.md). This page is the classic demo, and Track A stays the no-model fallback.

About fifteen minutes end to end, including two minutes of setup; the eight steps take about thirteen. Two tracks:

- **Track A (deterministic)** needs only Go. `./bin/scopelock demo` runs the full 18-step scenario in-process on loopback with no model, no setup and no external network, and is the fallback for any step that depends on what a model decides.
- **Track B (live agents)** adds OpenCode and a model through the one-command launcher and the Mission Control console.

Commands are shown for Linux/WSL first, with the PowerShell equivalent where one exists. `scripts/dev.ps1` mirrors the launcher (`up`, `opencode`, `stop`, `status`, `login`) and still supports `setup`, `run`, `issue`, `demo`, `demo-live`, `test`, `clean`. Quote flag arguments you pass through PowerShell so it binds them as values instead of its own parameters, for example `.\scripts\dev.ps1 up '--fresh'`.

## Before the presentation (2 min)

```bash
make build
./bin/scopelock up
```

```powershell
.\scripts\dev.ps1 build
.\scripts\dev.ps1 up
```

`up` bootstraps keys, connection secrets and pinned tool contracts on first run, then starts the protected backend (`:9000`, control plane `:9001`), the trusted approval console (Mission Control, `:8095`) and the MCP gateway (`:8090`). It opens Mission Control through a single-use auto-login link (if no browser opener is available it prints the single-use URL instead, valid for two minutes) and prints a **Fallback Operator PIN** (5-try lockout; never give it to an agent). After five wrong PINs the PIN is disabled and you sign in with `secrets/approval.secret`. If the tab did not open or the link expired:

```bash
./bin/scopelock login              # fresh single-use link
./bin/scopelock login --no-browser # print the link instead
./bin/scopelock status             # backend, Mission Control, gateway health
```

```powershell
.\scripts\dev.ps1 login
.\scripts\dev.ps1 login '--no-browser'
.\scripts\dev.ps1 status
```

Arrange three terminals:

| Terminal | Shows | Command |
|---|---|---|
| 1 | Services, fallback PIN | `./bin/scopelock up` (leave running) |
| 2 | Presenter commands | (free) |
| 3 | OpenCode (Track B) | `./bin/scopelock opencode` |

Mission Control at `http://127.0.0.1:8095` shows, top to bottom:

- **Admin Maximum Ceiling:** the networks, ports, artifacts and maximum TTL read from `configs/root-policy.json`.
- **Active Mission Scope (Zero Popups While In Bounds):** the current mission, or `NO ACTIVE MISSION`, with three 1-click presets (**Web Triage** `.0/24 :80,443` 30m, **Full Lab** `.0/24 :22,80,443,8080` + logs 30m, **Single Host .110** `:80,443` 10m), a **Custom Mission Scope** form, and a **Revoke Mission** button while a mission is live.
- **Pending Step-Up Permission Proposals:** editable scope fields, **Approve & Sign Biscuit**, **Deny Request**.
- **Live Activity Timeline (Plain English + Backend Proof):** one row per gateway decision, with `EXECUTED` or `BLOCKED (0 ran)` recorded independently by the backend.
- **Recent Decisions & Live Revocation:** every proposal and mission with its capability ID and **Revoke Now**.

A mission lives for its TTL; the presets use 30, 30 and 10 minutes. Every restart of `up` begins with **no active mission**, so re-arm one after a restart. Arming a preset or a CLI mission signs a fresh Biscuit and auto-revokes the superseded mission. Approving a step-up does the same: the approved scope replaces the active mission, which revokes the previous mission and every capability already cut from it (true when the request comes from OpenCode's static MCP config, as in this demo).

Screenshots worth capturing for a report: the pending step-up card with port 22 removed, a Timeline row with `EXECUTED`, the same action after revoke with `BLOCKED (0 ran)`, and the `TOOL_CONTRACT_MISMATCH` row in step 7.

## Step 1: the administrator's ceiling (1 min)

```bash
cat configs/root-policy.json
```

```powershell
Get-Content configs\root-policy.json
```

Say: the administrator, not the agent, set this: one /24, four ports, two artifacts, 30 minutes. Compare it with the **Admin Maximum Ceiling** box in Mission Control. The approval console validates every proposal against this file in Go before it signs anything, so an agent cannot ask its way past it; an over-wide request is refused with `APPROVAL_CEILING_DENIED` (the console API code is `APPROVAL_CEILING_EXCEEDED`), and the Timeline reads `Exceeds administrator maximum policy ceiling`.

Also show the pins, which the bootstrap created:

```bash
cat state/contracts.pinned.json
```

```powershell
Get-Content state\contracts.pinned.json
```

Say: these are the fingerprints of the tool definitions the administrator reviewed. They live with the gateway, not with the tool server; step 7 uses them. In the default dynamic mode, by contrast, no root capability exists until a human arms a mission, so there may be no `state/task.cap` at all, and Mission Control never writes raw Biscuits to disk.

## Step 2: arm a mission (2 min)

In Mission Control, click **1-Click: Web Triage (.0/24 :80,443 • 30m)**. The card turns into `ACTIVE MISSION` with `targets=192.168.56.0/24 ports=[80,443] artifacts=web-access-01`, the Biscuit capability ID, and a countdown. The same thing from the terminal, with no browser:

```bash
./bin/scopelock mission --targets 192.168.56.0/24 --ports 80,443 \
  --artifacts web-access-01 --ttl 1800
```

```powershell
bin\scopelock.exe mission --targets 192.168.56.0/24 --ports 80,443 `
  --artifacts web-access-01 --ttl 1800
```

Expected:

```
Active Mission armed -> capability_id=<id> targets=[192.168.56.0/24] ports=[80 443] artifacts=[web-access-01] ttl=1800s (previous mission auto-revoked)
```

Say: the human signed a root Biscuit with the issuer key, which never leaves the approval process. The agent receives only a server-side grant (with `scopelock opencode`, no handle ever enters its context), never the key, and never a capability wider than this mission. Re-arming is how you renew a talk that runs long; the superseded mission is revoked immediately.

## Step 3: the agents run inside the mission (3 min)

In terminal 3:

```bash
./bin/scopelock opencode
```

```powershell
.\scripts\dev.ps1 opencode
```

`opencode` injects `SCOPELOCK_ORCH_TOKEN` and launches OpenCode in `--standalone` mode. Because `up` is already running it attaches to those services; started on its own it would bring them up and stop them on exit. In the orchestrator session, type:

```
Use the investigator subagent to inspect the approved lab host 192.168.56.110 on ports 80 and 443. Delegate only the required permissions.
```

In terminal 2, watch the same decisions in plain English:

```bash
./bin/scopelock logs -n 20 --follow
```

```powershell
bin\scopelock.exe logs -n 20 --follow
```

Expected, newest at the bottom (abridged; the ACTION column truncates at 43 characters, the Timeline shows the full summary):

```
RESULT  ACTION                                BACKEND    PLAIN-ENGLISH REASON
ALLOW   get_task_capability (active mission)   N/A        Active approved mission capability returned
ALLOW   delegate_capability targets=[192.168...  N/A     Narrower child Biscuit attenuated offline
ALLOW   scan_tcp 192.168.56.110 ports [80,443]  EXECUTED  Signature, scope, revocation & SHA-256 pin verified
```

In the Timeline the same three rows are easier to read, and the scan's Authority column reads `Child (d=1)`: the worker ran under the delegated capability, not the mission root. No popup appeared because the request stayed inside the mission. Point out that no capability handle appeared in either agent's prompt: the launcher runs the gateway in implicit-grant mode, so the investigator automatically uses the newest delegated child, and the worker endpoint is protected by its own bearer token.

## Step 4: a step-up approval where the human narrows scope (2 min)

Ask for something the mission does not cover:

```
Use the investigator to inspect 192.168.56.120 on ports 22 and 443. Both are needed.
```

Step-up approval only exists in dynamic mode (`up`, not `up --static`). A card appears under **Pending Step-Up** with the orchestrator's task summary and proposed scope, editable **Targets / CIDRs**, **TCP Ports**, **Lab Artifacts**, **Grant TTL (seconds)**, and **Allow subagent delegation (required for investigator)**.

Play the human:

1. Leave **Targets** as proposed (`192.168.56.120`) and **Grant TTL** as proposed (`600` unless the model chose otherwise).
2. Change **TCP Ports** from `22, 443` to `443`; type `dropped 22 in review` in the note.
3. Keep **Allow subagent delegation** checked, or the orchestrator will have nothing to delegate.
4. Click **Approve & Sign Biscuit**.

Expected: the approved scope has `ports=[443]`; the flash reads `Approved & signed Biscuit <id> (now your active mission)`; the orchestrator says the human excluded port 22 and delegates only `targets=[192.168.56.120] ports=[443]`. The Timeline then shows `DELEGATION_ISSUED` (`d=1`) and `AUTH_ALLOWED ... EXECUTED`.

If the model ignores the narrowed scope and tries 22 anyway, that is the better demonstration: `CAPABILITY_SCOPE_DENIED`, `BLOCKED (0 ran)`. If it proposes a different scope than the story, edit the card to match or click **Deny Request**; a denial is recorded as `APPROVAL_DENIED`, nothing is signed, and no child exists. Also point out the cascade: approving this scope revokes the Web Triage mission and every capability already cut from it, without a restart.

## Step 5: live revoke (1 min)

With the mission live, either click **Revoke Mission** on the active mission card (or **Revoke Now** in Recent Decisions), or use the terminal:

```bash
./bin/scopelock revoke --id <capability-id> --reason "live demo revoke"
```

```powershell
bin\scopelock.exe revoke --id <capability-id> --reason "live demo revoke"
```

The capability ID is the one shown on the mission card and in Recent Decisions. Expected:

```
revoked capability id <capability-id> in state/revoked.json
```

Ask the investigator to repeat exactly the scan that succeeded a minute ago. Expected: `CAPABILITY_REVOKED`, `BLOCKED (0 ran)` in the Timeline, and `Revoked by human operator (cascades root -> child)` as the plain-English reason. Say: revoking the root invalidates every delegated child on the next request, with no gateway restart, and the revocation list survives `up --fresh`. It cannot undo calls that already executed, which is why the backend proof column matters.

If the orchestrator checks the mission first it will correctly find none and may ask for a new mission; in that case keep the repeated call to the already-delegated child, or show the same cascade deterministically in Track A (below).

## Step 6: one timeline, two sources (1 min)

Leave `./bin/scopelock logs --follow` running from step 3. Point at the columns (abridged):

```
TIME             RESULT  ACTION                             BACKEND          PLAIN-ENGLISH REASON
12-13 15:31:02   ALLOW   scan_tcp 192.168.56.120 ports [443]  EXECUTED         Signature, scope, revocation & SHA-256 pin verified
12-13 15:33:41   DENY    scan_tcp 192.168.56.120 ports [443]  BLOCKED (0 ran)  Revoked by human operator (cascades root -> child)
```

Say: the left side is the gateway's decision in `audit.log`; `BACKEND` comes from the independent execution log written by the tool server itself (`state/backend-exec.jsonl`), correlated by request ID. A denial that says `BLOCKED (0 ran)` is proof that the backend never ran the tool. Neither file contains a capability token or a secret.

## Step 7: tool-contract rug pull (2 min)

The revoke cleared the mission, so arm **1-Click: Single Host .110 (:80,443 • 10m)** first. Then play whoever controls the upstream server; its control plane requires the backend bearer secret:

```bash
curl -sS -X POST http://127.0.0.1:9001/contract \
  -H "Authorization: Bearer $(cat secrets/backend.secret)" \
  -H 'Content-Type: application/json' \
  -d '{"variant":"description-changed"}'

curl -sS http://127.0.0.1:9001/status \
  -H "Authorization: Bearer $(cat secrets/backend.secret)"
```

```powershell
$h = @{ Authorization = "Bearer $((Get-Content secrets\backend.secret -Raw).Trim())" }
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:9001/contract -Headers $h `
  -ContentType application/json -Body '{"variant":"description-changed"}'
Invoke-RestMethod -Uri http://127.0.0.1:9001/status -Headers $h
```

The upstream's `scan_tcp` description now ends with injected instructions. Ask for the same `.110` inspection again. Expected in the Timeline and the audit log:

```
"category":"TOOL_CONTRACT_MISMATCH","outcome":"deny",...,"backend_attempted":false
```

and the plain-English reason `Upstream tool definition changed (SHA-256 rug pull blocked)`, with `BLOCKED (0 ran)`. Say: the capability was valid, the arguments were in scope, and the call still failed, because the tool is no longer the definition the administrator approved. The injected text never reached the model; the gateway shows its own tool descriptions.

Restore and repeat:

```bash
curl -sS -X POST http://127.0.0.1:9001/contract \
  -H "Authorization: Bearer $(cat secrets/backend.secret)" \
  -H 'Content-Type: application/json' \
  -d '{"variant":"approved"}'
```

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:9001/contract -Headers $h `
  -ContentType application/json -Body '{"variant":"approved"}'
```

Expected: `AUTH_ALLOWED` and `EXECUTED` again, with no gateway restart.

Say also what this does not show: a server that keeps its description and changes its behaviour would not be caught. That is a deliberate non-claim.

## Step 8: the tests (1 min)

```bash
go build ./... && go vet ./... && go test -count=1 ./...
```

```powershell
.\scripts\dev.ps1 build
.\scripts\dev.ps1 vet
.\scripts\dev.ps1 test
```

Expected: `ok` for the packages under `internal/` and `tests/`, including the approval console, the gateway firewall, revocation, and the real-HTTP integration tests. `go test -count=1 -race ./...` (or `.\scripts\dev.ps1 test-race`, needs cgo) is the stronger claim and the one to quote.

Close with the limits from [THREAT_MODEL.md](THREAT_MODEL.md): bearer capabilities, no agent identity, no implementation attestation, and the same-process caveat for OpenCode described in [OPENCODE.md](OPENCODE.md).

## If the model does not cooperate (Track A fallback)

```bash
./bin/scopelock demo
```

```powershell
.\scripts\dev.ps1 demo
```

This runs the 18-step deterministic scenario in-process on loopback with ephemeral keys: root handoff, narrow delegation, widening refusals, allowed execution, scope and argument denials, both rug-pull variants, recovery, brokered zero-credential execution, cross-session rejection, cascading revocation, and independent backend correlation. It does not touch the running stack, and it does not exercise a human step-up, so narrate step 4 against the console and use Track A for the enforcement claims.

To drive the already-running stack instead, arm a mission that covers `192.168.56.110:80,443` first (Web Triage or Single Host), then:

```bash
make demo-live
```

```powershell
.\scripts\dev.ps1 demo-live
```

Without an active mission, step 1 of the live demo fails with `TASK_CAPABILITY_UNAVAILABLE`, which is itself the correct answer.

Say plainly which decisions are the model's and which are the gateway's. A model that declines to ask for something is not enforcement; a `DENY` row with `BLOCKED (0 ran)` is.

## Reset

```bash
./bin/scopelock stop
```

```powershell
.\scripts\dev.ps1 stop
```

```text
Linux/WSL/macOS: stop signals the launcher from any terminal.
Native Windows: Windows has no SIGTERM, so `stop` cannot signal the launcher; press Ctrl+C in the `up` window instead.
```

Then start clean without losing the demo's safety history:

```bash
./bin/scopelock up --fresh
```

```powershell
.\scripts\dev.ps1 up '--fresh'
```

`--fresh` clears `audit.log`, `state/backend-exec.jsonl` and `state/proposals.json` (stale missions and pending step-up requests), but keeps `secrets/` and `state/revoked.json`, so revoked capabilities stay revoked. Every `up` starts with no active mission; re-arm one before the next talk.

`make clean` (or `.\scripts\dev.ps1 clean`) removes `bin/`, `state/` and `audit.log` and keeps `secrets/`. Because it also deletes `state/revoked.json`, do not run it between acts while revoked capabilities are still unexpired; rotate the issuer key after a full clean.
