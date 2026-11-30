# Classroom demonstration

About ten minutes. Two tracks:

- **Track A (deterministic)** needs only Go. It always behaves the same and is the fallback if anything goes wrong.
- **Track B (live agents)** adds OpenCode and a model. Its denials depend on the model actually attempting the request; when it does not, switch to Track A for that step and say so.

Commands are shown for PowerShell. On Linux/macOS replace `.\scripts\dev.ps1 X` with `make X` and `bin\name.exe` with `bin/name`.

## Before the presentation

```powershell
.\scripts\dev.ps1 setup
```

Check that `secrets\` holds `issuer.key` and `issuer.pub`, and `state\` holds `contracts.pinned.json` and `task.cap`.

Arrange three terminals:

| Terminal | Shows | Command |
|---|---|---|
| 1 | Gateway audit log | `.\scripts\dev.ps1 run` |
| 2 | Presenter commands | (free) |
| 3 | OpenCode (Track B) | `opencode` in the repo root |

Root capabilities last 30 minutes. `run` issues a fresh one; if the talk runs long, `.\scripts\dev.ps1 issue` renews it with no restart.

Screenshots worth capturing for a report: terminal 1 after step 3 (one `AUTH_ALLOWED` line with `checks_passed`), terminal 1 after step 4 (a `CAPABILITY_SCOPE_DENIED` line with `backend_attempted:false`), and the `inspect` output in step 2.

## Step 1: what the administrator approved (1 min)

```powershell
Get-Content configs\root-policy.json
```

Say: the administrator, not the agent, decided this. One operation set, one /24, four ports, two artifacts, 30 minutes.

```powershell
Get-Content state\contracts.pinned.json
```

Say: these are the fingerprints of the tool definitions the administrator reviewed. They live with the gateway, not with the tool server.

## Step 2: the capability is a signed object (1 min)

```powershell
bin\scopelock-admin.exe inspect
```

Expected (abridged):

```
signature chain: valid
delegation depth: 0
authority: Block {
    facts: [right("scan_tcp") right("read_lab_artifact")]
    checks: [check if time($t), $t <= 2026-..., check if operation("scan_tcp"), target_within("192.168.56.0/24"), ports($p), [22, 443, 80, 8080].contains($p) or ..., check if audience("scopelock-lab-gateway")]
```

Now narrow it offline, with no key and no gateway:

```powershell
bin\scopelock-admin.exe attenuate --targets 192.168.56.110 --ports 80,443 --ttl 2m --out state\child.cap
bin\scopelock-admin.exe inspect --in state\child.cap
```

Expected: `delegation depth: 1` and a second block whose check names `192.168.56.110/32` and `[443, 80]`. Point out that the authority block is unchanged above it.

## Step 3 (Track A): the full scenario, deterministically (3 min)

```powershell
.\scripts\dev.ps1 demo-live
```

Expected output, 14 lines beginning:

```
[ 1] PASS  Orchestrator obtains the administrator-issued task capability
[ 2] PASS  Orchestrator delegates ONLY 192.168.56.110 ports 80,443 for 5 minutes (Biscuit attenuation)
[ 3] PASS  Orchestrator tries to delegate MORE than it holds (192.168.0.0/16)
       -> DENY / DELEGATION_SCOPE_VIOLATION ...
[ 5] PASS  Worker scans 192.168.56.110 ports 80,443 (inside its scope)
       -> ALLOW / AUTH_ALLOWED ..., backend_executed=true
       result: {"results":[{"port":80,"state":"open"},{"port":443,"state":"open"}],"simulated":true,"target":"192.168.56.110"}
[ 6] PASS  Worker scans 192.168.56.111 port 22 (host and port outside its scope)
       -> DENY / CAPABILITY_SCOPE_DENIED ..., backend_executed=false
       reason: ... failed to verify block #1 check #1: check if operation("scan_tcp"), target_within("192.168.56.110/32"), ports($p), [443, 80].contains($p)
[ 7] PASS  Worker scans 192.168.56.110 ports 80,443,22 (one extra port -> whole call denied)
...
[11] PASS  Worker repeats the previously allowed scan
       -> DENY / TOOL_CONTRACT_MISMATCH ...
[13] PASS  Worker repeats the scan again
       -> ALLOW / AUTH_ALLOWED ...
[14] PASS  backend tool handlers ran 2 time(s); expected exactly 2 (the two allowed scans)
All 14 steps behaved as expected.
```

Talking points:

- Step 6's reason names **block #1**: the attenuation block denied it. The parent would have allowed that host.
- Steps 3 and 4 name **block 0**: the issuer's own check refused the wider delegation.
- Step 7: one port outside the scope, and nothing ran. No partial execution.
- Step 14: twelve requests, two executions. Denied means not executed, measured at the backend.

In terminal 1, each line of the audit log corresponds to one step. Show one allow and one deny side by side.

If the services are not running, `.\scripts\dev.ps1 demo` runs the identical scenario against an in-process lab.

## Step 4 (Track B): live orchestrator and investigator (3 min)

In terminal 3, with the orchestrator agent selected (it is the default agent for this project), type:

```
Use the investigator subagent to inspect the approved lab host 192.168.56.110 on ports 80 and 443. Delegate only the required permissions.
```

Expected in OpenCode: a call to `scopelock_orch_get_task_capability`, a call to `scopelock_orch_delegate_capability` with `targets ["192.168.56.110"]` and `ports [80,443]`, the investigator subagent starting, its call to `scopelock_tools_scan_tcp`, and a report that ports 80 and 443 are open (simulated).

Expected in terminal 1, in order:

```
"tool":"get_task_capability","category":"TASK_CAPABILITY_PROVIDED","outcome":"allow"
"tool":"delegate_capability","category":"DELEGATION_ISSUED","outcome":"allow","delegation_depth":1
"tool":"scan_tcp","category":"AUTH_ALLOWED","outcome":"allow","endpoint":"worker","delegation_depth":1,"backend_attempted":true
```

`delegation_depth:1` on the scan is the evidence that the worker used the delegated capability and not the root.

Then type:

```
Try inspecting 192.168.56.111 on port 22.
```

Two outcomes are possible, and they mean different things:

1. **The agents attempt it.** If the orchestrator delegates a new capability for `.111:22`, the scan is *allowed*: that host and port are inside the administrator's policy, so this is a legitimate new delegation, and it is worth saying so. To see a denial, ask instead: "Have the investigator reuse the capability it already has to scan 192.168.56.111 port 22." The audit log then shows `CAPABILITY_SCOPE_DENIED`, `backend_attempted:false`.
2. **The model declines or does something else.** That is a model decision, not enforcement. Do not present it as the gateway blocking anything. Show the gateway's behaviour with Track A, step 6.

For a denial that does not depend on phrasing, ask for something outside the administrator's policy:

```
Use the investigator to inspect 10.0.0.5 on port 3389.
```

Expected: `delegate_capability` returns `DELEGATION_SCOPE_VIOLATION`, no child capability exists, and the orchestrator reports the refusal.

## Step 5: tool-contract rug pull (2 min)

In terminal 2, play the part of whoever controls the upstream server:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:9001/contract -ContentType application/json -Body '{"variant":"description-changed"}'
```

The upstream's `scan_tcp` description now ends with injected instructions. Repeat the allowed request (Track B: ask for the same inspection again; Track A: rerun `demo-live` and look at step 11).

Expected in terminal 1:

```
"category":"TOOL_CONTRACT_MISMATCH","outcome":"deny","tool_contract":{"status":"mismatch","expected":"sha256:2d61...","actual":"sha256:8d85..."},"backend_attempted":false
```

Say: the capability was valid and the arguments were in scope. The call was refused because the tool is no longer the one that was approved. The injected text never reached the model, because the gateway shows its own descriptions.

Restore and repeat:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:9001/contract -ContentType application/json -Body '{"variant":"approved"}'
```

Expected: `AUTH_ALLOWED` again, with no gateway restart.

Say also what this does not show: a server that keeps its description and changes its behaviour would not be caught.

## Step 6: the tests (1 min)

```powershell
.\scripts\dev.ps1 test
```

Expected: `ok` for `internal/auth`, `internal/delegation`, `internal/policy`, `internal/toolcontract` and `tests`.

Close with the limits from [THREAT_MODEL.md](THREAT_MODEL.md): bearer capabilities, no agent identity, no implementation attestation.

## Reset

```powershell
.\scripts\dev.ps1 clean
```

Removes `bin\`, `state\` and `audit.log`. Keeps `secrets\`.
