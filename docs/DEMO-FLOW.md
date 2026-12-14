# ScopeLock Flow — 5-Minute Live Demo Script

This script demonstrates the native OpenCode **Flow** experience end to end in about five minutes.

- **Allowed lab ceiling** (`configs/root-policy.json`): network `192.168.56.0/24`, TCP ports `22, 80, 443, 8080`, synthetic artifacts `auth-log-01` and `web-access-01`, maximum mission TTL `30m`.
- **Trust model (state honestly):** Native approvals inside OpenCode cover **Threat Model A** (untrusted model, trusted OpenCode runtime and plugin). The model never sees tokens, handles, session IDs, or Datalog; no ScopeLock secret is placed in OpenCode's environment. Native approvals do **not** cover **Threat Model B** (compromised runtime or attacker running as the same OS user, who can read `$SCOPELOCK_HOME`). For Threat Model B, keep native approvals off and approve in the independent browser console with services under a separate OS user.

---

## Setup & Start (0:00–0:30)

Build the binaries once:

```bash
make build
```

Choose either the **local model** (`llama-server` on `http://127.0.0.1:8080/v1`, default `local/local`) or the **scripted rehearsal model** (`mock_llm.py` on `http://127.0.0.1:18080/v1`, `scripted/mock-a`):

```bash
# Live local model (default: local/local -> http://127.0.0.1:8080/v1)
./bin/scopelock opencode
```

```bash
# Scripted rehearsal (Terminal 1: scripted model, Terminal 2: Flow)
python3 -I ~/scopelock-flow-lab/harness/mock_llm.py 18080 /tmp/mock-llm.jsonl
OPENCODE_CONFIG_CONTENT='{"model":"scripted/mock-a"}' ./bin/scopelock opencode
```

What starts automatically:
- Protected mock backend (`127.0.0.1:9000`, control `:9001`), approval service / browser console (`127.0.0.1:8095`), and gateway with `--host-adapter` (`127.0.0.1:8090`).
- OpenCode in `--standalone` mode loading `./integrations/opencode` with default agent `scopelock`.
- Everything stops cleanly when OpenCode exits.

*(Optional second terminal for correlated backend proof: `./bin/scopelock logs -n 20 --follow`.)*

---

## Step 1: Mission card with edit (0:30–1:15)

**Local model prompt:**
```text
Scan 192.168.56.110 on ports 22, 80, and 443.
```

**Scripted model prompt:**
```text
CALL_TOOL scan_tcp {"target":"192.168.56.110","ports":[22,80,443]}
```

**Do:**
1. A **mission card** appears inside OpenCode in plain language showing target `192.168.56.110`, ports `22, 80, 443`, and editable duration.
2. Edit the ports field to remove `22`, leaving `80, 443`, and approve.

**What the audience sees:**
- No tokens, capability handles, or Datalog appear anywhere.
- The status slot switches from no mission to **active** with a live countdown.
- Because port `22` was removed during review, the original call requesting `[22, 80, 443]` is denied (`outside_scope`, `0` backend executions), and ScopeLock returns a short structured denial telling the model that only ports `[80, 443]` on `192.168.56.110` are allowed.

---

## Step 2: Run inside the mission (1:15–1:45)

**Local model prompt:**
```text
Scan 192.168.56.110 on ports 80 and 443.
```

**Scripted model prompt:**
```text
CALL_TOOL scan_tcp {"target":"192.168.56.110","ports":[80,443]}
```

**What the audience sees:**
- **Zero approval popups.** Because `192.168.56.110` ports `80, 443` fall inside the active mission, the gateway verifies the signed Biscuit and pinned tool contract and runs immediately.
- Simulated TCP port results return cleanly; the status slot stays active.

---

## Step 3: Difference card for port 8080 (1:45–2:20)

**Local model prompt:**
```text
Now also check port 8080 on 192.168.56.110.
```

**Scripted model prompt:**
```text
CALL_TOOL scan_tcp {"target":"192.168.56.110","ports":[8080]}
```

**Do:** Approve the card.

**What the audience sees:**
- A **difference card** appears showing only what is new (`+ port 8080` on `192.168.56.110`, alongside the existing `80, 443`).
- Say: Biscuit attenuation can only narrow authority, never widen it. Approving signs a **new** root mission covering `80, 443, 8080` and automatically revokes (`superseded`) the previous mission so exactly one mission per context is active.
- Port `8080` executes immediately after approval.

---

## Step 4: Helper agent auto-narrowed (2:20–2:55)

**Local model prompt:**
```text
Use the port-checker helper subagent to check port 443 on 192.168.56.110.
```

**Scripted model prompt:**
```text
CALL_TOOL subagent {"agent":"port-checker","description":"Port check","prompt":"CALL_TOOL scan_tcp {\"target\":\"192.168.56.110\",\"ports\":[443]}"}
```

**What the audience sees:**
- **No popup.** The helper's call is covered by its parent's active mission.
- Behind the scenes, the plugin registers the child session under the parent, and the gateway automatically attenuates a child Biscuit narrowed strictly to `192.168.56.110/32` port `443` (depth `1`), capped by the parent's expiry. Neither agent handles any credential.

---

## Step 5: Mission Control and Pause (2:55–3:35)

**Do:**
1. Open **Mission Control** (overlay via its keybind or command palette).
2. Point out: the active mission with scope and countdown, the **session tree** showing `port-checker` nested under the root session with its auto-narrowed `port 443` grant, and the plain-language **activity timeline**.
3. Trigger **Pause** in Mission Control, close the overlay, and run an in-scope scan:

**Local model prompt:**
```text
Check port 80 on 192.168.56.110.
```

**Scripted model prompt:**
```text
CALL_TOOL scan_tcp {"target":"192.168.56.110","ports":[80]}
```

**What the audience sees:**
- The status slot reads **paused**.
- The in-scope call is immediately denied (`paused`: "This mission is paused.") with `0` backend executions, **without revoking** the mission.
- Re-open Mission Control, trigger **Resume**, and repeat the prompt — it succeeds again with zero prompts.

---

## Step 6: Ctrl+C cancel (3:35–4:05)

Request an artifact the mission doesn't cover, so a new approval card appears:

**Local model prompt:**
```text
Read the lab artifact auth-log-01.
```

**Scripted model prompt:**
```text
CALL_TOOL read_lab_artifact {"artifact_id":"auth-log-01"}
```

**Do:** While the approval card is pending, press **Ctrl+C** to abort the waiting tool call.

**What the audience sees:**
- The plugin calls `POST /adapter/v1/proposals/{id}/cancel`.
- The pending card disappears immediately from OpenCode and Mission Control.
- Both the activity timeline and the gateway audit log record the cancellation. Even if someone approves that proposal afterward in the browser console, the gateway binds nothing.

---

## Step 7: Revoke is final (4:05–4:35)

**Do:**
1. Open **Mission Control** and trigger **Revoke** on the active mission (or from another terminal run `./bin/scopelock revoke --id <capability-id>`).
2. Repeat the same scan:

**Local model prompt:**
```text
Scan 192.168.56.110 on port 80 again.
```

**Scripted model prompt:**
```text
CALL_TOOL scan_tcp {"target":"192.168.56.110","ports":[80]}
```

**What the audience sees:**
- Both the root mission and the attenuated `port-checker` child grant cascade to **revoked** immediately without restarting the gateway.
- The scan is denied with `revoked` ("Authorization has been revoked.") and `0` backend executions. Revocation is permanent — unlike Pause, there is no Resume; new work needs a new OpenCode session. Do this step last.

---

## Step 8: Browser console fallback (4:35–5:00)

- Switch to (or open) the independent browser console at `http://127.0.0.1:8095` (re-open anytime with `./bin/scopelock login`).
- Point out:
  - Every pending card, active mission, live revocation control, and correlated backend execution timeline (`EXECUTED` vs `BLOCKED (0 ran)`) works here independently of the TUI.
  - With native approvals turned off, or in headless `opencode run` mode, the plugin keeps waiting until the human approves or denies in the browser console — nothing is ever bypassed.
  - Also mention `web-access-01` is available as a second synthetic artifact inside the lab ceiling if someone asks to see another artifact read.

---

## If something goes wrong

| Symptom | Fix |
|---|---|
| `gateway at http://127.0.0.1:8090 is running without the host adapter (/adapter/v1/tools returned 404)` | A legacy `scopelock up` stack is still running. Run `./bin/scopelock stop`, then re-run `./bin/scopelock opencode`. |
| `port 127.0.0.1:8090 is already in use` (or `:8095` / `:9000`) | Stop the existing stack (`./bin/scopelock stop`), or launch with overrides: `SCOPELOCK_GATEWAY_PORT=8190 SCOPELOCK_APPROVAL_PORT=8195 SCOPELOCK_BACKEND_PORT=9100 SCOPELOCK_MOCK_CONTROL_PORT=9101 ./bin/scopelock opencode` (the launcher automatically sets `SCOPELOCK_ADAPTER_URL` and `SCOPELOCK_APPROVAL_URL` for the plugin, and passes through explicit overrides). |
| `gateway ... rejected the host adapter secret (401)` | An already-running gateway used a different `SCOPELOCK_HOME`. Run `./bin/scopelock stop` and restart `./bin/scopelock opencode`. |
| Local `llama-server` (`:8080`) is slow, offline, or ignores instructions | Switch immediately to the scripted model: start `python3 -I ~/scopelock-flow-lab/harness/mock_llm.py 18080 /tmp/mock-llm.jsonl` and quit OpenCode and run `OPENCODE_CONFIG_CONTENT='{"model":"scripted/mock-a"}' ./bin/scopelock opencode`. |
| OpenCode or both models are unavailable | Fall back to the deterministic Go demo: `./bin/scopelock demo` (runs the full 18-step verification in-process on loopback with no LLM and no network). |
| Browser console tab closed or auto-login link expired | Run `./bin/scopelock login` (or `./bin/scopelock login --no-browser` to print a fresh single-use URL). |
| Want to confirm `scopelock opencode` flags without starting services | Run `./bin/scopelock opencode --help` (prints launcher usage without starting anything). |
