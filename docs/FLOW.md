# ScopeLock Flow: native OpenCode integration (contract)

Status: design contract for the Wednesday demo. The Go gateway work and the
OpenCode plugin work both build against this file. Change it only through the lead.

## The experience
1. The user launches OpenCode normally. ScopeLock starts with it and stops with it.
2. The user types a task. When the agent first needs protected authority, one
   **mission card** appears inside OpenCode: what the agent wants, in plain
   words, with editable targets, ports and duration. Approve, or deny.
3. Calls inside the approved mission run with no further prompts.
4. If the agent needs more, a **difference card** shows only what is new
   ("+ port 8080 on 10.0.0.5"). Approving it signs a **new** mission. Biscuit
   attenuation never adds authority.
5. **Mission Control** (overlay, keybind + command palette) shows each mission,
   its scope and countdown, the session tree (helper agents under their parent),
   a plain-language activity timeline, and pause / resume / revoke.
6. A **status slot** always shows the shield state: no mission, active (time
   left), pending approval, paused.
7. Denials reach the model as short structured messages: what was denied, what
   is allowed, and that a human is reviewing or has declined. Nothing is ever
   silently allowed. Repeated identical requests never create extra approvals.
8. The browser approval console keeps working throughout as the fallback.

The model never sees tokens, session ids, capability handles, grant ids or Datalog.

## Trust model (state this honestly in all docs)
- **Threat Model A** (untrusted model, trusted OpenCode runtime and plugin): covered.
  The model only describes the operation. The plugin attaches the caller's
  identity, and the gateway selects the authorization.
- **Threat Model B** (compromised runtime, or an attacker running as the same OS
  user): **not** covered by native approvals. The plugin holds local secrets that
  such an attacker could read. For B, keep native approvals off and use the
  independent console, with the services ideally run as a separate OS user.
- Best-effort guard for A: the plugin blocks built-in tool calls (shell, read,
  edit, write, grep, glob, and so on) whose arguments reference the ScopeLock
  secrets directory or the ScopeLock service ports. This is defence in depth,
  not a boundary.
- Secrets for host integration live **outside the project tree**:
  `$SCOPELOCK_HOME` (default `~/.config/scopelock`), mode 0600.

## Identities
- Every OpenCode session maps to one ScopeLock broker session (`internal/session`).
  - A session with no OpenCode `parentID` becomes a **root** (orchestrator role)
    with a fresh context.
  - A session with a `parentID` becomes a **child** (worker role) of its
    parent's broker session.
- **Grant selection is per caller, never global.** A call resolves only grants
  owned by the calling broker session (`Broker.ResolveForCaller`). The
  "newest delegated grant" path (`delegation.NewestDelegated`) is never used by
  Flow, and `scopelock opencode` stops enabling implicit worker grants.
- A child with no grant of its own, whose parent's mission covers the call, gets
  an **automatically attenuated** grant (Biscuit block). It is narrowed to that
  call's target and port, capped by the parent's expiry and delegation depth.
  The tree view shows it. If the parent's mission doesn't cover the call, the
  child's request can become a proposal shown in the parent's UI.

## OpenCode agent ceilings

Put a JSON object in `configs/agent-ceilings.json` keyed by OpenCode agent name.
Each value is an array of the same grant objects used in the root policy's
`grants` array, including tool identity, contract and profile digests, and
constraints. For the Kali demo, copy the reviewed `kali/nmap_scan` and
`kali/server_health` grants into `recon`, and the `kali/gobuster_scan` and
`kali/fetch` grants into `web`. You can narrow each copied grant's constraints.

The gateway validates the file at startup against the signed registry and
`configs/root-policy.json`. A standalone gateway accepts `--agent-ceilings`
and `--ceiling` to set those two paths. An absent agent ceilings file preserves
the existing approval flow. An empty JSON object enables enforcement and
denies all child agents.

With ceilings enabled, a helper's call must fit its own ceiling and those of
its ancestor agents. Missing or unconfigured child agent names yield
`unknown_agent`. A call outside any of those ceilings yields
`outside_agent_ceiling` before a card opens.

An eligible call outside the active mission opens a Mission Card or an
expansion card that identifies the requesting helper. Proposal edits and
approval apply the root ceiling and every applicable agent ceiling to new
grants. Exact grants already approved for the shared mission carry forward.
The gateway checks the helper's ceilings again before delegating the approved
call.

## Gateway: host adapter API (Go)
Served by the gateway on its existing loopback listener under `/adapter/v1/`.
Enabled by `--host-adapter` (on by default in `scopelock opencode`).

Every call requires `Authorization: Bearer <$SCOPELOCK_HOME/adapter.secret>`.
Per-session calls also send `X-ScopeLock-Session-Token`. All bodies are strict
JSON (`internal/strictjson`), and errors are `{"error": {"code", "message"}}`.

| Method & path | Body → Response |
|---|---|
| `POST /adapter/v1/sessions` | `{host:"opencode", host_session_id, parent_host_session_id?, title?, agent?}` → `{session_id, session_token, context_id, role}`. A repeat call for the same host session rotates its token. Parents must register first. With agent ceilings enabled, a child's first known agent name is retained for the lifetime of its registration. |
| `POST /adapter/v1/sessions/close` | (session token) → `{ok}`. Closes the session; the subtree follows existing registry semantics. |
| `GET /adapter/v1/tools` | → MCP tool definitions of the protected tools, exactly as advertised by the pinned upstream contract. |
| `POST /adapter/v1/call` | (session token) `{tool, args, intent?, wait_s?, proposal_id?}` → see below. |
| `GET /adapter/v1/proposals/{id}` | → proposal view, including `diff` (below). |
| `POST /adapter/v1/proposals/{id}/cancel` | (session token) → `{ok}`. Only the session that requested the proposal may cancel it; anyone else gets 404 `unknown_proposal`. A pending proposal becomes `cancelled` (event + audit) and is withdrawn from the approval service (`POST /api/v1/proposals/{id}/withdraw`) so its card disappears from both the host UI and the browser console and later decisions fail; any approval racing the cancel is revoked and never bound. Cancelling a decided or already-cancelled proposal is a no-op `{ok}`. The plugin calls this when the user aborts a waiting tool call. |
| `POST /adapter/v1/pause` / `resume` | `{context_id}` → `{ok}`. A paused context denies calls with reason `paused`, without revoking. |
| `GET /adapter/v1/state` | → `{contexts:[{context_id, paused, root_session, sessions:[{session_id, host_session_id, parent_session_id, role, title, status}], grants:[GrantView + status], pending:[proposal views]}]}` |
| `GET /adapter/v1/events` | Server-sent events, one JSON object per event: `{t, kind, context_id, session_id?, summary, detail}`. `summary` is plain language ("Approved: scan 10.0.0.5 ports 22, 443 for 1h"). Also returned as the activity timeline via `GET /adapter/v1/events?history=200`. |

### `POST /adapter/v1/call` result
Exactly one of:
- `{"status":"ok", "result": <MCP CallToolResult>}`
- `{"status":"needs_approval", "kind":"mission"|"expand", "proposal_id", "summary", "diff":{"add":{targets,ports,artifacts}, "current":{...}}}`
  The gateway submitted (or reused) a proposal to the approval service on this
  session's behalf. `intent` (the user's task text, supplied by the plugin)
  becomes `task_summary`. Repeats with the same session, tool and target reuse
  the open proposal; they never stack.
  The plugin waits with `wait_s` (≤ 60, long-poll), passing `proposal_id` to resume.
- `{"status":"denied", "reason":"declined"|"expired"|"revoked"|"paused"|"outside_ceiling"|"cancelled"|..., "message", "allowed":{targets,ports,artifacts}}`
  The `allowed` field comes only from the caller's own grant records.

When an approval arrives, the gateway consumes the issued grant
(`approval.WaitAndConsume`), binds it to the requesting root session
(`Broker.BindRoot`), and executes the original call through the normal firewall
pipeline: strict args, contract pin, backend with request id, audit. It then
returns `ok`. An `expand` approval binds the new mission. The old grant is
superseded (revoked with reason `superseded`), so exactly one mission per context
is active.

**Expiry asks again. Revocation is final for the context.** At the mission
deadline the root grant and its helper grants stop authorizing calls. The
gateway records one “Mission expired.” event and retires pending difference
cards. The next protected call from a valid session in that context requests
a full `mission` card with `needs_approval`. It carries over no expired scope.
Approval signs a new root grant for the same context. A paused context still
denies calls until resumed, and a revoked context requires a new OpenCode
session. Expired or unknown session tokens cannot request approval.

## Approval service: host UI principal (Go)
When started with `--host-ui-secret <$SCOPELOCK_HOME/host-ui.secret>`, the
approval service accepts `Authorization: Bearer <host-ui secret>` on:
`GET /operator/proposals`, `GET /operator/activity`, `POST /operator/decide`
(full `DecisionInput`, including edited scope and TTL), and `POST /operator/revoke`.
The audit principal is recorded as `host-ui`. The gateway never holds this
secret: the model-facing gateway cannot approve anything.

## OpenCode plugin (TypeScript, `integrations/opencode/`)
For OpenCode v2.2.5 plugin APIs, see the lab findings in
`~/scopelock-flow-lab` (branch `probe-opencode`, `results/opencode.md`).
- **Server plugin.**
  - Registers sessions on first prompt or tool call, using `parentID` for
    children and recording their agent from OpenCode session or tool metadata.
  - Defines the protected tools as plugin tools, from `GET /adapter/v1/tools`,
    whose `execute` calls `/adapter/v1/call`. No MCP entry is needed in the
    user's config.
  - Long-polls approvals and honours `execCtx.signal` (abort → cancel).
  - Turns denials into short model-facing messages.
  - Runs the built-in tool guard.
  - Starts ScopeLock if it isn't running and stops it on exit only if it started it.
- **TUI plugin.**
  - The mission card and difference card. Edits go through
    `POST /operator/decide` with `use_edited_scope`.
  - The status slot.
  - Mission Control: the session tree, grants with countdowns, the timeline
    from `/adapter/v1/events`, and pause / resume / revoke.
  - Everything shows plain language; ids appear only under "details".
- **Fallback.** With native approvals off, or with no TUI (`opencode run`), the
  console at `:8095` decides, and the plugin keeps waiting. Nothing is bypassed.

## Must-pass tests
- Two root sessions with different missions, plus a child under each. Each can
  use only its own grant. A child cannot use a sibling's or an unrelated grant.
  A child gets an attenuated grant only within its parent's mission.
- No code path on the adapter selects a grant by recency.
- Repeated identical calls while pending create exactly one proposal.
- An `expand` approval produces a newly signed mission, and the superseded one is revoked.
- Pause denies; resume restores; revoke cascades to the children.
- Adapter calls fail closed without the adapter secret or with a stale session token.
- All existing tests and `cmd/scopelock-demo` still pass, and backend execution
  evidence still correlates by request id.
