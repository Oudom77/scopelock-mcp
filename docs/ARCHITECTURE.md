# Architecture

## Components

| Component | Binary / package | Holds | Responsibility |
|---|---|---|---|
| Unified CLI launcher | `cmd/scopelock` | Orchestration only (strips sensitive env vars for OpenCode) | Auto-bootstrap, supervise backend/approval/gateway, launch OpenCode `--standalone`, plain-English logs & CLI missions |
| Administrator tooling | `cmd/scopelock-admin` | Issuer **private** key | Generate keys/secrets, sign static root capabilities, pin upstream tool contracts, revoke capabilities/sessions/contexts |
| Trusted Approval Console | `cmd/scopelock-approval`, `internal/approval` | Issuer **private** key, `approval.secret`, `gateway-approval.secret`, ceiling policy | Deterministically validate proposals against ceiling, authenticate human operator (single-use magic URL or 5-try PIN/secret), sign Biscuits, serve 1-click Mission Presets & plain-English timeline |
| Gateway | `cmd/scopelock-gateway`, `internal/firewall` | Issuer **public** key, pins, revocation & session stores, credential broker, `gateway-approval.secret` | Authenticate sessions, resolve brokered grants, reuse active mission, forward step-up proposals, verify Biscuits & depth, enforce argument firewall, check revocations & pins, rate-limit, forward, audit |
| Protected backend | `cmd/mock-tool-server`, `internal/mocktool` | Fixtures & independent exec log | Execute simulated tools (`scan_tcp`, `read_lab_artifact`), record correlated `X-ScopeLock-Request-ID` execution evidence |
| Agent host | OpenCode v2.2.5 | Agent prompts & MCP client config (`SCOPELOCK_ORCH_TOKEN` and `SCOPELOCK_WORKER_TOKEN` only) | Run orchestrator and investigator subagents |

### Internal Packages

- `internal/approval`: Deterministic proposal & ceiling validation, immutable canonical scope hashing, single-use anti-replay grant issuance, Active Mission promotion with auto-revocation of superseded missions, loopback-protected operator UI & magic auto-login, and correlated plain-English activity timeline (`activity.go`).
- `internal/policy`: Typed domain model (`Scope`, `Request`, `RoleOrchestrator`, `RoleWorker`, `ContextID`, `MaxDelegationDepth`), `net/netip` CIDR containment (including safe IPv4-mapped IPv6 normalization), port and artifact ID validation. No cryptography.
- `internal/auth`: The **only** package importing `biscuit-go/v2`. Ed25519 key management, Biscuit issuance (`context`, `caller_role`, scope, audience, expiration), offline attenuation, protobuf wire pre-validation, panic-safe verification, Datalog resource bounds, and `RevocationIds()` extraction.
- `internal/statefile`: Crash-safe stdlib atomic JSON persistence (`0600` temp file + `fsync` + `rename`) wrapped in a SHA-256 integrity envelope. Fails closed (`ErrCorrupt`) on tampering or truncation.
- `internal/revocation`: Trusted fail-closed revocation store keyed by full/short Biscuit revocation IDs, session IDs, and context IDs. Auto-reloads on file change so `scopelock-admin revoke` takes effect without restarting the gateway.
- `internal/session`: Trusted session registry mapping authenticated opaque channel tokens (`slsess_...`, stored only as SHA-256 hashes) to `(SessionID, ParentSessionID, ContextID, Role, ExpiresAt)` with explicit closure and cascading revocation.
- `internal/broker`: Server-side capability broker keeping raw Biscuit tokens and reusable handles out of LLM prompts/outputs. Binds grants to `(OwnerSessionID, OwnerRole, ContextID)`, creates attenuated `worker`-bound child grants, and auto-resolves single active worker grants when `grant_id` is omitted.
- `internal/delegation`: Legacy in-memory `cap_...` handle store and subset-validated attenuation helper.
- `internal/strictjson`: Unambiguous JSON decoder rejecting duplicate keys, case-variant keys, trailing garbage, and excessive nesting depth.
- `internal/toolcontract`: Canonical JSON serialization and domain-separated SHA-256 contract fingerprinting/pinning.
- `internal/firewall`: Argument decoding, bounded invalid-request rate limiter (`ratelimit.go`), 10-step enforcement pipeline, and Streamable HTTP MCP endpoints (`/orchestrator/mcp`, `/worker/mcp`).
- `internal/backend`: Authenticated upstream MCP client forwarding `X-ScopeLock-Request-ID` and strictly validating upstream `StructuredContent`.
- `internal/audit`: Zero-secret structured JSONL audit sink with explicit write-error propagation (`AUDIT_UNAVAILABLE`).

---

## Trust Boundaries

```mermaid
flowchart LR
  Admin["Trusted Admin CLI\n(scopelock-admin)\nholds issuer.key"] -->|"issuer.pub, pins, task.cap,\nrevoked.json (SHA-256 atomic)"| GW
  Host["Agent Host / Adapter\n(Untrusted LLM output)"] -->|"X-ScopeLock-Session-Token\n(or legacy cap_... handle)"| GW["ScopeLock Gateway (Go)\n(holds issuer.pub ONLY)\nBroker + Session + Revocation + RateLimiter"]
  GW -->|"Bearer backend.secret +\nX-ScopeLock-Request-ID\n1. tools/list pin check\n2. tools/call validated args"| Backend["Protected Mock MCP Server\n(scan_tcp, read_lab_artifact)"]
  GW --> Audit["Gateway Audit Log\n(decisions, zero secrets)"]
  Backend --> ExecLog["Independent Backend Exec Log\n(correlated request_id + outcome)"]
```

See [THREAT_MODEL.md](THREAT_MODEL.md) for the explicit separation between **Threat Model A** (untrusted model, trusted runtime/adapter) and **Threat Model B** (compromised runtime or shared OS account).

---

## Session-Binding & Context Design (`ContextID` vs. `SessionID`)

A subtle cryptographic pitfall in Biscuit delegation is appending distinct current-session equality checks to parent and child blocks (e.g., Block 0 requires `session("S001")` and Block 1 adds `session("S002")`). Because Biscuit requires **every** check in **every** block to pass simultaneously, those two checks contradict each other and make delegation impossible.

ScopeLock avoids this by cleanly separating two concepts:

1. **Stable Authorization Context (`ContextID`) — Cryptographically enforced in Biscuit:**
   - Block 0 (authority block) embeds `check if context("ctx_...")`.
   - Every child session spawned from the root session inherits the exact same `ContextID`.
   - At verification time, the gateway injects ambient `context("<authenticated session's ContextID>")`. An unrelated task/session with a different `ContextID` can never satisfy Block 0.
2. **Individual Caller Session & Role (`SessionID`, `Role`) — Enforced by Biscuit + Trusted Broker:**
   - Attenuation blocks created for workers embed `check if caller_role("worker")`, while the gateway injects ambient `caller_role(...)` from the authenticated session (never from agent arguments).
   - The trusted `internal/broker` stores every grant's exact `(OwnerSessionID, OwnerRole, ContextID)` server-side. A worker session calling `/worker/mcp` can only resolve grants owned by its own `SessionID` (and if it has exactly one active grant, it does not even need to pass `grant_id` or `capability` in tool arguments). Attempting to reference the orchestrator's root `grant_id` or a sibling worker's `grant_id` is rejected with `SESSION_DENIED`.

---

## Two Endpoints & Two Credential Modes

| Endpoint | Tools | Purpose |
|---|---|---|
| `/orchestrator/mcp` | `get_task_capability`, `request_approval`, `delegate_capability`, `inspect_capability` | Active mission lookup, dynamic step-up proposals, offline attenuation, and inspection. Protected by mandatory bearer auth (`secrets/orch.secret`). |
| `/worker/mcp` | `scan_tcp`, `read_lab_artifact`, `inspect_capability` | Protected tools. Cannot access the root task capability, request approval, or mint delegations. |

### Mode 1: Brokered Zero-Credential Mode (Recommended, Threat Model A)
- A trusted runtime/adapter authenticates each agent session with `X-ScopeLock-Session-Token: slsess_...`.
- `delegate_capability` attenuates the root Biscuit into a `worker`-role child stored server-side in `internal/broker` (minting a fresh child `worker_session_id` internally) and returns only a non-secret metadata view (`grant_id`, `worker_session_id`, `scope`, `expires_at`, `delegation_depth`) — **zero raw tokens or bearer handles enter model context**.
- The worker invokes `scan_tcp` / `read_lab_artifact` with **no `capability` argument at all** (and optional `grant_id`).

### Mode 2: Legacy Bearer Handle / Raw Token Mode (Current OpenCode v2.2.5 static config)
- When no `X-ScopeLock-Session-Token` header is present, the gateway supports short-lived `cap_...` handles (128 random bits) or raw base64url Biscuit tokens produced offline by `scopelock-admin attenuate`.
- This mode preserves compatibility with static OpenCode MCP configurations until the Milestone 2 adapter injects per-session headers.

### Mode 2b: Implicit Worker Grant (opt-in, OpenCode static config)
- Enabled with `--implicit-worker-grant` / `SCOPELOCK_IMPLICIT_WORKER_GRANT=1`; `firewall.New` refuses it without a worker bearer token (`Config.WorkerToken`). `scopelock up` / `scopelock opencode` enable it.
- **No `cap_...` handle enters model context.** `get_task_capability`, `request_approval` and `delegate_capability` results omit handles; `delegate_capability` with an empty `capability` attenuates the active mission (the same source `get_task_capability` uses).
- On `/worker/mcp`, a call with no session header and no `capability` uses the newest child produced by `delegation.Service.Delegate` (`NewestDelegated`). Root/mission handles are never used; a revoked or expired newest child is denied with no fallback to an older child. The audit record shows `capability="implicit_latest_delegation"`. An explicit `capability` behaves as in Mode 2.

---

## MCP Request Enforcement Pipeline

For every `scan_tcp` or `read_lab_artifact` call on `/worker/mcp`, `internal/firewall` executes these steps in order and stops at the first failure:

1. **Bounded rate-limit check:** Rejects clients currently in cooldown after repeated invalid-capability failures (`RATE_LIMITED`).
2. **Strict JSON & typed argument parse:** Rejects unknown fields, duplicate/case-variant keys, deep nesting, non-literal IPs, invalid ports, and path-like artifact IDs (`TOOL_ARGUMENT_DENIED`).
3. **Caller session authentication (if header present):** Validates `X-ScopeLock-Session-Token` against the trusted `internal/session` registry and checks session expiration/closure/revocation (`SESSION_DENIED`).
4. **Credential resolution:** Resolves the Biscuit via `internal/broker` (verifying `OwnerSessionID`, `OwnerRole`, `ContextID`) or legacy `cap_...`/raw token (`INVALID_CAPABILITY` or `SESSION_DENIED`).
5. **Biscuit verification & Datalog evaluation:** Pre-validates protobuf wire structure, verifies the Ed25519 signature chain against `issuer.pub`, injects trusted ambient facts (`time`, `audience`, `context`, `caller_role`, `operation`, `target_within` prefixes, `ports`, `artifact`), and runs bounded Datalog (`INVALID_CAPABILITY`, `CAPABILITY_EXPIRED`, `CAPABILITY_SCOPE_DENIED`).
6. **Fail-closed cascading revocation check:** Checks every `RevocationId` in the verified Biscuit chain (root + all attenuation blocks) plus `SessionID` and `ContextID` against `internal/revocation` (`CAPABILITY_REVOKED`, or `REVOCATION_UNAVAILABLE` if state is missing/corrupted).
7. **Tool-contract pin check:** Opens an authenticated MCP session to the upstream backend, runs `tools/list`, canonicalizes and SHA-256 hashes the advertised definition, and compares with `state/contracts.pinned.json` (`TOOL_CONTRACT_MISMATCH` or `UPSTREAM_UNAVAILABLE`).
8. **Validated dispatch with correlated Request ID:** Forwards only the Go-validated struct values (never raw JSON) along with `X-ScopeLock-Request-ID`.
9. **Typed upstream output validation:** Validates returned `StructuredContent` against strict Go structs (`UPSTREAM_RESULT_DENIED`).
10. **Zero-secret audit & reply:** Emits a structured JSONL event (reporting `AUDIT_UNAVAILABLE` if disk write fails) and returns the JSON decision envelope.

---

## Independent Backend Execution Evidence

The mock backend (`cmd/mock-tool-server`) independently logs every executed tool invocation (both in memory for `GET /status` and optionally to `--exec-log` JSONL):

```json
{"time":"2026-12-09T17:00:01Z","request_id":"ef3704acdb61a375","tool":"scan_tcp","args":{"target":"192.168.56.110","ports":[80,443]},"outcome":"executed","variant":"approved"}
```

This allows experiments and tests to prove independently of gateway logs that:
- Every allowed gateway `request_id` corresponds 1-to-1 with an actual backend execution.
- Every denied gateway `request_id` (and every `TOOL_CONTRACT_MISMATCH` / `CAPABILITY_REVOKED` / `SESSION_DENIED` / `RATE_LIMITED` denial) produced **zero** backend execution records.
