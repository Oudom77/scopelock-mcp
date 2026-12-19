# ScopeLock Execution Boundary Audit

Code-level audit of ScopeLock's execution boundary, credential isolation, session binding, fail-closed behavior, argument forwarding, independent observability, and online issuer dependencies. Every answer is grounded in exact `file:line` references from this repository and pinned by automated tests in [`tests/boundary/boundary_test.go`](../../tests/boundary/boundary_test.go).

---

## Summary Table

| # | Question | Answer | Boundary Test(s) | Primary Threat-Model Condition |
|---|---|---|---|---|
| 1 | Direct backend reachability | **Partial** (No under TM-A with authenticated HTTP / internal Docker net; Yes with local shell/file access or anonymous upstreams) | `TestDirectBackendAccessRefusedWithoutGatewayCredential`, `TestRegistryRejectsSecretInStdioArgv` | Agent cannot run arbitrary shell/file-read commands as the gateway OS user; HTTP upstreams require a `.secret` credential (or sit on an internal container network). |
| 2 | Backend credential readability | **Partial** (No via env, MCP/adapter replies, tool output, or audit logs; Yes on disk under same OS user) | `TestAgentCannotReadBackendCredentialsViaEnvOrResponses` | Agent cannot read workspace `secrets/*.secret` or `$SCOPELOCK_HOME/*.secret` on disk (requires OS-user/container isolation for Threat Model B). |
| 3 | Session/context binding & cross-session replay | **Partial** (Yes in Flow `/adapter/v1` and brokered MCP; No in legacy handle, raw-token without `ContextID`, direct-mission, and `--implicit-worker-grant` modes) | `TestCrossSessionCapabilityReplayDeniedInBrokeredAndFlowModes`, `TestLegacyBearerHandleWithoutContextIsReplayableAcrossWorkers` | Trusted host adapter/runtime supplies `X-ScopeLock-Session-Token` (unseen by LLM) and capabilities bind `ContextID` in Block 0. |
| 4 | Failure paths prevent backend execution (call count 0) | **Yes** (all pre-dispatch auth failures, checker errors, panics, and timeouts produce 0 backend calls; post-dispatch audit write failure and in-flight timeouts are documented boundaries) | `TestFailurePathsMakeZeroBackendCalls` | Failure occurs before `cs.CallTool` dispatches the request on the wire; audit failures are reported honestly with `backend_executed: true`. |
| 5 | Normalization & defaults preserve approved meaning | **Yes** (raw caller bytes are never forwarded; only canonical re-encoded `ExtractedArgs.Forward` values are sent; caveats on optional `git_ref` `"default"`, `passthrough`, and NUL in `exact`) | `TestArgumentNormalizationForwardsReencodedCanonicalValues` | Upstream interprets canonical forwarded JSON faithfully (no symlink/case-folding escapes or default-branch retargeting). |
| 6 | Independent observability of authorization evidence | **Partial** (Yes for HTTP lab backend under TM-A; gaps on stdio `request_id` correlation, ignored `execLog` write errors, unsigned logs, and same-OS-user tampering) | `TestIndependentAuditAndBackendExecLogCorrelation` | Agent cannot write/truncate `audit.log` or `state/backend-exec.jsonl` on disk; HTTP transport is used for `X-ScopeLock-Request-ID`. |
| 7 | Online issuer dependency | **Split** (covered calls, `passthrough` args, and child attenuation work **offline**; initial missions, expansions, expiry renewal, depth step-up, and **every novel `exact` free-text value** require the issuer **online**) | `TestOnlineIssuerDependencyAndOfflineExecution` | Gateway holds `issuer.pub` and local `state/revoked.json`; `scopelock-approval` holds `issuer.key` and must be online whenever a fresh root signature is needed. |

---

## 1. Can an agent reach a protected backend directly (address, port, stdio pipe, env)? How are upstreams launched and where do their addresses live?

**Answer:** **Partial** (No via protocol/env under Threat Model A when upstreams require bearer auth or run on an isolated container network; Yes if the agent can run local shell/file-read tools under the same OS user, or if a local HTTP/stdio upstream is registered anonymously).

### Evidence

- **Where upstream addresses and commands live:**
  - **Signed registry (`state/registry.json`)**: `registry.Source` stores `Command []string` (stdio argv), `URL string` (HTTP/HTTPS), and `Credential string` (`.secret` basename under `secrets/`) (`internal/registry/manifest.go:33-37`), persisted atomically with mode `0600` (`internal/registry/manifest.go:322`, `internal/statefile/store.go:71`).
  - **Default local ports & `.env`**: `cmd/scopelock/main.go:88-126` resolves `SCOPELOCK_BACKEND_PORT` (default `9000` on `127.0.0.1`), `SCOPELOCK_MOCK_CONTROL_PORT` (`9001`), `SCOPELOCK_GATEWAY_PORT` (`8090`), and `SCOPELOCK_APPROVAL_PORT` (`8095`).
  - **Checked-in manifests/configs**: `configs/tools/github/manifest.json:3-11` (`./bin/mock-github-server --log state/github-calls.jsonl`), `compose.yaml:9-23`.
  - **Agent environment**: `launcher.OpenCodeEnv` (`internal/launcher/opencode.go:37-53`) strips all `SCOPELOCK_*` variables (`StripEnv`, `internal/launcher/opencode.go:21-31`) and injects only `SCOPELOCK_HOME`, `SCOPELOCK_ADAPTER_URL`, and `SCOPELOCK_APPROVAL_URL` — never the backend URL, port, or secret.
- **How upstreams are launched:**
  - **HTTP backend (`mock-tool-server`)**: Locally, `cmd/scopelock/main.go:623-647` spawns `mock-tool-server` as a separate OS child process with `cmd.Env = launcher.StripEnv(os.Environ())` (`cmd/scopelock/main.go:612`) and `--secret-file secrets/backend.secret`, only when `manifest.Upstreams["lab"]` matches the local lab (`usesLocalLab`, `cmd/scopelock/main.go:540-552`). In Docker Compose (`compose.yaml:9-23, 73-77`), `backend` runs on `backend_net` (`internal: true`) with port `9000` unpublished to the host (only the authenticated control plane `9001` is mapped to `127.0.0.1`).
  - **Stdio upstreams (`Source.Command`)**: Spawned directly by `scopelock-gateway` inside `backend.Client.session` (`internal/backend/backend.go:154-161`) via `exec.CommandContext(ctx, c.Command[0], c.Command[1:]...)` over private stdin/stdout pipes (`mcp.CommandTransport`). The child environment contains only `PATH` and, when configured, `MCP_TOKEN=<secret>`. `registry.Source.validate` (`internal/registry/manifest.go:55-76`) rejects secrets embedded in argv flags or URLs.
- **Direct access controls and gaps:**
  - `mock-tool-server` enforces mandatory constant-time Bearer auth plus `http.NewCrossOriginProtection()` on both `/mcp` and the control plane (`internal/mocktool/mocktool.go:258-333`, `cmd/mock-tool-server/main.go:42-67`). Requests without `secrets/backend.secret` (including requests bearing `orch.secret` or `worker.secret`) fail closed with `401 Unauthorized` and zero tool executions.
  - `mock-github-server` checks `MCP_TOKEN` against `secrets/github.secret` at startup and exits on mismatch (`cmd/mock-github-server/main.go:86-90`).
  - **Gap — anonymous upstreams allowed**: `registry.Source.validate` (`internal/registry/manifest.go:58-82`) permits `Credential == ""`, and `Source.client` sets `c.Anonymous = s.Credential == ""` (`internal/registry/runtime.go:23-35`). Similarly, `cmd/mock-security-server/main.go:15-50` performs no `MCP_TOKEN` check. Any local process that can connect to an anonymous HTTP port or exec an unauthenticated stdio binary can bypass the gateway.
  - **Gap — local same-OS-user reachability & OpenCode guard omission**: In local `scopelock up`/`scopelock opencode` runs, the agent host shares the OS user and loopback network with `mock-tool-server` (`127.0.0.1:9000`). The best-effort OpenCode tool guard (`integrations/opencode/src/guard.ts:4-11, 160`) blocks `8090`/`8095`/`18090`/`18095` and `adapter.secret`/`host-ui.secret`/`approval.secret`/`issuer.key`, but does **not** include backend ports `9000`/`9001` or `backend.secret`/`github.secret`.

### Tests

- `tests/boundary`: `TestDirectBackendAccessRefusedWithoutGatewayCredential`, `TestRegistryRejectsSecretInStdioArgv`
- Existing: `tests/github/github_test.go` (`TestGitHub`, missing/wrong `MCP_TOKEN` check)

### Threat-Model Condition

- **Threat Model A:** The agent cannot execute arbitrary shell commands, read arbitrary files on the gateway host, or make raw HTTP calls with stolen secrets; all HTTP upstreams are configured with a `.secret` credential.
- **Threat Model B:** Requires separate OS users or containers (`compose.yaml` `backend_net: internal: true` for HTTP upstreams; dedicated gateway OS user/permissions for stdio binaries and `secrets/`).

---

## 2. Can agents read backend credentials (stand-in tokens, env vars, config files)? Which process holds them?

**Answer:** **Partial** (No through env vars, MCP/adapter responses, upstream tool outputs, or audit logs under Threat Model A; Yes from local disk under Threat Model B when OpenCode runs as the same OS user with filesystem/shell tools).

### Evidence

- **Process ownership of credentials:**

| Credential / Secret | Disk Path & Mode | Processes Holding It in Memory | Exposed to Agent / LLM? |
|---|---|---|---|
| Upstream backend secrets (`backend.secret`, `github.secret`, etc.) | `secrets/<name>.secret` (`0600`, `internal/auth/keys.go:100`) | `scopelock-gateway` (`internal/registry/runtime.go:23-35`) and the upstream backend (`cmd/mock-tool-server/main.go:42`; stdio child `MCP_TOKEN` at `internal/backend/backend.go:158`) | **No** via protocol/env/output (`internal/backend/backend.go:388-393`). **Yes** on disk if agent shares OS user + has file-read/shell access. |
| Issuer private key (`issuer.key`) | `secrets/issuer.key` (`0600`, `internal/auth/keys.go:27`) | `scopelock-admin` (`cmd/scopelock-admin/main.go:93`) and `scopelock-approval` (`cmd/scopelock-approval/main.go:75`). **Never** `scopelock-gateway` (`cmd/scopelock-gateway/main.go:93-101`, `firewall.Config` takes `ed25519.PublicKey` only). | **No** via protocol/env. **Yes** on disk under shared OS user. |
| Registry admin private key | `secrets/registry-admin/issuer.key` (`0600`, `internal/registry/command.go:63`) | `scopelock-admin` only (`internal/registry/command.go:96`) | **No** via protocol/env. **Yes** on disk under shared OS user. |
| Operator approval secret & 8-digit PIN | `secrets/approval.secret` (`0600`); PIN in memory only (redacted from disk logs at `cmd/scopelock/main.go:501-509, 693`) | `scopelock-approval` (`cmd/scopelock-approval/main.go:83, 115`) | **No** via protocol/env/logs. `approval.secret` readable on disk under shared OS user. |
| Gateway approval secret | `secrets/gateway-approval.secret` (`0600`) | `scopelock-approval` (`cmd/scopelock-approval/main.go:79`), `scopelock-gateway` (`cmd/scopelock-gateway/main.go:142`) — submit/wait/withdraw only, cannot approve (`internal/approval/server.go:142-160`). | **No** via protocol/env. Readable on disk under shared OS user. |
| Host adapter & host UI secrets | `$SCOPELOCK_HOME/adapter.secret` and `host-ui.secret` (`0600`, non-symlink verified by `auth.LoadHostSecret` at `internal/auth/home.go:19-28`) | `adapter.secret`: `scopelock-gateway` (`cmd/scopelock-gateway/main.go:177`) + OpenCode plugin (`integrations/opencode/src/config.ts:159-161`). `host-ui.secret`: `scopelock-approval` (`cmd/scopelock-approval/main.go:89`) + OpenCode TUI plugin (`config.ts:164-166`). Gateway **never** receives `host-ui.secret` (`cmd/scopelock/main.go:531-538`). | Held inside the OpenCode runtime process (trusted in TM-A; exposed to compromised runtime in TM-B per `docs/FLOW.md:33-37`). Never sent to LLM. |
| MCP endpoint tokens (`orch.secret`, `worker.secret`) | `secrets/orch.secret`, `secrets/worker.secret` (`0600`) | `scopelock-gateway` (`cmd/scopelock-gateway/main.go:110-120`); static MCP client config only (not injected by `launcher.OpenCodeEnv`). | **No** via Flow env; readable on disk under shared OS user. |
| Capability tokens & stand-in handles (`cap_...`, `slsess_...`) | `state/sessions.json` stores SHA-256 hashes only (`internal/session/session.go:57, 151`); raw Biscuits stay in `broker.Broker` memory (`internal/broker/broker.go:58-62`) | `scopelock-gateway` (`broker`, `delegation.Store`); `slsess_...` held by trusted host plugin (`integrations/opencode/src/server.ts`) | **No** in Flow / brokered / `--implicit-worker-grant` modes. **Yes** (`cap_...` handle only) in legacy explicit handle mode (`internal/firewall/firewall.go:646-662, 899-907`). |

- **Env-var isolation:** `launcher.OpenCodeEnv` (`internal/launcher/opencode.go:37-53`) and `startProc` (`cmd/scopelock/main.go:612-615`) strip all `SCOPELOCK_*` variables before spawning child processes.
- **Upstream output secret-leak check:** `backend.Client.Output` (`internal/backend/backend.go:388-393`) checks if the JSON-escaped `c.Secret` appears in serialized tool output and rejects it (`ErrResult` -> `UPSTREAM_RESULT_DENIED`). (Note: literal substring check only; encoded/transformed exfiltration by a malicious upstream is not prevented.)
- **Zero-secret audit logging:** `internal/firewall/firewall.go:220-231, 363-368, 449, 738-748` records only token kind (`handle`/`token`/`broker_session`/`implicit_latest_delegation`) and short public `capability_id`, never raw tokens, handles, or secrets.

### Tests

- `tests/boundary`: `TestAgentCannotReadBackendCredentialsViaEnvOrResponses`
- Existing: `tests/integration_test.go` (`TestAuditLogContainsNoSecrets`), `tests/github/github_test.go` (`TestGitHub` canary checks)

### Threat-Model Condition

- **Threat Model A:** OpenCode runtime and plugin are trusted, and the LLM cannot invoke arbitrary local file-read/shell commands against `<repo>/secrets/` or `$SCOPELOCK_HOME/`.
- **Threat Model B:** Requires running `scopelock-gateway`, `scopelock-approval`, and backends under separate OS accounts or containers (`compose.yaml:15, 41`), and keeping native approvals (`host-ui.secret`) disabled when the agent runtime is untrusted (`docs/FLOW.md:33-37`).

---

## 3. Are capabilities bound to the session/context they were issued for? Can a worker replay a capability from an unrelated session?

**Answer:** **Partial** — **Yes** (replay denied) in **Flow (`/adapter/v1`)** and **Brokered MCP** modes; **No** (replayable bearer credential) in **legacy handle/raw-token** mode (when Block 0 omits `ContextID`), **direct-mission** grants, and **`--implicit-worker-grant`** mode.

### Evidence

- **Flow (`/adapter/v1`) and Brokered MCP — Session & Context Bound (Replay Denied):**
  - **Cryptographic `ContextID` binding in Block 0:** Flow (`internal/adapter/proposal.go:167-169`) and session-authenticated `request_approval` (`internal/firewall/approval.go:93-102, 118-119`) attach the authenticated `SessionID` and `ContextID`. `approval.Service.Submit` sets `bind = ctxID` whenever `sessID != ""` (`internal/approval/service.go:228-231`), compiling `check if context({ctx});` into Biscuit Block 0 (`internal/compile/compile.go:219-222`).
  - **Cryptographic `caller_role("worker")` binding in child attenuations:** `broker.Broker.Delegate` sets `scope.ContextID = parent.ContextID` and `scope.AllowedRole = policy.RoleWorker` (`internal/broker/broker.go:237-241`), compiled into `check if caller_role({role});` (`internal/compile/compile.go:223-226`).
  - **Server-side owner binding:** `broker.Broker.ResolveForCaller` (`internal/broker/broker.go:304-370`) requires exact match of `OwnerSessionID == callerSession.ID`, `OwnerRole == callerSession.Role`, and `ContextID == callerSession.ContextID` (`broker.go:349-354`), rejecting parent, sibling, and unrelated-context `grant_id` values with `ErrUnauthorizedGrant` -> `SESSION_DENIED` (`internal/firewall/firewall.go:436-439`).
  - **Endpoint role & channel isolation:** `/worker/mcp` rejects `RoleOrchestrator` broker sessions (`internal/firewall/firewall.go:425-429`). `withCallerContext` (`internal/firewall/server.go:196-200`) rejects `opencode:`-prefixed Flow session tokens on `/orchestrator/mcp` and `/worker/mcp` so host sessions cannot bypass adapter pause/control state.
  - **Raw token replay without session header fails when `ContextID` is bound:** If a context-bound Biscuit (`ctx_session_a`) is presented directly on `/worker/mcp` without `X-ScopeLock-Session-Token`, `firewall.enforce` leaves `req.ContextID == ""` (`internal/firewall/firewall.go:454-496`), `compile.AmbientFacts` omits `context(...)` (`internal/compile/compile.go:374-376`), and Biscuit verification denies with `CAPABILITY_SCOPE_DENIED`.
  - **Flow per-caller selection:** `adapter.server.selectGrant` and `grantLocked` (`internal/adapter/call.go:154-277`) select grants strictly for `caller.ContextID` and `caller.ID` (`g.OwnerSessionID != caller.ID` skipped) and never call `NewestDelegated` (enforced by `internal/adapter/static_test.go:14`).
- **Legacy, Direct-Mission, and Implicit Modes — NOT Session-Bound (Replayable):**
  - Default static root policy (`configs/root-policy.json:1-7`), `approval.Service.IssueDirectMission` (`internal/approval/service.go:419` passes `""` for context), and non-session `request_approval` (`internal/approval/service.go:228-231`) produce Block 0 with **no `check if context(...)`**.
  - `delegation.Service.Delegate` (`internal/delegation/delegation.go:10-12, 279-281`) copies `info.Scope.ContextID` and `info.Scope.AllowedRole` (both empty for legacy roots) and returns a bearer `cap_...` handle with no session identity. Any client on `/worker/mcp` presenting that handle (or raw token) without a session header can replay it across unrelated workers until expiry or revocation (`internal/firewall/firewall.go:454-496`).
  - `--implicit-worker-grant` (`internal/firewall/firewall.go:456-472`, `internal/delegation/delegation.go:200-226`) resolves `NewestDelegated()` globally for any `/worker/mcp` caller without a session header (documented trade-off in `docs/THREAT_MODEL.md:77-78`).
  - Note: `broker.Broker.BindRoot` (`internal/broker/broker.go:120-127`) checks `inf.Depth == 0` and `Audience`, not `inf.Scope.ContextID`; cross-context tokens are still blocked at delegation (`ValidateSubset` -> `SubsetOf` at `internal/policy/scopev2.go:444-446`) and execution (`check if context(...)`).

### Tests

- `tests/boundary`: `TestCrossSessionCapabilityReplayDeniedInBrokeredAndFlowModes`, `TestLegacyBearerHandleWithoutContextIsReplayableAcrossWorkers`
- Existing: `internal/broker/broker_test.go` (`TestBrokerEntitlementIsolationAndCascadingRevocation`), `internal/adapter/server_test.go` (`TestCallerIsolationAndAttenuation`), `tests/integration_test.go` (`TestBrokeredZeroCredentialSessionDelegationAndIsolation`)

### Threat-Model Condition

- **Threat Model A:** The trusted host runtime/adapter authenticates each agent session with a distinct `X-ScopeLock-Session-Token` kept outside model context (ScopeLock does not use holder-of-key cryptographic proof-of-possession; see `docs/THREAT_MODEL.md:81`). If an attacker steals another session's `slsess_...` token (Threat Model B), they can impersonate that session until rotation/revocation.

---

## 4. Do authorization failures, checker errors, panics and timeouts prevent backend execution (backend call count 0)?

**Answer:** **Yes** for all pre-dispatch authorization failures, checker errors, panics, and timeouts (backend call count is strictly 0). Two explicit post-dispatch boundaries exist: (i) timeouts or transport errors occurring *after* `cs.CallTool` starts sending the request, and (ii) `Audit.Record` failures, which happen *after* dispatch and honestly report `backend_executed: true`.

### Evidence

- **Strict sequential pre-dispatch gating (`internal/firewall/firewall.go:322-565`):**
  1. Rate limiter (`firewall.go:332-335`) -> returns before `CallVerified`.
  2. Registry disabled/unknown tool (`firewall.go:336-346`) -> returns before `CallVerified`.
  3. Credential split & strict profile extraction (`firewall.go:349-361`) -> returns before `CallVerified`.
  4. Host `GrantSelector` + post-wait session re-authentication & `ctx.Err()` check (`firewall.go:369-378`, `internal/firewall/host.go:46-52`) -> returns before `enforce`.
  5. Session auth, role check, broker resolution / handle resolution (`firewall.go:404-496`) -> returns before `AuthorizeForDispatch`.
  6. Biscuit verification, wire validation, Datalog bounds, scope/expiry (`firewall.go:498-512`) -> returns before `CallVerified`.
  7. Pre-dispatch cascading revocation check, failing closed on missing/corrupt `state/revoked.json` (`firewall.go:515-517`, `internal/revocation/revocation.go:194-203`) -> returns before `CallVerified`.
  8. Inside `backend.Client.CallVerified` (`internal/backend/backend.go:236-264`), *before* `cs.CallTool` at line `265`:
     - `tools/list` nil tool or duplicate tool name (`backend.go:249-256`) -> returns `ErrUnavailable`/`ErrContract`, `attempted=false`.
     - `verify(current)` runs `Registry.Check` (pin match + sticky disable on drift, `internal/registry/runtime.go:108-124`), dispatch-time Biscuit `recheck(g.cfg.Now(), contract.Actual)` (`firewall.go:530-533`), and a second `checkRevocation` (`firewall.go:534-536`). Any error aborts before `cs.CallTool` with `attempted=false`.
     - `if err := ctx.Err(); err != nil` (`backend.go:262-264`) aborts before `cs.CallTool` with `attempted=false`.
- **Panics:**
  - Inside `internal/auth`, all untrusted protobuf/Biscuit/Datalog operations are guarded by pre-validation (`validateWire`, `internal/auth/capability.go:108-149`, blocking the `biscuit-go` v2.2.2 non-32-byte `NextSecret` panic) and `defer recover()` wrappers (`safeUnmarshal`, `safeAuthorizer`, `safeAuthorize`, and dispatch `recheck` at `internal/auth/capability.go:154-191, 353-360`), converting panics into audited `INVALID_CAPABILITY` denials with 0 backend calls.
  - Outside `internal/auth` (e.g., `firewall.protected`, `GrantSelector`, `adapter.call`), there is **no** application-level `defer recover()`. Over HTTP, `net/http.Server` recovers handler panics and aborts the connection before `CallVerified` runs (so backend call count remains 0), **but** `g.record(ev, nil)` is skipped (no audit event written), and in-process callers without `net/http` would crash.
- **Timeouts:**
  - Datalog CPU/fact/iteration caps: `100ms`, `256` facts, `64` iterations (`internal/auth/capability.go:34-36, 175-181`) -> denied before `CallVerified`.
  - Upstream connect + `tools/list` timeout: `context.WithTimeout(ctx, c.Timeout)` (`internal/backend/backend.go:237`) and `ResponseHeaderTimeout = min(timeout, 3s)` (`backend.go:130`) abort before `cs.CallTool` with `attempted=false`.
  - Approval wait timeouts/cancellations (`internal/approval/service.go:649-684`, `internal/adapter/call.go:196-214`) never bind a grant and never reach `CallVerified`.
  - Once `cs.CallTool` (`backend.go:265`) has dispatched, a transport error or timeout returns `attempted=true, err=ErrUnavailable` (`backend.go:267`).
- **Audit write failure boundary:**
  - `g.record(ev, result)` (`internal/firewall/firewall.go:168-184`) runs *after* `CallVerified` (`firewall.go:558-561`). If `Audit.Record` fails on a *denied* call, backend count is 0. If `Audit.Record` fails on an *allowed* call, the backend has already executed (count 1); the gateway suppresses `Result`, sets `Category: AUDIT_UNAVAILABLE`, `IsError: true`, and honestly reports `BackendExecuted: true`.

### Tests

- `tests/boundary`: `TestFailurePathsMakeZeroBackendCalls` (subtests: `auth_failures_and_wire_panic_guard`, `checker_errors_contract_drift_and_revocation`, `panic_in_host_selector_never_calls_backend`, `pre_dispatch_timeout_and_cancellation_never_calls_backend`, `audit_write_failure_post_dispatch_reports_attempted`)
- Existing: `internal/auth/capability_test.go` (`FuzzCapabilityDoesNotPanic`), `tests/integration_test.go` (`TestToolContractIntegrity`, `TestCascadingRevocationAndCorruptedStoreFailClosed`)

### Threat-Model Condition

- **Threat Model A:** Gateway process and `state/revoked.json` / `state/registry.json` integrity are maintained; the backend is reachable only through the gateway so aborted requests cannot be replayed directly to the backend.

---

## 5. Do argument normalization and defaults preserve the approved meaning (what is forwarded: raw bytes or re-encoded)?

**Answer:** **Yes** — raw caller bytes are **never** forwarded to any upstream; only strictly validated, canonicalized Go values from `ExtractedArgs.Forward` are re-encoded and dispatched. Specific edge cases around optional `git_ref`, `passthrough`, `CIDR` grant masking, and NUL bytes in `exact` are noted below.

### Evidence

- **Re-encoded canonical forwarding (never raw bytes):**
  1. On MCP `/worker/mcp`, `splitCredentials` (`internal/firewall/args.go:20-41`) validates raw JSON via `strictjson.Value`, extracts `capability` and `grant_id`, and keeps exact raw member slices (preserving numeric spellings like `80.0`) for profile extraction.
  2. `policy.Extract` (`internal/policy/policy.go:78-87`) -> `Profile.Extract` (`internal/profile/extract.go:31-185`):
     - Calls `strictjson.Value(raw)` (`internal/strictjson/json.go:23-98`): rejects invalid UTF-8, >64 KiB, >32 nesting depth, trailing tokens, and duplicate or case-variant keys (`"target"` + `"Target"`).
     - Checks top-level keys with **exact case-sensitive matching** against `allowedProps` (`extract.go:57-72`), rejecting any unknown or `bind: "forbidden"` key. (By contrast, `strictjson.Decode` on management/adapter JSON envelopes at `internal/strictjson/json.go:110-130` rejects duplicate case-variant keys but allows a *single* differently-cased key via Go's `encoding/json`.)
     - Canonicalizes every constrained argument via `prim.CanonicalArg` (`extract.go:93-130`) and composite (`repo`) via `Repo.CanonicalArg` (`extract.go:154-173`), populating `out.Forward` with Go values (`arg.ForwardValue()`, `internal/primitive/primitive.go:56-70`) and computing `out.CanonicalJSON` via `json.Marshal(out.Forward)` -> `toolcontract.Canonicalize` (`extract.go:175-183`).
  3. `firewall.protected` (`internal/firewall/firewall.go:362, 521`) passes `req.Args.Forward` (`map[string]any`) into `route.Client.CallVerified`, which passes it to `mcp.CallToolParams{Name: name, Arguments: args}` (`internal/backend/backend.go:265`), where the MCP SDK serializes that freshly constructed Go map.
- **Primitive-by-primitive normalization & default semantics:**
  - **`cidr`** (`internal/primitive/cidr.go:34-118`): Request arguments must be literal IPs without CIDR or zone; IPv4-mapped IPv6 (`::ffff:192.168.56.110`) is unmapped to `192.168.56.110` for both Biscuit facts and forwarding. In *grant constraints*, `CIDR.Canonical` masks non-zero host bits (`192.168.56.10/24` -> `192.168.56.0/24`), widening to the network prefix before signing and display.
  - **`int_set`** (`internal/primitive/int_set.go:55-86`): Rejects floats (`80.0`), strings, leading zeros (`080`), `-0`, `<=0`, `>65535`; deduplicates and sorts ascending (`[443, 80, 443]` -> `[80, 443]`) for both Biscuit `arg_ints` and forwarding.
  - **`repo`** (`internal/primitive/repo.go:28-107`): Lowercases `owner` and `repo` (`AcMe`/`SiTe` -> `acme`/`site`), forbids `.`, `..`, and `.git` suffixes, and forwards the lowercased strings (`extract.go:171-172`).
  - **`hostname`** (`internal/primitive/string.go:29-59`): Applies IDNA `MapForLookup`/`ToASCII` (`BÜCHER.Example.org` -> `xn--bcher-kva.example.org`), rejects IP literals and numeric/octal/hex forms, and forwards the ASCII punycode form.
  - **`git_ref` optional default** (`internal/primitive/git_ref.go:96-111`, `internal/profile/extract.go:99-111`): When `required: false` and `ref` is omitted, `CanonicalArg(nil)` produces `Canonical: "default", Absent: true`; Biscuit checks `arg_ref("ref", "default")`, while `"ref"` is **omitted** from `out.Forward` (`primitive.go:56-59`). Because `"default"` delegates default-branch resolution to the upstream (e.g., `cmd/mock-github-server/main.go:75`), changing the repository's default branch after approval silently changes what `"default"` reads. (Bundled `configs/tools/github/get_file_contents.json:14-18` mitigates this by setting `"required": true`.)
  - **`path_prefix`** (`internal/primitive/path_prefix.go:19-68`): Forbids `/`-prefixed/suffixed paths, `..`, `.`, `\`, `%`, non-printable ASCII, and segment edge spaces; forwards unchanged. Does not resolve upstream symlinks, case-insensitive filesystems, or `.git` internals (explicitly noted at `path_prefix.go:22-25`).
  - **`passthrough`** (`internal/profile/extract.go:131-141, 187-237`): Enforces static `max_len`, `min`/`max`, `enum`, UTF-8, no `U+FFFD`, no lone UTF-16 surrogates, no NUL bytes, exact integer literals; omitted optional passthroughs are omitted on wire (upstream default applies). Note: `internal/registry/scaffold.go:113-116` currently rejects `bind: "passthrough"` in signed registry manifests, so passthrough exists only at the `internal/profile` layer today.
  - **`exact`** (`internal/primitive/string.go:29-35`): Exact string equality, no trimming or case-folding. **Minor gap:** unlike `extractPassthrough` (`extract.go:200`), `stringPrimitive.Canonical` does **not** reject NUL bytes (`\x00`), which are valid UTF-8.

### Tests

- `tests/boundary`: `TestArgumentNormalizationForwardsReencodedCanonicalValues`
- Existing: `internal/profile/profile_test.go`, `internal/primitive/primitive_test.go`, `internal/strictjson/json_test.go`, `internal/registry/gateway_test.go` (`TestOperatorFlow`)

### Threat-Model Condition

- **Threat Model A:** Upstream servers parse canonical JSON unambiguously without hidden alias keys, case-folding surprises, symlink escapes outside allowed `path_prefix`, or default-branch retargeting when optional `git_ref` is enabled.

---

## 6. Is authorization evidence observable independently of the agent (audit sinks, upstream logs)?

**Answer:** **Partial** — **Yes** for the HTTP lab stack under Threat Model A (gateway JSONL `audit.log` + independent backend `state/backend-exec.jsonl` correlated by `X-ScopeLock-Request-ID`, plus SHA-256-verified `state/proposals.json`); gaps exist for **stdio request-ID correlation**, **silently ignored backend exec-log write errors**, **missing-log correlation semantics**, and **unsigned local files under Threat Model B**.

### Evidence

- **Gateway audit sink (`internal/audit/audit.go:14-120`, `cmd/scopelock-gateway/main.go:122-130, 159`):**
  - Appends structured JSONL `audit.Event` lines (with `request_id`, `endpoint`, `tool`, `category`, `outcome`, `capability_id`, `root_capability_id`, `session_id`, `context_id`, `grant_id`, `delegation_depth`, `checks_passed`, `tool_contract`, `backend_attempted`, and zero secrets) to stdout and `audit.log` (`0600`).
  - `firewall.record` (`internal/firewall/firewall.go:168-184`) surfaces sink write failures as `AUDIT_UNAVAILABLE` (suppressing `Result` while preserving `BackendExecuted`). However, unknown-tool calls on `/orchestrator/mcp` discard `Audit.Record` errors (`internal/firewall/server.go:147-153`).
  - Minor observability bug: `firewall.protected` (`internal/firewall/firewall.go:363-368`) populates `ev.Params[name] = args[name]`, which for composite `repo` logs only `args["repo"]` (omitting `owner/`) instead of `req.Args.Constrained[name].Canonical`.
- **Approval service state & audit (`internal/approval/service.go:116-135, 360-380`, `internal/approval/server.go:250-288, 439-463, 745-754, 795-808`):**
  - Persists all proposals, decisions, and scope digests in SHA-256-verified `state/proposals.json` (`0600`).
  - Emits `HOST_UI_ACCESS` and `withdraw_proposal` events to `audit.log` and fails closed with HTTP 500 `AUDIT_UNAVAILABLE` on write error. However, non-host-UI browser/operator `POST /operator/decide` and `/operator/revoke` calls do not write `audit.Event` lines to `audit.log` (recorded only in `proposals.json` / `revoked.json`).
- **Independent upstream execution logs:**
  - **HTTP lab backend (`mock-tool-server`)**: `internal/backend/backend.go:75-87` injects `X-ScopeLock-Request-ID` on every HTTP upstream call. `internal/mocktool/mocktool.go:180-198, 282-291` records each actual handler invocation (with `request_id`, `tool`, `args`, `outcome`, `variant`) in memory (`GET /status`) and in `--exec-log` (`state/backend-exec.jsonl`, `0600`). `approval.LoadCorrelatedActivity` (`internal/approval/activity.go:34-108`) joins `audit.log` and `backend-exec.jsonl` by `request_id`.
  - **Gap — ignored write errors in `mocktool`:** `internal/mocktool/mocktool.go:193-196` ignores write failures (`_, _ = s.execLog.Write(...)`).
  - **Gap — missing exec log reported as blocked & lab-only correlation:** `internal/approval/activity.go:34-36, 78-87` hard-codes `labpolicy.Profiles()` (non-lab tools show `"N/A"`) and labels denied calls `"BLOCKED (0 ran)"` even if `execLogPath` does not exist or failed to open.
  - **Gap — no `request_id` correlation over stdio:** `internal/backend/backend.go:154-161` does not forward `X-ScopeLock-Request-ID` over stdio `CommandTransport`, so stdio upstream logs (`cmd/mock-github-server/main.go:96-107`, `cmd/mock-security-server/main.go:34-43`) record only tool name/arguments without `request_id`.
- **Flow timeline (`internal/adapter/state.go:110-144`, `internal/adapter/call.go:94`):** In-memory SSE/history buffer (capped at 1000 events) carrying `request_id` and `backend_attempted`, independent of LLM output but not persisted to disk.
- **No cryptographic log integrity:** `audit.log` and `backend-exec.jsonl` are plain unsigned, unchained JSONL files without `fsync` (`docs/THREAT_MODEL.md:86`, `internal/audit/audit.go:108-117`).

### Tests

- `tests/boundary`: `TestIndependentAuditAndBackendExecLogCorrelation`
- Existing: `tests/integration_test.go` (`TestIndependentCorrelatedBackendExecutionRecords`), `internal/approval/activity_test.go`

### Threat-Model Condition

- **Threat Model A:** Agent cannot modify or delete `audit.log`, `state/backend-exec.jsonl`, or `state/proposals.json`; HTTP transport is used for request-ID correlation.
- **Threat Model B:** Requires writing audit and backend execution logs to append-only sinks or separate OS users/hosts so a compromised agent runtime cannot erase or forge entries.

---

## 7. Online Issuer Dependency: Which Steps Need the Issuer/Approval Service Online at Call Time vs. Offline?

**Answer:** **Split by authority change and argument binding.** Execution within an already-issued capability, variation of `passthrough` arguments, and **all child Biscuit attenuations** work **completely offline** (using only `issuer.pub` and local `state/revoked.json`). However, **every operation that introduces new authority requires `scopelock-approval` (`issuer.key`) online for a fresh root Ed25519 signature** — crucially including **every novel distinct value of a free-text argument bound to `exact`** (which the signed registry currently mandates for all free-text strings).

### Step-by-Step Breakdown

| Operation / Argument Type | Needs Issuer (`scopelock-approval`) Online at Call Time? | Fresh Root Signature? | Code Evidence |
|---|---|---|---|
| **Protected call covered by existing root or child capability** (all primitives: `cidr`, `int_set`, `id_set`, `repo`, `path_prefix`, `git_ref`, `hostname`, `enum`, or **repeated identical** `exact` string) | **No (Offline)** — uses `issuer.pub` + local `revoked.json` + live upstream pin check only | No | `internal/firewall/firewall.go:322-565`, `internal/auth/capability.go:324-386`, `internal/adapter/call.go:167-171, 229-239` |
| **Arguments left open as `passthrough`** (any value within static profile bounds `max_len`/`min`/`max`/`enum`/`bool`) | **No (Offline)** once tool's constrained fields are authorized — `passthrough` args are excluded from Biscuit grants and checks. *(Caveat: blocked by `registry.checkBindings` today, so unavailable via signed `registry.Manifest`.)* | No | `internal/profile/extract.go:131-141, 187-237`, `internal/policy/policy.go:91-106`, `internal/compile/compile.go:258-296`; registry block at `internal/registry/scaffold.go:113-116` |
| **Child grant attenuation / delegation** (Flow auto-attenuation, Brokered MCP `delegate_capability`, Legacy MCP `delegate_capability`, CLI `scopelock-admin attenuate`) | **No (Offline)** — Biscuit `Append` uses only `issuer.pub` (`ValidateSubset`) and the holder's proof key; zero calls to `ApprovalClient` or `issuer.key` | No (offline attenuation block appended) | `internal/auth/context.go:205-232`, `internal/broker/broker.go:184-296`, `internal/adapter/call.go:246-277`, `internal/delegation/delegation.go:246-302` |
| **Revocation enforcement & CLI revocation** (`scopelock-admin revoke`) | **No (Offline)** — reads/writes `state/revoked.json` directly | No | `internal/revocation/revocation.go:147-231`, `cmd/scopelock-admin/main.go:381-417` |
| **Free-text arguments under `exact` primitive (novel value)** (e.g., `run_command.command`, `scan.flags`, any generic string in signed registry) | **YES (Online required per novel value)** — `exact` enforces strict string equality (`v == x`), so every distinct unseen value is outside the current grant and triggers an `expand` (or `mission`) proposal in `mode: "full"` | **Yes — fresh root Biscuit signed by `issuer.key`** | `internal/registry/scaffold.go:68-70, 86-87, 102-116`, `internal/primitive/string.go:85-97`, `internal/adapter/call.go:173-195, 229-239`, `internal/approval/card.go:54-56`, `internal/approval/service.go:328-336` |
| **Initial mission issuance** (Flow first call or MCP `request_approval`) | **YES (Online required)** — `Submit` -> human `Decide` -> `WaitAndConsume` | **Yes — fresh root Biscuit** | `internal/adapter/proposal.go:154-252`, `internal/firewall/approval.go:110-189`, `internal/approval/service.go:128-395` |
| **Scope expansion (`expand` / step-up)** (new host/CIDR, port, artifact, repo, path, ref, or deeper helper exceeding `MaxDelegationDepth`) | **YES (Online required)** — Biscuit attenuation can never widen scope or depth; replacement revokes superseded mission | **Yes — fresh root Biscuit** | `internal/adapter/proposal.go:167-186, 349-356`, `internal/approval/service.go:211-235, 328-365` |
| **Renewal after mission TTL expiry** (Flow) | **YES (Online required)** — `missionStatusLocked` clears expired root and next call submits a new `mission` proposal | **Yes — fresh root Biscuit** | `internal/adapter/state.go:43-70`, `internal/adapter/call.go:181-193` |
| **Legacy `get_task_capability` / implicit `delegate_capability` (dynamic mode)** | **YES (Online required if no static `state/task.cap`)** — polls `ApprovalClient.ActiveMission(ctx)`; falls back to static `task.cap` only if configured | No (fetches already-signed active mission; fails with `TASK_CAPABILITY_UNAVAILABLE` if offline and `--task-capability ""`) | `internal/firewall/firewall.go:602-606, 674-719`, `cmd/scopelock/main.go:722-727` |
| **Proposal cancellation / withdrawal** (`POST /adapter/v1/proposals/{id}/cancel`) | **Partial** — calls `ApprovalClient.Withdraw` online, but still cancels locally and revokes any already-known `CapabilityID` in local `revocation.Store` if approval service is unreachable | No | `internal/adapter/proposal.go:100, 127-149` |

**Key takeaway:** Do **not** treat free-text tools in the signed registry as issuer-independent. Because `registry.checkBindings` (`internal/registry/scaffold.go:113-116`) rejects `passthrough` and maps generic strings to `exact`, every distinct free-text argument requires an online round-trip to `scopelock-approval` and a fresh Ed25519 root signature. Only calls whose constrained arguments are already covered by an active Biscuit (including varying `passthrough` arguments where enabled at the `profile` layer) and offline child attenuations operate independently of the issuer.

### Tests

- `tests/boundary`: `TestOnlineIssuerDependencyAndOfflineExecution`
- Existing: `internal/auth/capability_test.go` (`TestOfflineAttenuation`), `internal/delegation/delegation_test.go` (`TestDelegateProducesVerifiableChild`), `internal/registry/gateway_test.go` (`TestOperatorFlow`)

### Threat-Model Condition

- **Threat Model A:** `scopelock-gateway` possesses only `issuer.pub` and cannot mint root capabilities; `scopelock-approval` holds `issuer.key` out-of-process and must be reachable over authenticated loopback HTTP (`gateway-approval.secret`) whenever new or expanded authority is signed.

---

## Ranked Gaps & Suggested Fixes

1. **[High] Shared OS-user disk & loopback exposure (`secrets/`, `:9000`) plus incomplete OpenCode built-in tool guard**
   - **Status:** Partially addressed — `integrations/opencode/src/guard.ts` now covers every secret filename written by the launcher/admin (`adapter.secret`, `host-ui.secret`, `approval.secret`, `gateway-approval.secret`, `gateway.secret`, `backend.secret`, `orch.secret`, `worker.secret`, `github.secret`, `issuer.key`, `scopelock.secret`), workspace `secrets/` globs and `secrets/registry-admin`, and both default (`9000`/`9001`) and configured (`SCOPELOCK_BACKEND_PORT`/`SCOPELOCK_MOCK_CONTROL_PORT` via env or `.env`) backend/control ports (verified by `integrations/opencode/test/guard.test.mjs`). `docs/THREAT_MODEL.md` states explicitly that under Threat Model A (one OS user) the guard is best effort and an agent with unrestricted shell can still read secrets. **Remaining (out of scope):** multi-user/container Threat Model B deployment profile.
   - **Evidence:** `cmd/scopelock/main.go:349-388, 631-637`, `internal/auth/keys.go:100`, `integrations/opencode/src/guard.ts`.
   - **Impact:** In local mode under one OS user, an agent with shell/file-read/network tools can read `secrets/backend.secret` (or `issuer.key`) and bypass the gateway directly.
   - **Suggested fix:** Provide a multi-user/container deployment profile (extending `compose.yaml` with `scopelock-approval` and `--host-adapter`) for Threat Model B.

2. **[High] Legacy bearer handles, direct missions, and `--implicit-worker-grant` lack session/context binding and coexist on `/worker/mcp`**
   - **Status:** Addressed — Added `firewall.Config.RequireBrokerSession` (and `--require-broker-session` in `cmd/scopelock-gateway`, default **on** for `scopelock opencode`, `scopelock-gateway`, and any signed `Registry` + `Broker` gateway unless explicitly opted out with `AllowLegacyBearer` / `--require-broker-session=false`). When enabled, `/worker/mcp` requires an authenticated, context-bound broker session, refuses legacy `cap_...` handles, raw Biscuits, and non-context-bound grants, and refuses startup with `--implicit-worker-grant`. Verified by `TestRequireBrokerSessionConfigValidation`, `TestRunRefusesImplicitGrantWhenBrokerSessionRequired`, and `TestRequireBrokerSessionRefusesLegacyHandlesAndCrossWorkerReplay`.
   - **Evidence:** `internal/firewall/firewall.go`, `cmd/scopelock-gateway/main.go`, `cmd/scopelock/main.go`.
   - **Impact:** Any non-context-bound `cap_...` handle or raw Biscuit can be replayed by an unrelated worker on `/worker/mcp` if legacy mode is explicitly opted into; `--implicit-worker-grant` shares `NewestDelegated()` across concurrent workers.
   - **Suggested fix:** Add a `--require-broker-session` gateway flag that disables the unauthenticated legacy fallback in `firewall.enforce` (and forbids `--implicit-worker-grant`), and require `ContextID` in Block 0 for all dynamically issued capabilities outside explicit static demos.

3. **[Medium-High] Signed registry permits anonymous upstreams (`Credential == ""`) and unauthenticated stdio fixtures**
   - **Status:** Addressed for HTTP upstreams; documented for stdio — `registry.Source.validate` now requires a non-empty `credential_file` for HTTP upstreams unless `allow_anonymous: true` is explicitly set (mutually exclusive with `credential_file`, disallowed on stdio, covered by manifest Ed25519 signature and derived `RegistryBinding`, and displayed during `upstream add --allow-anonymous`, `tools review`, and `tools bind`). Verified by `TestHTTPUpstreamRequiresCredentialOrAllowAnonymous`. For stdio upstreams, `docs/THREAT_MODEL.md` documents that isolation relies on OS exec permissions under Threat Model A (no code change).
   - **Evidence:** `internal/registry/manifest.go`, `internal/registry/runtime.go`, `internal/registry/command.go`, `docs/THREAT_MODEL.md`.
   - **Impact:** An HTTP upstream registered without a `.secret` file is directly callable without gateway credentials; an unauthenticated stdio binary can be executed directly by any local process with exec permissions.
   - **Suggested fix:** Require non-empty `Credential` on HTTP upstreams by default (gate anonymous upstreams behind an explicit opt-in flag) and document OS exec permission reliance for stdio upstreams under Threat Model A.

4. **[Medium] Signed registry blocks `passthrough` and `forbidden` bindings, forcing online issuer signatures for every novel free-text argument**
   - **Status:** Addressed — `registry.checkBindings` accepts reviewed optional `forbidden` and bounded `passthrough` bindings (retaining `exact` for command fields and allowlists for enums), with card/review wording and manifest-signing coverage verified by `TestCheckBindingsMatrix`, `TestManifestSigningCoversPassthroughAndForbidden`, `TestApprovalCardWordingForPassthroughAndForbidden`, and `TestPassthroughAndForbiddenEndToEnd` in `internal/registry/`.
   - **Evidence:** `internal/registry/scaffold.go:102-116`, `internal/primitive/string.go:85-97`.
   - **Impact:** Tools with benign free-text metadata (e.g., issue titles, notes) cannot be bound as `passthrough` through `registry.Manifest`, forcing `exact` and an online approval + fresh root signature per unique string; `forbidden` arguments cannot be excluded cleanly in signed profiles.
   - **Suggested fix:** Permit explicitly reviewed `bind: "forbidden"` and bounded `bind: "passthrough"` (for non-command fields, surfaced clearly on review cards) in `registry.checkBindings`, while retaining mandatory `exact` for command/shell/script arguments.

5. **[Medium] Stdio upstreams lack `X-ScopeLock-Request-ID` correlation, `mocktool` ignores exec-log write errors, and `LoadCorrelatedActivity` is lab-only**
   - **Evidence:** `internal/backend/backend.go:75-87, 154-161`, `internal/mocktool/mocktool.go:193-196`, `internal/approval/activity.go:34-36, 78-87`.
   - **Impact:** Stdio backend logs cannot be correlated 1-to-1 with `audit.log`; silent disk write failures in `mocktool` lose execution evidence; `scopelock logs` reports non-lab tools as `"N/A"` and displays `"BLOCKED (0 ran)"` even when `backend-exec.jsonl` is absent.
   - **Suggested fix:** Propagate `request_id` on stdio MCP calls (via `CallToolParams.Meta`), propagate/surface `execLog` write errors in `mocktool`, pass the active `ProfileMap` into `LoadCorrelatedActivity`, and report `"UNVERIFIED (no exec log)"` when the exec log cannot be opened.

6. **[Medium] Unrecovered panics outside `internal/auth` skip audit logging, and `Audit.Record` runs post-dispatch (plus ignored error on `/orchestrator/mcp` unknown tools)**
   - **Status:** Addressed — Added `defer recover()` boundaries in `firewall.protected` and `adapter.call` that write an audited `INTERNAL_ERROR` (`"internal error"`) denial and never dispatch; handled unknown-tool audit results in `firewall.buildServer`; and added fail-closed pre-dispatch audit logging (`AUTH_DISPATCHING`) inside the `CallVerifiedEvidence` verification callback so a failing audit sink aborts before `cs.CallTool` runs (0 backend calls), while preserving honest post-dispatch `AUDIT_UNAVAILABLE` reporting if the sink fails after execution. Verified by `TestFailurePathsMakeZeroBackendCalls`, `TestAuditFailureReportsExecutionHonestly`, and `TestAdapterCallPanicRecoveryAuditsAndNeverDispatches`.
   - **Evidence:** `internal/firewall/firewall.go`, `internal/firewall/host.go`, `internal/firewall/server.go`, `internal/adapter/call.go`.
   - **Impact:** A panic in `firewall.protected` or `GrantSelector` prevents backend execution (via `net/http` recovery) but previously recorded zero audit events; an audit-sink failure on an allowed call previously could not stop the already-dispatched backend call.
   - **Suggested fix:** Add a `defer recover()` boundary inside `firewall.protected` and `adapter.call` that writes an audited `INTERNAL_ERROR` denial; handle `Audit.Record` errors in `buildServer` middleware; write a pre-dispatch audit record before `CallVerified` for fail-closed audit durability.

7. **[Low-Medium] Minor normalization, logging, and integrity gaps (`exact` NUL bytes, optional `git_ref` `"default"`, composite audit params, unsigned JSONL logs, operator decide audit)**
   - **Status:** Partially addressed (in-scope items closed) — `stringPrimitive.Canonical` now rejects NUL (`\x00`) bytes in `exact` and `enum` strings (`TestHostnameAndByteIdentity`); `firewall.protected` logs canonical composite values (`owner/repo`) in `ev.Params` (`TestArgumentNormalizationForwardsReencodedCanonicalValues`); and `approval.HTTPServer.handleOperatorDecide` emits structured audit events for operator decisions (`TestOperatorDecideEmitsAuditEvent`). **Remaining (out of scope):** signed/hash-chained audit logs.
   - **Evidence:** `internal/primitive/string.go`, `internal/firewall/firewall.go`, `internal/approval/server.go`, `internal/audit/audit.go:108-117`.
   - **Impact:** Previously, `exact` accepted `\x00` bytes (unlike `passthrough`), `ev.Params["repo"]` logged only the repo name without `owner/`, and browser/operator decisions did not emit `audit.Event` lines to `audit.log`; JSONL logs remain unsigned and un-fsynced, and optional `git_ref: "default"` relies on upstream default-branch semantics if `required: false`.
   - **Suggested fix:** Reject `\x00` in `stringPrimitive.Canonical`; log `req.Args.Constrained[name].Canonical` for composite fields in `firewall.protected`; keep `ref` required on security-sensitive git profiles; emit `audit.Event` records for all operator decisions and add optional hash-chaining/fsync to `audit.JSONSink`.
