# Decentralised Delegation Demonstration (Workstream F)

**Reproducible test suite:** [`tests/delegation/`](../../tests/delegation/)  
**Run command:** `go test -race -count=1 -v ./tests/delegation/...`  
**Tools exercised:** Lab mock MCP server (`scan_tcp`, `read_lab_artifact` via `internal/mocktool`) on loopback HTTP, plus the GitHub stdio stand-in (`github/get_file_contents` via `cmd/mock-github-server` onboarded with `cmd/scopelock-admin`).  
**Production code modified:** None. Every test drives unmodified production constructors (`internal/auth`, `internal/delegation`, `internal/broker`, `internal/adapter`, `internal/firewall`, `internal/approval`, `internal/revocation`, `internal/registry`) and real compiled binaries (`cmd/scopelock-admin`, `cmd/mock-github-server`) on loopback and temporary directories.

---

## 1. Architecture & Delegation Paths Demonstrated

ScopeLock separates **root capability issuance** (which requires the Ed25519 issuer private key `issuer.key`, held only by `scopelock-admin` and the out-of-process `scopelock-approval` daemon) from **child attenuation and verification** (which require only the issuer public key `issuer.pub` and the parent Biscuit's embedded ephemeral key).

Three production delegation paths are verified end to end in [`tests/delegation/`](../../tests/delegation/):

1. **Direct offline Biscuit attenuation (`auth.Verifier.Attenuate`)**: Any holder with `issuer.pub` and a parent Biscuit appends a compiled v2 attenuation block offline (`internal/auth/context.go:200`).
2. **Gateway MCP delegation (`/orchestrator/mcp` `delegate_capability`)**: Calls `delegation.Service.Delegate` (explicit handle/token path, `internal/delegation/delegation.go:232`) or `broker.Broker.Delegate` (brokered session path, `internal/broker/broker.go:195`), holding `issuer.pub` only.
3. **Host adapter automatic child derivation (`POST /adapter/v1/call`)**: When a child host session calls an operation covered by the active mission, `internal/adapter/call.go:262` (`grantLocked`) derives a call-narrowed depth-1 child Biscuit offline via `broker.Broker.Delegate` without contacting `approval.Client`.

---

## 2. Demonstrated Properties & Measured Evidence

### 2.1 Root Issuance, Offline Attenuation, Authorised Execution, and Out-of-Scope Denial (Steps 1–4)

| Scenario | Test | Offline Proof | Authorised Execution Evidence | Out-of-Scope Denial (0 Upstream Execs) |
|---|---|---|---|---|
| Lab tools (`scan_tcp`, `read_lab_artifact`) — direct `Verifier.Attenuate` & `/orchestrator/mcp` `delegate_capability` | `TestEndToEndOfflineDelegationLab/DirectOfflineAttenuationAndExplicitWorker` | `approval.HTTPServer` wrapped with `issuerMonitor.SetForbid(true)` **and** TCP-closed (`approvalSrv.Close()`, `/healthz` returns connection refused); `issuerHits` unchanged (`0` forbidden hits) | `scan_tcp` (`192.168.56.110`, `[80,443]`) and `read_lab_artifact` (`auth-log-01`) return `AUTH_ALLOWED`, `backend_executed=true`, with matching `X-ScopeLock-Request-ID` in `mocktool.Server.Records()` | Sibling host `.111` (in parent `/24`), parent port `22`, partial-overlap `[80,8080]`, parent artifact `web-access-01`, and `10.0.0.1` all return `CAPABILITY_SCOPE_DENIED`, `backend_executed=false`, `0` new backend records |
| Lab tools — host adapter (`POST /adapter/v1/call`) | `TestEndToEndOfflineDelegationLab/AdapterAutomaticOfflineChildDerivation` | Issuer server stopped + forbid hook armed after root approval | Child session call to `scan_tcp` succeeds (`status: "ok"`), audit records `DelegationDepth=1` bound to child session, backend executes (`scan_tcp` count `1 -> 2`), `0` issuer hits | Out-of-mission child call (`read_lab_artifact` `web-access-01`) attempts step-up approval, fails closed (`reason: "approval_unavailable"`), `0` new backend execs |
| GitHub stand-in (`github/get_file_contents`) | `TestOfflineDelegationGitHubStandIn` | Onboarded via `scopelock-admin`; approval HTTP server stopped + forbid hook armed before `delegate_capability` (`path: docs/guide`, `ref: refs/heads/main`, TTL `90s`) | Worker holding only child reads `acme/site` `docs/guide/start.md` `@ refs/heads/main` → `"Getting started"`, `state/github-calls.jsonl` gains 1 canonical line | Parent-allowed `docs/README.md`, `refs/tags/v1`, pinned SHA `abcdef01...`, plus `acme/other` and `private/plan.md` all return `CAPABILITY_SCOPE_DENIED`, `0` new lines in `state/github-calls.jsonl` |

### 2.2 Widening Rejections (Step 5)

Verified offline (issuer stopped) in `TestWideningRejectionsLab` and `TestOfflineDelegationGitHubStandIn`:

- **Every constrained lab dimension:** supernet CIDR (`192.168.56.0/23`), sibling host (`192.168.56.111/32` from `.110/32`), universal prefix (`0.0.0.0/0`), extra port (`[80, 8080]`, `[80, 22]`), extra artifact (`web-access-01`), and adding an ungranted tool (`read_lab_artifact` from a `scan_tcp`-only parent) — all rejected by `Verifier.ValidateSubset` (`internal/auth/context.go:234`), `Verifier.Attenuate` (`internal/auth/context.go:200`), and `/orchestrator/mcp` `delegate_capability` (`DELEGATION_SCOPE_VIOLATION`).
- **Every constrained GitHub dimension:** wider `repo` (`acme/site` + `acme/other`), wider `path_prefix` (`docs` from child `docs/guide`; `private` outside parent), wider `git_ref` (`refs/tags/v1` from child `refs/heads/main`; `refs/heads/x` outside parent) — all rejected offline.
- **Longer expiry than parent:** `child.NotAfter > parent.NotAfter` rejected by `Verifier.ValidateSubset` and `delegate_capability` (`DELEGATION_SCOPE_VIOLATION`).
- **Depth beyond the limit:**
  - `MaxDelegationDepth = 0` rejects depth-1 attenuation.
  - `MaxDelegationDepth = 1` permits depth 1 and rejects depth 2 (grandchild).
  - Hard chain bound `auth.MaxBlocks = 8` permits depths `1..7` and rejects depth 8.
  - Cryptographically enforced in Biscuit Block 0 via `check if delegation_depth($d), $d <= {max_depth};` (`internal/compile/compile.go:237`).
- **Different audience:** Child scope with `audience: "other-gateway"` rejected at attenuation time (`Verifier.ValidateSubset` + `compile.Attenuation`); a token signed by the same issuer for `"other-gateway"` presented directly to the gateway is denied (`CAPABILITY_SCOPE_DENIED`, `0` execs) by Block 0's `check if audience({aud});` (`internal/compile/compile.go:150`).
- **Adversarial raw Biscuit block appending:** Bypassing `Verifier.Attenuate` and using `biscuit-go` directly to append a forged block injecting `right("lab/read_lab_artifact")` and `time <= 2099` is rejected at the gateway (`INVALID_CAPABILITY`, `0` execs) by canonical block reconstruction (`internal/auth/context.go:108`, `verifiedScopes`), and Biscuit's block isolation prevents attenuation blocks from satisfying authority checks.

### 2.3 Session Isolation & Plain Bearer Semantics (Step 6)

Verified in `TestSessionIsolationAndBearerSemantics` (under **Threat Model A**: trusted host/adapter/broker, untrusted LLM):

| Isolation Attempt | Measured Result | Backend Execs | Enforcing Check |
|---|---:|---:|---|
| Sibling worker (`workerA2`, same context `ctx_demo_alpha`) presents `workerA1`'s `grant_id` | `SESSION_DENIED` | 0 | `broker.Broker.ResolveForCaller` (`internal/broker/broker.go:370`): `g.view.OwnerSessionID != callerSession.ID` |
| Worker in unrelated context (`workerB1`, `ctx_demo_beta`) presents `workerA1`'s `grant_id` | `SESSION_DENIED` | 0 | `broker.Broker.ResolveForCaller` (`internal/broker/broker.go:370`): `OwnerSessionID` and `ContextID` mismatch |
| Worker (`workerA1`) presents orchestrator's root `grant_id` | `SESSION_DENIED` | 0 | `broker.Broker.ResolveForCaller` (`internal/broker/broker.go:370`): `OwnerSessionID` and `OwnerRole` mismatch |
| Orchestrator session invokes `/worker/mcp` directly | `SESSION_DENIED` | 0 | `firewall.Gateway.enforce` (`internal/firewall/firewall.go:414`): `endpoint == EndpointWorker && authSess.session.Role != policy.RoleWorker` |
| Host-registered adapter session token (`host:...`) presented to raw `/worker/mcp` | `SESSION_DENIED` | 0 | `firewall.Gateway.withCallerContext` (`internal/firewall/server.go:203`): rejects `ExternalRef` with prefix `session.HostRefPrefix` |
| Unrelated adapter host session calls `/adapter/v1/call` | `denied` (`approval_unavailable`) | 0 | `adapter.server.grantLocked` (`internal/adapter/call.go:262-267`): grants scoped strictly to `tree := s.contexts[caller.ContextID]` and `g.OwnerSessionID == caller.ID` |
| Context-bound child Biscuit verified with wrong `ContextID` | `auth.KindScope` | 0 | Biscuit Datalog `check if context({ctx});` (`internal/compile/compile.go:229`) |
| Worker-role child Biscuit verified with `CallerRole: "orchestrator"` | `auth.KindScope` | 0 | Biscuit Datalog `check if caller_role({role});` (`internal/compile/compile.go:233`) |
| Context-bound raw child Biscuit presented to `/worker/mcp` without `X-ScopeLock-Session-Token` | `CAPABILITY_SCOPE_DENIED` | 0 | Gateway omits ambient `context(...)` when unauthenticated; Biscuit `check if context({ctx});` fails closed |

**Bearer semantics (stated plainly — no proof-of-possession or theft protection):**

- ScopeLock does **not** implement cryptographic holder-of-key / proof-of-possession binding. Capabilities are **bearer credentials** whose authority is bounded by scope, expiry, audience, and (when set) gateway-asserted `context`/`caller_role` ambient facts.
- In `TestSessionIsolationAndBearerSemantics` (step 7), a second independent worker client presenting an explicit child Biscuit issued *without* `ContextID` **succeeds** within the child's narrowed scope. Any holder of an explicit `cap_...` handle or non-context-bound raw Biscuit token (plus the optional `/worker/mcp` transport secret) can invoke it until expiry or revocation.
- Even in brokered session mode, session isolation holds **only under Threat Model A** (trusted adapter/channel holding `X-ScopeLock-Session-Token`). Under Threat Model B (a compromised OS user or host process that steals `X-ScopeLock-Session-Token`), `X-ScopeLock-Session-Token` is itself a bearer token.

### 2.4 Offline Expiry (Step 7)

Verified in `TestOfflineExpiryLab` and `TestOfflineDelegationGitHubStandIn` with the issuer server stopped (`0` issuer calls):

- Before `child.NotAfter` (`T+30s`), both the brokered child and the explicit bearer child execute `scan_tcp` cleanly (and the GitHub child executes `github__get_file_contents`).
- Past `child.NotAfter` (`T+61s` for lab; `T+91s` for GitHub), both children fail with `CAPABILITY_EXPIRED` and `0` upstream executions, evaluated purely against the gateway's local clock (`internal/auth/capability.go:359` Datalog `$t <= {exp}` and `internal/broker/broker.go:401` `!b.Now().Before(g.view.ExpiresAt)`).
- The parent capability remains valid at `T+61s` and expires offline at `T+10m+1s` (`CAPABILITY_EXPIRED`, `0` execs) without contacting the issuer.

### 2.5 Revocation Semantics & Issuer-Down Measurement (Step 8)

**What revocation requires in ScopeLock:**

- ScopeLock does **not** contact an online revocation server (no OCSP/CRL network endpoint) and does **not** need `issuer.key` to write or check revocations.
- Instead, revocation relies on a **shared, local, integrity-checked state file** (`state/revoked.json`, managed by `internal/revocation.Store` using `internal/statefile` atomic `0600` temp+fsync+rename with a SHA-256 envelope and cross-process `flock`).
- Before every upstream dispatch (and again inside `CallVerified` after checking the live tool contract), `firewall.Gateway.checkRevocation` calls `revocation.Store.CheckChain` (`internal/revocation/revocation.go:197`), which reloads `state/revoked.json` from disk and checks every Biscuit block `RevocationID` (root Block 0 through leaf Block *n*), every `SessionID` in the caller's ancestor chain, and `ContextID`.

**Measured outcomes (`TestRevocationSemanticsAndOfflineIssuer` and `TestOfflineDelegationGitHubStandIn`):**

| Condition | Measured Gateway / API Outcome | Upstream Execs |
|---|---|---:|
| Root revoked via `POST /operator/revoke` while issuer online → issuer then stopped → worker uses child | Denied (`CAPABILITY_REVOKED`, cascading root → child) | 0 |
| Issuer stopped first → operator calls `POST /operator/revoke` | Fails (`connection refused`) — web/HTTP operator revocation requires `scopelock-approval` | 0 |
| Issuer stopped → `scopelock-admin revoke --revocations <file> --id <child1_id>` writes local `revoked.json` | `child1` denied (`CAPABILITY_REVOKED`), sibling `child2` still allowed (`AUTH_ALLOWED`) | 0 for `child1`; 1 for `child2` |
| Issuer stopped → `scopelock-admin revoke --revocations <file> --id <root_id>` writes local `revoked.json` (lab & GitHub) | Descendant `child2` immediately denied (`CAPABILITY_REVOKED`, cascading root → child) | 0 |
| Issuer stopped → `revoked.json` corrupted on disk (invalid SHA-256 envelope) | Valid unrevoked child denied fail-closed (`REVOCATION_UNAVAILABLE`) | 0 |

**Honest limitations of this revocation model (not claimed as solved):**

- **Single-host file dependency:** Local-file revocation works only when the revoker and gateway share the same trusted filesystem. Across multiple hosts or isolated gateways, an online or replicated revocation store would be required.
- **Not retroactive on in-flight calls:** A revocation cannot undo a backend call that has already passed the pre-dispatch check and been sent upstream.
- **Missing file at startup:** As documented in [`docs/THREAT_MODEL.md`](../THREAT_MODEL.md), deleting `state/revoked.json` *before* starting the gateway causes `revocation.New` to initialize an empty file rather than failing closed; only runtime deletion/corruption fails closed (`REVOCATION_UNAVAILABLE`).

### 2.6 Contract Drift During Delegation (Step 9)

Verified offline (issuer stopped) in `TestContractDriftDuringDelegation` for both `mocktool.VariantDescriptionChanged` and `mocktool.VariantSchemaChanged`:

1. A single depth-1 child capability grants both `scan_tcp` (`192.168.56.110`, `[80]`) and `read_lab_artifact` (`auth-log-01`). Before drift, both tools succeed (`1` exec each).
2. Upstream mutates `scan_tcp` only (`read_lab_artifact` unchanged).
3. Worker calls `scan_tcp` with the child → **denied** (`TOOL_CONTRACT_MISMATCH`, `0` new `scan_tcp` execs) and `registry.Runtime.Check` (`internal/registry/runtime.go:108`) transitions `lab/scan_tcp` to `Disabled`.
4. Worker calls `read_lab_artifact` with the **exact same child** → **allowed** (`AUTH_ALLOWED`, `backend_executed=true`, `read_lab_artifact` execs `1 -> 2`).
5. Even after the upstream reverts `scan_tcp` back to `VariantApproved`, `scan_tcp` remains denied (`TOOL_CONTRACT_MISMATCH`, disabled pending re-review) while `read_lab_artifact` continues to execute.

---

## 3. Issuer Availability Table (Measured Online vs. Stopped)

Every row below was measured directly by `TestIssuerAvailabilityMatrix` (`tests/delegation/lab_delegation_test.go`), which runs each step against a live loopback stack with `approval.HTTPServer` running and again against a fresh stack after `approvalSrv.Close()` (confirmed by `GET /healthz` returning connection refused). No row is inferred.

| Operation | Issuer Online (Measured) | Issuer Stopped (Measured) | Requires Issuer Process? |
|---|---|---|---|
| Root mission issuance (`POST /operator/mission`) | WORKS (`HTTP 200`) | FAILS (`connection refused`) | **Yes** (`issuer.key`) |
| Dynamic approval proposal (`request_approval`) | WORKS (`proposal queued`) | FAILS (`APPROVAL_UNAVAILABLE`) | **Yes** (human approval + `issuer.key`) |
| Capability verification (`inspect_capability`) | WORKS (`CAPABILITY_INSPECTED`) | WORKS (`CAPABILITY_INSPECTED`) | No (`issuer.pub` only) |
| Child attenuation (`delegate_capability` / `Attenuate` / adapter `grantLocked`) | WORKS (`DELEGATION_ISSUED`) | WORKS (`DELEGATION_ISSUED`) | No (`issuer.pub` + token ephemeral key) |
| Authorised child execution (`scan_tcp` / `read_lab_artifact` / `github__get_file_contents`) | WORKS (`AUTH_ALLOWED`) | WORKS (`AUTH_ALLOWED`) | No (`issuer.pub` only) |
| Out-of-scope child denial (`0` backend execs) | WORKS (`CAPABILITY_SCOPE_DENIED`) | WORKS (`CAPABILITY_SCOPE_DENIED`) | No |
| Child expiry enforcement | WORKS (`CAPABILITY_EXPIRED`) | WORKS (`CAPABILITY_EXPIRED`) | No (gateway local clock) |
| Revocation via approval HTTP API (`POST /operator/revoke`) | WORKS (`HTTP 200`) | FAILS (`connection refused`) | **Yes** (HTTP endpoint lives on `scopelock-approval`) |
| Local-file revocation (`scopelock-admin revoke` → `state/revoked.json` + gateway check) | WORKS (`CAPABILITY_REVOKED`) | WORKS (`CAPABILITY_REVOKED`) | No (`state/revoked.json` on shared local disk) |
| Contract drift isolation (drifted tool denied, non-drifted tool allowed) | WORKS (`TOOL_CONTRACT_MISMATCH` / `AUTH_ALLOWED`) | WORKS (`TOOL_CONTRACT_MISMATCH` / `AUTH_ALLOWED`) | No (pinned SHA-256 contracts) |

---

## 4. Centralised Side-by-Side Comparison (`M3_cedar_jwt_hardened`)

Measured in `TestCentralisedCedarJWTComparison` ([`tests/delegation/github_and_comparison_test.go`](../../tests/delegation/github_and_comparison_test.go)) against the evaluation harness's hardened Cedar PDP + Ed25519 JWT baseline (`eval.NewCedarJWTHardenedModel()` in [`eval/model_cedar.go`](../../eval/model_cedar.go)), supplemented with performance numbers already recorded in [`docs/research/evaluation.md`](evaluation.md) and [`eval/results/`](../../eval/results/).

| Property | ScopeLock (Biscuit v2) | Centralised Cedar PDP + Ed25519 JWT (`M3_cedar_jwt_hardened`) | Evidence |
|---|---|---|---|
| Online delegation & authorised worker execution | Allowed (`0` false denies) | Allowed (`0` false denies) | `TestCentralisedCedarJWTComparison` |
| Online out-of-scope denial, widening rejection, cross-session reuse, expiry, cascading revocation, contract drift | Blocked (`6/6`, `0` backend execs) | Blocked (`6/6`, `0` backend execs) | `TestCentralisedCedarJWTComparison` |
| **Offline child derivation (holder has `issuer.pub` only, no `issuer.key`)** | **SUCCEEDS** (`Verifier.Attenuate` appends block using embedded ephemeral key; verified by `issuer.pub`) | **FAILS** (`CedarPDP.IssueChild` requires `p.priv`; child JWT signed with an ephemeral key is rejected with `signature is invalid`) | `TestCentralisedCedarJWTComparison` |
| Offline verification of an *already-issued* child token (`issuer.pub` only) | **SUCCEEDS** | **SUCCEEDS** (`jwt.ParseWithClaims` with `pub`) | `TestCentralisedCedarJWTComparison` |
| End-to-end `scan_tcp` depth-0 latency p50 / p99 (from prior eval) | `5,062.69 µs` / `6,386.27 µs` | `122.09 µs` / `557.28 µs` (**~41.5× faster**) | [`eval/results/latency_benchmarks.csv`](../../eval/results/latency_benchmarks.csv) |
| Wire token size at depth 0 → depth 7 → depth 8 (from prior eval) | `1,594 B` → `9,579 B` → unsupported (`MaxBlocks=8`) | `455 B` → `742 B` → `774 B` | [`eval/results/chain_scaling.csv`](../../eval/results/chain_scaling.csv) |

**Takeaway:** When the central issuer is online, hardened Cedar + Ed25519 JWT matches ScopeLock on delegation enforcement while being substantially faster and smaller on the wire. The specific capability that Biscuit buys here is **offline, holder-side attenuation without access to `issuer.key` or an online minting call** (at the cost of larger tokens, slower verification, and a hard `MaxBlocks=8` depth bound).
