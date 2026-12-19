# Threat Model

Scope: a controlled university research prototype running on a single machine (local loopback or Docker Compose). This document separates **two distinct threat models** and states honestly what ScopeLock protects, against whom, and what it does not.

---

## Two Threat Models

| Threat Model | Trusted | Untrusted | Current Status (Milestones 1–2) |
|---|---|---|---|
| **Threat Model A** (Untrusted LLM / Model Behavior) | Human administrator, `scopelock-approval`, `scopelock-gateway`, trusted session/credential broker, revocation store, OpenCode host runtime & integration adapter, OS | LLM reasoning, agent-generated prompts/tool arguments, model output, upstream MCP definitions & tool results | **Implemented & verified** across Go core, dynamic approval console, broker, session/revocation stores, and integration tests |
| **Threat Model B** (Compromised Agent Runtime / Shared OS Account) | Human administrator (separate boundary), isolated approval/gateway/backend (separate container/network/OS account) | Compromised OpenCode process, malicious host plugin, arbitrary processes sharing the same OS user | **Partially mitigated:** out-of-process `scopelock-approval` keeps `issuer.key` and operator credentials out of OpenCode's environment & process, and loopback `Host` validation + PIN lockout defend against browser DNS rebinding/brute-force. **Not fully resisted** when all processes run locally under the same OS user (which can read `secrets/` on disk). |

> **Honest boundary statement:** Separate MCP endpoints (`/orchestrator/mcp` vs `/worker/mcp`) inside one OpenCode process do **not** resist Threat Model B, and running `./bin/scopelock up` or `./bin/scopelock opencode` locally under the same OS account as OpenCode does not isolate files on disk from a compromised OpenCode process. Under Threat Model A (one OS user), the OpenCode built-in tool guard (`integrations/opencode/src/guard.ts`) is **best-effort** defense in depth only: an agent with unrestricted shell or file access under the same OS user can still read secret files on disk. Full Threat Model B enforcement (separate OS users/containers per component) is not built in this task.
>
> **Upstream transport isolation:** HTTP upstreams in the signed registry require a non-empty `credential_file` unless `allow_anonymous: true` is explicitly reviewed and signed in the manifest. For **stdio upstreams** (`Source.Command`), direct execution isolation relies on OS executable permissions (Threat Model A); separate OS user isolation is required under Threat Model B.

---

## Assets

| Asset | Why it matters |
|---|---|
| Issuer private key (`secrets/issuer.key`) | Whoever holds it can mint arbitrary root capabilities. Held ONLY by `scopelock-admin` and `scopelock-approval`—never by `scopelock-gateway` or OpenCode. |
| Operator & gateway approval secrets (`secrets/approval.secret`, `secrets/gateway-approval.secret`) | Separate the gateway (submit/wait only) from the human operator (approve/edit/revoke). Session PIN is invalidated after 5 failed attempts; magic auto-login links are single-use with a 2-minute TTL and are redacted from disk logs. |
| Protected tool execution | Guarded operations (`scan_tcp`, `read_lab_artifact`) must not execute outside approved scope. |
| Root (task) capability | Full orchestrator authority for an authorization context (`ContextID`). |
| Delegated capabilities & session tokens | Attenuated worker grants and `slsess_...` channel tokens (stored hashed as SHA-256 in the session registry). |
| Revocation & session state (`state/revoked.json`, `state/sessions.json`) | Crash-safe atomic files (`0600`) with SHA-256 integrity envelopes; corruption fails closed. |
| Pin file (`state/contracts.pinned.json`) | Administrator-approved SHA-256 fingerprints of upstream tool definitions. |
| Audit log & independent backend execution log | Gateway decisions (`audit.log`) and independent backend execution records (`--exec-log`) correlated by `request_id`. |

---

## Attacker Capabilities Considered (Threat Model A)

1. Call any gateway tool with arbitrary, malformed, ambiguous, or oversized JSON arguments (including duplicate keys, case-variant keys, deep nesting, fractional ports, non-literal IPs, or path-like artifact IDs), concurrently or in high-volume invalid loops.
2. Present any string as a capability: forged tokens, bit-flipped tokens, malformed protobuf payloads, foreign-issuer tokens, wrong-audience tokens, expired tokens, revoked tokens, or fake identities (`agent_id=worker-01`).
3. Hold a valid delegated Biscuit and append arbitrary attenuation blocks offline, including blocks injecting forged `right(...)`, `context(...)`, `caller_role(...)`, `time(...)`, or `target_within(...)` facts.
4. Attempt to delegate a scope broader than the parent capability or outliving the parent.
5. As a worker session, attempt to reference the orchestrator's root `grant_id`, a sibling worker's `grant_id`, or a capability from an unrelated `ContextID`.
6. As the upstream MCP server: mutate tool descriptions or schemas after approval (rug pull), stop advertising a tool, advertise duplicates, become unreachable, or return malformed/oversized structured outputs.

---

## Security Guarantees (Backed by Automated Tests)

| # | Guarantee | Automated Evidence |
|---|---|---|
| G1 | A protected tool runs only if a capability signed by the issuer authorizes that exact operation, target, full port set, artifact, audience, context, and role at the gateway's current time | `TestRootCapability`, `TestAuthorizedDelegatedWorkflow`, `TestWorkerScopeDenials`, `TestContextAndRoleBindingAcrossDelegationChain` |
| G2 | A delegated capability can never authorize more than its parent, whether produced via MCP delegation or offline block appending | `TestWideningAttemptsGainNothing`, `TestOfflineWideningIsIneffectiveAtGateway`, `TestDelegationCannotWiden` |
| G3 | Facts or rules injected into an attenuation block cannot satisfy authority checks or allow policies | `TestInjectedFactsCannotBroaden` |
| G4 | Modified, truncated, protobuf-malformed, foreign-issuer, wrong-audience, and expired capabilities are rejected without panicking and within Datalog CPU/fact bounds | `TestInvalidTokens`, `TestInvalidCapabilities`, `TestExpiredCapability`, `FuzzCapabilityDoesNotPanic` |
| G5 | Malformed JSON (duplicate/case-variant keys, deep nesting, unknown fields, non-IP targets, path-like artifact IDs) is rejected before authorization | `TestMalformedArguments`, `internal/strictjson` tests |
| G6 | Denied requests never reach the backend, verified independently of gateway logs via correlated `X-ScopeLock-Request-ID` backend execution records | `TestIndependentCorrelatedBackendExecutionRecords`, `expectDeny` in all denial tests |
| G7 | Brokered zero-credential sessions keep raw Biscuit tokens and `cap_...` handles out of tool arguments and prevent workers from using parent, sibling, or cross-context grants | `TestBrokeredZeroCredentialSessionDelegationAndIsolation`, `internal/broker` tests |
| G8 | Revoking a root capability, session, or context immediately invalidates all descendants; missing or corrupted revocation state fails closed (`REVOCATION_UNAVAILABLE`) | `TestCascadingRevocationAndCorruptedStoreFailClosed`, `TestConcurrentAuthorizationAndRevocation`, `internal/revocation` & `internal/statefile` tests |
| G9 | Repeated invalid capability attempts are bounded by a memory-capped rate limiter (`RATE_LIMITED`) that can never authorize a request | `TestRateLimitingOnRepeatedInvalidCapabilities`, `internal/firewall/ratelimit_test.go` |
| G10 | Protected calls are forwarded only if the upstream definition matches the SHA-256 pin; upstream structured output is strictly validated before returning to the caller | `TestToolContractIntegrity`, `TestUpstreamUnreachableFailsClosed`, `internal/backend` tests |
| G11 | Audit logs contain no raw tokens, `cap_...` handles, `slsess_...` session tokens, or raw rejected inputs; audit persistence failures are reported honestly (`AUDIT_UNAVAILABLE`) | `TestAuditLogContainsNoSecrets`, `internal/audit` |
| G12 | The gateway never possesses `secrets/issuer.key` | By construction (`firewall.Config` accepts only `ed25519.PublicKey`) |
| G13 | Dynamic proposals are deterministically validated against the administrator ceiling; human edits/narrowing and `MaxDelegationDepth` (`allow_delegation=false`) are cryptographically enforced in Biscuit Block 0 | `TestNormalizeAndValidateAndCeilingEnforcement`, `TestApprovalHumanNarrowingAntiReplayAndVerification`, `TestDynamicApprovalWorkflowHumanNarrowingDenialAndRevocation`, `TestDelegationDepthEnforcement` |
| G14 | Approved grants are single-use (anti-replay), gateway credentials cannot call operator approval endpoints, PIN login locks out after 5 failures, and superseded missions are automatically revoked | `TestHTTPAuthPlaneSeparationAndOperatorLogin`, `TestMagicLoginSingleUseAndDirectMissionPreset`, `TestMissionPresetZeroPopupStepUpAndSupersedeRevocation` |

---

## Revocation Semantics & Concurrency

- **Pre-dispatch check:** Revocation is checked synchronously inside the gateway after Biscuit verification and immediately before upstream dispatch.
- **Cascading invalidation:** Every Biscuit block has a unique `RevocationId`. The gateway checks **all** `RevocationIds()` in the verified token chain (root block 0 through leaf block *n*), plus the authenticated `SessionID` and `ContextID`. Revoking the root capability ID, root session ID, or context ID immediately invalidates every delegated child.
- **Fail-closed on unavailable/corrupted state:** If the revocation file is deleted, unreadable, or fails SHA-256 integrity verification **while the gateway is running**, protected operations deny with `REVOCATION_UNAVAILABLE`. A corrupted file also prevents startup.
- **Startup with a missing file is NOT fail-closed:** if `state/revoked.json` does not exist when the gateway or approval console starts, an empty revocation list is created, so previously revoked capabilities that have not yet expired become valid again. `scopelock up --fresh` therefore keeps this file; `make clean` deletes all of `state/`, so rotate the issuer key (`scopelock-admin keygen`) after a full clean if any revoked capability may still be unexpired.
- **In-flight & already-executed operations:** Revocation **cannot undo** an operation that has already executed on the backend. If a revocation arrives concurrently with an in-flight call that has already passed the pre-dispatch check, that in-flight call may complete while all subsequent calls are denied.

---

## Authorization Deadline & Concurrency Bound

In `biscuit-go` v2.2.2, `datalog.WithMaxDuration` applies only inside `World.Run` and does not bound subsequent check or policy queries. To enforce one fail-closed deadline across the entire authorization—token unmarshaling, signature verification, block syntax/context checks, `World.Run` (still capped at 100 ms), every check in every block, every policy, expiry diagnosis, and the per-call dispatch re-check—`auth.Verifier` runs each evaluation inside a goroutine governed by a single request timer (500 ms by default) and a fixed concurrency semaphore (`maxAuthConcurrency = 16` per verifier). When the deadline expires (or no semaphore slot becomes available before the deadline), authorization fails closed with the stable reason `"authorization timeout"`—even if a later check branch would have matched—is audited as a denial, and never reaches the backend; panics remain caught and fail closed. **Residual goroutine cost:** because Go cannot preempt an in-progress `biscuit-go` query, a timed-out evaluation goroutine remains alive and holds its semaphore slot until it returns. At most 16 timed-out goroutines can therefore remain in flight per verifier at any time; once all 16 slots are occupied, further requests fail closed within the deadline without spawning unbounded goroutines, though a sustained flood of wedged evaluations can cause temporary denial-of-service until those goroutines finish.

---

## Explicit Limitations & Non-Guarantees

1. **Brokered session mode (default for `scopelock opencode` and signed-registry gateways) vs. legacy modes:**
   - *Brokered context-bound session mode* (`--require-broker-session`, default **on** in `scopelock-gateway` and `scopelock opencode`, and default when a gateway is wired with both a signed `Registry` and `Broker`): every `/worker/mcp` call must present an authenticated, context-bound broker session (`X-ScopeLock-Session-Token`). Non-context-bound `cap_...` handles, raw Biscuit tokens, and `--implicit-worker-grant` are refused (and the gateway refuses to start if `--implicit-worker-grant` is combined with `--require-broker-session`).
   - *Legacy handle mode* (`--require-broker-session=false`, e.g. static legacy tests/demos): the orchestrator passes a short-lived `cap_...` bearer handle to `scopelock-investigator` in the subagent prompt. Any bearer handle visible in model context can be echoed, mistyped or guessed at by the LLM (live runs showed mistyped handles and 184 forged guesses) and reused within its narrow scope until expiry or revocation.
   - *Implicit grant mode* (`--require-broker-session=false --implicit-worker-grant`, used by legacy `scopelock up`): **no capability handle enters model context.** Orchestrator results omit `cap_...`, `delegate_capability` takes the active mission as its parent, and a worker call without a `capability` uses the newest delegated child, server-side. This adds no isolation between the two agents (the OpenCode runtime is trusted under Threat Model A) but removes the handle as a model-visible bearer credential and as a source of transcription errors. The worker endpoint must be authenticated (`firewall.New` refuses the mode without a worker token). The implicit grant is never the root/mission capability, is never an older child when the newest is revoked or expired (denied instead), and passes through the same Biscuit, revocation, pin and rate-limit checks as an explicit capability.
   - *Residual trade-offs of implicit mode:* (i) concurrent investigators share the "newest grant", i.e. whichever delegation happened last applies to all worker calls, the same exposure as one shared OpenCode process; (ii) anyone who holds `secrets/worker.secret` (any process of the same OS user, or a compromised OpenCode runtime) can use the newest grant within its scope until it expires or is revoked, without ever seeing a handle; (iii) an explicitly supplied `capability` (handle or raw token) is still accepted, so a leaked handle from a legacy run remains a bearer credential.
2. **Best-effort OpenCode built-in tool guard (Threat Model A):** `integrations/opencode/src/guard.ts` blocks common references to ScopeLock secret files (`adapter.secret`, `host-ui.secret`, `approval.secret`, `gateway-approval.secret`, `backend.secret`, `orch.secret`, `worker.secret`, `github.secret`, `issuer.key`, etc.), `secrets/` globs, and configured gateway/approval/backend/control ports. Under Threat Model A (one OS user), this guard is **best effort** and is not a hard security boundary — an agent with unrestricted shell access can still obfuscate commands and read secrets on disk. Separate OS users or containers (Threat Model B) are required to prevent local secret reads and are not built in this task.
3. **No cryptographic proof-of-possession (holder-of-key):** Capabilities are not bound to an agent-held private signing key. Session isolation in Threat Model A relies on the trusted adapter/channel presenting an authenticated `X-ScopeLock-Session-Token` that the model cannot see.
4. **Host/runtime compromise (Threat Model B):** A compromised OpenCode runtime, compromised host OS, or another process running as the same OS user in local mode can bypass host-level rules and read local secret files.
5. **No intent verification:** ScopeLock enforces *approved bounds*, not whether the agent's choice within those bounds matches user intent. Over-delegation *within* an approved parent scope is not prevented by Biscuit alone.
6. **Not a prompt-injection defense on tool outputs:** Contract pinning checks advertised tool *definitions*, not instructions embedded in synthetic logs or tool results.
7. **No implementation attestation & narrow TOCTOU window:** Matching SHA-256 contract hashes prove the upstream advertised the approved schema during `tools/list`, not that backend code is honest or unchanged between `tools/list` and `tools/call`.
8. **Loopback plain HTTP & unsigned audit logs:** Transport is local HTTP (no mTLS yet) and JSONL logs are not cryptographically hash-chained or signed.
