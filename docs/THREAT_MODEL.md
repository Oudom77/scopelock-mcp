# Threat model

Scope: a controlled educational demonstration on one machine. This document states what the implementation protects, against whom, and what it does not.

## Assets

| Asset | Why it matters |
|---|---|
| Issuer private key (`secrets/issuer.key`) | Whoever has it can mint any capability |
| Protected tool execution | The thing being guarded: running `scan_tcp` / `read_lab_artifact` outside an approved scope |
| Root (task) capability | The orchestrator's full authority for the task |
| Delegated capabilities and handles | Bearer access to a narrower scope |
| Pin file (`state/contracts.pinned.json`) | Defines which upstream definitions are acceptable |
| Audit log | The record of what was allowed and denied |

## Trusted components

- The human administrator and the machine they run `scopelock-admin` on.
- The gateway process, its clock, its configuration, and the files it reads (public key, pin file, task capability).
- The Biscuit and MCP libraries, and the Go standard library.
- The host operating system and, in the Compose deployment, the Docker daemon.

## Attacker-controlled components

- **The model and both agents.** Any argument, any capability string, any sequence of tool calls. This covers a prompt-injected or simply mistaken agent.
- **The upstream MCP server's advertised definitions and results.** It may change descriptions or schemas at any time and may return arbitrary content.
- **Other clients that can reach the gateway's loopback port.**

## Attacker capabilities considered

1. Call any gateway tool with any JSON arguments, any number of times, concurrently.
2. Present any string as a capability: guessed handles, edited tokens, tokens signed by another key, expired tokens, or a claimed identity such as `agent_id=worker-01`.
3. Hold a valid delegated token and append arbitrary Biscuit blocks to it offline, including blocks with forged facts and rules.
4. Ask the delegation tool for a scope wider than the parent.
5. As the upstream: alter a tool's description or schema after approval, stop advertising it, advertise it twice, become unreachable, or return oversized or error results.

## Security guarantees

Each is backed by automated tests that run the production code path over real MCP.

| # | Guarantee | Tests |
|---|---|---|
| G1 | A protected tool runs only if a capability signed by the issuer authorizes that exact operation, target, full port set and artifact, at the gateway's current time and for the gateway's audience | `TestRootCapability`, `TestAuthorizedDelegatedWorkflow`, `TestWorkerScopeDenials` |
| G2 | A delegated capability can never authorize more than its parent, whether produced by the delegation tool or by appending blocks offline | `TestWideningAttemptsGainNothing`, `TestOfflineWideningIsIneffectiveAtGateway`, `TestDelegationCannotWiden` |
| G3 | Facts or rules placed in an attenuation block cannot satisfy the issuer's checks or the allow policy | `TestInjectedFactsCannotBroaden` |
| G4 | Modified, truncated, foreign-issuer, wrong-audience and expired capabilities are rejected | `TestInvalidTokens`, `TestInvalidCapabilities`, `TestExpiredCapability` |
| G5 | Malformed arguments, unknown fields, non-IP targets, out-of-range ports and path-like artifact IDs are rejected before authorization | `TestMalformedArguments` |
| G6 | A denied request never reaches the backend (verified by backend execution counters), and causes no upstream traffic at all when the denial is an authorization failure | `expectDeny` in every denial test, `TestUpstreamUnreachableFailsClosed` |
| G7 | A protected call is forwarded only if the upstream's current definition matches the pin; mismatch, missing tool, and unreachable upstream all deny | `TestToolContractIntegrity`, `TestUpstreamUnreachableFailsClosed` |
| G8 | The agent never sees upstream tool descriptions | `TestToolSurface` |
| G9 | Tools not exposed by an endpoint cannot be called through it | `TestUnknownTool`, `TestToolSurface` |
| G10 | A denial does not degrade later legitimate requests; concurrent mixed traffic yields exactly the allowed executions | `TestRecoveryAfterDenial`, `TestConcurrentRequests` (also under `-race`) |
| G11 | Audit events contain no tokens, handles, or raw rejected input | `TestAuditLogContainsNoSecrets` |
| G12 | The gateway operates without the issuer private key | By construction: `firewall.Config` takes a verifier built from a public key; the Compose file mounts only `issuer.pub` |

Default is deny: the only allow policy requires an issuer-signed `right` fact, there is no "allow if no checks failed" fallback, and every error path returns a denial.

## Non-guarantees

**Bearer capabilities, no agent identity.** A token or handle authorizes whoever presents it. If the orchestrator's handle leaks to the investigator, or to anything else that can reach the gateway, it works. OpenCode agent names are not identities and the gateway does not consult them. Biscuit attenuation does not record or prove who appended a block. There is no proof of possession and no holder-of-key binding.

**Capabilities in model context.** Handles appear in tool results and in the investigator's prompt. Anything that can read the conversation (logs, transcripts, a prompt-injected tool result that the model then echoes) can obtain them. Mitigations are scope and time only: delegated capabilities live at most 5 minutes, root capabilities 30, and both are confined to the lab.

**Orchestrator/worker separation is host configuration.** Both agents run in one OpenCode process. The rule that the investigator may not call `scopelock_orch_*` is an OpenCode permission, enforced by OpenCode. A fully compromised agent host can ignore it. The required `SCOPELOCK_ORCH_TOKEN` does not change this: the token lives in the same process.

**No intent verification.** A capability says what is permitted, not what the user meant. An orchestrator that delegates the wrong (but permitted) scope, or a worker that scans a permitted host the user did not ask about, is within policy. ScopeLock bounds the damage; it does not check the task.

**Not a prompt-injection defence.** Contract pinning detects a changed tool *definition*. It does nothing about injected text in tool *results*, in artifacts (the synthetic logs could contain instructions), or in user input. Results are size-bounded and passed through as data; how the model treats them is outside the gateway's control.

**No implementation attestation.** A matching fingerprint means the upstream advertises the reviewed definition. A malicious upstream can keep its definition byte-identical and change what the tool does.

**Time-of-check to time-of-use.** The gateway lists tools and calls the tool in the same MCP session, a few milliseconds apart. The upstream could still change between the two, and the definition served to the gateway need not be the code that runs. The window is narrowed, not closed.

**Host and container compromise.** Not resisted: a compromised host OS, the Docker administrator, any process with the Docker socket, or (in the local non-Docker deployment) any process running as the same user, which can reach the backend on loopback and read `secrets/issuer.key`. Containers on Docker Desktop for Windows and macOS run inside a utility VM managed by the same user; the internal network keeps the backend off the host's interfaces, but it is not protection from that user.

**No revocation.** A leaked capability is valid until it expires.

**No transport security.** Plain HTTP on loopback. Suitable only for a single-machine lab.

**No availability guarantees.** There is no rate limiting. The handle store is bounded, so a client can fill it and deny delegation to others. Fail-closed means an upstream outage is a full outage.

**Audit log integrity.** The log is an append-only file by convention only. It is not signed or chained.

## Residual risks and what production would need

| Risk | Hardening not implemented here |
|---|---|
| Bearer theft | Proof of possession (bind each block to a holder key, sign each request); per-agent authenticated channels |
| Agents share one process | Separate OS identities or sandboxes per agent; per-agent gateway credentials |
| Upstream behaves differently from its definition | Signed tool manifests, image digests, reproducible builds, attestation |
| TOCTOU on the contract | Upstream-signed definitions bound to the call, or running the upstream from a pinned artifact |
| Leaked capability | Revocation list keyed on Biscuit revocation IDs; shorter lifetimes; single-use tokens |
| Local transport | mTLS between gateway and upstream; TLS and authentication at the gateway |
| Key at rest | The issuer key is a hex file with owner-only permissions; production needs an HSM or KMS |
| Log tampering | Signed, hash-chained audit checkpoints |
| Abuse | Rate limits, quotas, per-capability usage counters |
| Real scanning | The mock backend never touches a network. A real Nmap adapter must add a hard allow-list of lab networks in the backend itself, independent of capabilities |

## A note on honesty in the demo

If a model declines to attempt an out-of-scope request, that is a model refusal, not gateway enforcement. Only a `decision: deny` reply and its audit event show enforcement. `scopelock-demo` and the integration tests exist so the denials can be demonstrated without depending on what any model chooses to do.
