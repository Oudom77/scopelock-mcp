# ScopeLock coupling audit

**Snapshot** · `arch-coupling` (Flow), `25c3a4ef2c358fbda22c3857be7c54526ab367c3`. Research only. Paths are repository-relative, lines are one-based and ranges inclusive. Within a table row, later ranges refer to the same file. The [line index](#line-index) gives individual vocabulary matches, including fixtures. The [test inventory](#4-test-inventory) identifies what the assertions establish.

**Main finding.** ScopeLock infers the two operations from the shape of a grant. Three lists drive signing, delegation, matching, proposed expansions, review, dispatch and output filtering. MCP discovery already transports arbitrary definitions, but a new pin alone grants no access. Keep the authenticated session, broker, revocation and dispatch pipeline. Replace the repeated interpretations of those lists together.

**Review risk today.** Suppose the current mission covers host A on 80. A request for B on 443 produces additions B and 443. If approved unchanged within the ceiling, the replacement grants **both hosts on both ports**, including A on 443 and B on 80. The difference panel can show just “+ Host B on port 443”. The full editable fields show the merged lists. A deeper helper can also require a higher delegation limit with an empty resource diff. These are fresh-root approval semantics. They leave existing attenuation checks intact. See `internal/adapter/scope.go:43-62`, `internal/adapter/proposal.go:194-226`, `internal/auth/capability.go:196-207`, `integrations/opencode/src/format.ts:113-136` and `integrations/opencode/src/components/MissionCard.tsx:441-539`.

[Layer map](#1-coupling-by-layer) · [Biscuit](#2-biscuit-model) · [Contract pins](#3-tool-contract-pinning) · [Tests](#4-test-inventory) · [Proposed seams](#5-minimal-seams-for-declarative-tools)

## 1. Coupling by layer

### Policy

| Location | Invariant or dependency |
|---|---|
| `internal/policy/policy.go:16-24,26-65` | Two operation constants, two caller roles. `Scope` carries Networks, Ports, Artifacts and shared expiry, context, role and depth. `GrantsScan` requires both lists, `GrantsArtifacts` a nonempty ID list. `Operations` derives the rights. There is no per-host port mapping. |
| `internal/policy/policy.go:67-96,97-129` | Normalize requires expiry, truncates to UTC seconds, checks optional context, role and depth 0–7. Refuses half a scan, more than 64 entries per input list and zero operations. Masks, deduplicates and sorts prefixes lexically, nonzero uint16 ports numerically and validated IDs lexically. |
| `internal/policy/policy.go:131-147,149-163` | Artifact syntax is `^[a-z0-9][a-z0-9_-]{0,63}$`. No paths. This checks syntax only. Context/session identifiers have a separate alphabet allowing uppercase. |
| `internal/policy/policy.go:165-182,184-198` | A `Request` separates operation and arguments from trusted metadata. `ScanRequest` unmaps and makes a host prefix. `ArtifactRequest` selects one ID. Callers must validate inputs first. The comment mentions TargetPrefix, but the actual field for both hosts and probes is Target. |
| `internal/policy/policy.go:200-230,232-243,245-274` | Prefix normalization rejects invalid/zoned prefixes, converts mapped IPv6 at lengths ≥96 by subtracting 96, rejects shorter mapped prefixes and masks. ContainingPrefixes emits only whole-prefix ancestors. ParseTarget requires an unzoned literal IP. ParseNetwork also permits CIDRs and turns bare hosts into host routes. |
| `internal/policy/policy.go:276-296` | ValidatePorts requires 1–64 integers before deduplication, each 1–65535. The sorted unique result drives authorization and forwarding. |

### Biscuit and delegation

| Location | Invariant or dependency |
|---|---|
| `internal/auth/capability.go:4-25,113-143,145-180` | Issue signs derived rights, scope and audience. Attenuate appends checks with the holder's proof. Only issuance adds rights. |
| `internal/auth/capability.go:182-219,220-233` | scopeChecks builds one OR branch per network sharing a single allowed port set and one artifact membership branch. Context, role, depth and time checks apply across alternatives. |
| `internal/auth/capability.go:364-377,447-475,476-502` | One allow policy. The verifier emits its own typed argument facts, refuses missing dimensions and rejects unknown operations. |
| `internal/auth/capability.go:519-557,558-588` | ValidateSubset builds tool-specific probes over complete prefixes, port sets and individual IDs. It uses the prospective depth and both time endpoints. See [the model](#2-biscuit-model). |
| `internal/delegation/delegation.go:70-103,106-130,135-164` | Handle storage and lookup copy trusted scope metadata, including all three slices and the depth pointer. Unknown or expired handles fail. Raw token resolution supplies no trusted scope for explanations. |
| `internal/delegation/delegation.go:166-180,255-292,293-317` | Legacy request uses targets, ports, artifacts and TTL. Default lifetime is capped and can shrink to fit a handle. Parse, normalize, check parent, append, inspect, then store the exact child scope. Handle grace lets signed expiry produce the denial. |
| `internal/delegation/delegation.go:215-245,320-353` | Legacy implicit selection tracks only the latest delegated child, separate from the reloaded task root. It never searches older children on failure. |

### Broker, session and revocation

These packages have no scan/artifact dispatch. Their interfaces carry the current scope and verification model.

| Location | Invariant or dependency |
|---|---|
| `internal/broker/broker.go:38-60,110-166` | BindRoot checks the registered orchestrator, signature chain and revocation. It keeps token bytes server-side, indexes by owner and stores optional approved scope for planning/display. Inspect alone proves neither request coverage nor zero depth. Flow checks root depth separately. |
| `internal/broker/broker.go:184-205,206-247,250-285` | Ordinary delegation requires an orchestrator. The trusted host can select a registered direct worker child with matching context. Resolve the parent's own grant, set inherited context, worker role and bounded expiry, clamp to parent grant and existing child session when supplied, normalize, probe, append and inspect. Record owner, parent grant, root, depth and all revocation IDs. |
| `internal/broker/broker.go:298-357,361-390,395-414` | Implicit broker resolution requires exactly one time-eligible grant for this session. Explicit lookup still requires exact owner ID, role and context, active ancestry, expiry and revocation checks. RevokeGrant records the leaf block ID and also revokes a worker's session. |
| `internal/session/session.go:69-84,157-199,203-247,252-301,303-355,357-419,440-456` | Separate root/worker identities and tokens, inherited context, parent-capped child expiry, token rotation, authentication, bounded ancestry and subtree/context controls. Active requires time strictly before expiry. |
| `internal/revocation/revocation.go:83-108,124-180,194-231` | Reload verified disk state on checks. Missing/corrupt backing state fails closed. Check context, every supplied session ancestor and each block's full or first 16 hex characters. A revoked ancestor invalidates descendants without enumerating tokens. |
| `internal/firewall/firewall.go:241-275` | The gateway checks revocation again before dispatch. This helper skips a nil store and falls back to the leaf if ancestry lookup fails. The broker path already requires successful chain resolution. Legacy raw calls lack a broker session chain. |

### Firewall and transport

| Location | Invariant or dependency |
|---|---|
| `internal/firewall/server.go:51-69,70-106,110-132,134-152` | Static worker schemas advertise one IP plus bounded ports or one ID, with optional capability/grant selectors. Orchestrator schemas expose targets, ports and artifact_ids for delegation and approval. Worker also has inspect. Middleware audits unknown names and passes to SDK dispatch. The maps separate execution from management. |
| `internal/firewall/server.go:154-192,194-232`, `internal/firewall/firewall.go:96-116` | Bearer protection, session context and route separation. MCP rejects host-adapter session tokens at lines 181–184. Implicit worker mode requires a worker secret. Pins, verifier, upstream and audit sink are required. |
| `internal/firewall/args.go:13-45,51-62,66-101`, `internal/strictjson/json.go:16-42,44-100,102-121` | Separate argument structs, including credential-free host inputs. Strict object decoding bounds bytes (64 KiB) and depth (32), rejects invalid UTF-8, trailing data, repeated lowercased keys and unknown fields. A single differently cased key can still match Go struct decoding. Empty/null raw input becomes an empty object here. Required protected values then fail validation. Decode errors are sanitized. |
| `internal/firewall/firewall.go:314-340,341-374,375-399` | MCP wrappers fix the operation. Shared protected path rate-limits and strictly decodes. Host mode omits credential fields. Build the request, safe audit parameters and a fresh upstream object from the same validated IP/ports or artifact ID. Reject unknown tools before grant selection. |
| `internal/firewall/host.go:22-50,52-81`, `internal/firewall/firewall.go:400-410` | Discovery intersects live tools with the two names and pins. HostCall insists on broker authentication, runs the selector after validation, reauthenticates the same session after waiting, checks cancellation and refreshes request time before enforcement. |
| `internal/firewall/firewall.go:414-478,479-515,517-570` | Worker endpoint requires worker role for broker sessions. Broker supplies context and role. Legacy explicit tokens/handles or optional newest child go through the same signature, policy, revocation, contract and typed output checks. Failure before dispatch stops the call. |
| `internal/firewall/firewall.go:277-312,575-590,620-678,706-748` | Convert canonical mission scope for handle diagnostics, render delegation as targets/ports/artifact_ids/operations, return approved mission metadata. Legacy root lookup prefers the active mission and can fall back to a configured static task file. |
| `internal/firewall/firewall.go:752-783,796-854,857-891,904-931` | Audit counts before validation, reject malformed IDs, build broker scope from parsed targets/ports or pass the three lists into legacy delegation. Emit normalized grant summaries. Only explicit legacy mode returns a child bearer handle. |
| `internal/firewall/approval.go:24-77,79-118,120-147,149-190,196-252` | Validate proposed IPs, ports and IDs, check session/role and revocation, submit structured scope and log canonical fields. Refuse errors, denial, expiry or missing grant. Inspect and recheck before binding or storing approved authority. |
| `internal/firewall/denial.go:13-43,51-121,123-153,155-160,168-202` | Explain operation, target, offending port subset or artifact only after denial. Report granted lists only with a trusted record. Preserve combined time failures and unknown causes. Token dumps cannot set the allowed list. |
| `internal/audit/audit.go:14-38,50-97`, `internal/firewall/firewall.go:138-147,166-183` | Event parameters are flexible. SanitizeToolName defines a restricted name alphabet and length, but newEvent assigns the name directly. Validate registry names before use. The response's backend_executed mirrors **attempted**. A logging failure suppresses the result and preserves the original decision and attempt flag. |

### Flow adapter

| Location | Invariant or dependency |
|---|---|
| `internal/adapter/server.go:69-79,80-128,137-206,208-233` | Strict envelope, adapter secret, additional member token for call/close/cancel, parent-first registration, no reparenting, rotation on repeat. The tools endpoint delegates catalog verification to the gateway. |
| `internal/adapter/scope.go:13-33,35-40,42-62,64-84` | Wire scope is targets/ports/artifacts. Display converts prefixes and ports. narrow creates a host plus exact ports, otherwise a singleton artifact. delta tests address containment and missing list members. empty and summary assume three dimensions. The non-scan fallback is safe only behind the current two-tool switch. |
| `internal/adapter/proposal.go:25-43,45-56,58-77,112-140` | Proposal key uses caller, operation, prefix or ID and sorted port string. Retains ports separately and rebuilds raw arguments for cancellation audit. Any non-scan falls into artifact serialization. Views embed the approval service’s proposal, kind, summary and diff. Cancellation requires the caller and blocks execution. |
| `internal/adapter/proposal.go:194-210,211-230` | Reserve one pending key. Build mission/expand summary from the exact call, submit **current plus additions per list**, reuse mission TTL/depth and raise requested depth for a deeper helper. Intent is explanatory. The diff omits lifetime and depth. |
| `internal/adapter/proposal.go:233-263,276-337,341-399` | Validate response IDs, consume once, reject cancelled/stale base, inactive sessions, expired or mismatched grants. Compare canonical hash against grant and proposal, decode and bind to root, verify capability ID and depth zero, revoke superseded root. Metadata hash consistency and signed call authorization are separate checks. |
| `internal/adapter/call.go:19-25,74-129,132-154,156-221` | HostCall parses before selection. Key and exact ports bind explicit polls. Check controls before/after waiting, recheck current capability and actual coverage after edits. Return typed result, invalid call, pending diff or denial with caller-visible scope. Missing approval client blocks a required proposal. |
| `internal/adapter/call.go:243-253,255-285,287-305` | Coverage uses delta plus session-chain depth. Root uses current grant. For helpers, reuse only matching owner, current root, live expiry, coverage and equal ports, otherwise recurse via the actual parent and attenuate. Denial summaries collect own active artifacts and combine ports only for identical target lists, potentially omitting other hosts. |
| `internal/adapter/state.go:16-38,43-70,72-104,142-152`, `internal/adapter/proposal.go:143-190` | State carries broker scope and pending cards. Expired missions can reopen review after revocation checks. Retire stale expansions, withdraw and revoke raced grants. Session failure, pause or revocation must not silently refresh authority. |

### Approval service, presets and console

| Location | Invariant or dependency |
|---|---|
| `internal/approval/types.go:34-58,63-83,87-115,120-151` | Ceiling uses networks/ports/artifacts. CanonicalScope, proposals and edits use targets/ports/artifact_ids. Grants include hash and expiry. Conversion derives rights from the lists, with depth zero if delegation is off. |
| `internal/approval/validate.go:27-61,65-88,90-117` | Strict ceiling load requires audience, validates TTL and scope, defaults depth to 2 and caps at 3. Parse networks, convert ports through ValidatePorts and normalize all lists. A nil ceiling skips resource bounds but retains default TTL and depth limits. |
| `internal/approval/validate.go:121-160,162-190,192-215,217-232` | Default TTL is the lesser of 10 minutes and maximum, minimum 10 seconds. Check delegation limits. Require each operation, each whole prefix inside one same-family ceiling prefix, every port and every ID. Sort operations and normalized lists for review. |
| `internal/approval/validate.go:234-246,248-275` | SHA-256 over `scopelock-approved-scope-v1\n` plus Go JSON of the canonical struct. It covers TTL and delegation fields, excludes session identity, actual expiry and contract. Sanitize summary and notes separately. |
| `internal/approval/service.go:70-97,128-187,209-236,244-279,280-316` | Validate on submission (default delegation enabled, depth 1) and again at decision. A human can replace lists within the ceiling, including adding permissions. Unedited approval revalidates the proposal. A human edit is not constrained to a subset of the proposal. |
| `internal/approval/service.go:321-395,404-441,455-505,510-529` | Sign the approved scope with issuer key. Bind context when the proposal has a session. Only non-session approvals enter the global active slot. Direct missions use empty signed context/role and depth up to 2. With a store, revoke the previous global root before replacement. Hide expired, revoked or unverifiable active missions. |
| `internal/approval/service.go:534-600,608-663,667-703,736-795` | Withdrawal handles a raced approval. Consumption verifies the stored scope hash, grant presence and expiry and removes the ready grant. Revocation and pending expiry remain separate from grant TTL. |
| `internal/approval/presets.go:14-48,50-74,76-94,96-114,116-138` | Build web, full and single-host lists from ceiling. Preserve configured network order for host selection, use normalized port order, omit empty presets. An invalid ceiling yields no buttons. |
| `internal/approval/presets.go:140-177,179-197,199-210,212-241,243-282` | Nil ceiling gives hard-coded lab defaults. Web means 80/443 and IDs containing “web”. Host selects base for /31, /32, /127, /128 or next address otherwise, web ports or first port, no artifacts. Clamp TTL and summarize labels. These are presentation defaults subject to validation. |
| `internal/approval/client.go:48-60,82-143,144-225`, `internal/approval/server.go:141-160,326-405,471-479` | Typed proposal/grant transport. Gateway can submit, wait, withdraw and read active mission. Operator or host UI can decide/revoke. Direct mission creation requires operator. |
| `internal/approval/server.go:585-667,669-698,700-764,894-930` | Operator responses include scope, presets and activity. Direct mission and decision handlers decode lists and send them to service validation. Host UI decision is audited. CSV helpers also feed the CLI. |
| `internal/approval/server.go:1029-1043,1074,1115-1141,1158-1168,1222-1250,1266-1280` | Embedded console hard-codes example IP/ports, editable fields, strict decimal port parsing, preset and custom payloads, TTL and delegation controls. |
| `internal/approval/server.go:1316-1335,1351-1358,1440-1456` | Render configured maximum, preset availability, active and historical scope using the corresponding three list names. |
| `internal/approval/activity.go:35-69,75-105,109-160` | Correlate by request ID. Only the two protected names receive EXECUTED/BLOCKED labels. Summarize typed calls and approvals. The delegation summary at lines 143–152 omits artifact IDs. Missing evidence is displayed as blocked even if a log is absent, so this display alone cannot prove non-execution. |
| `internal/approval/activity.go:165-218,243-289,291-320,322-397` | Interpret time markers and denial fields, distinguish bad host, port or ID, format trusted lists and a suggested mission command. The suggestion can combine lists. It conveys no authority. |

### Contracts, backend and lab

| Location | Invariant or dependency |
|---|---|
| `internal/toolcontract/toolcontract.go:40-69,72-176,180-227,230-285,288-328` | General definition fingerprint, name-indexed pins and exact comparison. No tool-specific branches. The restriction to two names lives in firewall discovery and dispatch. See [pinning](#3-tool-contract-pinning). |
| `internal/backend/backend.go:23-28,72-104,120-160,162-193,195-234` | Authenticated, bounded client, redirects disabled, request ID forwarded, live catalog checked on the call session before invoking. |
| `internal/backend/backend.go:236-254,256-273,274-289,290-303` | Reject nil, tool errors and missing structured content. Strictly re-decode only structured content. Scan must be simulated, echo target, have exactly the requested ordered ports and states open/closed/filtered. Artifact must be synthetic, echo ID and contain 1 byte through 16 KiB of content. Unknown outputs fail. Raw MCP text, links and metadata are discarded. |
| `internal/mocktool/mocktool.go:43-70,72-95,97-122,160-178` | Descriptions and typed schemas define the upstream contract. Only scan changes description or schema under drift variants. Fixture maps replace real connections and file reads. |
| `internal/mocktool/mocktool.go:31-41,135-149,180-199,201-223,225-256` | Actual handlers record IDs, arguments, outcome and counters independently, including error for a missing artifact. Scan returns deterministic ordered results. Artifact reads a map key. Execution counter defaults name both tools. |
| `internal/mocktool/mocktool.go:259-291,308-334` | Bearer-gated MCP and control handlers, request correlation and variant switching. |
| `internal/labenv/labenv.go:37-46,166-192,223-238,268-281`, `configs/root-policy.json:1-7` | Lab root and approval ceiling duplicate the example /24, ports 22/80/443/8080, auth-log-01 and web-access-01, 30 minutes. Lab startup pins live definitions in memory, issues a task token and wires pins into the gateway. |

### Commands and deployment

| Location | Invariant or dependency |
|---|---|
| `cmd/scopelock-admin/main.go:103-143,154-184,232-284` | Static JSON and offline attenuation flags build the same lists. Positive root duration, prefix and port parsing, normalization, scope printout and signing. Static decoder disallows unknown fields but lacks the ceiling loader's duplicate/trailing checks. Offline append does not preflight subset. |
| `cmd/scopelock-admin/main.go:145-152,186-230`, `cmd/scopelock-gateway/main.go:61-65,101-104,165-174,237` | Admin fetches and writes pins. Gateway loads a local snapshot and supplies it separately from the upstream connection. |
| `cmd/scopelock-approval/main.go:48-56,90-96,114-132,146` | Default ceiling file, optional disable, proposal notification enumerating targets, ports, artifacts and TTL, independent log path. |
| `cmd/mock-tool-server/main.go:33-64,79-84` | Instantiates both mock tools, bearer protection and optional JSONL execution log plus demo control. |
| `cmd/scopelock/main.go:267,290-317,383-416,630-659,666-693,759,808` | Mission examples, workspace sentinel, missing-pin bootstrap against a temporary mock, real mock execution log, static issue vs dynamic ceiling and empty dynamic task path. |
| `cmd/scopelock/main.go:1067-1139,1147-1193,1235-1307,1350-1369` | Uses correlated activity, parses mission CSVs, requires paired targets/ports or artifacts, posts operator payload, prints grant and compact mission lists. Listener port settings elsewhere are unrelated. |
| `cmd/scopelock-demo/main.go:126-154,156-174,176-247,263-287,304-322` | Scripted narrow/wider requests, negative cases for tools, contract drift/recovery, broker ownership, revocation and actual execution counts/ID. Scan-specific output selection. |
| `Makefile:56-62,71-80,94-95`, `scripts/dev.ps1:89-93,134-138`, `compose.yaml:33,54` | Alternate setup, issuance and container paths select the same root policy or pin artifact. |

### OpenCode plugin

The plugin mediates review and retries. Enforcement remains in Go.

| Location | Invariant or dependency |
|---|---|
| `integrations/opencode/src/types.ts:1-22,24-52,60-74,114-154` | MCP schema wrapper is generic. ScopeFields accepts both networks/targets and artifacts/artifact_ids. ScopeDiff and AllowedSummary fix three arrays. DecisionPayload sends targets/ports/artifact_ids. |
| `integrations/opencode/src/server.ts:125-136,392-402,518-552` | Pending storage key includes host session, name, trimmed host and numerically sorted ports (even a singular port fallback), or trimmed ID. Other tools use JSON.stringify. Sorting here lacks Go's full normalization. Stale proposal gets one retry. The adapter rechecks request identity. |
| `integrations/opencode/src/server.ts:246-303,357-391,404-460,502-515,554-569,675-697` | Register parent first, use host session credentials outside arguments, drop _scopelock, send tool/args and optional intent/proposal, handle cancellation and denial, redact result and close sessions. `integrations/opencode/src/server.ts:138-152` prefers textual content, making the gateway's output projection important. |
| `integrations/opencode/src/server.ts:577-639,641-673,699-709` | Discover via adapter, register namespaced tools with returned descriptions and input schemas. Retry while none, compare only name sets, auto-allow the generic prompt for scopelock_* and run built-in guard. A cached definition can become stale. |
| `integrations/opencode/src/format.ts:3-24,30-53,77-110` | Preserve explicit SHA-256 strings and paths while redacting secrets/opaque values, strip host route suffixes, normalize alternate list names and render plain scope. |
| `integrations/opencode/src/format.ts:113-136,138-160,205-220,231-258` | Render added hosts, ports and IDs using current hosts as hints. Headline prefers summary, falls back to scan/read. Denial JSON exposes only the three allowed lists with redaction. |
| `integrations/opencode/src/components/MissionCard.tsx:9-13,27,40-55,63-82,96-132,140-150` | Initialize list editors and duration, parse ports, select visible fields from list contents or optional tool name, compare edits and format current/diff. Go's proposal view does not add a standalone tool field (`internal/adapter/proposal.go:58-63`, `internal/approval/types.go:120-140`). |
| `integrations/opencode/src/components/MissionCard.tsx:190-225,336-346,431-469,473-539,609-614` | Demand a target/port pair or artifact, filter keystrokes and submit edited arrays and TTL. The service checks identifier syntax and complete pairs. Expansion panel uses the original diff, separate from editable fields. No delegation-depth editor in this payload. |
| `integrations/opencode/src/components/MissionControl.tsx:447-448,585-586`, `integrations/opencode/src/tui.tsx:55-66,100-124,237-240,279-310`, `integrations/opencode/src/api.ts:40-73,112-130` | Render root/helper scopes, select pending cards by context, send typed decisions to the approval service with the host UI credential. Transport and dialog routing have no per-operation switch. |
| `integrations/opencode/src/config.ts:23-33,77-78,108-111`, `integrations/opencode/src/guard.ts:86-97,161-208` | Port references here protect local services or configure transport. They are independent of scan permissions. |

Also update model guidance in `.opencode/agents/scopelock.md:20-21,27-29` and `.opencode/agents/port-checker.md:2,17-18`. These prompts describe the allowed arguments, with no authority to grant access. The “nothing ran” wording applies only to pre-dispatch denials.

## 2. Biscuit model

The dependency references below are relative to the locally installed `github.com/eclipse-biscuit/biscuit-go/v2@v2.2.2` module (`go.mod:6`). ScopeLock references remain repository-relative.

### What is signed

* **Authority.** `internal/auth/capability.go:115-142` normalizes, requires a nonempty audience and signs block 0 with the issuer's Ed25519 key. Its only emitted facts are one `right("scan_tcp")` and/or `right("read_lab_artifact")` according to Operations. Audience is a required **check**. The allowed networks, port set, IDs and expiry are constants in checks. The block contains no credential, session ID, pin fingerprint or ambient time fact.
* **Every generated block.** `internal/auth/capability.go:193-232` emits a separate inclusive upper time bound and one disjunction of complete operation-specific alternatives. Additional independent checks require exact context, exact caller_role and/or a maximum **absolute** delegation_depth when configured. Each check must pass. For a mixed grant the following is representative source after parameter substitution (dates shown in UTC).

```datalog
right("scan_tcp");
right("read_lab_artifact");
check if time($t), $t <= 2026-12-16T12:00:00Z;
check if operation("scan_tcp"), target_within("192.168.56.0/24"), ports($p), [80, 443].contains($p)
      or operation("read_lab_artifact"), artifact($a), ["auth-log-01"].contains($a);
check if context("ctx_lab");
check if delegation_depth($d), $d <= 2;
check if audience("scopelock-lab-gateway");
```

* **Attenuation.** `internal/auth/capability.go:145-180` normalizes, enforces the block limit and appends scopeChecks offline. No additional rights or audience are emitted. Broker children also require `caller_role("worker")` and inherited context (`internal/broker/broker.go:222-241`). Legacy delegation builds a scope without those fields (`internal/delegation/delegation.go:273-301`). Earlier checks remain binding. A broader appended check can leave effective rights unchanged or reduce them to the empty set.
* **Signature versus authorization.** Inspect verifies and extracts IDs/depth (`internal/auth/capability.go:382-417`). Authorize separately verifies the chain before evaluating a request (`internal/auth/capability.go:419-453`). The library verifies authority and successor signatures and the final proof in `biscuit.go:338-418,445-447`. Full block signatures give revocation IDs, first and last shortened IDs identify root and leaf.

### What the verifier asserts

The gateway builds typed arguments in `internal/firewall/firewall.go:340-410`, attaches identity at `internal/firewall/firewall.go:426-478,510-517` and calls `internal/auth/capability.go:447-501`. Each run gets a fresh authorizer.

| Fact | Trusted source and meaning |
|---|---|
| `operation(string)` | Fixed wrapper or validated host tool name. Unknown operations fail before evaluation. |
| `time(date)`, `audience(string)` | Gateway clock, refreshed after host selection, and verifier configuration. Biscuit dates use Unix seconds (`types.go:566-568`). |
| `delegation_depth(integer)` | Number of verified attenuation blocks, root = 0. Only prospective subset probes override it. |
| `context(string)`, `caller_role(string)` | Added only when nonempty. Broker supplies authenticated root context and caller role. Legacy worker sets worker role only. A required missing fact fails its check. Exact session ownership is enforced separately by ResolveForCaller. |
| `target_within(string)` | For a scan emit every masked prefix containing the **entire** target prefix, from itself through /0 in its family. A host produces 33 IPv4 or 129 IPv6 facts. A /24 probe produces 25. No client-supplied CIDR assertion or Datalog IP arithmetic. |
| `ports(set<integer>)` | One fact for the full validated nonempty set. There is no singular `port` predicate. Allowed-set.contains(request-set) checks every member. One extra port denies the entire call. |
| `artifact(string)` | One validated ID. Allowed-set.contains(scalar) checks exact membership. The two contains cases are implemented in `datalog/expressions.go:503-531`. |

For example, a host call to `scan_tcp` with target `192.168.56.110` and ports `[443,80,80]` forwards `[80,443]` and asserts `ports([80,443])` once. Its 33 prefix facts include `target_within("192.168.56.110/32")`, `target_within("192.168.56.0/24")` and `target_within("0.0.0.0/0")`. The example authority's scan branch matches when the common checks pass. A request for `read_lab_artifact` instead asserts `artifact("auth-log-01")` for that ID and emits no prefix or port facts.

The sole policy is `allow if operation($op), right($op)` (`internal/auth/capability.go:365-376,496-501`). No match or any failed check denies. For an in-scope host with one forbidden port the operation/right join succeeds, but the scope check still fails. A scan branch cannot satisfy an artifact check.

**Why appended facts cannot create rights.** The library builds the world with ambient and authority facts, runs it, evaluates authority checks and selects the policy result before adding any holder facts (`authorizer.go:117-144,164-207`). It resets rules and clones that base separately for each appended block, adds only that block's facts/rules and evaluates its own checks there (`authorizer.go:209-262`). Failure of any check overrides a matched allow (`authorizer.go:264-280`). Forged rights, time, target, ports, context or role in a new block cannot change the policy or earlier checks. A holder can satisfy their own added check this way. Security rests on the signed chain and mandatory earlier checks, independent of friendly subset validation.

### Bounds, expiry and delegation preflight

* `internal/auth/capability.go:47-59,94-110,235-292,294-331` bounds decoded/wire size at 16 KiB and total blocks at 8 (7 attenuations), validates Ed25519 key/signature and proof shapes and wraps parsing, verification and evaluation panics. Size is enforced on intake. Large repeated set literals can exhaust the serialized budget even with individually valid lists.
* World options are **100 ms, 256 facts, 64 iterations**. The library copies limits into clones (`authorizer.go:56-79`, `datalog/datalog.go:448-455`). Each World.Run creates its own deadline and rejects a count **≥256** after insertion (`datalog/datalog.go:378-409`). The deadline applies to each run independently. An IPv6 host request with six common facts, two rights and one ports fact consumes 138 before other facts or rules.
* `internal/auth/capability.go:422-445,498-516` rejects zero/nonpositive public timestamps. On a scope failure only, an internal epoch retry that passes classifies the original denial as expired. It never permits dispatch. A simultaneous scope failure can remain a scope denial. Signed time is inclusive to the second. Broker grant and session deadlines instead require strictly earlier time (`internal/broker/broker.go:374-377`, `internal/session/session.go:70-83`).
* `internal/auth/capability.go:532-587` requires a normalized future child, probes each complete network with all ports and each artifact separately, supplies child context/role and parent depth + 1, checks both now and child expiry, and diagnoses time failure at epoch. This is conservative for split coverage and relies on the current monotone constraints and upper time bounds. It checks the parent at the proposed depth. The child's own checks still run at use. Registry chain length 16 (`internal/session/session.go:34-35`), approval cap 3 and token depth 7 are different limits.

## 3. Tool-contract pinning

1. **Creation.** `cmd/scopelock-admin/main.go:186-229` authenticates, lists, rejects an empty catalog, sorts and pins **all** advertised tools. It prints name, description, input schema and digest, then writes without an interactive confirmation or per-tool selection. Title, output schema and annotations contribute to the digest even though this preview omits them. `cmd/scopelock/main.go:383-416` automatically runs this against a temporary local mock only when the file is missing. Arbitrary upstreams would need an explicit review step.
2. **Digest.** `internal/toolcontract/toolcontract.go:40-69,72-176,180-211` computes `sha256:` plus lowercase hex of SHA-256 over the literal domain `scopelock-tool-contract-v1\n` (one LF) followed by canonical JSON of **name, title, description, inputSchema, outputSchema, annotations** from the SDK Tool. Empty title/description become null. Other fields including _meta, icons, endpoint, implementation and local authorization semantics are excluded. Sort object keys by Go string order, preserve array order, remove whitespace, use JSON string escaping with HTML escaping off, prefer exact signed int64, otherwise finite float64 with integer normalization below 2⁵³ or shortest round trip. Reject duplicates in the canonicalizer input, trailing data and depth over 64. This is a local convention. SDK decoding before remarshal can already discard duplicate keys or numeric precision.
3. **Store and load.** `internal/toolcontract/toolcontract.go:213-285` records upstream, UTC second pinned_at and tools keyed by name with fingerprint and optional reviewed_description. Duplicate names fail creation. The admin creates directories, truncates and writes JSON with mode 0644 (`cmd/scopelock-admin/main.go:145-152,222-226`). Default `state/contracts.pinned.json`, configurable via `--pins` or `SCOPELOCK_PINS_FILE`. Strict load rejects malformed, empty or invalid-digest sets. The gateway loads once at startup (`cmd/scopelock-gateway/main.go:63-65,101-104,168-169`). The stored upstream and description are informational. Protect file integrity and separately configure the trusted endpoint. Replacing the file requires a new gateway load.
4. **Recheck.** `internal/backend/backend.go:23-28,162-179,195-234` lists again for every authorized call, bounded by 4 pages, 32 tools and a 1 MiB HTTP response limit. On the same MCP session it looks for exactly one requested name, calls the pin callback even for absence, checks cancellation, then calls the tool. `internal/firewall/firewall.go:517-567` records status/expected/actual when available. A matching description and schema cannot prove implementation behavior or close the time gap between listing and calling.

| Live situation | Flow discovery | Protected dispatch after authorization |
|---|---|---|
| Pinned name and identical digest | Expose only reviewed fields for supported tools | `match`, call eligible |
| Description, schema or other included field drifts | A changed supported pinned tool fails the whole response with 502 | `mismatch`, TOOL_CONTRACT_MISMATCH, zero calls to that tool. Other matching tools can still execute. Restoring the original digest works immediately. |
| New name | Ignore unsupported names even if pinned. Skip unpinned supported names. | Unknown names fail registration/dispatch earlier. A supported name with no pin returns `not_pinned` and contract denial. |
| Removed pinned name | Omit from returned live list. Worker MCP surface stays static. | `not_advertised` for a missing pinned tool, contract denial. |
| Duplicate or invalid definition | Duplicate supported pinned name fails discovery. Nil entries are skipped here. | Duplicate requested name returns ErrContract before callback, so status can stay `not_checked`. Nil entry fails as unavailable. Fingerprint errors or wrong name in Check mean mismatch. |
| Catalog down or over bounds | 502 | UPSTREAM_UNAVAILABLE before invocation. A transport error **after** starting CallTool also returns unavailable, with attempted=true. |

Sources are `internal/toolcontract/toolcontract.go:288-328`, `internal/firewall/host.go:23-49`, `internal/adapter/server.go:226-233`, `internal/firewall/server.go:146-151` and `internal/backend/backend.go:207-233`. The plugin's name cache is separate from these checks. A new registration or old card never substitutes for live verification.

## 4. Test inventory

The inventory covers all 158 top-level Go test and fuzz declarations. **T** means tool-specific assertions about names, schemas, arguments, data or scope. **G** means a generic guarantee that would survive substitution of another conforming tool, even if the setup uses lab fixtures. Mixed tests are T when they also assert lab semantics. Locations link to declarations. The line index below includes fixture dependencies separately.

**Run evidence.** `go test ./...` exited 1. Loopback listeners failed with `socket: operation not permitted` in `cmd/scopelock`, `internal/approval`, `internal/backend` and `tests`. A fresh `go test -count=1` on `./internal/... ./cmd/...` excluding the 13 tests using real listeners passed in all 14 packages with tests. The JSON results contain 104 passing top-level tests/fuzz seed runs. The other 54 declarations comprise those 13 plus 41 in the integration package. **Local** marks this passing subset. **Socket** marks listener-dependent tests reviewed from source, including those skipped after a package panic. Fuzz coverage here means seed cases only. The Python/OpenCode checks were read only.

**Independent evidence.** `internal/adapter/server_test.go:58-104,186-204` runs the real approval client, signed tokens, gateway and mock MCP over in-memory HTTP, seeds an unrelated legacy grant and correlates successful request IDs. `tests/integration_test.go:133-156` compares denial, audit, attempt flags and unchanged handler counts. The strongest positive/negative correlation is `tests/integration_test.go:1109-1142`. These tests inspect mock records/counters. They do not establish durability of the optional JSONL writer, which ignores write errors (`internal/mocktool/mocktool.go:193-196`).

### Monotonic delegation and signed authority

| File and declaration | Kind | Run | What it checks |
|---|---|---|---|
| [`internal/auth/capability_test.go:104`](../../internal/auth/capability_test.go#L104) `TestRootCapability` | T | Local | Root rights, all ports, ID allow-list, unknown operation and expiry |
| [`internal/auth/capability_test.go:135`](../../internal/auth/capability_test.go#L135) `TestIPv4MappedTargetIsUnmapped`<br>[`internal/auth/capability_test.go:501`](../../internal/auth/capability_test.go#L501) `TestIPv6TargetAuthorization` | T | Local | IPv4-mapped and native IPv6 membership |
| [`internal/auth/capability_test.go:146`](../../internal/auth/capability_test.go#L146) `TestOfflineAttenuation`<br>[`internal/auth/capability_test.go:187`](../../internal/auth/capability_test.go#L187) `TestWideningAttemptsGainNothing` | T | Local | Child removes scope and shortens lifetime. Broader offline blocks gain nothing |
| [`internal/auth/capability_test.go:243`](../../internal/auth/capability_test.go#L243) `TestInjectedFactsCannotBroaden` | T | Local | Appended facts and rule cannot restore operation, resource or time access |
| [`internal/auth/capability_test.go:347`](../../internal/auth/capability_test.go#L347) `TestValidateSubset` | T | Local | Whole prefixes, extra ports, IDs, parent and grandchild expiry/subset |
| [`internal/auth/capability_test.go:398`](../../internal/auth/capability_test.go#L398) `TestMultiHopAttenuation`<br>[`internal/auth/capability_test.go:483`](../../internal/auth/capability_test.go#L483) `TestChildCannotTruncateParentChain` | G | Local | Eight-block bound and proof failure after stripping attenuation |
| [`internal/auth/capability_test.go:549`](../../internal/auth/capability_test.go#L549) `TestContextAndRoleBindingAcrossDelegationChain` | G | Local | Authenticated context, worker role, inherited root ID and appended spoof rejection |
| [`internal/auth/capability_test.go:643`](../../internal/auth/capability_test.go#L643) `TestDelegationDepthEnforcementAndZeroTimestampRejection` | G | Local | Depth 0/1, offline excess depth and zero timestamp |
| [`internal/delegation/delegation_test.go:105`](../../internal/delegation/delegation_test.go#L105) `TestDelegateProducesVerifiableChild`<br>[`internal/delegation/delegation_test.go:221`](../../internal/delegation/delegation_test.go#L221) `TestDelegateRecordsGrantedScope` | T | Local | Verifiable narrower child, TTL limits and retained normalized grant |
| [`internal/adapter/server_test.go:617`](../../internal/adapter/server_test.go#L617) `TestParentDelegationLimits` | T | Local | Delegation disabled, lifetime clamp, narrowed ports and reviewed depth step-up |
| [`internal/firewall/firewall_test.go:216`](../../internal/firewall/firewall_test.go#L216) `TestOfflineWideningDeniedAndReportsTrustedPorts` | T | Local | Wider offline token still denied, only trusted grant lists explained |
| [`tests/integration_test.go:418`](../../tests/integration_test.go#L418) `TestDelegationCannotWiden`<br>[`tests/integration_test.go:476`](../../tests/integration_test.go#L476) `TestOfflineWideningIsIneffectiveAtGateway` | T | Socket | Online child/grandchild refusal and ineffective offline widening including time |

### Exact session, ancestry and grant selection

| File and declaration | Kind | Run | What it checks |
|---|---|---|---|
| [`internal/session/session_test.go:10`](../../internal/session/session_test.go#L10) `TestSessionLifecycleAndCascadingRevocation`<br>[`internal/session/session_test.go:80`](../../internal/session/session_test.go#L80) `TestRotateTokenPersistsAndPreservesAncestry` | G | Local | Distinct siblings, inherited context, child vs root revocation, persistent rotation and ancestry |
| [`internal/broker/broker_test.go:16`](../../internal/broker/broker_test.go#L16) `TestBrokerEntitlementIsolationAndCascadingRevocation` | G | Local | Own auto-resolution, reject parent/sibling/foreign grants and ordinary worker delegation, root cascade to both children |
| [`internal/adapter/server_test.go:240`](../../internal/adapter/server_test.go#L240) `TestCallerIsolationAndAttenuation` | T | Local | Two roots, siblings, exact owner, parent grant, /32 and port attenuation, reject injected grant and ignore legacy credentials |
| [`internal/adapter/server_test.go:317`](../../internal/adapter/server_test.go#L317) `TestProposalReuseAndEditedDecisions`<br>[`internal/adapter/server_test.go:653`](../../internal/adapter/server_test.go#L653) `TestProposalReuseKeyIncludesPorts` | T | Local | Concurrent proposal reuse, reject different caller or edited-out call, distinguish port sets independent of order |
| [`internal/adapter/server_test.go:447`](../../internal/adapter/server_test.go#L447) `TestAdapterAuthenticationAndValidation` | T | Local | Secret/token separation, rotation, reparenting, unknown tool, malformed arguments, ceiling and closed ancestors. Zero proposals/executions for invalid input |
| [`internal/adapter/server_test.go:573`](../../internal/adapter/server_test.go#L573) `TestLongPollRechecksSessionBeforeExecution` | G | Local | Rotate, close, pause or revoke during long poll prevents execution |
| [`internal/adapter/static_test.go:14`](../../internal/adapter/static_test.go#L14) `TestAdapterNeverReferencesNewestDelegated` | G | Local | Source guard against legacy newest-child lookup in Flow |
| [`tests/integration_test.go:898`](../../tests/integration_test.go#L898) `TestBrokeredZeroCredentialSessionDelegationAndIsolation` | T | Socket | Brokered calls and audit correlation, wrong role, forged token, cross-session reuse and out-of-scope call |
| [`internal/delegation/delegation_test.go:246`](../../internal/delegation/delegation_test.go#L246) `TestNewestDelegated` | G | Local | Newest delegated child only, no root or stale fallback |
| [`tests/integration_test.go:1654`](../../tests/integration_test.go#L1654) `TestImplicitGrantWorkerUsesNewestDelegatedChild`<br>[`tests/integration_test.go:1690`](../../tests/integration_test.go#L1690) `TestImplicitGrantWorkerWithoutDelegationDenied`<br>[`tests/integration_test.go:1709`](../../tests/integration_test.go#L1709) `TestImplicitGrantNewestRevokedOrExpiredNoFallback`<br>[`tests/integration_test.go:1744`](../../tests/integration_test.go#L1744) `TestImplicitGrantExplicitCapabilityStillWorks` | T | Socket | Legacy implicit selection, no child, expired/revoked latest, explicit token and no fallback |
| [`tests/integration_test.go:1783`](../../tests/integration_test.go#L1783) `TestImplicitGrantOrchestratorResultsContainNoHandles`<br>[`tests/integration_test.go:1812`](../../tests/integration_test.go#L1812) `TestImplicitGrantDynamicApprovalFlowHasNoHandles`<br>[`tests/integration_test.go:1967`](../../tests/integration_test.go#L1967) `TestImplicitGrantOffKeepsLegacyBehaviour` | T | Socket | Legacy handle suppression, human-narrowed mission and mode-off behavior |
| [`tests/integration_test.go:1904`](../../tests/integration_test.go#L1904) `TestImplicitGrantWorkerEndpointRequiresBearerToken`<br>[`tests/integration_test.go:1934`](../../tests/integration_test.go#L1934) `TestFirewallRefusesImplicitGrantWithoutWorkerToken` | G | Socket | Worker bearer enforcement and startup refusal without it |

### Independent enforcement, backend records and output

| File and declaration | Kind | Run | What it checks |
|---|---|---|---|
| [`tests/integration_test.go:158`](../../tests/integration_test.go#L158) `TestToolSurface`<br>[`tests/integration_test.go:201`](../../tests/integration_test.go#L201) `TestAuthorizedDelegatedWorkflow`<br>[`tests/integration_test.go:245`](../../tests/integration_test.go#L245) `TestRootCapabilityAccepted`<br>[`tests/integration_test.go:261`](../../tests/integration_test.go#L261) `TestWorkerScopeDenials` | T | Socket | Fixed MCP surface, reviewed descriptions, authorized delegation, raw-token and handle roots and worker scope denials |
| [`tests/integration_test.go:1109`](../../tests/integration_test.go#L1109) `TestIndependentCorrelatedBackendExecutionRecords` | T | Socket | Two allowed requests correlate to handler records by ID, tool, time and outcome. Denied ID absent |
| [`tests/integration_test.go:599`](../../tests/integration_test.go#L599) `TestRecoveryAfterDenial`<br>[`tests/integration_test.go:615`](../../tests/integration_test.go#L615) `TestConcurrentRequests` | T | Socket | Recovery and concurrent requests, exact allowed scan count |
| [`tests/integration_test.go:1144`](../../tests/integration_test.go#L1144) `TestConcurrentAuthorizationAndRevocation` | G | Socket | Revocation race, independent execution count equals allows, subsequent requests denied |
| [`tests/integration_test.go:760`](../../tests/integration_test.go#L760) `TestDirectBackendBypassBlocked` | G | Socket | Direct backend and control access refused, zero handler executions |
| [`tests/integration_test.go:824`](../../tests/integration_test.go#L824) `TestAuditFailureReportsExecutionHonestly` | G | Socket | Audit write failure after execution preserves attempt and allow, returns error |
| [`internal/backend/backend_test.go:19`](../../internal/backend/backend_test.go#L19) `TestBackendRequiresSecret` | G | Socket | Missing or invalid backend secret prevents dispatch, cross-origin request rejected |
| [`internal/backend/backend_test.go:128`](../../internal/backend/backend_test.go#L128) `TestCanceledContextDoesNotDispatch` | G | Local | Pre-cancelled context prevents dispatch |
| [`internal/backend/backend_test.go:58`](../../internal/backend/backend_test.go#L58) `TestUntrustedOutputsFailClosed` | T | Socket | Reject wrong scan echo, extra ports/fields, bad states, missing simulation, unstructured/error/oversize results |
| [`internal/adapter/server_test.go:498`](../../internal/adapter/server_test.go#L498) `TestPinAndTimeline` | T | Local | Correlated execution and timeline, discovery and dispatch both block drift |
| [`internal/firewall/firewall_test.go:373`](../../internal/firewall/firewall_test.go#L373) `TestDenialDoesNotChangeDecision` | G | Local | In-scope call with unavailable fake upstream gets no scope-denial enrichment |

### Contract integrity

| File and declaration | Kind | Run | What it checks |
|---|---|---|---|
| [`internal/toolcontract/toolcontract_test.go:12`](../../internal/toolcontract/toolcontract_test.go#L12) `TestCanonicalize`<br>[`internal/toolcontract/toolcontract_test.go:76`](../../internal/toolcontract/toolcontract_test.go#L76) `TestFingerprintStability` | G | Local | Canonicalization, stable digest under key order, whitespace and raw/map representation |
| [`internal/toolcontract/toolcontract_test.go:109`](../../internal/toolcontract/toolcontract_test.go#L109) `TestFingerprintDetectsChanges` | G | Local | All six included fields and ordered arrays affect hash, _meta excluded |
| [`internal/toolcontract/toolcontract_test.go:148`](../../internal/toolcontract/toolcontract_test.go#L148) `TestPinsCheck` | G | Local | Save/load, match, mismatch, missing, unpinned, renamed, nil set and duplicate names |
| [`internal/backend/backend_test.go:105`](../../internal/backend/backend_test.go#L105) `TestExcessiveUpstreamCatalogPaginationDenied` | G | Socket | Endless catalog pagination fails before dispatch |
| [`tests/integration_test.go:535`](../../tests/integration_test.go#L535) `TestToolContractIntegrity` | T | Socket | Description/schema drift, no execution of changed tool, unaffected artifact, restoration |
| [`internal/approval/activity_test.go:115`](../../internal/approval/activity_test.go#L115) `TestContractMismatchDoesNotInventMissionControlRepin` | G | Local | Mismatch guidance does not invent a UI re-pin action |

### Revocation, approval and expiry

| File and declaration | Kind | Run | What it checks |
|---|---|---|---|
| [`internal/revocation/revocation_test.go:12`](../../internal/revocation/revocation_test.go#L12) `TestCascadingCapabilityAndSessionRevocation`<br>[`internal/revocation/revocation_test.go:77`](../../internal/revocation/revocation_test.go#L77) `TestConcurrentSupersessionAndOperatorRevocation` | G | Local | Short root ID cascade through grandchild, persistence and concurrent store updates |
| [`internal/revocation/revocation_test.go:54`](../../internal/revocation/revocation_test.go#L54) `TestCorruptOrDeletedRevocationFileFailsClosed` | G | Local | Missing or corrupted backing file returns unavailable |
| [`internal/statefile/store_test.go:10`](../../internal/statefile/store_test.go#L10) `TestWriteAtomicAndReadVerified` | G | Local | Atomic write and verified state read |
| [`internal/adapter/server_test.go:386`](../../internal/adapter/server_test.go#L386) `TestExpandPauseResumeRevoke` | T | Local | One-port diff, root replacement, old child revoked, pause/resume, capability/context revocation and execution counts |
| [`internal/adapter/server_test.go:680`](../../internal/adapter/server_test.go#L680) `TestProposalCancel`<br>[`internal/adapter/server_test.go:848`](../../internal/adapter/server_test.go#L848) `TestProposalCancelApproveRaceRevokesCapability` | G | Local | Caller-scoped cancellation, idempotence and approve/cancel race revocation without execution |
| [`internal/approval/approval_test.go:35`](../../internal/approval/approval_test.go#L35) `TestNormalizeAndValidateAndCeilingEnforcement`<br>[`internal/approval/approval_test.go:76`](../../internal/approval/approval_test.go#L76) `TestApprovalHumanNarrowingAntiReplayAndVerification` | T | Local | Ceiling and TTL validation, human removal of port and artifact enforced by minted token, single decision and consume |
| [`internal/approval/approval_test.go:165`](../../internal/approval/approval_test.go#L165) `TestProposalExpirationAndDenial` | G | Local | Denied waiter and expired pending proposal |
| [`internal/approval/approval_test.go:588`](../../internal/approval/approval_test.go#L588) `TestWithdrawPendingAndApprovedProposals` | G | Socket | Gateway-only withdrawal and revocation after approval |
| [`internal/approval/approval_test.go:350`](../../internal/approval/approval_test.go#L350) `TestMagicLoginSingleUseAndDirectMissionPreset` | T | Socket | One-time login, direct mission and clearing active mission on revocation |
| [`tests/integration_test.go:1023`](../../tests/integration_test.go#L1023) `TestCascadingRevocationAndCorruptedStoreFailClosed` | G | Socket | Root revocation blocks descendants and re-delegation. Corrupt store denies unrelated token |
| [`tests/integration_test.go:1205`](../../tests/integration_test.go#L1205) `TestDynamicApprovalWorkflowHumanNarrowingDenialAndRevocation` | T | Socket | Ceiling, denial, human narrowing, correlated execution and operator revoke |
| [`tests/integration_test.go:1379`](../../tests/integration_test.go#L1379) `TestMissionPresetZeroPopupStepUpAndSupersedeRevocation` | T | Socket | Preset, out-of-mission delegation denied, replacement revokes old child |
| [`tests/integration_test.go:1479`](../../tests/integration_test.go#L1479) `TestParentSessionCLIRevocationCascadesToChildWorkerAndAllowDelegationFalse` | G | Socket | Parent session store revocation cascades, approval can disable delegation |
| [`tests/integration_test.go:506`](../../tests/integration_test.go#L506) `TestExpiredCapability` | G | Socket | Signed child then parent expiry and expired delegation refusal |
| [`internal/delegation/delegation_test.go:39`](../../internal/delegation/delegation_test.go#L39) `TestStoreHandles`<br>[`internal/delegation/delegation_test.go:81`](../../internal/delegation/delegation_test.go#L81) `TestStoreConcurrentAccess` | G | Local | Handle lookup, expiry, bounded capacity and concurrent access |
| [`internal/delegation/delegation_test.go:172`](../../internal/delegation/delegation_test.go#L172) `TestStoreScopeOf` | T | Local | Scope copy isolation, absent metadata and expired handle |
| [`internal/adapter/expiry_test.go:15`](../../internal/adapter/expiry_test.go#L15) `TestMissionExpiryAsksAgain` | T | Local | Root/helper broker deadline, fresh exact diff and no execution before reapproval |
| [`internal/adapter/expiry_test.go:88`](../../internal/adapter/expiry_test.go#L88) `TestMissionExpiryRespectsControls`<br>[`internal/adapter/expiry_test.go:130`](../../internal/adapter/expiry_test.go#L130) `TestMissionExpiryRequiresValidSession` | G | Local | Pause/revocation survive expiry and purge. Expired/unknown sessions cannot re-propose |
| [`internal/adapter/expiry_test.go:150`](../../internal/adapter/expiry_test.go#L150) `TestMissionExpiryRetiresPendingExpansion` | T | Local | Retire pending expansion across expiry, fresh empty base and one replacement |
| [`internal/adapter/expiry_test.go:190`](../../internal/adapter/expiry_test.go#L190) `TestMissionExpiryDoesNotRestoreOlderProposal`<br>[`internal/adapter/expiry_test.go:212`](../../internal/adapter/expiry_test.go#L212) `TestExpansionApprovedAfterMissionExpiry` | G | Local | Older proposals and late expansion approval cannot restore expired authority |

### Fail-closed inputs, service loss and credentials

| File and declaration | Kind | Run | What it checks |
|---|---|---|---|
| [`internal/policy/policy_test.go:9`](../../internal/policy/policy_test.go#L9) `TestContainingPrefixes`<br>[`internal/policy/policy_test.go:38`](../../internal/policy/policy_test.go#L38) `TestParseTarget`<br>[`internal/policy/policy_test.go:50`](../../internal/policy/policy_test.go#L50) `TestValidatePorts`<br>[`internal/policy/policy_test.go:65`](../../internal/policy/policy_test.go#L65) `TestValidArtifactID`<br>[`internal/policy/policy_test.go:78`](../../internal/policy/policy_test.go#L78) `TestScopeNormalize`<br>[`internal/policy/policy_test.go:106`](../../internal/policy/policy_test.go#L106) `TestIPv4MappedIPv6PrefixNormalization` | T | Local | Prefix expansion, literal targets, port bounds, ID syntax, scope normalization and mapped prefixes |
| [`internal/strictjson/json_test.go:8`](../../internal/strictjson/json_test.go#L8) `TestRejectAmbiguousJSON`<br>[`internal/strictjson/json_test.go:35`](../../internal/strictjson/json_test.go#L35) `TestRejectInvalidUTF8`<br>[`internal/strictjson/json_test.go:44`](../../internal/strictjson/json_test.go#L44) `TestRejectOversizedJSON` | G | Local | Ambiguous objects, unknown fields, trailing input, depth, UTF-8 and size |
| [`internal/auth/capability_test.go:284`](../../internal/auth/capability_test.go#L284) `TestInvalidTokens`<br>[`internal/auth/capability_test.go:412`](../../internal/auth/capability_test.go#L412) `TestEncodeDecode` | G | Local | Invalid signature, tampering, truncation, wrong audience, issuer with no rights and encoding failures |
| [`internal/auth/capability_test.go:436`](../../internal/auth/capability_test.go#L436) `TestMalformedProtobufNeverPanics`<br>[`internal/auth/capability_test.go:461`](../../internal/auth/capability_test.go#L461) `TestMalformedProofOnValidBiscuitDeniedWithoutPanic`<br>[`internal/auth/capability_test.go:527`](../../internal/auth/capability_test.go#L527) `FuzzCapabilityDoesNotPanic` | G | Local | Malformed wire and proof rejection, fuzz panic guard |
| [`internal/auth/capability_test.go:425`](../../internal/auth/capability_test.go#L425) `TestInfoNeverContainsToken` | G | Local | Inspect metadata omits raw token |
| [`internal/auth/home_test.go:9`](../../internal/auth/home_test.go#L9) `TestHostSecrets` | G | Local | Distinct stable host secrets, mode 0600 and refusal of public files |
| [`internal/delegation/delegation_test.go:139`](../../internal/delegation/delegation_test.go#L139) `TestTaskCapability` | G | Local | Missing or forged task token refused, stable handle for unchanged token |
| [`internal/firewall/ratelimit_test.go:9`](../../internal/firewall/ratelimit_test.go#L9) `TestDenialLimiterCooldownAndBoundedMemory` | G | Local | Cooldown and bounded limiter |
| [`tests/integration_test.go:290`](../../tests/integration_test.go#L290) `TestInvalidCapabilities`<br>[`tests/integration_test.go:882`](../../tests/integration_test.go#L882) `TestCraftedBiscuitProofDeniedOverMCPWithoutPanic`<br>[`tests/integration_test.go:1072`](../../tests/integration_test.go#L1072) `TestRateLimitingOnRepeatedInvalidCapabilities` | G | Socket | Invalid credentials, malformed proof over MCP and rate limiting |
| [`tests/integration_test.go:348`](../../tests/integration_test.go#L348) `TestMalformedArguments`<br>[`tests/integration_test.go:743`](../../tests/integration_test.go#L743) `TestStrictJSONAmbiguousPayloadsRejected` | T | Socket | Malformed scan/artifact values, ambiguous JSON and no dispatch |
| [`tests/integration_test.go:397`](../../tests/integration_test.go#L397) `TestUnknownTool` | G | Socket | Unknown or management tool on worker audited, no execution |
| [`tests/integration_test.go:579`](../../tests/integration_test.go#L579) `TestUpstreamUnreachableFailsClosed` | G | Socket | Backend stopped, unavailable before dispatch and invalid credentials still rejected first |
| [`tests/integration_test.go:686`](../../tests/integration_test.go#L686) `TestOrchestratorEndpointBearerToken`<br>[`tests/integration_test.go:793`](../../tests/integration_test.go#L793) `TestFirewallRefusesEmptyOrchestratorToken`<br>[`tests/integration_test.go:806`](../../tests/integration_test.go#L806) `TestGatewayCrossOriginRejected` | G | Socket | Orchestrator authentication, startup secret and origin protection |
| [`tests/integration_test.go:712`](../../tests/integration_test.go#L712) `TestAuditLogContainsNoSecrets`<br>[`tests/integration_test.go:850`](../../tests/integration_test.go#L850) `TestInvalidArgumentsDoNotLeakBearerMaterial`<br>[`tests/integration_test.go:1990`](../../tests/integration_test.go#L1990) `TestImplicitGrantAuditLogContainsNoSecrets` | G | Socket | Audit and rejection redaction, including implicit mode |
| [`internal/adapter/server_test.go:542`](../../internal/adapter/server_test.go#L542) `TestHostUIPrincipal` | G | Local | Host UI privileges and operator action audit |
| [`internal/approval/approval_test.go:224`](../../internal/approval/approval_test.go#L224) `TestHTTPAuthPlaneSeparationAndOperatorLogin`<br>[`internal/approval/approval_test.go:439`](../../internal/approval/approval_test.go#L439) `TestPINBruteForceLockoutLoopbackHostAndTTLOverflow`<br>[`internal/approval/approval_test.go:512`](../../internal/approval/approval_test.go#L512) `TestOperatorCanRenewMagicLoginLink` | G | Socket | Gateway/operator separation, login, loopback, PIN lockout, TTL overflow and link renewal |

### Diagnostic, preset and CLI regression coverage

| File and declaration | Kind | Run | What it checks |
|---|---|---|---|
| [`internal/firewall/firewall_test.go:150`](../../internal/firewall/firewall_test.go#L150) `TestPortDenialReportsTrustedGrantedPorts`<br>[`internal/firewall/firewall_test.go:175`](../../internal/firewall/firewall_test.go#L175) `TestPortDenialReportsOnlyOffendingPorts`<br>[`internal/firewall/firewall_test.go:184`](../../internal/firewall/firewall_test.go#L184) `TestTargetAndArtifactDenialCauses`<br>[`internal/firewall/firewall_test.go:204`](../../internal/firewall/firewall_test.go#L204) `TestOperationDenialCause` | T | Local | Offending ports, granted lists, target, ID and operation denial causes |
| [`internal/firewall/firewall_test.go:273`](../../internal/firewall/firewall_test.go#L273) `TestRawTokenDenialReportsNoAllowedList`<br>[`internal/firewall/firewall_test.go:297`](../../internal/firewall/firewall_test.go#L297) `TestBrokeredSessionDenialUsesGrantViewScope`<br>[`internal/firewall/firewall_test.go:351`](../../internal/firewall/firewall_test.go#L351) `TestMissionHandleCarriesApprovedScope`<br>[`internal/firewall/firewall_test.go:415`](../../internal/firewall/firewall_test.go#L415) `TestDescribeScopeDenialPure` | T | Local | Raw-token vs trusted broker/mission scope, pure denial details |
| [`internal/firewall/firewall_test.go:387`](../../internal/firewall/firewall_test.go#L387) `TestAuditAndResponseContainNoSecrets` | G | Local | No bearer material in audit/response |
| [`internal/approval/activity_test.go:23`](../../internal/approval/activity_test.go#L23) `TestActionableScopeReasonPort`<br>[`internal/approval/activity_test.go:39`](../../internal/approval/activity_test.go#L39) `TestActionableScopeReasonTarget`<br>[`internal/approval/activity_test.go:55`](../../internal/approval/activity_test.go#L55) `TestActionableScopeReasonArtifact`<br>[`internal/approval/activity_test.go:68`](../../internal/approval/activity_test.go#L68) `TestActionableScopeReasonFallback`<br>[`internal/approval/activity_test.go:123`](../../internal/approval/activity_test.go#L123) `TestActionableScopeReasonUnknownCauseDoesNotGuess` | T | Local | Step-up text, missing trusted data and unknown-cause handling |
| [`internal/approval/activity_test.go:78`](../../internal/approval/activity_test.go#L78) `TestActionableReasonsOtherCategories`<br>[`internal/approval/activity_test.go:101`](../../internal/approval/activity_test.go#L101) `TestSimplifyReasonAllowCategoriesUnchanged`<br>[`internal/approval/activity_test.go:108`](../../internal/approval/activity_test.go#L108) `TestSimplifyReasonUnknownCategory` | G | Local | Other denial, allow and unknown category messages |
| [`internal/approval/presets_test.go:67`](../../internal/approval/presets_test.go#L67) `TestMissionPresetsDefaultTestCeiling`<br>[`internal/approval/presets_test.go:116`](../../internal/approval/presets_test.go#L116) `TestMissionPresetsCustomNonWebCeiling`<br>[`internal/approval/presets_test.go:166`](../../internal/approval/presets_test.go#L166) `TestMissionPresetsEdgeCases`<br>[`internal/approval/presets_test.go:280`](../../internal/approval/presets_test.go#L280) `TestMissionPresetsNilCeilingFallback` | T | Local | Default, custom, edge and nil ceilings |
| [`internal/approval/presets_test.go:302`](../../internal/approval/presets_test.go#L302) `TestHTTPPresetsAuthAndActivation` | T | Socket | HTTP authorization, preset activation and dynamic dashboard |
| [`cmd/scopelock/main_test.go:240`](../../cmd/scopelock/main_test.go#L240) `TestMissionsCommandAndFiltering` | T | Socket | Mission filtering and formatted scope |
| [`cmd/scopelock/main_test.go:493`](../../cmd/scopelock/main_test.go#L493) `TestMissionsUnauthorizedReturnsReadableError`<br>[`cmd/scopelock/main_test.go:684`](../../cmd/scopelock/main_test.go#L684) `TestCheckHostAdapterAndOpenCodeMissingAdapter`<br>[`cmd/scopelock/main_test.go:729`](../../cmd/scopelock/main_test.go#L729) `TestOpenCodeLaunchEnvContainsNoSecretsAndRejectsLegacyGateway` | G | Socket | Unauthorized listing, missing adapter, launch environment and legacy gateway refusal |
| [`cmd/scopelock/main_test.go:524`](../../cmd/scopelock/main_test.go#L524) `TestRenderMissionsEmpty` | G | Local | Empty mission listing |
| [`cmd/scopelock/main_test.go:20`](../../cmd/scopelock/main_test.go#L20) `TestFilteredEnvForOpenCodeStripsSensitiveSecrets`<br>[`cmd/scopelock/main_test.go:112`](../../cmd/scopelock/main_test.go#L112) `TestRedactSensitiveLogLineAndArgs`<br>[`cmd/scopelock/main_test.go:853`](../../cmd/scopelock/main_test.go#L853) `TestHostFlags` | G | Local | Sensitive environment/log filtering and host flags |
| [`cmd/scopelock/main_test.go:163`](../../cmd/scopelock/main_test.go#L163) `TestStopReturnsWhileCrashMonitorIsWatching`<br>[`cmd/scopelock/main_test.go:177`](../../cmd/scopelock/main_test.go#L177) `TestStopReturnsAfterChildCrash`<br>[`cmd/scopelock/main_test.go:193`](../../cmd/scopelock/main_test.go#L193) `TestStopForceKillsChildIgnoringSIGTERM`<br>[`cmd/scopelock/main_test.go:209`](../../cmd/scopelock/main_test.go#L209) `TestPIDFileOwnershipAndStaleDetection`<br>[`cmd/scopelock/main_test.go:562`](../../cmd/scopelock/main_test.go#L562) `TestResolveAddresses`<br>[`cmd/scopelock/main_test.go:592`](../../cmd/scopelock/main_test.go#L592) `TestInvalidPorts`<br>[`cmd/scopelock/main_test.go:607`](../../cmd/scopelock/main_test.go#L607) `TestOpenCodeURLs`<br>[`cmd/scopelock/main_test.go:648`](../../cmd/scopelock/main_test.go#L648) `TestOpenCodeHelpAndVersionDoNotStartServices` | G | Local | Ancillary process lifecycle, listener settings and OpenCode startup checks |

### OpenCode verification scripts

| Location and function | Kind | What it exercises |
|---|---|---|
| `integrations/opencode/dev/verify_e2e.py:121-196` · test_redaction_precision | T | Artifact paths and hashes survive result redaction. |
| `integrations/opencode/dev/verify_e2e.py:198-349` · test_autostart_and_builtin_guard | G | Startup and built-in guard behavior. |
| `integrations/opencode/dev/verify_e2e.py:350,447-528,540-592,605-656` · run_tui_e2e | T | Fake service discovery, edit, approval, one-port expansion, denied artifact, helper control, pause/revoke and cancellation ownership. |
| `integrations/opencode/dev/verify_real_gateway.py:147,242-306,317-357,362-381` · main | T | Real gateway card formatting, one-port diff, nested helper, pause/revoke, abort and model log leak checks. UI observations alone cannot prove absence of handler execution. |
| `integrations/opencode/dev/fake_scopelock.py:35-107,125-213,314-343,485-590,591-686,687-938,939-1075` | T | Separate simulator duplicates catalog, fixtures, ceiling and CIDR logic, scope formatting, matching, extraction, outputs, attenuation and proposal decisions. It cannot establish Go/Biscuit enforcement. |

**Gaps to close.** I found no direct Go regression for a stopped approval service during submission or consumption, live catalog addition/removal through both interfaces, the effective two-host/two-port expansion, depth-only card text, Datalog budget boundaries or adversarial artifact output. The backend-down test stops the MCP upstream. Submit/wait errors for fresh approvals are handled at `internal/adapter/proposal.go:238-254,281-316` and `internal/firewall/approval.go:120-137,149-174`. Covered Flow calls can use existing signed grants without contacting approval (`internal/adapter/call.go:164-183`). Legacy lookup can use a configured static root (`internal/firewall/firewall.go:706-748`). Do not describe approval loss as a global shutdown.

## 5. Minimal seams for declarative tools

These are proposed changes. Keep the gateway as the only dispatch authority. First express the two current tools through the same primitives and retain their tests as compatibility checks.

| Seam and replacement sites | Smallest useful contract | Risk and acceptance criterion |
|---|---|---|
| Reviewed tool registry · `internal/firewall/host.go:34-48`, `internal/firewall/server.go:51-106,135-151`, `internal/toolcontract/toolcontract.go:213-241` | Key an immutable definition by trusted upstream identity, exact MCP name, pin and policy version/digest. Bind the semantic version into signed authority and approval metadata. Use one registry for discovery and dispatch. | A schema describes shape. It cannot identify sensitive arguments, effects, defaults or aliases. Require explicit review of full definition and policy, reject collisions and unsupported constructs, and require new approval on semantic change even with identical schema. Never auto-enroll new upstream entries. |
| Per-tool extraction · `internal/firewall/args.go:17-62`, `internal/firewall/firewall.go:340-410`, `internal/policy/policy.go:165-198` | One strict extractor returns typed requirements, canonical forwarded arguments, an equality key and a safe audit projection. Separate selectors and trusted ambient fields. Declare all accepted inputs including unconstrained but forwarded fields. | Reject missing, duplicate, ambiguous, null or unreviewed values. Define exact integer, Unicode, case, ordering, alias and default semantics. One canonical value must drive checks and execution. Sorting a set is valid for ports and unsafe for an ordered list. |
| Typed constraints and scope · `internal/policy/policy.go:37-129`, `internal/approval/validate.go:90-232`, `internal/delegation/delegation.go:120-129` | Represent a scope as a map from reviewed tool key to a list of alternative clauses. Each clause maps named fields to typed constraints that all must hold. Start with CIDR containment, integer-set subset and scalar ID membership. Each primitive implements Normalize, Covers, SubsetOf, Narrow and Describe. Keep expiry, context, role and depth outside. | Deny empty scopes and unknown constraints. Preserve correlations by keeping clauses intact. Never union independent dimensions across grants. Deep-copy mutable maps/slices. Require proof that every child clause is covered, conservatively refusing cases the primitive cannot prove. |
| Biscuit compilation · `internal/auth/capability.go:123-130,193-232,458-496,532-587` | Compile clauses into operation-qualified alternatives with fixed predicates and typed parameters. Emit ambient facts only from extraction. Keep issuer-only rights, one allow join and all prior checks. Reserve ambient names. | Bind fields to one operation/clause and preserve all-elements semantics. Do not interpolate untrusted Datalog. Reject unsupported predicates and estimate facts, alternatives, serialized bytes, probes and evaluation work before signing. Test 255/256 facts, maximal IPv6, size/depth boundaries and mixed allowed/denied sets. Generic constraints need a sound subset algorithm beyond current endpoint probes. |
| Approval, diff and replay · `internal/adapter/proposal.go:25-77,194-226,341-399`, `internal/adapter/call.go:156-221,243-305`, `internal/approval/validate.go:237-246` | Derive the least new clause, compute effective changes and hash a versioned canonical scope. Key proposals by exact caller, reviewed tool and canonical call, check current base at binding. Share comparison with helper reuse, ceiling, presets and denial diagnostics. | Avoid cross-products, stale approvals and false equality. Compare old/new TTL, depth, roles and constraints. Recheck coverage after edits, recompute the signed version at dispatch, preserve cancellation and supersession. A one-use grant receipt does not imply an exactly-once side effect. |
| Rendering and parsing · `integrations/opencode/src/types.ts:9-35,114-154`, `integrations/opencode/src/components/MissionCard.tsx:96-150,190-221,441-539`, `internal/approval/server.go:1115-1168,1222-1250` | Return versioned, typed current/proposed/changed clauses, safe labels, delegation limits and expiry. Render and edit with known primitive controls in both consoles. Recompute effective diff after edits. Use the same representation in CLI and activity. | Names, descriptions and argument values may contain secrets or misleading markup. Escape and distinguish untrusted intent. Refuse approval for unknown, hidden or truncated semantics. Share golden fixtures across Go and TypeScript for exact host suffixes, paired permissions, depth-only changes and stale proposal keys. |
| Output and evidence · `internal/backend/backend.go:236-303`, `internal/mocktool/mocktool.go:180-223`, `internal/approval/activity.go:35-105` | Pair every tool with a reviewed output validator/projection, bounds, request/result correlation and redaction rules. Record request ID, tool version, decision, attempt, completion evidence and uncertainty separately. | Arbitrary text, links or structured values can leak data or carry instructions. Deny unknown output forms. For side effects, handle ambiguous transport failures and retries explicitly. Test no invocation on pre-dispatch denial and distinguish attempted calls from independently observed execution. |

**Migration check.** Preserve the current static and brokered paths as distinct modes. Version the policy file, pinned registry, canonical scope hash, stored proposals, wire types and signed vocabulary together. Either keep a bounded v1 reader with the old semantics or retire its grants and require review again. Compare old and new decisions for both lab tools, then add a third harmless fixture with a different argument shape. Require proof that new tools stay hidden until reviewed and that approval edits, denial, expiry, rotation, cascade and drift still yield the expected independent execution records.

## Line index

This lookup supplements the invariant map. It lists individual matching lines, compressing consecutive hits into inclusive ranges. It covers tracked Go, plugin source, policy configuration, agent prompts and developer harnesses. Search terms include the two operation strings and constants, scan and artifact types, grant helpers, network/target/port fields, validators, netip, CIDRs, fixtures and Datalog predicates. Comments and fixture strings are included. Service listener settings, deployment network names, documentation examples and recorded terminal captures are outside the semantic inventory. Generic sites with no such vocabulary are in the layer tables.

### Implementation, policy and prompts

| File | Matching lines |
|---|---|
| [internal/policy/policy.go](../../internal/policy/policy.go) | 18-19, 22, 29-30, 38-40, 49-50, 52-53, 58-59, 61-62, 68, 91-92, 94, 97-98, 102-103, 106-107, 109, 111-112, 115-118, 120-121, 124-125, 131, 134, 168-173, 184-186, 188-190, 195-197, 200-201, 203-204, 207, 209, 212, 214, 217, 221, 223, 227, 232-233, 238, 240, 245-246, 248-249, 251, 254, 259, 261-263, 265, 269, 271, 273, 276, 278, 280, 282-283, 288 |
| [internal/auth/capability.go](../../internal/auth/capability.go) | 24, 54, 185, 187-189, 191-192, 196-199, 201-202, 206, 209-211, 216, 476-478, 480-481, 483-485, 487-490, 492, 525-526, 541, 543-545, 550, 552-553 |
| [internal/delegation/delegation.go](../../internal/delegation/delegation.go) | 122-124, 169-171, 273-275, 279, 281-282, 286 |
| [internal/firewall/approval.go](../../internal/firewall/approval.go) | 36-38, 48, 50-52, 57, 59-61, 66, 68, 71-73, 107-109, 143-145 |
| [internal/firewall/args.go](../../internal/firewall/args.go) | 17-19, 22-23, 28-29, 32-33, 41-43, 53-55 |
| [internal/firewall/denial.go](../../internal/firewall/denial.go) | 16-18, 34-36, 38-40, 54-56, 58-60, 68-69, 71-72, 75-76, 78, 81-84, 88-89, 94-97, 100-101, 103, 106-109, 125-129, 134-135, 138-139, 147-149, 159, 162, 174-175, 177-178, 180-181, 184-186 |
| [internal/firewall/firewall.go](../../internal/firewall/firewall.go) | 314-316, 319-321, 341-342, 345, 353-354, 356, 360, 362, 366-367, 369-371, 373, 375-376, 379, 386-388, 391-393, 577-579, 584-586, 764-765, 767-769, 777-779, 796-798, 803, 805-806, 811, 836-838, 887-889, 906-908 |
| [internal/firewall/host.go](../../internal/firewall/host.go) | 37 |
| [internal/firewall/server.go](../../internal/firewall/server.go) | 55-60, 63-67, 77, 81-83, 93, 96-98, 148-149, 195 |
| [internal/strictjson/json.go](../../internal/strictjson/json.go) | 23 |
| [internal/adapter/call.go](../../internal/adapter/call.go) | 167, 266, 288, 298-301 |
| [internal/adapter/proposal.go](../../internal/adapter/proposal.go) | 25, 28-30, 32-34, 40, 42, 46-49, 51, 54, 68, 207-209, 225 |
| [internal/adapter/scope.go](../../internal/adapter/scope.go) | 14-16, 25-27, 29-30, 36-37, 39, 45-47, 49-51, 54-55, 61, 66-69, 71-73, 76, 78, 80-81 |
| [internal/approval/activity.go](../../internal/approval/activity.go) | 81, 111-115, 117-119, 121, 123, 125-127, 129-132, 134-137, 140, 144-147, 149-150, 188, 190, 218, 244-249, 251, 261, 263-264, 266-267, 269-270, 272-273, 275, 277-278, 280-281, 283, 286, 288, 291, 293, 295, 298, 300-303, 306-307, 310-311, 314, 355-357 |
| [internal/approval/presets.go](../../internal/approval/presets.go) | 25-27, 52-55, 61, 65-67, 69, 71-72, 76, 78-82, 84, 87-90, 96, 98-102, 104, 107-110, 116-118, 120-122, 124, 126, 129-131, 141-143, 145-147, 149-150, 155-158, 163-166, 171-173, 179, 181, 189, 191, 212, 214, 218, 223, 228, 230, 238, 243, 245-248, 254-256, 258 |
| [internal/approval/server.go](../../internal/approval/server.go) | 671-673, 688, 705-707, 742-744, 894, 909, 1036-1038, 1115-1116, 1121, 1125, 1132, 1140, 1162-1164, 1242-1244, 1270, 1275-1277, 1279, 1318-1320, 1354-1356, 1442-1444 |
| [internal/approval/service.go](../../internal/approval/service.go) | 158, 294, 302-304, 404, 415 |
| [internal/approval/types.go](../../internal/approval/types.go) | 52-54, 67-69, 82, 89-91, 107-109 |
| [internal/approval/validate.go](../../internal/approval/validate.go) | 57, 83, 90, 92, 98-99, 103, 105-107, 110, 114, 121, 151, 162-164, 166, 171-173, 175, 177-179, 183-185, 199-201, 204-206, 209-211, 217, 220 |
| [internal/backend/backend.go](../../internal/backend/backend.go) | 27, 239-240, 244-246, 250-251, 274-277, 281-282, 285-286, 290-292, 294, 296-297 |
| [internal/mocktool/mocktool.go](../../internal/mocktool/mocktool.go) | 3, 54-55, 59-62, 65-68, 72-74, 78-81, 85-87, 90-92, 97-100, 103, 105-111, 114-117, 162, 165-166, 168, 171, 174, 176, 201-205, 210, 215-216, 218-219, 221-222, 241 |
| [internal/labenv/labenv.go](../../internal/labenv/labenv.go) | 37-38, 41-43, 225-227 |
| [cmd/scopelock-admin/main.go](../../cmd/scopelock-admin/main.go) | 107-109, 128-130, 134, 136-137, 179-181, 236-238, 251-252, 256, 259, 262, 267, 271 |
| [cmd/scopelock-approval/main.go](../../cmd/scopelock-approval/main.go) | 127, 131 |
| [cmd/scopelock-demo/main.go](../../cmd/scopelock-demo/main.go) | 126, 128, 132, 134, 136, 140-141, 143-150, 152-154, 160, 162, 166, 168, 174, 211-212, 223-224, 226, 231, 237, 282 |
| [cmd/scopelock/main.go](../../cmd/scopelock/main.go) | 267, 808, 1152-1154, 1160, 1164-1167, 1169-1170, 1175-1177, 1191-1192, 1352-1353, 1355-1358, 1360, 1362-1363 |
| [configs/root-policy.json](../../configs/root-policy.json) | 3-5 |
| [integrations/opencode/src/components/MissionCard.tsx](../../integrations/opencode/src/components/MissionCard.tsx) | 9, 11-13, 27, 45, 49, 51, 55, 63-65, 80-82, 96-97, 99-100, 105-106, 108-109, 116, 119, 122-125, 128-129, 146-148, 193-197, 200, 203-204, 215-217, 336-337, 340-341, 344-345, 486, 492-493, 495-496, 499-500, 509-510, 512-513, 516-517, 522, 528-529, 531-532, 535-536 |
| [integrations/opencode/src/format.ts](../../integrations/opencode/src/format.ts) | 4, 11, 14, 77, 79-80, 83-85, 90, 92, 97-99, 101-105, 107-108, 116-119, 121-122, 124-125, 127-129, 132-133, 138, 144-145, 149-151, 153-154, 156-157, 245, 252-254 |
| [integrations/opencode/src/server.ts](../../integrations/opencode/src/server.ts) | 126-130, 132-133 |
| [integrations/opencode/src/types.ts](../../integrations/opencode/src/types.ts) | 10-14, 26-28, 31-33, 115-117, 148-150 |
| [.opencode/agents/port-checker.md](../../.opencode/agents/port-checker.md) | 2, 13, 17-18 |
| [.opencode/agents/scopelock.md](../../.opencode/agents/scopelock.md) | 2, 12, 20-22, 27-28 |

### Go test inputs and helpers

| File | Matching lines |
|---|---|
| [internal/policy/policy_test.go](../../internal/policy/policy_test.go) | 9-10, 14, 16-17, 25, 30, 33, 38-41, 44, 50-51, 54, 59, 65-67, 72, 81-82, 88, 93-97, 107-108, 110, 112-113, 116-118, 121-123, 129 |
| [internal/auth/capability_test.go](../../internal/auth/capability_test.go) | 31-33, 40-41, 64-65, 111-118, 120, 137, 141, 151, 164-168, 202-203, 207-208, 211-213, 218, 221-223, 232, 247, 249, 251, 254-256, 263-265, 267, 276, 279, 287, 357-358, 360, 362, 365, 379, 384, 404, 431, 438, 463, 512-513, 519-520, 522-523, 539, 585, 587, 595, 654 |
| [internal/delegation/delegation_test.go](../../internal/delegation/delegation_test.go) | 29-30, 109, 121, 125, 127, 130, 134, 162, 176-177, 193, 197-198, 200-201, 228, 236, 260, 264 |
| [internal/broker/broker_test.go](../../internal/broker/broker_test.go) | 54-56, 71-72, 78-79, 90, 117-118 |
| [internal/firewall/firewall_test.go](../../internal/firewall/firewall_test.go) | 58-60, 89-90, 92-95, 108-110, 115, 117, 120, 143, 150, 154, 158, 167, 170, 175, 178, 184, 186, 189-190, 193-194, 196-197, 199-200, 206-207, 216, 221, 236, 244, 248, 275, 277, 282-283, 293, 328-329, 336, 363, 378, 396, 417-419, 421-422, 431-434, 436-438, 446, 455-457 |
| [internal/adapter/expiry_test.go](../../internal/adapter/expiry_test.go) | 22-23, 43-44, 66, 95, 135, 138, 154, 157, 167, 194-195, 198, 204, 208, 216, 219 |
| [internal/adapter/server_test.go](../../internal/adapter/server_test.go) | 38-39, 74, 90, 92, 178-180, 182-183, 247-248, 254-255, 264, 268, 284-285, 299, 307, 324-326, 362-363, 377, 397-398, 403-404, 407-408, 431, 462-464, 468-471, 482, 487, 512, 536, 559, 579, 623, 625, 636, 653, 657, 659, 661-662, 665, 667, 669-670, 673-674, 676, 685, 712, 822, 827, 837, 866 |
| [internal/approval/activity_test.go](../../internal/approval/activity_test.go) | 24-25, 28-30, 32, 39-41, 43, 45-46, 48, 55-59, 61, 69, 125-126, 129 |
| [internal/approval/approval_test.go](../../internal/approval/approval_test.go) | 26-28, 38, 42-43, 45-46, 51-53, 58-62, 64, 68, 96-99, 101-102, 108, 112-114, 153-154, 157-158, 160-161, 190-191, 208-209, 287, 305-306, 407, 446, 630-632, 726-727 |
| [internal/approval/presets_test.go](../../internal/approval/presets_test.go) | 54, 57, 80-82, 86, 94-96, 105-107, 111, 119-121, 131, 141-143, 155-157, 170-171, 190-191, 197-198, 205-206, 212-213, 218-219, 225, 230, 233, 239, 242-243, 246-247, 251, 254-256, 262, 270-271, 289, 293, 297, 309-311, 376-378 |
| [internal/toolcontract/toolcontract_test.go](../../internal/toolcontract/toolcontract_test.go) | 70, 73, 86, 88-89, 113, 118, 121, 124, 162, 167, 170, 178, 182 |
| [internal/backend/backend_test.go](../../internal/backend/backend_test.go) | 34, 59, 65-69, 78, 90, 98, 111, 122, 132 |
| [cmd/scopelock/main_test.go](../../cmd/scopelock/main_test.go) | 248-251, 255-257, 261-263, 267-269, 413, 418 |
| [tests/integration_test.go](../../tests/integration_test.go) | 97-98, 120-121, 172, 213, 217, 221, 224, 248, 252, 255, 257, 269-274, 282-283, 285, 295-296, 303, 336, 343, 356-377, 387, 425-429, 431-434, 436, 455, 457, 459, 465-466, 488-489, 493-494, 497, 503, 514, 520, 522, 528, 539, 543, 556, 563, 574, 585, 593, 604-605, 633, 635, 637, 667, 681, 717-719, 721, 747-749, 755, 838, 858-859, 861-862, 894, 926-927, 933-934, 947-948, 966-967, 976, 978, 981, 984, 992, 1006, 1014, 1017, 1027, 1034, 1048-1050, 1056, 1069, 1088, 1093, 1103, 1114, 1118, 1122, 1131, 1134, 1166, 1202, 1259-1260, 1274-1276, 1292, 1296-1299, 1301-1302, 1311-1313, 1315, 1327, 1330-1331, 1338, 1344-1345, 1353, 1367, 1415, 1418-1419, 1433, 1436-1437, 1444, 1449, 1452-1453, 1462-1463, 1467, 1505-1506, 1520, 1529, 1549-1550, 1590-1591, 1634, 1636, 1648-1649, 1659, 1664, 1674-1676, 1679, 1682, 1685, 1696, 1701, 1711, 1715, 1719, 1727-1728, 1733-1734, 1739, 1746, 1751, 1759-1760, 1766, 1770, 1772, 1774, 1793, 1799, 1802, 1841-1843, 1863, 1885-1886, 1890, 1895, 1898, 1906-1907, 1977, 1981, 1993-1996 |

### OpenCode development harnesses

| File | Matching lines |
|---|---|
| [integrations/opencode/dev/fake_scopelock.py](../../integrations/opencode/dev/fake_scopelock.py) | 36-38, 47-48, 51-54, 56-58, 62, 71-73, 77, 81, 84, 87, 92-94, 98, 100, 103, 125, 137, 155, 157, 160, 170, 173-181, 185, 187-191, 194-195, 203-211, 323, 487-489, 491-500, 502, 504-505, 507-508, 511, 514-515, 517, 521-524, 526, 528-531, 533-534, 537-541, 543-544, 546, 553-560, 564, 573-576, 580, 595, 597, 614-616, 628, 677-680, 705, 720, 737, 748, 757-758, 763, 784-786, 805-807, 812, 814, 816, 818, 821, 823, 847-848, 852-854, 904, 909-910, 975-977, 980, 982-984, 986-988, 991, 995-996, 999-1002, 1006-1008, 1040-1042, 1063 |
| [integrations/opencode/dev/verify_e2e.py](../../integrations/opencode/dev/verify_e2e.py) | 170, 182-183, 447-449, 452, 458, 466, 482, 491, 494, 500-501, 506, 508, 511, 519-520, 527, 540, 546, 561, 589, 627, 634 |
| [integrations/opencode/dev/verify_real_gateway.py](../../integrations/opencode/dev/verify_real_gateway.py) | 7-8, 242, 247-248, 252, 257, 263, 265-266, 271, 274, 284-285, 288, 294, 317, 342, 349 |

## Summary

1. ScopeLock derives both tool rights from three lists that recur across signing, enforcement, approval and display.
2. Signed checks restrict each call, while the broker enforces exact session ownership and ancestry.
3. Pins protect advertised definitions. New tools also need reviewed argument and result semantics.
4. Expansion cards can understate new host–port combinations and delegation depth. Preserve complete clauses in the diff.
5. The socket-free run passed 104 cases. Sandbox restrictions left 54 listener-dependent cases for source review only.
