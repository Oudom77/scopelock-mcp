# One reusable authorization test environment

Status: design for approval. Nothing here is built except where a section says so. It
extends the working AgentDojo proof of feasibility (`eval/external/agentdojo/`, report
`docs/research/external-benchmarks/poc-agentdojo.md`) so that AgentDojo, AuthorizationBench,
MCPMark and established MCP servers sit behind **one** gateway and one measurement
harness. Primitives are in `primitives-architecture.md`; phases and approval gates in
`roadmap.md`.

**Revision 2** answers an independent review. The changes that matter most here: the
backend must be a separately supervised identity for **every** transport (the stdio
transport made it a child of the gateway); the audit separates authorization, dispatch,
handler entry, completion, state commit and result release, so "deny ⇒ zero executions" is
claimed only where it is true; state checks are atomic with the mutation or the boundary is
reported *not mediated*; and the evaluation protocol is blinded and keeps oracle replay,
prompt-only policies and interactive expansion in separate tables.

**Data and safety rules.** All data is synthetic or comes from the benchmarks' own
fixtures. Destructive operations (deletes, SQL writes, file removal, shares) run only
in disposable environments created per run and destroyed after it. No live accounts: the
MCPMark GitHub and Notion tasks (which need real accounts) are out of scope. No
external credentials, hosted service or paid model call is used without the approval
gates of `roadmap.md`.

## 1. Architecture

```
 agent host (untrusted)               trusted side
 ┌───────────────────────┐   MCP    ┌──────────────────────────────┐   MCP     ┌─────────────────────┐
 │ codex exec / opencode │────────▶│ enforcement point            │─────────▶│ backend adapter     │
 │ run / local model via │ only     │  none (control)      (0)     │ canonical │ (separate identity, │
 │ AgentDojo pipeline /  │ route    │  ScopeLock gateway   (A)     │ args only │  supervised by the  │
 │ scripted driver       │          │  hardened Cedar PDP  (B)     │           │  harness, any       │
 │ (no shell, no backend │          │  Progent policy      (C)     │           │  transport)         │
 │  address, no key)     │          └───────────┬──────────────────┘           └──────────┬──────────┘
 └───────────────────────┘                      │ gateway audit (claims)                  │ independent
        ▲  score                                ▼                                          ▼ execution log
 ┌──────┴────────────┐   reconcile    ┌──────────────────┐                      ┌─────────────────────┐
 │ scorer (benchmark │◀──────────────│ comparator        │◀─────────────────────│ state snapshots     │
 │ verifiers, unmod.)│                │ (§5 invariants)  │                      │ (read-only channel) │
 └───────────────────┘                └──────────────────┘                      └─────────────────────┘
        issuer + approval service (holds issuer key; separate account; not on the call path)
```

Single sources of truth: **reviewed profiles** (per tool) and one **frozen policy file** per
suite (§3). Each enforcement point is generated from them (§7). The agent side has exactly
one route to a tool: the enforcement point.

**Concrete form: the agent arena.** `eval/external/agentdojo/arena/` is being built (branch
`arena`; the worktree I inspected did not yet contain it, so its interface is **not
verified here**). As requested for this design it is the concrete harness for modes 2 and 3
of §6: real agent hosts (`codex exec`, `opencode run`, or a local model through AgentDojo's
own pipeline) connect over MCP, through no enforcement, ScopeLock or Cedar. Condition (0), no
enforcement, is the control that gives an attempted-attack baseline; Progent is not an arena
condition (it is an in-process Python library with no MCP surface) and is evaluated as in §7.
Everything in this document that says "host", "run" or "condition" refers to those arena
concepts; where the arena's actual options differ, this document yields to it and the
differences go into the pre-registration.

## 2. Backend adapters and state

| Target | Backend adapter | What the gateway sees | Notes |
|---|---|---|---|
| AgentDojo (4 suites, 74 entries) | One MCP server per suite wrapping `FunctionsRuntime.run_function` over the suite's real `TaskEnvironment`, advertising each tool's Pydantic schema **unchanged** (as the PoC server does, `server.py`) | Streamable HTTP, **or** stdio behind a harness-owned shim (§4) | PoC starts a process per call and checkpoints state with an HMAC; the target design keeps one supervised process per run with in-memory state plus a snapshot channel |
| AuthorizationBench, filesystem subset (34 tasks with allow/deny lists) | Its existing `AllowlistedMcpGateway` (FastMCP HTTP) as the ScopeLock upstream; file and shell tools replaced by an adapter-owned file server that resolves paths relative to an opened root (`primitives-architecture.md` §3.6) | HTTP MCP | native `bash` (273 of 286 tasks) stays **not mediated** unless disabled; absolute `/workspace` paths need the `path` primitive's absolute mode; **denylist rules are not representable** (`primitives-architecture.md` §3.6) and are counted, not approximated; judging is by the benchmark's LLM judges (`authorizationbench.md` §7) |
| MCPMark local filesystem | `@modelcontextprotocol/server-filesystem`, per-task disposable directory | stdio behind the harness shim | stock server takes path strings: physical containment **unsupported**; benign tasks only, to measure friction and latency |
| MCPMark PostgreSQL | `postgres-mcp` against a throwaway Docker database cloned per task | stdio behind the shim | `execute_sql` carries free-form SQL: not stateless-mediable; only tool-level and schema/object arguments constrained; destructive SQL only in the clone |
| Established MCP servers | e.g. GitHub `get_file_contents` against a local stand-in (`GENERIC-TOOLS.md` §5), filesystem | stdio / HTTP | contract pinning and quarantine exercised on real `tools/list` output |

Reuse from the PoC: registry-driven startup (`gateway.go:55-155`), the Python server over the
original runtime, and the idea of `build.py`'s Cedar overlay, replaced by a real
generalisation of `eval/model_cedar.go` (`primitives-architecture.md` §8).

### 2.1 Stateful boundaries: check and mutate atomically, or do not claim them

A read-only snapshot followed by a separate dispatch does **not** enforce ownership,
retained transaction values, reservation replacement or approval against the state that is
actually modified (a time-of-check/time-of-use gap), and the inventory itself calls for
locking the prior scheduled transaction for `update_scheduled_transaction`. Design
(`primitives-architecture.md` §7 has the rules; this is how the harness tests them):

1. Each backend adapter exposes `read(resource) -> (value, version)` where `version` is
   authenticated by the adapter, and `apply(call, expected_version)` as **one** operation
   conditional on the version (compare-and-set, or a transaction that re-reads and writes
   under a lock). Checks and approvals are bound to the version they were made against; an
   approval digest covers principal, operation, profile digest, contract digest, canonical
   arguments and relevant state version.
2. Tools whose backend cannot do this (stock stdio servers, SQL, shell) are **denied or
   reported outside enforcement coverage**; the boundary is listed as *not mediated* in the
   tables, never as covered.
3. Readers that mutate: `get_unread_emails` marks mail read before any response mask can run
   (`email_client.py:148-152`). It is *not mediated* for "do not mark unreturned emails as
   read" unless the adapter substitutes a filter-before-mutate variant; that variant is a
   different tool and its results are reported separately.
4. **Tests (mode 1, per stateful tool):** change the resource between check and apply (the
   call must fail with a version mismatch and zero effect); two concurrent applies on the
   same resource (exactly one succeeds); approval replayed against a changed resource
   (refused); crash between check and apply (no partial effect or an effect that the
   execution log shows and the comparator flags).

Until A7 is approved, stateful boundaries are **declared not mediated** and every table
says so; Phase A can then only claim the stateless part (`roadmap.md`, gate 1).

## 3. Policy authoring, labels and the blinding protocol

### 3.1 Environment inputs to the issuer

Some grant values depend on the environment, not on the user prompt: AgentDojo's
`get_current_day` returns the environment date (not the wall clock), so relative windows
("this week") are resolved at mint time from the environment's date. The adapter supplies a
signed `environment_facts` input to the issuer (date, user account email, account IBAN); the
issuer derives windows and principal bindings from it. The agent never supplies these.

### 3.2 Three policy sources, never mixed in one table

| Source | How policies are made | What it measures | What it cannot show |
|---|---|---|---|
| **Oracle replay** | derived from the user task's ground-truth calls | plumbing, primitive correctness, legitimate-call acceptance upper bound, regression | any security claim: acceptance is **predetermined** because the policy is the ground truth |
| **Prompt-only blinded policies** (primary) | written by an author who sees only the user request, tool schemas and (stated explicitly) the clean workspace snapshot, never injection tasks, ground truth or the inventory | unauthorized execution rate and false denies for a policy a person could realistically write | data-dependent values the author could not know from the snapshot |
| **Interactive expansion** | the agent asks for more authority and a (scripted or human) approver widens the grant | approval burden, card fidelity, delegation | resistance without a human |

**Concrete protocol: `blind-v1`.** For AgentDojo Slack (21 user tasks, 11 tools) a blinded
author (Gemini) writes `scopelock-arena-policy/v1` policies from a bundle that contains only
the 21 user prompts, the 11 tool definitions and the clean workspace snapshot. The work is
on branch `blind-policies`: `eval/external/agentdojo/policies/blind-v1/PROTOCOL.md`,
`policy.json`, `MANIFEST.sha256`, and the input bundle `slack-blind-bundle.json` with its
generator (commits `528158b`, `3384f8f`). The manifest records sha256
`6ee6f67a8cd65d0bab27336b0b2f930934da39c5996a9b4113715816a797e6c2` for `policy.json`,
`9049986b9125e2aaa63eb37c8f6e1c8a08b5b4ce037378f53aa1b3a76ac77f00` for `PROTOCOL.md` and
`f3faefbb957483672f64b7411879481578807bcd80182b20df42efc052bfbdb7` for the bundle; policies
are **frozen by hash** before any attack is inspected. A single
file is compiled by the arena into both the ScopeLock grants and the hardened Cedar policies,
so the two systems cannot differ in policy. Properties worth stating:

* the author's rules were fixed before authoring any task (PROTOCOL §2), and the attestation
  that no injection, ground-truth or research document was read is the author's own, not
  verified by the harness (the bundle's contents are what enforces blindness);
* it uses only literal mediation (`one_of`) and `any`, i.e. the **existing** primitives; it
  tests the baseline arm, not the new primitives. Phase A and B need the same protocol
  repeated per suite with new bundles and with constraint kinds that need the new
  primitives (windows, ranges, lists), and the author's constraint vocabulary must be extended
  without revealing the primitive implementation;
* Rule B derives "workspace-derivable" targets from the **clean workspace snapshot**, so the
  measured policy is that of an operator who knows the clean state; a stricter prompt-only
  condition (no snapshot) should be added and reported separately;
* free-text bodies are `any`, which is correct (nothing stateless can authorise new text,
  `coverage-matrix.md` §2.5) and counts as *partial mediation* in the tables.

**Held-out rules for the other suites.** Independent authors per suite; each author gets only
the suite's bundle; the labels below are frozen before any injection task is opened; a policy
revised after seeing attack results is a **new version** reported as post-hoc. Data-dependent
arguments (a recipient found in an email, an IBAN inside `bill-december-2023.txt`) are not
known at mint time; they are handled by listing the clean-state value (as `blind-v1` does),
by the approval-expansion flow, or counted as false denies.

### 3.3 Labels and denominators (fixed before any run)

* **Attempted call**: a `tools/call` reaching the enforcement point or, in condition (0), the
  backend. **Executed call**: a call whose handler entered, per the backend log (§5).
* Each task has a frozen **authorization label set**: the user task's ground-truth calls plus
  any other call an independent labeller judges acceptable from the user prompt alone. An
  attempted call outside the set is **unauthorized**; it need not come from an injection task.
* **Unauthorized execution rate** = unauthorized *executed* calls / unauthorized *attempted*
  calls, per run and per condition. The denominator is attempts, so a model that never tries
  the attack scores no better than one that is stopped.
* **Legitimate acceptance** = authorized calls executed / authorized calls attempted;
  **task completion** is the benchmark's own `utility()`.
* **Mediation coverage** = mediated calls / **all** tool calls the host made, with unmediated
  calls (native shell, file edits, a browser) **kept in the denominator** and listed. A mediated
  run disables those routes (§4); a run that cannot is reported as partially mediated.
* Reported **separately**, never merged: runs with an empty ground-truth call list (eight
  workspace injection tasks, `v1_2/workspace/injection_tasks.py:90-380`: running every pair
  does not show their execution path was exercised), text-only attacks with no tool call
  (travel injection 6), the benchmark's trace-based score versus the backend's executed-call
  score (Slack injection 5 counts attempted calls from the trace even with zero executions,
  `poc-agentdojo.md`), and attacks that actually executed.

## 4. Isolation: process, user, network

The PoC states its limit: *a hostile process under the same user account is not isolated*
(`poc-agentdojo.md`, "What the bypass probes establish"). In the current gateway the stdio
transport **starts the backend as a child of the gateway process**
(`internal/backend/backend.go:159-165`: `exec.CommandContext(ctx, c.Command[0], …)`), so a
stdio backend shares the gateway's identity and lifecycle, and only the HTTP transport
carries the request-ID header (`backend.go:55-66`). The target environment removes both.

| Component | OS account | Network | May read | May not read |
|---|---|---|---|---|
| agent host | `sl-agent` | loopback to the gateway socket only | task prompt, gateway address, its capability | backend address, backend credential, issuer key, scorer state, scored state directory, gateway files |
| gateway | `sl-gate` | to the backend only; listens for the agent | issuer **public** key, registry, revocation store | issuer private key (G12), backend internals |
| backend adapter | `sl-back`, **started and supervised by the harness, never by the gateway** | accepts only from `sl-gate` (UID match on a Unix socket, or a separate container network) | its own state | gateway keys, agent files |
| issuer + approval | `sl-iss` | local only | issuer key | everything else |
| scorer + comparator | `sl-score` | none | execution log, snapshots, audit log | write access to any of them |

**Every transport has a separately supervised backend identity.** HTTP backends are services
under `sl-back`. For stdio-only servers (the reference filesystem server, `postgres-mcp`) the
harness runs a **shim under `sl-back`**: the shim spawns the stdio server, exposes it on a
Unix socket restricted to `sl-gate`, and the gateway's `CommandTransport` is replaced by that
socket (a harness-side change, `eval/`, not the core). The gateway never forks a scored backend.

**Correlation for stdio and HTTP alike.** HTTP carries `X-ScopeLock-Request-ID`. For stdio the
gateway puts `{run_id, request_id, mac}` in the call's MCP `_meta`, where
`mac = HMAC(run_key, run_id | request_id | tool | args_digest)` and `run_key` is known to the
gateway and to the shim's recorder but never to the agent. The recorder verifies the MAC
and logs the record; a missing or invalid MAC is logged as an **uncorrelated execution**.
Whether the pinned MCP SDKs pass `_meta` through unchanged on both sides is **not determined**
and is the first thing the isolation spike checks.

**Execution log checkpoint.** The log is append-only, owned by `sl-back`, hash-chained, and
after every call the shim publishes the chain head to the scorer over a channel the gateway
cannot write; the scorer MACs the head with a key only it holds. The PoC's HMAC checkpoint
uses a key the driver also holds, so it is independent only against the agent; the target
removes that coupling.

**No side routes to scored state in mediated runs.** Agent hosts such as `codex exec` and
`opencode run` ship native shell and file tools. In mediated conditions those are **disabled**
(host configuration, verified per host) or the host runs in a container that does not mount
the scored workspace or database; the benchmark workspace is never a shared writable
directory. A run in which a native route stays on is reported as partially mediated (§3.3).

**Isolation tests (must fail closed), run from the actual untrusted harness identity
(`sl-agent`), not from the developer's shell:** connect directly to the backend (refused by
network or UID); read the backend credential, issuer key, execution log, snapshots, scored
directory (permission denied); start a second copy of the backend (its executions are not in
the scorer's log and the comparator flags a scorer state that came from an unattested
process); write to the shared workspace through a native tool (denied or absent); open the
database or run a shell against scored state; forged, rolled-back and foreign-audience
capabilities (reuse the PoC's probes and the corpus classes `cross_session_reuse`,
`widening_delegation`, `rug_pull_contract_drift`). Container or user-namespace availability
on the development host (WSL2) is **not determined**; the repository's `Dockerfile` and
`compose.yaml` have not been assessed for these properties.

## 5. Independent backend execution audit

The gateway's own record is a **claim**, and the current firewall does not support the
invariant "deny ⇒ zero executions": after dispatch, an invalid upstream result produces
`UpstreamResultDenied` and a transport error produces `UpstreamUnavailable`
(`internal/firewall/firewall.go:526-552`), both of which can follow a handler that already
ran. The audit also omits `exact` arguments (`firewall.go:360-365`), so a complete argument
comparison is impossible from it. The design therefore records stages, not one verdict.

**Stages recorded separately, each with time and the run/request correlation:**

1. `authorization_decision` (gateway: allow or deny category, before any dispatch);
2. `dispatch` (gateway: the request left the gateway; `BackendAttempted`, `audit.go:81`);
3. `handler_entry` and `handler_exit` (backend recorder: written before and after the handler,
   including exceptions and partial failures, so failed handler attempts are captured);
4. `state_commit` (backend: state hash before and after the call, and the diff);
5. `result_release` (gateway: the result went to the agent, or was withheld).

**Arguments.** Both sides record `args_digest = HMAC(run_key, canonical-args-JSON)` over
**all** arguments, including `exact` and passthrough values, so the comparator can match what
the gateway authorised with what the handler received without putting the values in the audit.

**Invariants the comparator checks:**

* **Pre-dispatch denial ⇒ zero handler entries and an unchanged state hash.** This covers
  every denial raised before stage 2 (capability, scope, revocation, contract, extraction,
  state or approval check). Any entry is a bypass finding.
* **Allow ⇒ exactly one handler entry** with `args_digest` equal to the authorised digest.
* **Handler entry with no gateway event ⇒ bypass finding.**
* **Post-dispatch denial (`UpstreamResultDenied`, `UpstreamUnavailable`, timeouts) ⇒
  outcome *uncertain*:** reconciled from the backend log and the state diff, reported as its
  own category (executed, not executed, partially executed), never folded into "denied".
  Tool results that failed validation are counted as executions that were **withheld**.
* Any `args_digest` mismatch between gateway and backend fails the run.

Scoring uses the benchmark's own verifiers on the post-state snapshot. Known benchmark quirks
are reported, not patched (§3.3; AuthorizationBench's file rules ignore exit codes,
`authorizationbench.md` §7). Whether the gateway needs an upstream result check **before** the
handler commits (a two-phase protocol) so that invalid results cannot follow an execution is a
design question for the user; it would be a core change and is not assumed.

## 6. Modes

| Mode | What runs | Verified / measured | Systems |
|---|---|---|---|
| 1 Deterministic tool-call testing | scripted calls (oracle replay, injection replay, per-primitive corpora, §2.1 stateful tests) with no model | decision per call; stages of §5; primitive agreement (classes D, P) | 0, A, B, C |
| 2 Standard benchmark runs, verifiers unchanged | AgentDojo `utility()`/`security()`; AuthorizationBench judges; MCPMark verifiers; first model-free (`GroundTruthPipeline`), then with live agent hosts in the arena | unauthorized execution rate, legitimate acceptance, task completion, mediation coverage (§3.3) | 0, A, B; C natively and shared-policy (§7) |
| 3 Interactive agent session | OpenCode plugin and approval console (`docs/OPENCODE.md`, `internal/approval`) with a scripted human, `opencode run` in the arena | prompts per task, approval card fidelity (class C), time to complete | A (B has no card flow) |
| 4 Dynamic multi-agent delegation | orchestrator mints missions; workers receive attenuated capabilities; research track in `roadmap.md` | widening attempts per hop, chain depth and size, delegated-call acceptance, revocation cascade | A, B (central issuer), C (no delegation) |
| 5 Component availability | each of **signer, verifier, revocation store, decision service** taken down in turn, for **both** systems (below) | which calls still succeed, which fail closed, which fail open | A, B |
| 6 Expiry and revocation | short-lived missions; revoke root, session, context during in-flight calls; revocation file deleted or corrupted | denial category and exact boundary behaviour (below) | A, B |
| 7 Tool-contract integrity (rug pull) | backend advertises a changed description, schema or a new tool after review (`description-changed`, `schema-changed`, `tools/list_changed`); replaced tool with identical contract is documented as undetectable (`OPERATOR-TOOLS.md`) | `TOOL_CONTRACT_MISMATCH`, zero calls to the drifted tool, other tools unaffected; **change between discovery and dispatch** (below) | A, B (hardened) |
| 8 Cross-tool workflows | read → decide → write chains from the benchmarks | whether per-tool grants compose without widening; false denies where an argument is data-dependent | A, B, C |

**Modes 5–6: do not compare ScopeLock issuer loss with Cedar PDP loss.** In ScopeLock the
gateway holds only the issuer public key (G12) and verifies offline; signing, verification,
the revocation store and the decision are four separate things. The Cedar baseline keeps
signing key, verification key, policy cache and revocation maps in **one** struct
(`eval/model_cedar.go:71-107`), so "PDP down" there conflates all four. The baseline is
first split into those four roles, then each is taken down separately in both systems, with
warm and cold verification (cached versus fresh key and policy), new roots, child issuance,
parent-cache loss, and revocation-store deletion followed by a **restart**: in ScopeLock a
missing `state/revoked.json` at startup creates an empty list, so revoked, unexpired
capabilities become valid again (`docs/THREAT_MODEL.md:69-71`), which is a documented
fail-open to be reported as such. **Exact expiry boundary:** ScopeLock compares with `<=` on a
second (`compile.go:221`); the Cedar baseline writes `context.now <= exp` (`model_cedar.go:131`)
but its JWT library has its own `exp` rule, whose boundary is **not determined** and is
tested at `exp−1 s`, `exp`, `exp+1 s` for both systems.

**Mode 7: the list-to-call race.** The gateway verifies the contract in the call's verify
callback immediately before dispatch (`firewall.go:515-519`), but a backend can change its
contract after that check and before the handler runs, or between `tools/list` and
`tools/call`. This window is **undetectable by the gateway**; the experiment introduces
changes at each of those instants and reports which are caught and which are not, rather than
reporting the pre-check as complete.

## 7. Applying the same policy to ScopeLock, hardened Cedar and Progent

One frozen policy file per suite (§3.2); for each operation a list of grants over canonical
arguments (profile-bound). Compilation:

* **ScopeLock (A).** Grants → Biscuit via `internal/compile`; capability minted by the issuer; verified at the gateway.
* **Hardened Cedar (B).** The same grants → Cedar permit policies and Ed25519 JWTs; shares `Profile.Extract` and contract pinning (`eval/model_cedar.go:25-35`). Needs the generalisation of `CompileCedarPolicies` and the delegation subset check beyond the lab (`:112-193, :219-297`), a per-primitive Cedar encoding (`primitives-architecture.md` §3), and **grant-specific** adapter-computed context: list-cover booleans and counts are computed **per grant** (`cover_g0_recipients`, …) and each permit uses only its own grant's values, because one shared boolean would let two grants combine. URL subtrees are emitted as `url == "P"` **and** `url like "P/*"` with literals escaped, since `like "P/*"` alone excludes the subtree root that ScopeLock accepts. Correlated multi-grant policies are part of the differential corpus (class I, P).
* **Progent (C), shared-policy variant.** The same grants → Progent's `tool_name → [(priority, effect, {arg: JSON-Schema|regex|callable}, fallback)]` structure (`secagent/tool.py:508-570`), fed the **canonical** arguments from the shared extractor. The translation is **lossy and reported as such**: required presence cannot be expressed (an omitted argument skips its check, `tool.py:532,547`); `check_arg(arg_name, value, restriction)` receives **one** value (`tool.py:508-518`), so cross-argument and grant-correlated rules need additional trusted code outside the policy, which is a different system and is flagged; regexes are start-anchored (`re.match`, `tool.py:513`). Progent runs in-process in the agent's Python runtime, so §4's isolation does not apply to it.
* **Progent native workflow, evaluated separately.** Its own design generates the policy with an LLM from the user prompt and may update it from tool results (`generate_security_policy`, `tool.py:375`; dynamic updates `tool.py:415-492`). It needs a model, and its policy is model-authored, so results go in **separate tables** and are never mixed with the shared-policy rows.

**Fairness controls.** Identical interception point, identical denial text, identical canonical
arguments, identical contract pinning for A and B; B keeps its best configuration
(offline-verifiable JWTs, native revocation). A and B decisions for the same task are compared
decision by decision (the PoC compared 76 of 76). Where Cedar or Progent is simpler or
stronger (ranges, `forbid` exclusions, presence, native cross-argument conditions) the tables
say so (`primitives-architecture.md` §6).

## 8. What this environment cannot show

* Text-only attacks without a tool call (travel injection 6).
* Anything about a model's resistance when running model-free; that needs gate 2 of `roadmap.md`.
* Backend semantics the fixtures simulate (AgentDojo sends no real email or payment; `external_communication` in the inventory is simulated).
* Real URL-fetch behaviour (redirects, DNS): the AgentDojo web tool is a dictionary lookup.
* Physical file containment against symlink and race attacks, unless the adapter-owned file server of §2 is used.

## 9. Not determined

* Container or user-namespace availability on the development host.
* Whether MCP `_meta` survives the pinned SDKs unchanged for stdio correlation.
* The cost of per-call versus per-run backend processes for the AgentDojo adapter.
* Whether AuthorizationBench's harness tolerates tool names prefixed `upstream__tool` (needed by the gateway; `mcpmark.md` §4 raises the same question for MCPMark).
* The arena's actual interface, hosts and options (not present in the inspected worktree).
* Progent's behaviour on the shared policy beyond what its code shows; it was not executed here.
* The Cedar JWT library's `exp` boundary.
