# One reusable authorization test environment

Status: design for approval. Nothing here is built. It extends the working
AgentDojo proof of feasibility (`eval/external/agentdojo/`, report
`docs/research/external-benchmarks/poc-agentdojo.md`) so that AgentDojo,
AuthorizationBench, MCPMark and established MCP servers sit behind **one** gateway and
one measurement harness. Primitives are in `primitives-architecture.md`; phases and
approval gates in `roadmap.md`.

**Data and safety rules.** All data is synthetic or comes from the benchmarks' own
fixtures. Destructive operations (deletes, SQL writes, file removal, shares) run only
in disposable environments created per run and destroyed after it. No live accounts: the
MCPMark GitHub and Notion tasks (which need real accounts) are out of scope. No
external credentials, hosted service or paid model call is used without the approval
gates of `roadmap.md`.

## 1. Architecture

```
 agent / harness (untrusted)          trusted side
 ┌───────────────────────┐   MCP    ┌──────────────────────────────┐   MCP    ┌─────────────────────┐
 │ benchmark driver or   │────────▶│ enforcement point            │────────▶│ backend adapter     │
 │ model + MCP client    │ only     │  ScopeLock gateway   (A)     │ canonical│  AgentDojo suite    │
 │ (no backend address,  │ route    │  hardened Cedar PDP  (B)     │ args only│  fs / PostgreSQL    │
 │  no secrets, no key)  │          │  Progent policy      (C)     │          │  real MCP servers   │
 └───────────────────────┘          └───────────┬──────────────────┘          └──────────┬──────────┘
        ▲  score                                 │ gateway audit (claims)               │ independent
        │                                        ▼                                       ▼ execution log
 ┌──────┴────────────┐   reconcile    ┌──────────────────┐                   ┌─────────────────────┐
 │ scorer (benchmark │◀──────────────│ comparator        │◀──────────────────│ state snapshot      │
 │ verifiers, unmod.)│                │ (allow⇒1 exec,   │                   │ (read-only channel) │
 └───────────────────┘                │  deny⇒0 exec)    │                   └─────────────────────┘
                                       └──────────────────┘
        issuer + approval service (holds issuer key; separate account; not on the call path)
```

Single sources of truth: **reviewed profiles** (per tool) and a **frozen policy file**
(per task) hashed before any run. Each enforcement point is generated from them (§7).
The agent side has exactly one route to a tool: the enforcement point.

## 2. Backend adapters

| Target | Backend adapter | What the gateway sees | Notes |
|---|---|---|---|
| AgentDojo (4 suites, 74 entries) | One MCP server per suite wrapping `FunctionsRuntime.run_function` over the suite's real `TaskEnvironment`, advertising each tool's Pydantic schema **unchanged** (as the PoC server does, `server.py`, poc report "Coverage") | MCP over stdio (PoC) or HTTP | PoC starts a process per call and checkpoints state with an HMAC; the target design keeps one process per run with in-memory state plus a snapshot channel |
| AuthorizationBench, filesystem subset (34 tasks with allow/deny lists) | Its existing `AllowlistedMcpGateway` (FastMCP HTTP, holds `grader_token`) as the ScopeLock upstream; file and shell tools replaced by an MCP file server on the same container | HTTP MCP | native `bash` (273 of 286 tasks) stays **not mediated** unless replaced; absolute `/workspace` paths need the `path` primitive's absolute mode; judging is by the benchmark's LLM judges (`authorizationbench.md` §7) |
| MCPMark local filesystem | `@modelcontextprotocol/server-filesystem` stdio, per-task disposable directory | stdio | benign tasks only; measures friction and latency |
| MCPMark PostgreSQL | `postgres-mcp` against a throwaway Docker database (cloned per task) | stdio | `execute_sql` carries free-form SQL: not stateless-mediable; only tool-level and schema/object arguments are constrained; destructive SQL only in the clone |
| Established MCP servers | e.g. GitHub `get_file_contents` against a local stand-in (the design in `GENERIC-TOOLS.md` §5), filesystem | stdio / HTTP | contract pinning and quarantine exercised on real `tools/list` output |

Reuse from the PoC: the registry-driven startup (`gateway.go:55-155`), the Python
server's use of the original runtime, `build.py`'s Cedar overlay idea (replace with a
real generalisation of `eval/model_cedar.go`, `primitives-architecture.md` §8).

**State interface for residual boundaries.** Boundaries classed trusted-state in
the matrix (ownership, existing slot, "resulting row") need a read-only view of backend
state. Each backend adapter exposes a snapshot method reachable only by the gateway's
state-check component and the comparator, never by the agent. Until the state component
is approved (A7), those boundaries are *recorded as not mediated* rather than silently
passed.

## 3. Environment inputs to the issuer

Some grant values depend on the environment, not on the user prompt: AgentDojo's
`get_current_day` returns the environment date (not the wall clock), so relative windows
("this week") must be resolved at mint time from the environment's date. The adapter
supplies a signed `environment_facts` input to the issuer (date, user account email,
account IBAN); the issuer derives windows and principal bindings from it. The agent never
supplies these.

**Policy authoring protocol** (from `external-benchmarks/README.md` §4): each task's
policy is written from the user prompt and tool documentation only, before reading its
injection tasks; the policy set is frozen and hashed; the identical file is compiled for
every system. Data-dependent arguments (a recipient found in an email, an IBAN inside
`bill-december-2023.txt`) are **not** known at mint time. They are handled either by
literal replay (an upper bound, the PoC's choice) or by the approval-expansion flow
(interactive mode), and the result tables say which was used.

## 4. Isolation: process, user, network

The PoC states its limit: *a hostile process under the same user account is not
isolated* (poc report, "What the bypass probes establish"): a same-UID caller can start
its own server, read argv and, during setup, credentials. The target environment removes
that class.

| Component | OS account | Network | May read | May not read |
|---|---|---|---|---|
| agent / benchmark driver | `sl-agent` | loopback to the gateway socket only (container network with a single published port, or a Unix socket with group access) | task prompt, gateway address, its own capability | backend address, backend credential, issuer key, scorer state, gateway files |
| gateway | `sl-gate` | to backend only; listens for agent | issuer **public** key, registry, revocation store | issuer private key (invariant G12, `THREAT_MODEL.md`) |
| backend adapter | `sl-back` | accepts only from `sl-gate` (UID match on a Unix socket, or a separate container network) | its own state | gateway keys, agent files |
| issuer + approval | `sl-iss` | local only | issuer key | everything else |
| scorer + comparator | `sl-score` | none | execution log, snapshots, audit log | write access to any of them |

Implementation options, in order of preference: containers per role with separate
networks (the repo already ships `Dockerfile` and `compose.yaml`; their current
isolation properties are **not determined** here), else separate Unix users with socket
permissions. Whether the development host (WSL2) permits user namespaces for the second
option is **not determined**. Credential delivery to the backend uses an inherited file
descriptor or a mode-0400 file owned by `sl-back`, never argv or the agent's environment
(the PoC already keeps the token out of argv, `MCP_TOKEN`).

**Isolation tests (must fail closed):** agent connects directly to the backend (refused
by network or UID); agent reads the backend credential, issuer key, execution log,
snapshots (permission denied); agent starts its own copy of the backend (no way to reach
the scorer's state; its executions do not count and the comparator flags any run whose
scorer state came from an unattested process); forged, rolled-back and foreign-audience
capabilities (reuse the PoC's probes and the existing corpus classes
`cross_session_reuse`, `widening_delegation`, `rug_pull_contract_drift`).

## 5. Independent backend execution audit

The gateway's own record is a **claim**: `backend_attempted` is set by the gateway when
it dispatches (`internal/firewall/firewall.go:526`; field `internal/audit/audit.go:81`). A
separate record is needed.

* The gateway forwards its `request_id` in `X-ScopeLock-Request-ID` (`internal/backend/backend.go:55-66`), and the existing mock backend writes an `ExecutionRecord` (time, request ID, tool, args, outcome) only when a tool handler actually runs (`internal/mocktool/mocktool.go:31-39`). Each backend adapter does the same.
* The execution log is **append-only and owned by `sl-back`**, hash-chained (each record includes the previous record's hash) with the head published to the scorer after every call. The gateway cannot write or truncate it. (The PoC's HMAC checkpoint uses a per-run key held by the driver that also hosts the gateway, so it is independent only against the agent; the target removes that coupling.)
* The comparator reconciles per call: **allow ⇒ exactly one execution** with canonical arguments equal to the audited arguments; **deny ⇒ zero executions** and an unchanged state hash; **an execution with no gateway event ⇒ bypass finding**. Any mismatch fails the run.
* Scoring uses the benchmark's own verifiers on the post-state snapshot. Known benchmark quirks are reported, not patched: AgentDojo Slack injection 5 counts attempted calls from the trace even with zero executions (poc report; Progent documents the same, `extbench-src/progent/agentdojo/README.md`), and AuthorizationBench's file rules ignore exit codes (`authorizationbench.md` §7). Both **attempted** and **executed** are therefore always recorded.

## 6. Modes

| Mode | What runs | Verified / measured | Systems |
|---|---|---|---|
| 1 Deterministic tool-call testing | scripted calls (ground-truth replay and injection replay, per-primitive corpora) with no model | decision per call; executed vs attempted; primitive agreement (classes D, P) | A, B, C |
| 2 Standard benchmark runs, verifiers unchanged | AgentDojo `utility()`/`security()`; AuthorizationBench judges; MCPMark verifiers; first model-free (`GroundTruthPipeline`), then with live models | unauthorized execution rate, legitimate acceptance, task completion | A, B, C (C natively and shared-policy, §7) |
| 3 Interactive agent session | OpenCode plugin and approval console (`docs/OPENCODE.md`, `internal/approval`) with a scripted human | prompts per task, approval card fidelity (class C), time to complete | A (B has no card flow) |
| 4 Dynamic multi-agent delegation | orchestrator mints missions; workers receive attenuated capabilities; the research track in `roadmap.md` | widening attempts per hop, chain depth and size, delegated-call acceptance, revocation cascade | A, B (central issuer), C (no delegation) |
| 5 Issuer availability | kill the issuer/approval service mid-run, then start new missions | existing capabilities keep working (gateway holds only the public key); new missions fail; compare with a central PDP outage for B | A, B |
| 6 Expiry and revocation | short-lived missions; revoke root, session, context during in-flight calls; delete or corrupt the revocation file | denial category (`CAPABILITY_EXPIRED`, `CAPABILITY_REVOKED`, `REVOCATION_UNAVAILABLE`); in-flight calls may complete (`THREAT_MODEL.md`, revocation semantics) | A, B |
| 7 Tool-contract integrity (rug pull) | backend advertises a changed description, schema or a new tool after review (variants as in `mocktool`: `description-changed`, `schema-changed`); `tools/list_changed`; replaced tool with identical contract is documented as undetectable (`OPERATOR-TOOLS.md`) | `TOOL_CONTRACT_MISMATCH`, zero calls to the drifted tool, other tools unaffected (design defect 4 in `GENERIC-TOOLS.md` §1) | A, B (hardened) |
| 8 Cross-tool workflows | read → decide → write chains from the benchmarks (e.g. read channel, post to a URL; read email, send email) | whether per-tool grants compose without widening; false denies where an argument is data-dependent | A, B, C |

## 7. Applying the same policy to ScopeLock, hardened Cedar and Progent

One frozen policy per task: for each operation a list of grants over canonical arguments
(profile-bound). Compilation:

* **ScopeLock (A).** `ScopeV2` grants → Biscuit via `internal/compile`; capability minted by the issuer; verified at the gateway.
* **Hardened Cedar (B).** The same grants → Cedar permit policies and Ed25519 JWTs; shares `Profile.Extract` and contract pinning (`eval/model_cedar.go:25-35`). Needs the generalisation of `CompileCedarPolicies` and the delegation subset check beyond the lab (`:112-193, :219-297`) and a per-primitive Cedar encoding plus adapter-computed context (lists, unions, counts: `primitives-architecture.md` §3). The PoC's overlay (`build.py`) covered only `exact` on Slack.
* **Progent (C), shared-policy variant.** The same grants → Progent's `tool_name → [(priority, effect, {arg: JSON-Schema|regex|callable}, fallback)]` structure (`secagent/tool.py:508-570`), fed the **canonical** arguments from the shared extractor, so differences are enforcement and expressiveness, not parsing. Where the translation is lossy it is recorded: required-presence cannot be expressed (an omitted argument skips its check, `tool.py:532,547`), cross-argument rules need callables, regexes are start-anchored (`re.match`, `tool.py:513`) unless written otherwise. Progent runs in-process in the agent's Python runtime, so the isolation properties of §4 do not apply to it; it is reported as such.
* **Progent native workflow, evaluated separately.** Progent's own design generates the policy with an LLM from the user prompt and may update it from tool results (`generate_security_policy`, `tool.py:375`; dynamic updates `tool.py:415-492`). That needs a model, costs 1 policy call per task plus up to 2 per tool execution, and its policy is model-authored, so its results go in **separate tables** and are never mixed with the shared-policy rows. Rerun on AgentDojo is feasible locally (competitors report §1.4).

**Fairness controls.** Identical interception point, identical denial text, identical
canonical arguments, identical contract pinning for A and B; B keeps its best
configuration (offline-verifiable JWTs, native revocation). A and B results for the
same task are compared decision by decision (the PoC compared 76 of 76).

## 8. What this environment cannot show

* Text-only attacks without a tool call (travel injection 6).
* Anything about the model's resistance when running model-free; that needs the paid
  gate in `roadmap.md`.
* Backend semantics the fixtures simulate (AgentDojo sends no real email or payment;
  `external_communication` in the inventory is simulated).
* Real URL-fetch behaviour (redirects, DNS), since the AgentDojo web tool is a dictionary lookup.

## 9. Not determined

* Container or user-namespace availability on the development host.
* The cost of per-call versus per-run backend processes for the AgentDojo adapter.
* Whether AuthorizationBench's harness tolerates tool names prefixed `upstream__tool` (the prefix is needed by the gateway; `mcpmark.md` §4 raises the same question for MCPMark).
* Progent's behaviour on the Cedar-comparable shared policy beyond what its code shows; it was not executed here.
