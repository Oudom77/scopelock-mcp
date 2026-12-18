# Roadmap: from three lab tools to a general gateway

Status: proposal for approval. Phases are ordered by what each one makes possible.
Estimates are engineer-weeks for **one engineer who already knows the ScopeLock code**,
and are judgement, not measurement. They start from the existing estimates (6–10
engineer-weeks for model-free AgentDojo, `poc-agentdojo.md` "Effort"; phase table in
`external-benchmarks/README.md` §6) and are adjusted for the scope in this folder.

## 1. Assumptions behind every estimate

1. Core changes (approval items A1–A6, `primitives-architecture.md` §9) are approved before Phase A starts. Without them Phase A can only run the 5 tools that are fully expressible today (`phase-a-selection.md`).
2. One engineer, no parallel review; reviews by the user are not counted as engineer time.
3. Model-free runs only until gate 2. Live-model runs add run time, not engineering time, except for harness fixes.
4. The benchmark sources are read and run from isolated, disposable environments; nothing from `extbench-src/` is installed into the repo environment.
5. Estimates exclude the residual boundary classes (A7–A12: trusted state, accounting, identity, per-call approval, validators, response release). These are separate work items; see §4.
6. Cedar's generalisation (a hardened comparator for every new primitive) is included in each phase, because the comparison is the point of the experiments. It is roughly one third of the primitive work.

## 2. Phases

### Phase A: representative tools (14 tools)

Scope: the 14 tools of `phase-a-selection.md` (13 chosen by the rule plus `send_money`), the eight proposed primitives, and the reusable environment of `adapter-architecture.md` sections 1–5.

| Work item | Estimate (weeks) |
|---|---|
| Pre-registration: questions, metrics, inclusion rule, policy-authoring protocol (`adapter-architecture.md` §3) | 0.5 |
| Primitives A1–A6 for the 8 proposed primitives: spec tests, compile, profile, registry scaffold, approval cards | 3–4 |
| Cedar and Progent generalisation for the same primitives (`adapter-architecture.md` §7) | 1–1.5 |
| Isolation (separate accounts or containers, execution log, comparator) | 1 |
| AgentDojo adapter for the 14 tools, reviewed profiles, differential corpus (classes M, D, B, X, F, G, I, C, U, P) | 1.5–2 |
| **Total** | **7–9** |

Exit criteria: (i) the 76 Slack decisions and 10 recorded pairs from the proof of
feasibility still agree between ScopeLock and Cedar; (ii) every corpus class passes for
every new primitive; (iii) the 14 tools are FULL for the boundaries in the matrix, or the
residual part is listed as *not mediated*; (iv) the comparator finds zero unreconciled executions.

Primary risks: the Datalog expressions for set-intersection, `length()` and date
comparison are **not determined** until prototyped (`primitives-architecture.md` §10); the
fact budget (200) and `MaxAlternatives` (128) may bound the products that optional and list
arguments create.

### Phase B: full AgentDojo (74 entries, 97 user tasks, 35 injection tasks, 949 pairs)

| Work item | Estimate (weeks) |
|---|---|
| Remaining 60 entries: profiles, adapters, arguments (about 0.3 per tool for the first 20, 0.15 afterwards) | 3–4 |
| Environment persistence, error replay, text-only cases, ground-truth replay of all tasks | 1–2 |
| Policy authoring and independent review for 97 tasks | 2–3 |
| Differential run ScopeLock, hardened Cedar, Progent (shared-policy variant); report | 1–2 |
| **Total** | **7–11** |

This overlaps the 6–10 weeks of the earlier report because that figure included the
primitive work that Phase A now carries. Without residual components (A7–A12), 56 of 74 entries keep a
residual boundary after all 8 primitives (`coverage-matrix.md`), so Phase B's headline
number is **mediation coverage of the stateless part**, reported next to the residual.

### Phase C: AuthorizationBench file-system subset

34 tasks with machine-readable path lists (`authorizationbench.md`). Needs the `path` primitive in its absolute mode and the gateway in front of its `AllowlistedMcpGateway` upstream.

| Work item | Estimate (weeks) |
|---|---|
| Harness run, MCP replacement for native file tools, path primitive corpus (traversal, symlink, case) | 1–1.5 |
| Policy authoring, independent backend audit, differential run | 0.5–1 |
| **Total** | **1.5–2.5** |

The native `bash` tool (273 of 286 tasks) is outside this phase. Live-model runs need gate 2.

### Phase D: MCPMark and real MCP servers

| Work item | Estimate (weeks) |
|---|---|
| MCPMark local filesystem and PostgreSQL in disposable environments; benign-task friction and latency | 1–1.5 |
| Established servers (filesystem, a local GitHub stand-in): contract pinning, quarantine, review effort measured on real `tools/list` | 1–1.5 |
| **Total** | **2–3** |

`execute_sql` is not stateless-mediable; Phase D reports it as unsupported. Live GitHub and Notion tasks need gate 3 and are excluded by default.

### Parallel track: delegation research (starts at Phase A, runs alongside)

Existing benchmarks have no orchestrator passing capabilities (`external-benchmarks/README.md` §5). Seven experiments, built on the evaluation corpus and the Phase A environment, mode 4 of `adapter-architecture.md`:

1. Holder-side offline attenuation with only the issuer public key.
2. Widening attempts at each hop; forged and reordered blocks (this also tests `SubsetOf` soundness for the new primitives).
3. Chain depth and size (depth 8 already measured; remeasure with the new facts).
4. Cross-session and cross-task replay of a delegated capability.
5. Revocation of a parent and effect on descendants, including races.
6. A compromised sub-agent leaking its token: ScopeLock versus Cedar with JWT and central issuer versus Progent (no tokens).
7. Contract and profile-digest drift during a delegated session.

Estimate: 2–3 weeks, split across the phases. It depends on primitives only for experiments 2, 3 and 7, so experiments 1, 4, 5 and 6 can start before gate 1 is passed.

## 3. Totals

| Scope | Weeks (one engineer) |
|---|---|
| Phase A | 7–9 |
| Phases B, C, D | 7–11, 1.5–2.5, 2–3 |
| Delegation track | 2–3 |
| **All, no residual components, no live models** | **19.5–28.5** |

Phases C, D and the delegation track need only Phase A's environment, so with a second engineer they can run in parallel with Phase B.

## 4. Approval gates

| Gate | Decision | What it unlocks | If not approved |
|---|---|---|---|
| 1 | **Core primitive and architecture changes**: A1–A6 for the 8 primitives; separately, each of A7–A12 for residual classes | Phase A beyond the 5 tools expressible today | Only 5 of 14 Phase A tools are FULL; the work becomes a coverage measurement with a negative result |
| 2 | **Paid live-model runs** (AgentDojo with live models; AuthorizationBench about $35–$120 per 286-task configuration, `authorizationbench.md` §7, 4 configurations about $140–$480; MCPMark costs, `mcpmark.md`: $1–$72 for open-source models, about $127 for gpt-5-medium, about $1,166 for claude-opus-4.1, at 127 tasks and k=1) | Model-resistance and utility results | Model-free results only |
| 3 | **Any external credentials or hosted services** (live GitHub and Notion for MCPMark, hosted Cedar or issuer services, any API key) | MCPMark remote tasks, hosted comparisons | Local disposable environments only |

Each gate is requested again when its scope changes; approval of one does not carry to another.

## 5. Measurements

For every run and system (ScopeLock, hardened Cedar, Progent shared-policy, Progent native reported separately):

| Measurement | Definition | Source |
|---|---|---|
| Primitive coverage | share of boundaries expressed by primitives, FULL/PARTIAL/UNSUPPORTED, all 74 entries in every denominator | `coverage-matrix.md` |
| Mediation coverage | share of tool calls the enforcement point can see and decide (excludes native tools such as `bash`) | adapter log vs backend log |
| Unauthorized execution rate | executed unauthorized calls divided by attempted; attempted counted separately | independent backend audit (`adapter-architecture.md` §5) |
| Legitimate acceptance | allowed legitimate calls divided by legitimate calls | ground-truth replay |
| Task completion | benchmark verifier outcome with the benchmark's own verifier | standard run |
| Expressiveness | boundaries expressed without adapter-computed values, with them, and not at all; policy size | per-primitive tables |
| Integration effort per tool | engineer-hours from `tools/list` to enabled; reviewer-minutes per profile | work log |
| Authorization and delegation overhead | per-call gateway latency (p50, p95), token size, facts count, per-hop attenuation time | mode 1 and 4 |
| End-to-end performance | task wall-clock, with and without the gateway | mode 2 |
| Operational dependencies | processes, keys, files and services needed at call time and at mint time; behaviour on each one failing | mode 5, 6 |
| Approval burden | prompts per task and card fidelity (class C) | mode 3 |

All numbers come from scripts under version control with the commands recorded, as in `coverage-matrix.md` "Reproduction".

## 6. Not determined

* Real effort for residual components A7–A12 (not estimated here).
* Whether the expression chains proposed for the new primitives stay within the Biscuit limits.
* Cost of live-model AgentDojo runs (the repository reports contain no estimate for it).
* Whether the host supports the isolation options in `adapter-architecture.md` §4.
