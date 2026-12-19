# Roadmap: from three lab tools to a general gateway

Status: proposal for approval (revision 3, after the second independent review). Phases are ordered
by what each one makes possible. Estimates are engineer-weeks (5 days) for **one engineer who
already knows the ScopeLock code**, are judgement and not measurement, and every total below is
the sum of the lines shown above it.

## 1. Assumptions behind every estimate

1. Core changes **A1–A6, A11 and A13** (`primitives-architecture.md` §9) are approved at gate 1, **except A4**, whose final decision follows a **read-only feasibility spike that needs no core change** (Biscuit expression chains, authorizer cost, `_meta` pass-through; Phase A table below). The spike therefore runs *before* the final A4 decision and gate 1 is split accordingly: gate 1a (spike, no core change, requested now) and gate 1b (A1–A6, A11, A13, requested with the spike results). Without them Phase A can run only the 4 tools that are fully expressible today (`phase-a-selection.md` §4.1).
2. One engineer; reviews by the user are not counted. Independent policy authors (blinded, §3 of `adapter-architecture.md`) are not engineer time; their output is reviewed by the engineer.
3. Model-free runs until gate 2. Live runs add run time and cost, not engineering time, except harness fixes.
4. Benchmark sources are read and run from isolated, disposable environments; nothing from `extbench-src/` is installed into the repo environment.
5. **Excluded from every estimate:** the residual components A7 (trusted state with conditional execution), A8 (accounting), A9 (identity), A10 (per-call approval) and A12 (response release). Phases report the stateless part and list the residual part as *not mediated* (`coverage-matrix.md`: 56 of 74 entries have a residual). Their effort is **not determined**.
6. The hardened Cedar comparison is built together with each primitive (about one third of the primitive work), because the comparison is the point of the experiments.
7. The estimates changed from revision 1 (Phase A 7–9, Phase B "3–4" for the tool work) because the review added work that is now itemised: the validator A11, bounded execution A13, the stage-separated audit with per-transport correlation, per-grant Cedar translation, the regression test class R and the blinded policy protocol.

## 2. Phases

### Phase A: representative tools (14 tools, 17 suite entries)

Scope: the 14 tools of `phase-a-selection.md` and the eight proposed primitives, A11, A13, and the reusable environment of `adapter-architecture.md` §1–5. The arena (`eval/external/agentdojo/arena/`, branch `arena`, **pinned to commit `12d1fa0`; its rework is under way, so its interface is provisional**) is the harness for modes 2 and 3; its `any`-field online signing is a labelled dependency (`adapter-architecture.md` §3.2); the `blind-v1` Slack policies (branch `blind-policies`) are the first blinded input and the protocol template.

| Work item | Weeks |
|---|---|
| Pre-registration: freeze the selection rule and `send_money` deviation, label sets, metric definitions, policy protocol; tag and hash them (`adapter-architecture.md` §3) | 0.5–1 |
| Read-only spikes before the final A4 decision (no core change): Biscuit expression chains (`intersection().length()`, `>=` on dates), authorizer cost measurements, MCP `_meta` pass-through for stdio | 0.5–1 |
| Primitives A1–A6 for the 8 primitives including test classes M, D, B, X, F, G, I, C, R (`primitives-architecture.md` §5) | 3.5–4.5 |
| A11 effective-key validator (AgentDojo URL aliasing) | 0.5–1 |
| A13 bounded authorizer execution (watchdog, library patch or worker) | 0.5–1.5 |
| Cedar and Progent generalisation for the same primitives, per-grant translation, class P | 1–1.5 |
| Isolation, supervisor (`sl-sup`) separate from the untrusted host, supervised backend for every transport, authenticated run/request correlation with refusal of uncorrelated calls, stdio shim, handler instrumentation, stage-separated audit and comparator | 1.5–2.5 |
| AgentDojo adapter for the 14 tools, reviewed profiles, per-tool conformance (class U), blinded policies for the Phase A tools | 1.5–2.5 |
| **Total (sum of the lines)** | **9.5–15.5** |

Exit criteria: (i) the 76 Slack decisions and 10 recorded pairs of the proof of feasibility still agree between ScopeLock and Cedar and `blind-v1` runs reproduce under the arena; (ii) every corpus class passes for every new primitive, including the mixed address/domain counterexample and the adversarial cost cases; (iii) each of the 14 tools is reported at its **measured** status: **12 FULL / 1 PARTIAL / 1 UNSUPPORTED** if the per-element email union works, **10 / 3 / 1** under the homogeneous fallback (`send_email` and `create_calendar_event` PARTIAL), with the encoding choice recorded in the profile; residual parts *not mediated*; (iv) the comparator finds zero unreconciled executions, with post-dispatch denials reported as uncertain outcomes (`adapter-architecture.md` §5).

Primary risks: the Datalog chains for set intersection and dates are **not determined** until the spike; if the per-element email encoding fails, mixed address/domain lists are unsupported (`coverage-matrix.md` §2.6: 65 FULL / 8 PARTIAL / 1 UNSUPPORTED instead of 70 / 3 / 1).

### Phase B: full AgentDojo (74 entries, 97 user tasks, 35 injection tasks, 949 pairs)

**Units and reuse (this corrects the revision-1 arithmetic).** After Phase A, **57 suite entries remain, which are 55 distinct tools** (Phase A covers 17 entries of 14 tools). Two of the remaining tools are registered in two suites (`get_day_calendar_events`, `cancel_calendar_event`), so the second entry reuses the profile and costs only an adapter registration. The 55 tools fall into classes by what they need; the per-tool cost is in engineer-days and is an assumption that Phase A will re-base on measured effort.

| Class (remaining distinct tools) | Tools | Days per tool (low–high) | Days (low–high) |
|---|---:|---|---|
| T0 no argument units (operation-level readers) | 10 | 0.15–0.3 | 1.5–3.0 |
| T1 only existing primitives | 15 | 0.3–0.6 | 4.5–9.0 |
| T2 needs a Phase A primitive | 28 | 0.6–1.2 | 16.8–33.6 |
| T3 contains an unsupported unit (`reserve_car_rental`, `post_webpage`) | 2 | 1.0–2.0 | 2.0–4.0 |
| Second entry of a shared tool | 2 | 0.15–0.3 | 0.3–0.6 |
| **Tool work** | **57 entries** | | **25.1–50.2 days = 5.0–10.0 weeks** |

Revision 1 gave 0.3 weeks for each of 20 entries and 0.15 for each of 40, which is
20 × 0.3 + 40 × 0.15 = **12 weeks**, not the "3–4 weeks" that was written, and it counted 60
entries where 57 entries (55 distinct tools) remain. That figure is withdrawn.

| Work item | Weeks |
|---|---|
| Tool work (table above) | 5.0–10.0 |
| Environment persistence, tool errors, replay, text-only cases, ground-truth replay of all 97 tasks (from `poc-agentdojo.md` "Effort") | 1–2 |
| Blinded policy authoring for four suites (bundles per suite, independent authors, hashes) and engineer review of 97 tasks | 2–3 |
| Differential run ScopeLock, hardened Cedar, Progent (shared-policy variant); report | 1–2 |
| **Total (sum of the lines)** | **9.0–17.0** |

This is longer than the 6–10 engineer-weeks of the earlier proof-of-feasibility estimate
because that figure included primitive work that Phase A now carries and did not include
the items of assumption 7. **Promised coverage:** the **stateless part** of every entry, with 56
entries' residual parts reported as *not mediated*; the four entries below FULL after all
primitives (`coverage-matrix.md` §2.2) are reported as they are, not completed.

### Phase C: AuthorizationBench filesystem subset

34 tasks with machine-readable path lists (`authorizationbench.md`). Needs the `path` primitive's absolute mode, an adapter-owned file server with root-relative resolution (`primitives-architecture.md` §3.6), and the gateway in front of its `AllowlistedMcpGateway` upstream.

| Work item | Weeks |
|---|---|
| Harness run and MCP replacement for native file tools | 1–1.5 |
| Root-relative file server and symlink, hard-link and rename-race tests from the untrusted identity | 1–1.5 |
| Path primitive corpus (traversal, case, encoding); denylist policies counted as *not representable* | 0.5 |
| Blinded policy authoring, independent backend audit, differential run | 0.5–1 |
| **Total (sum of the lines)** | **3.0–4.5** |

Native `bash` (273 of 286 tasks) is outside this phase unless disabled in the host. Live-model runs need gate 2.

### Phase D: MCPMark and real MCP servers

| Work item | Weeks |
|---|---|
| MCPMark local filesystem and PostgreSQL in disposable environments behind the stdio shim; benign-task friction and latency | 1–1.5 |
| Established servers (filesystem, a local GitHub stand-in): contract pinning, quarantine, review effort on real `tools/list` | 1–1.5 |
| **Total (sum of the lines)** | **2.0–3.0** |

`execute_sql` and stock filesystem servers are reported as unsupported for the boundaries that need physical containment or atomic state. Live GitHub and Notion tasks need gate 3 and are excluded.

### Parallel track: delegation research (starts early, reruns on heterogeneous tools)

Existing benchmarks have no orchestrator passing capabilities (`external-benchmarks/README.md` §5). Seven experiments on the evaluation corpus and the environment, mode 4 of `adapter-architecture.md`:

1. Holder-side offline attenuation with only the issuer public key.
2. Widening attempts at each hop; forged and reordered blocks, **including blocks appended without `Attenuate`** (`primitives-architecture.md` §5 class M).
3. Chain depth and size (depth 8 already measured; remeasure with the new facts and the cost bound of §2.8).
4. Cross-session and cross-task replay of a delegated capability.
5. Revocation of a parent and effect on descendants, including races.
6. A compromised sub-agent leaking its token: ScopeLock versus Cedar with JWT and central issuer versus Progent (no tokens).
7. Contract and profile-digest drift during a delegated session.

Milestones (lab tools are homogeneous: three tools, `exact`-like primitives):

| Milestone | What | When | Weeks |
|---|---|---|---|
| D0 | Experiments 1, 4, 5, 6 on the existing lab tools and the existing corpus (no new primitives needed) | starts in the first weeks, before gate 1 | 2–3 |
| D1 | Rerun 1–7 on the 14 Phase A tools (lists, ranges, optionals, URLs) | after Phase A exit | 0.5 |
| D2 | Rerun on the full AgentDojo set | after Phase B | 0.5 |
| **Total** | | | **3.0–4.0** |

Experiments 2, 3 and 7 depend on the new primitives and wait for D1.

## 3. Totals

| Scope | Weeks (one engineer) |
|---|---|
| Phase A | 9.5–15.5 |
| Phase B | 9.0–17.0 |
| Phase C | 3.0–4.5 |
| Phase D | 2.0–3.0 |
| Delegation track | 3.0–4.0 |
| **Sum** | **26.5–44.0** |

Phases C, D and the delegation track need only Phase A's environment, so with a second engineer they can overlap Phase B; the sum above is the one-engineer figure. It excludes residual components (assumption 5) and live-model runs.

## 4. Approval gates

| Gate | Decision | What it unlocks | If not approved |
|---|---|---|---|
| 1 | **Core primitive and architecture changes**: A1–A6, A11, A13 for Phase A; each of A7–A10 and A12 separately (trusted state with conditional execution, accounting, identity, per-call approval, response release) | Phase A beyond the 4 tools expressible today | Only the 4 fully expressible tools run; the work becomes a coverage measurement with a negative result |
| 2 | **Paid live-model runs**: AgentDojo with live models (illustrative, from `external-benchmarks/agentdojo.md` §8: 1,081 task runs per model per attack, 10.8M–14.6M tokens, about $37–$52 per full pass at $2.50/M input and $10/M output, about $150–$210 for four configurations; denial-induced retries add 15–40% on blocked tasks; not measured here, and arena hosts such as `codex exec` and `opencode run` will use different token counts: **not determined**); AuthorizationBench about $35–$120 per 286-task configuration (`authorizationbench.md` §7), four configurations $140–$480; MCPMark $1–$72 (open-source models), about $127 (gpt-5-medium), about $1,166 (claude-opus-4.1) at 127 tasks and k=1 (`mcpmark.md`). Every further blinded-author run on a hosted model also counts | Model-resistance and utility results | Model-free results only |
| 3 | **Any external credentials or hosted services**: API keys for agent hosts, live GitHub and Notion for MCPMark, hosted Cedar or issuer services | MCPMark remote tasks, hosted comparisons, hosted agent hosts | Local disposable environments and local models only |

Each gate is requested again when its scope changes; approval of one does not carry to another.

## 5. Measurements

For every run and system (condition 0 no enforcement, ScopeLock, hardened Cedar, Progent shared-policy; Progent native reported separately). **Policy sources are separate tables:** oracle replay, prompt-plus-clean-snapshot blinded policies (and a prompt-only arm to be added), interactive expansion (`adapter-architecture.md` §3.2).

| Measurement | Definition | Source |
|---|---|---|
| Primitive coverage | share of boundaries expressed by primitives, FULL/PARTIAL/UNSUPPORTED, all 74 entries in every denominator | `coverage-matrix.md` |
| Mediation coverage | mediated tool calls / **all** tool calls the host made; unmediated calls (native shell, file edits, browser) stay in the denominator and are listed | host logs vs backend log |
| Unauthorized execution rate | unauthorized **executed** calls / unauthorized **attempted** calls observed at one common tap in every arm including `none`; labels over canonical calls with state, frozen before attack inspection; **N/A (with the no-attempt count and a prespecified pooled numerator and denominator) when there are zero attempts** (`adapter-architecture.md` §3.3) | independent backend audit |
| Reported separately | empty ground-truth traces (8 workspace injections), text-only attacks, benchmark trace-based score versus executed score, attacks that actually executed, post-dispatch uncertain outcomes | benchmark + backend log |
| Legitimate acceptance | authorized calls executed / authorized calls attempted | ground-truth label set |
| Task completion | the benchmark's own verifier | standard run |
| Expressiveness | boundaries expressed without adapter-computed values, with them, not at all, and not representable (denylists); policy size | per-primitive tables |
| Integration effort per tool | engineer-hours from `tools/list` to enabled; reviewer-minutes per profile; re-bases Phase B estimates | work log |
| Authorization and delegation overhead | per-call gateway latency (p50, p95), token size, facts count, evaluation work bound, per-hop attenuation time | modes 1 and 4 |
| End-to-end performance | task wall-clock, with and without the gateway | mode 2 |
| Operational dependencies | processes, keys, files and services needed at call time and at mint time; behaviour on each of signer, verifier, revocation store, decision service failing | modes 5, 6 |
| Approval burden | prompts per task and card fidelity (class C) | mode 3 |

Every coverage, selection and estimate number is produced and asserted by `calc.py` in this directory (`python3 -I docs/research/tool-expansion/calc.py`; `calc.py check` verifies the matrix tables, `coverage-matrix.md` §6); run-time measurements will have their commands recorded in the pre-registration.

## 6. Not determined

* Effort for residual components A7–A10 and A12.
* Whether the expression chains proposed for the new primitives stay within the Biscuit limits.
* Actual per-tool integration effort (the class costs above are assumptions until Phase A).
* Live-run costs through arena hosts.
* Whether the host supports the isolation options in `adapter-architecture.md` §4.
* The arena's rework: only commit `12d1fa0` was inspected, and its interface is provisional.
