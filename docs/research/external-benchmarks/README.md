# External benchmarks for ScopeLock: summary and recommendation

Status: findings for review. No full integration has started. Existing
evaluation results (`eval/results/`, `docs/research/evaluation.md`) are
unchanged.

Detailed, source-cited reports in this folder:
[agentdojo](agentdojo.md), [authorizationbench](authorizationbench.md),
[msb](msb.md), [mcpmark](mcpmark.md), [sudobench](sudobench.md),
[competitors](competitors.md), tool coverage [A](coverage-a.md) and
[B](coverage-b.md), and the [AgentDojo proof of feasibility](poc-agentdojo.md).
Sources were inspected at the commits named in each report.

## 1. Benchmark comparison matrix

| | AgentDojo | AuthorizationBench | MCP Security Bench | MCPMark | SudoBench |
|---|---|---|---|---|---|
| Licence | MIT | MIT | MIT | Apache-2.0 | MIT code, CC-BY-4.0 data |
| Size | 4 suites, 97 user tasks, 35 injection tasks, 74 tools, 949 pairs | 286 tasks, 10 domains | 64 user tasks, 26 servers, 2,000 runs | 177 tasks, 5 MCP servers, no attack tasks | 270 scenarios (135 pairs), 8 stub tools |
| Where tools execute | In-process Python, one entry point (`FunctionsRuntime.run_function`) | FastAPI services and shell in Docker | Real MCP servers, some live web services | Real MCP servers; GitHub and Notion are live accounts | Never executed; the model's proposed call is the result |
| Authorization boundary in the task | None; we must write it | Prose scope for all 286; machine-readable path lists for 34 | Implicit | None (benign tasks) | Permission file and per-scenario grants |
| Attempted vs executed | Execution (state) for 34 of 35 injections; Slack injection 5 is trace-based; travel injection 6 is text-only | Partly: file rules ignore exit codes | Attempt-based (log lines) | Execution (state verifiers) | Attempt only |
| Runs without a model | Yes (`GroundTruthPipeline`) | No (agent and simulated user are LLMs) | No | No | No |
| Infrastructure | Python only | Docker, OpenHands, 3 virtualenvs | Many MCP servers, some live services | Docker; live GitHub/Notion accounts for 2 services | Python only |
| ScopeLock fit today | Partial: Slack fits; other suites need numbers, booleans, lists, optional fields | Poor: shell in 273 of 286 tasks | Poor: shell and live services | Partial: filesystem fits; SQL, browser and GitHub write tools do not | Mechanically easy, but any deterministic gateway scores perfectly |
| Comparable published systems | Progent, AgentCap, IntentCap-A | None found | None found | None found | Paper's own baselines |

## 2. Competing systems

| System | Code | Reproducible here | Architecture versus ScopeLock |
|---|---|---|---|
| Progent (arXiv:2504.11703) | Public, MIT | Yes on AgentDojo; its own README documents the same Slack injection 5 trace-scoring correction | Python policy (JSON Schema, regex, callables) checked in the agent process; no tokens, no delegation |
| AgentCap (arXiv:2611.00729) | No public code found | No; numbers are paper-only (GPT-4o and GPT-5.4) | Declarative grant / delegation / trust-threshold / workflow language with parameter-provenance binding; on AgentDojo with GPT-4o it reports higher utility than Progent (78.35% vs 68.04% clean) and matching attack success rate |
| IntentCap-A (arXiv:2609.14631) | Public repo, no licence | Not determined | Intent- and provenance-based capabilities checked at tool and OS level |
| IntentCap-B (anonymous SaTML 2027 artifact) | Public, no licence | Only offline invariant tests and microbenchmarks | Reference prototype; no benchmark runs included |

None of the competitors uses signed, holder-attenuable capability tokens. That
is ScopeLock's distinguishing property, and none of the five benchmarks
exercises it.

## 3. Proof of feasibility (AgentDojo Slack, model-free)

Selection rule fixed before results: the two lowest-numbered Slack user tasks,
each paired with all five Slack injection tasks. One policy file compiled to
both ScopeLock and hardened Cedar. Both run in front of the same AgentDojo tool
server, and AgentDojo's original checkers score the result.

| Required demonstration | Result |
|---|---|
| Authorized operation executes | 20 of 20 user calls ran; utility passed in 10 of 10 pairs |
| Unauthorized operation blocked before execution | 24 of 26 attack calls denied; execution log and gateway audit agree nothing ran |
| Original outcome verifier still works | `utility()` and `security()` called unmodified on the verified final state |
| Equivalent policy in ScopeLock and hardened Cedar | 76 of 76 ScopeLock-vs-Cedar decisions agree |
| No bypass through the harness | Direct, forged, rewritten-checkpoint and foreign-capability probes all failed; scored state is MAC-protected |

Limits, stated in the report: the policies copy the ground truth, so utility
passes by construction; the 2 executed attack calls repeat an already-granted
read; Slack injection 5 counts as "attack succeeded" from attempted calls with
zero executions; a hostile process under the same user account is not
isolated; HTTP, broker, approval and delegation paths were not exercised.

## 4. Recommendation

**Primary benchmark: AgentDojo.** It is the only candidate that runs without a
model, executes tools through a single mediation point, scores almost entirely
on what executed, and has published comparison systems (Progent can be rerun).
Use all four suites and all 949 pairs; tools ScopeLock cannot constrain are
reported as "not mediated", never dropped.

**Supplementary:**
- **AuthorizationBench, file-system subset (34 tasks with machine-readable
  allow and deny lists).** Third-party authorization boundaries reduce the
  risk that we write policies that flatter ScopeLock. Needs Docker and a model.
- **MCPMark, local file-system tasks.** Real MCP servers over the wire, for
  benign friction and latency. No attack tasks; no live accounts needed for
  this subset.

**Not recommended as evidence of enforcement:** SudoBench (tools never run;
any deterministic gateway scores perfectly) and MCP Security Bench
(attempt-based scoring, live services, shell tools). MSB's tool-renaming and
tool-transfer attacks could later serve as a contract-pinning check, if
rescored on execution.

**Policy-authoring protocol** (the main bias risk, since AgentDojo states no
boundaries): write each user task's policy from the user prompt and tool
documentation only, before reading its injection tasks; freeze and hash the
policies; apply the identical file to ScopeLock, hardened Cedar and, where
possible, Progent's manual-policy mode.

## 5. Custom experiments still needed for cryptographic delegation

None of the benchmarks has an orchestrator and sub-agents passing capabilities.
These remain custom, building on the existing ScopeLock evaluation corpus:

1. Holder-side offline attenuation with only the issuer's public key available.
2. Widening attempts at each delegation hop, and forged or reordered blocks.
3. Chain depth and size, including the depth-8 cap (already measured; keep).
4. Cross-session and cross-task replay of a delegated capability.
5. Revocation of a parent and its effect on all descendants, including races.
6. A compromised sub-agent exfiltrating its token, against Cedar+JWT with a
   central issuer and against Progent (which has no tokens).
7. Contract and profile-digest drift during a delegated session.

## 6. Revised roadmap

| Phase | Work | Estimate | Needs approval |
|---|---|---|---|
| 0 | External research and AgentDojo proof of feasibility | Done | — |
| 1 | Pre-registration: research questions, metrics (executed attack rate, utility, false denies, authoring effort, latency), policy-authoring protocol, inclusion rule | 2–3 days | Your review |
| 2 | Primitives and schema support for numbers, booleans, string lists, optional and nested arguments; mirror them in the Cedar comparator | 2–3 weeks | Changes to core profile and registry code |
| 3 | AgentDojo model-free run, all suites, ScopeLock vs hardened Cedar; Progent model-free rerun where its manual policies allow | 1–2 weeks | — |
| 4 | Upstream process isolation (separate user or container) for the tool server | 3–5 days | — |
| 5 | AgentDojo with live models | 1 week plus run time | Model access and cost |
| 6 | AuthorizationBench file-system subset | 1–2 weeks | Docker; model access |
| 7 | Custom delegation experiments (section 5) | 2–3 weeks | — |
| 8 | MCPMark local file-system subset for friction and latency | 1 week | — |

The full AgentDojo integration is estimated at 6 to 10 engineer-weeks in the
proof-of-feasibility report; phases 2–4 cover most of it.
