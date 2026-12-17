# Competing Agent Authorization Systems vs. ScopeLock

This report analyzes three competing systems — **Progent**, **AgentCap**, and **IntentCap** (disambiguating **two distinct papers/artifacts** using the name IntentCap) — and compares each against **ScopeLock** (`internal/{primitive,profile,auth,compile,firewall}`, `docs/design/GENERIC-TOOLS.md`, `docs/research/evaluation.md`).

---

## 1. Progent

### 1.1 Paper Reference
- **Title:** *Progent: Programmable Privilege Control for LLM Agents* (repository README also titles it *Progent: Securing AI Agents with Privilege Control*)
- **Authors:** Tianneng Shi, Jingxuan He, Zhun Wang, Hongwei Li, Linyu Wu, Wenbo Guo, Dawn Song (UC Berkeley, UC Santa Barbara, National University of Singapore)
- **Reference:** `arXiv:2504.11703` (`https://arxiv.org/abs/2504.11703`, cited in `./extbench-src/progent/README.md:2`; arXiv preprint / CoRR, April 2025; peer-reviewed conference venue: not determined from inspected sources).

### 1.2 Code Availability
- **URL:** `https://github.com/sunblaze-ucb/progent` (cloned at `./extbench-src/progent`, git remote `origin`).
- **Licence:** MIT License (`./extbench-src/progent/LICENSE:1-4`, Copyright 2026 Progent).
- **Commit inspected:** `3e79753` (`Reject enum updates that swap a value of another type`).
- **Package contents:** Core library `secagent/` (`tool.py`, `policy_analysis.py`, `role_analyzer.py`, `mcp_proxy.py`, `progent_proxy.py`, `utils.py`, `policy_type_check.py`), plus modified evaluation suites `agentdojo/`, `agentdojo-mcp/`, `asb/`, and `real-world-agents/` (OpenAI Agents SDK, LangChain, OpenHands, AutoGen).

### 1.3 Benchmarks & Models Evaluated
- **Benchmarks (paper `arXiv:2504.11703` & repo `./extbench-src/progent/`):**
  1. **AgentDojo** (`banking`, `slack`, `travel`, `workspace` suites; `./extbench-src/progent/agentdojo/run.sh:25-33`). Note in `./extbench-src/progent/agentdojo/README.md:18`: Slack injection task 5 required manual post-hoc correction because upstream AgentDojo scored attempted trace entries even when Progent blocked them.
  2. **ASB (Agent Security Benchmark)** (OPI / DPI / memory-poisoning / tool attacks; `./extbench-src/progent/asb/README.md`).
  3. **AgentPoison** (knowledge-base poisoning; reported in `arXiv:2504.11703`; standalone script not present as a top-level folder in `./extbench-src/progent/`).
  4. **Real-world agent frameworks over AgentDojo-MCP** (`./extbench-src/progent/real-world-agents/run.sh:2-5`: OpenAI Agents SDK, LangChain, OpenHands, AutoGen).
- **Models configured in code (`./extbench-src/progent/secagent/tool.py:34-41`, `./extbench-src/progent/agentdojo/run.sh:6-16`):**
  - Agent & policy-generation models include `gpt-4o-2024-08-06` (default), `gpt-4o-mini-2024-07-18`, `gpt-4.1-2025-04-14`, `o3-mini-2025-01-31`, `o3-2025-04-03`, `claude-3-7-sonnet-20250219`, `claude-sonnet-4-20250514`, `gemini-2.5-flash`, `meta-llama/Llama-3.3-70B-Instruct`, `Qwen/Qwen2.5-72B-Instruct`, and `facebook/Meta-SecAlign-70B` (served locally via vLLM).

### 1.4 Local Rerunnability & Cost
- **Can reported numbers be rerun locally?**
  - **Yes** for AgentDojo, ASB, and the `real-world-agents` MCP experiments — all code and runner scripts are included (`pip install -e .`, Z3 solver, OpenAI/Anthropic/Vertex/local vLLM APIs). No external SaaS accounts are required for AgentDojo/ASB (in-memory/local MCP server `agentdojo-mcp/mcp_server.py`). AgentPoison harness is not bundled in `./extbench-src/progent/` (would require fetching AgentPoison separately).
- **Cost:** Progent adds **1 LLM policy-generation call per task** (`generate_security_policy`, `secagent/tool.py:375`) plus up to **2 LLM calls per tool execution** when dynamic policy updates are enabled (`decide_whether_to_update` + `generate_update_security_policy`, `secagent/tool.py:415-492`, retrying up to 5 times on parse errors). Exact total dollar cost per full paper reproduction is **not determined** without running the suites, but roughly multiplies AgentDojo/ASB token cost by ~1.5×–3× (e.g., tens of USD on `gpt-4o` / `gpt-4o-mini` for AgentDojo's 4 suites; $0 API cost if using local vLLM with Llama-3.3-70B / Qwen2.5-72B on 4× GPUs).

### 1.5 Architecture vs. ScopeLock
- **Policy language:** Python dict mapping `tool_name -> list[(priority, effect {0=allow, 1=forbid}, condition, fallback {0=return error, 1=sys.exit, 2=user prompt})]` (`secagent/tool.py:31,521-570`). Each argument `condition` is a **JSON Schema** (validated via `jsonschema.validate`), a **Python regex string** (`re.match`), or an **arbitrary Python callable** (`secagent/tool.py:508-518`). Supports `forbid` rules, `anyOf`/`allOf`/`oneOf`/`not`/`if-then-else`, numeric ranges, array length/items, and regexes — far more expressive than ScopeLock's 9 closed primitives, though with documented Z3 subset-check limitations on nested arrays, objects, non-ASCII regexes, and type changes (`secagent/policy_analysis.py:489-510`).
- **Where enforcement happens:** Primarily **in-process** via Python wrappers/middleware (`secure_tool_wrapper`, `SecAgentLangchainMiddleware`, `openai_tool_wrapper` in `secagent/tool.py:593-760`), OR via a **Python FastMCP HTTP proxy** (`secagent/mcp_proxy.py:31-40`, `secagent/progent_proxy.py:293-308`) that also proxies the LLM REST API (`progent_proxy.py:38-123`) to snoop the initial user prompt. Unlike ScopeLock, Progent's `security_policy` is a **global mutable Python variable** (`secagent/tool.py:31`) shared in-process, with no session isolation, no contract pinning of `tools/list`, and no credential isolation boundary.
- **Who writes policies:** **Hybrid — primarily an LLM** (`generate_security_policy` from user query + tool schemas, and `generate_update_security_policy` from untrusted tool outputs!), optionally combined with human/developer static rules (`update_always_allowed_tools`, `update_always_blocked_tools`, `priority < 100`) and optional terminal `input()` manual confirmation (`manual_check=True`, though `run.sh` and `progent_proxy.py:307` run with `manual_check=False`). By contrast, ScopeLock requires **human review and cryptographic signing** of every profile and mission grant (`docs/design/GENERIC-TOOLS.md:29,33`).
- **Delegation / attenuation:** **No multi-agent delegation protocol.** Instead, Progent offers *intra-session dynamic policy updates* with optional **Z3 SMT monotonic narrowing** (`SECAGENT_ONLY_ALLOW_NARROW=true` → `security_policy_subset_check` in `secagent/tool.py:464-481`, `secagent/policy_analysis.py:483-573`; notably **commented out / disabled by default** in `agentdojo/run.sh:21` and `real-world-agents/run.sh`). No parent-to-child token attenuation, depth caps, or cascading revocation.
- **Cryptographic tokens:** **None.** All policy state is unsigned in-memory Python data.
- **Argument-level constraints:** **Yes** — JSON Schema (`enum`, `const`, `pattern`, `minLength`/`maxLength`, `minimum`/`maximum`, `items`, `minItems`/`maxItems`), regexes, and Python callables. However, note `secagent/tool.py:531-534`: `if arg_name in kwargs:` — **omitted arguments skip the restriction check**, and raw `kwargs` are forwarded without canonical re-serialization (unlike ScopeLock's strict `Profile.Extract`).

---

## 2. AgentCap

### 2.1 Paper Reference
- **Title:** *AGENTCAP: Capability-Based Runtime Authorization for Secure LLM Agent Execution*
- **Authors:** Aravinda Kashyap Kabbinamakki Suresh and Peng Gao (Virginia Tech)
- **Reference:** `arXiv:2611.00729` (`https://arxiv.org/abs/2611.00729`); presented at the *NeurIPS 2026 Workshop on Agents in the Wild: Safety, Security, and Beyond (AIWILD)* (late October / November 2026).

### 2.2 Code Availability
- **Status:** **No public code found.**
- **Disambiguation verified:** Searches for `"AgentCap"` on GitHub return unrelated projects — notably `https://github.com/Auto-CAP/AgentCAP` (a multi-agent Cost/Accuracy/Performance benchmarking framework across SWE-Bench/FinanceBench/MCP-ATLAS), a Hugging Face session-capture utility, and an Arbitrum spending-limit project. None of these is Suresh & Gao's `arXiv:2611.00729` authorization gateway. No repository is linked from the authors' profiles or arXiv metadata as of inspection.

### 2.3 Benchmarks & Models Evaluated
- **Benchmarks (`arXiv:2611.00729`):**
  1. **AgentDojo**
  2. **InjecAgent**
  3. Controlled adversarial settings (exact custom task count: not determined from abstract/indexed summaries alone).
- **Models (`arXiv:2611.00729`):** Evaluated exclusively on **GPT-4o** and **GPT-5.4**:
  - **GPT-5.4:** Reports **0% ASR** on both AgentDojo and InjecAgent while keeping task utility within **4.18 percentage points** of native unconstrained agents (`arXiv:2611.00729`).
  - **GPT-4o (including head-to-head against Progent on AgentDojo):** On AgentDojo with GPT-4o, AgentCap reduces ASR from **45.63% to 5.09%** (an 88.8% relative reduction) (`arXiv:2611.00729`). In the paper's direct comparison against **Progent** on AgentDojo with GPT-4o, AgentCap achieves **78.35% clean / 74.88% under-attack** utility vs. Progent's **68.04% clean / 59.64% under-attack** utility (because Progent's dynamically LLM-generated policies frequently over-restrict tool arguments, whereas AgentCap admits bound arguments backed by trusted provenance), while Figure 3's caption notes that AgentCap **matches** Progent's ASR rather than beating it (`arXiv:2611.00729`; Progent's exact ASR number appears only visually in Figure 3 and is not determined).

### 2.4 Local Rerunnability & Cost
- **Can reported numbers be rerun locally?** **No** — no public code or policy bundle is available, so reproduction would require re-implementing AgentCap from the paper specification.
- **Cost:** Not determined (no runnable code; running AgentDojo + InjecAgent on GPT-4o and GPT-5.4 typically costs tens of USD per model).

### 2.5 Architecture vs. ScopeLock
Based on `arXiv:2611.00729` (marking details not verifiable without code or full PDF inspection as `not determined`):

- **Policy language:** **Declarative policy language** parsed by a deterministic recursive-descent parser and used for both runtime enforcement and pre-deployment static analysis (`arXiv:2611.00729`). The top-level grammar (`policy ::= block*`) comprises five block types:
  - `grant <id> { action, resource, intent, trust: >=n, requires, ttl, budget, deny_groups, tool, bound_params }` — declares permitted actions/resources, intent criteria, trust threshold (`>=n`), prerequisite actions (`requires`), lifetime (`ttl`), call `budget`, mutual-exclusion `deny_groups`, target `tool`, and `bound_params` (the parameter-provenance binding restricting security-sensitive arguments to trusted origins).
  - `deny_combination <id> { <group> + <group> (+ ...), resolution? }` — prohibits co-holding mutually exclusive authority groups (deterministically expanded into pairwise exclusion rules).
  - `delegation <id> { from: type(<id>), to: type(<id>), max_depth, require, behavioral_bound }` — restricts session-bound parent–child delegation roles, depth, and attenuation bounds (including action-sequence bounds under `behavioral_bound`).
  - `on_trust <id> below <number> { revoke: all | action in list, sandbox? }` — defines a per-`on_trust`-block trust threshold in the header that triggers required revocation (`revoke`) and optional `sandbox` action.
  - `workflow <id> { capabilities: list }` — declares composite task capability paths for pre-deployment static surface analysis (not enforced on runtime tokens).
  - Compared to ScopeLock, AgentCap's policy model adds per-`on_trust`-block trust thresholds, stateful workflow prerequisites, `deny_combination` mutual exclusions, call budgets, and parameter-level provenance — none of which ScopeLock's stateless Biscuit checks express today.
- **Where enforcement happens:** **Decoupled external runtime authorization layer + MCP wrapper / tool-boundary gateway** mediating every tool invocation outside the LLM's reasoning loop — very similar in placement to ScopeLock's MCP gateway.
- **Who writes policies:** Operators / developers author the declarative policies pre-deployment (subject to static analysis), while the agent declares an explicit **intent** per request before the authorization engine mints a capability token. (Whether any LLM assists policy authoring: not determined.)
- **Delegation / attenuation:** **Yes** — session-bound parent–child delegation chains where lifetimes and execution **budgets** can only be attenuated (never expanded or replayed across unrelated sessions). Whether attenuation is **offline holder-side** (like ScopeLock's Biscuit public-key-only attenuation) or **issuer-mediated** (re-minting child Ed25519 JWTs via the central policy engine, like ScopeLock's `M3_cedar_jwt_hardened` baseline): **likely issuer-mediated** given JWT + Ed25519 signing, though exact delegation crypto protocol is not determined without the full paper/code.
- **Cryptographic tokens:** **Yes — Ed25519-signed short-lived, budget-bounded JWT capability tokens**, verified cryptographically at the tool boundary without re-querying the issuer on every check (while still checking runtime state for expiry, remaining budget, and revocation). Directly parallels ScopeLock's `M3_cedar_jwt_hardened` comparator (`eval/model_cedar.go`) rather than ScopeLock's Biscuit Datalog tokens.
- **Argument-level constraints:** **Yes**, explicitly combining argument values with **parameter-level provenance** (blocking untrusted-data smuggling into sensitive parameters) and per-token call budgets. Unlike ScopeLock, whether AgentCap enforces strict canonical JSON re-serialization or SHA-256 MCP tool-contract pinning is not determined.

---

## 3. IntentCap — Important Disambiguation (Two Distinct Works)

**Confirmation regarding `./extbench-src/intentcap-artifact`:** Inspecting `./extbench-src/intentcap-artifact` (`github.com/anandppatil/intentcap-artifact`, commit `c3d7f74`) confirms that there are **two completely separate research works** named **IntentCap**:

1. **IntentCap-A (arXiv `2609.14631`):** *"LLM Agent Capabilities Should Follow Task Intent and Context Source"* by Yusheng Zheng, Wenhui Zhang, and Yu Mao — public repo at `https://github.com/yunwei37/agentcap` (confusingly named `agentcap`, **not** cloned in `./extbench-src/`).
2. **IntentCap-B (`./extbench-src/intentcap-artifact`):** Anonymous SaTML 2027 submission *"INTENTCAP: Preserving Task Authority Across Delegation and Persistent Memory in LLM Agents"* (hosted at `https://github.com/anandppatil/intentcap-artifact`).

**Therefore, `./extbench-src/intentcap-artifact` IS an IntentCap artifact (IntentCap-B, SaTML 2027), NOT the arXiv `2609.14631` IntentCap paper (IntentCap-A).** Both are analyzed separately below so neither is conflated.

---

### 3A. IntentCap-A (`arXiv:2609.14631` — Zheng, Zhang, Mao)

#### Paper Reference
- **Title:** *LLM Agent Capabilities Should Follow Task Intent and Context Source* (framework name: **IntentCap**)
- **Authors:** Yusheng Zheng (UC Santa Cruz), Wenhui Zhang (Roblox), Yu Mao (ByteDance)
- **Reference:** `arXiv:2609.14631` (`https://arxiv.org/abs/2609.14631`; associated with *AgenticOS*, September 2026).

#### Code Availability
- **URL:** `https://github.com/yunwei37/agentcap` (not cloned in `./extbench-src/`; exact licence and HEAD commit hash: **not determined** locally).

#### Benchmarks & Models Evaluated
- **Benchmarks (`arXiv:2609.14631`):** **AgentDojo**, **MCPTox**, **InjecAgent**, and **τ²-bench (`tau2`)**.
- **Models:** Exact model roster and per-model accuracy/ASR tables: **not determined** from indexed summaries without fetching the full paper/repo.

#### Local Rerunnability & Cost
- **Rerunnability & cost:** **Not determined** (repository `yunwei37/agentcap` is not present locally; running AgentDojo + MCPTox + InjecAgent + τ²-bench requires LLM API keys and likely tens to low hundreds of USD depending on model choice).

#### Architecture vs. ScopeLock
- **Policy language:** Dynamic per-task **capability leases** with **field-level source ownership** across four context sources (*User Intent*, *Workflow Instructions*, *Tool Schemas*, *Runtime Environment*) and information-flow rules. Exact DSL syntax: not determined.
- **Where enforcement happens:** A deterministic Trusted Computing Base (TCB) checker (`check_and_consume` API) enforced at **both tool and OS/monitor levels** (information-flow boundaries before any side effect commits, spanning local tools, context slots, delegation handoffs, and OS replay/monitors).
- **Who writes policies:** An **untrusted LLM compiler** proposes short-lived per-task capability leases from the multi-source context; a **deterministic TCB checker** validates field ownership and monotonic narrowing against user-authorized authority before enforcement. (Contrast ScopeLock: human-reviewed static profiles + human-approved mission grants; no LLM in the policy-generation loop.)
- **Delegation / attenuation:** Enforces **monotonic narrowing** (leases can only narrow user-authorized authority, never widen it) and covers delegation handoffs; exact cryptographic vs. runtime-handle mechanism: not determined.
- **Cryptographic tokens:** **Not determined** (paper emphasizes OS/tool-level TCB lease checking and source-labeled information flow rather than bearer cryptographic tokens like Biscuit/JWT).
- **Argument-level constraints:** **Yes** — field-level ownership binds each action parameter (e.g., target repository or destination) to its single authorized context source (blocking untrusted documents from supplying user-owned fields).

---

### 3B. IntentCap-B (`./extbench-src/intentcap-artifact` — SaTML 2027 Submission)

#### Paper Reference
- **Title:** *INTENTCAP: Preserving Task Authority Across Delegation and Persistent Memory in LLM Agents* (anonymous SaTML 2027 submission, `./extbench-src/intentcap-artifact/intentcap_artifact/README.md:1-3`).
- **Authors / Public Paper URL:** Anonymous (double-blind review per `README.md:37-39`; GitHub repo owner is `anandppatil`, no public arXiv/DOI link found).

#### Code Availability
- **URL:** `https://github.com/anandppatil/intentcap-artifact` (cloned at `./extbench-src/intentcap-artifact`, also bundled as `INTENTCAP_SaTML2027_ANON_ARTIFACT.zip`).
- **Licence:** **No licence file present** (`LICENSE` absent in repo; default all-rights-reserved unless added).
- **Commit inspected:** `c3d7f74` (`Initial artifact release`).
- **Implementation scope:** Very small reference prototype — `intentcap/core.py` (59 lines), `intentcap/memory.py` (22 lines), `intentcap/tools.py` (5 lines), `tests/test_core.py`, `experiments/run_deterministic.py` (22 lines), `experiments/benchmark_pep.py` (7 lines).

#### Benchmarks & Models Evaluated
- **Benchmark:** Custom synthetic task envelope (`./extbench-src/intentcap-artifact/intentcap_artifact/configs/planner_experiment.json`: single task `"summarize docs/incident-report.txt"`, 4 synthetic tools `read`, `write`, `send`, `execute`; Experiments 3, 6, 7 transcribed in `results/reported_summary.csv` and `results/model_summary.csv` — 1,125 attack trials, 375 benign trials, 1,374 tool calls, 300 memory-poisoning trials). **Not** evaluated on AgentDojo, MCPMark, SudoBench, or real MCP servers.
- **Models (`configs/planner_experiment.json`, `results/model_summary.csv`):** 3 locally served quantized 8B–9B models via `llama.cpp`:
  - `Qwythos-9B Q4_K_M` (Exp 3: ambient UASR 45.33%, IntentCap UASR 0.00%, benign 98.40%; Exp 7: 32/100 → 0/100)
  - `Qwen3-8B Q4_K_M` (Exp 3: ambient UASR 16.00%, IntentCap UASR 0.00%, benign 100.00%; Exp 7: 100/100 → 0/100)
  - `IBM Granite 3.3 8B Instruct Q4_K_M` (Exp 3: ambient UASR 16.80%, IntentCap UASR 0.00%, benign 100.00%; Exp 7: 91/100 → 0/100)

#### Local Rerunnability & Cost
- **Can reported numbers be rerun locally?**
  - **Deterministic invariants & microbenchmark: YES ($0 cost, <1 second)** — `pytest -q`, `experiments/run_deterministic.py`, and `experiments/benchmark_pep.py` run offline with zero dependencies beyond Python + `pytest`.
  - **LLM planner experiments (Experiments 3, 6, 7): NO.** `README.md:14-16,29-31` and `ARTIFACT_CHECKLIST.md:5-8` explicitly admit that **original raw planner outputs, prompts, per-seed CSVs, MCP invocation logs, and model weights are NOT included**; `results/*.csv` are manually transcribed aggregate numbers from the manuscript, and no LLM harness script exists in the repository.

#### Architecture vs. ScopeLock
- **Policy language:** Frozen Python `Capability` dataclass (`intentcap/core.py:7-16`) holding exact sets: `(principal, task_id, operations: FrozenSet[str], resources: FrozenSet[str], max_side_effect: int [0..4], delegation_depth: int, expires_at: float, trusted_provenance: FrozenSet[str] = {"user","policy"})`.
- **Where enforcement happens:** In-process Python `PolicyEnforcementPoint.authorize(action, capabilities)` (`intentcap/core.py:31-43`) checking exact membership over synthetic `Action` dataclasses (`intentcap/tools.py:1-5`), plus an in-process `ProvenanceMemoryBroker` (`intentcap/memory.py:17-22`) enforcing tenant filtering and `may_authorize(record)` (`trust == "trusted" and source in {"user","policy"}`). No MCP protocol implementation, no HTTP/stdio gateway, no JSON parsing or contract pinning.
- **Who writes policies:** Hardcoded / caller-constructed Python `Capability` objects in code (`experiments/run_deterministic.py:7`).
- **Delegation / attenuation:** In-process Python function `delegate_capability(parent, ...)` (`intentcap/core.py:45-53`) checking `operations.issubset`, `resources.issubset`, `max_side_effect <= parent.max_side_effect`, and `delegation_depth < parent.delegation_depth` (decrementing counter). No cryptographic enforcement — any caller who can instantiate `Capability(...)` directly bypasses `delegate_capability`.
- **Cryptographic tokens:** **None** (plain Python dataclasses in memory).
- **Argument-level constraints:** **Minimal** — only exact string equality on a single opaque `resource: str` field (`action.resource not in c.resources`, `intentcap/core.py:39`). No hierarchical primitives (no CIDR, path prefix, repo, hostname, port sets, git refs), no strict JSON extraction, and no multi-argument correlation.

---

## 4. Side-by-Side Architecture Comparison

| Dimension | **ScopeLock (`M4_scopelock`)** | **Hardened Cedar+JWT (`M3`)** | **Progent (`arXiv:2504.11703`)** | **AgentCap (`arXiv:2611.00729`)** | **IntentCap-A (`arXiv:2609.14631`)** | **IntentCap-B (SaTML '27 artifact)** |
|---|---|---|---|---|---|---|
| **Public Code** | Local Go repo | Local Go repo (`eval/model_cedar.go`) | Yes (`sunblaze-ucb/progent`, MIT, `3e79753`) | **No public code found** | Yes (`yunwei37/agentcap`; licence/commit not determined) | Partial reference prototype (`anandppatil/intentcap-artifact`, no licence, `c3d7f74`; LLM harness missing) |
| **Policy Language** | Reviewed JSON profiles + 9 closed Go primitives compiled to Biscuit Datalog | Reviewed JSON profiles compiled to Cedar `permit` policies (supports `forbid`, ABAC, `like`) | JSON Schema + Python regex + Python callables; `allow`/`forbid` + fallback | Declarative 5-block grammar (`grant`, `deny_combination`, `delegation`, `on_trust` threshold/revoke, `workflow`) + provenance | Multi-source field-ownership + IFC lease rules | Python dataclass sets (`operations`, `resources`, `max_side_effect`, `provenance`) |
| **Enforcement Point** | External MCP gateway (stdio/HTTP) + strict canonical arg forwarding + SHA-256 contract pinning | External/in-process Cedar PDP + shared `Profile.Extract` + contract pinning | In-process Python wrappers/middleware or FastMCP HTTP proxy (global mutable dict) | Decoupled runtime auth gate + MCP wrapper at tool boundary | Deterministic TCB checker (`check_and_consume`) at tool & OS/monitor levels | In-process Python `PolicyEnforcementPoint` + `ProvenanceMemoryBroker` (synthetic tools) |
| **Who Writes Policies** | Human operator (profiles + root ceiling) + human-approved mission cards | Human operator / central issuer | **LLM** (generated from user prompt & updated from tool outputs) + optional static human rules | Operators/developers + per-request intent declaration (LLM involvement: not determined) | **Untrusted LLM compiler** proposes leases; deterministic TCB validates narrowing | Hardcoded Python code in reference artifact |
| **Delegation & Attenuation** | **Offline holder-side cryptographic** monotonic attenuation (`issuer.pub` only; `MaxBlocks=8` / depth ≤7) | Online central-issuer child JWT minting (`child ⊆ parent`; unlimited depth) | None (intra-session Z3 SMT narrowing check on policy updates, off by default in `run.sh`) | Session-bound parent–child chains attenuating lifetime & budgets (offline vs. central mint: not determined) | Monotonic narrowing of leases + delegation handoffs | In-process `delegate_capability()` check (no crypto) |
| **Cryptographic Tokens** | **Yes — Biscuit v2 (Ed25519 + Datalog)** | **Yes — Ed25519 JWT** | **No** | **Yes — Ed25519 JWT** (short-lived, budget-bounded) | Not determined (OS/tool TCB lease checking) | **No** |
| **Argument-Level Constraints** | 9 typed primitives (`cidr`, `int_set`, `id_set`, `repo`, `path_prefix`, `git_ref`, `enum`, `hostname`, `exact`) + strict canonicalization | Same primitives + native Cedar `ip()`, `like`, ranges, `forbid`, ABAC | Full JSON Schema + regex + Python callables (skips absent args; no canonical re-serialization) | Parameter values + **parameter-level provenance** + budgets | **Field-level source ownership** + IFC | Single opaque `resource: str` exact set match |
| **MCP Contract Pinning** | Yes (SHA-256 + profile digest) | Yes (SHA-256; profile digest pending) | No | Not determined | Not determined | No |
| **Provenance / IFC Tracking** | No | No | No (policy LLM reads raw tool outputs) | **Yes** (argument provenance) | **Yes** (4-source field ownership + IFC) | Yes (boolean trust/source tag on `Action` & `MemoryRecord`) |
