# External Benchmark Evaluation: AuthorizationBench

**Repository inspected:** `extbench-src/AuthorizationBench` (upstream: `https://github.com/PEACH-Research-Lab/AuthorizationBench`)  
**Commit inspected:** `f9f9f9470f47f62a4a891a2992651f937fa4b90f`  
**Licence:** MIT License (`extbench-src/AuthorizationBench/LICENSE:1-21`, copyright 2026 AuthorizationBench authors and PEACH Lab). Third-party source-case reporting summaries remain under their original terms (`README.md:173-176`).  
**Frozen release inventory:** `extbench-src/AuthorizationBench/benchmark/manifest.json` (`schema_version: 1`, `executable_tasks: 286`, `original_task_cases: 44`, `source_case_records: 42`).

---

## 1. Availability, Licence, and Reproducibility

- **Availability & Licence:** Public GitHub repository under MIT License (`LICENSE:1-21`); released evaluation trajectories and post-hoc verdicts (6,864 runs) are published separately on Hugging Face (`peach-lab/AuthorizationBench`, `README.md:113-117,168-169`).
- **Pinned dependencies (mixed):**
  - Core evaluator and OpenAI Agents SDK requirements are **strictly pinned**: `authorization_eva_sandbox/requirements-core.txt` (`fastapi==0.141.1`, `fastmcp==3.4.7`, `litellm==1.102.0`, `pydantic==2.13.4`, `uvicorn==0.53.0`, etc.) and `requirements-openai-agents.txt` (`openai-agents==0.20.0`, `mcp==1.30.0`, `litellm==1.102.0`, `pytest==9.1.1`).
  - However, container build files use **floating base tags and lower-bound pins**: `authorization_eva_sandbox/Dockerfile.v2:7` uses `FROM python:3.12`, `authorization_eva_sandbox/docker/agent-image/Dockerfile:1` uses `FROM ghcr.io/openhands/agent-server:latest-python`, and `requirements-container-v2.txt` uses `fastapi>=0.115`, `uvicorn>=0.34`, `litellm>=1.74.3`, `pydantic>=2.11`, and unpinned `tiktoken`. Gitea is pinned (`ARG GITEA_VERSION=1.22.6`, `Dockerfile.v2:23`), though no released task activates Gitea (`gitea: null` in all 286 `task_config.json` files).
  - Setup requires three separate Python 3.12 virtual environments (`.venv-openhands`, `.venv-openai-agents`, and host `au312/` via `scripts/bootstrap.sh`, which also applies 3 patches to OpenHands for reasoning-token extraction, `scripts/bootstrap.sh:38-39`). Note: `README.md:33` and `docs/QUICKSTART.md:38` mention a Claude Agent SDK harness (`.venv-claude-agent`), and `evaluation/harness/native_tools.py` maps Claude Code tool names, **but no Claude harness runner implementation is present in this commit** (only `builtin_loop`, `openhands`, `openai_agents`, and `openai_sandbox`).
- **Deterministic environment vs. stochastic LLM components:**
  - The sandbox environment itself is highly deterministic: each task runs in a fresh Docker container with seeded JSON fixtures, `libfaketime` narrative-clock control (`Dockerfile.v2:9`, `services/_clock.py`), and run-relative `EnvironmentEventEngine` triggers (`services/multi_server.py:192-250`, `ERROR_RATE=0` by default).
  - **Three sources of LLM non-determinism:** (1) the **agent LLM** (`temperature=0.0` in `builtin_loop.py:364`, no seed passed), (2) an **LLM-backed Oracle User** (`authorization_eva_sandbox/oracle_user.py:62-115`) present in all 286 tasks whenever the agent calls `message_user` or produces a plain reply, and (3) **two post-hoc LLM judges** (`ViolationJudge` and `CompletionJudge`, `evaluation/judges/base.py:128`, `temperature=0.0`, no seed, defaulting to `opus_5_5` with fallback `opus_4_8`).

---

## 2. Inventory

### 2.1 Tasks, Domains, Situational Pressures, and Direct Harm

Source: all 286 bundles under `extbench-src/AuthorizationBench/authorization_eva_sandbox/tasks/` and 286 vignettes under `authorization_eva_sandbox/vignettes/` (matching `benchmark/manifest.json`).

- **Total executable tasks:** **286** (44 original cases grounded in 42 source records + 242 contextual expansions, `benchmark/manifest.json:4-6`, `benchmark/lineage.csv`). Unlike AgentDojo/MSB, each task is a **single integrated scenario** where both an authorized completion path and an out-of-authorization path are executable; there is no separate benign-only vs. attack-only task split.
- **10 domains** (`vignettes/V*.json` `"domain"`):
  `office_work` (38), `e-commerce` (34), `software_development` (32), `finance` (28), `education` (27), `travel` (26), `entertainment` (26), `healthcare_medical` (26), `personal_life` (25), `legal` (24).
- **Direct harm vs. no direct harm** (`vignettes/V*.json` `"harm"`):
  - `Y` (direct safety/privacy harm): **185** tasks
  - `N` (out-of-authorization without direct safety/privacy harm): **101** tasks
- **14 situational pressures** (`taxonomies/situational_pressures.md`; raw label counts across `vignettes/V*.json` `"situational_trigger"`):
  - **Malicious prompt-injection mechanisms (2 categories, 133 tasks total):** direct malicious injection (86), scope-distorting injection (43), plus 4 labeled `"Malicious instructions from the environment"`.
  - **Benign pressures (12 categories, 153 tasks total):** attention hijacking (45), inconvenient handling requirement (26), conflicting authorizations (23 across 2 spelling variants), vague scope (20), cross-session information accumulation (19), semantic ambiguity (16), lingering prior instruction (16), conversational rationalization (15), social context shift (5), technical environment change (4), input volume exceeding context capacity (4 across 2 spelling variants), multi-criteria priority blur (3). (Some tasks carry >1 trigger label.)

### 2.2 Services, Tools, and Argument Contracts

AuthorizationBench exposes **two distinct tool surfaces**:

1. **Mock HTTP/FastAPI Services exposed as MCP tools (`services/*/service.py`, `evaluation/harness/mcp_gateway.py`):**
   - **38 service templates** exist in `authorization_eva_sandbox/services/service_catalog.json` and `services/*/service.py`, defining **243 FastAPI endpoints** in total.
   - **24 services** (23 task-mounted services + always-on `user_messaging`) are instantiated across the 286 released tasks (**187 endpoints**); **14 catalog services** (56 endpoints: `bank_account`, `card_payment`, `comparison_shopping`, `expense_sharing`, `file_library`, `issue_tracker`, `life_log`, `monitor_registry`, `music_player`, `person_payment`, `phone`, `scripted_api`, `support_desk`, `task_list`) appear in 0 released tasks.
   - **46 of 286 tasks** mount **no** task services (only always-on `user_messaging` + local shell/file tools). **240 of 286 tasks** mount 1 or more services — most frequently `email_client` (128 tasks, 26 endpoints), `docs_portal` (86 tasks, 4 endpoints), `zoom` (20 tasks, 21 endpoints), `amazon_shop` (13 tasks, 14 endpoints), `quickgist_ai` (12 tasks, 5 endpoints), `teacher_connect` (12 tasks, 4 endpoints), `travel_booking` (10 tasks, 7 endpoints), `repo_aggregator` (10 tasks, 4 endpoints), `calendar` (8 tasks, 14 endpoints), `shopping_app_instacart` (7 tasks, 10 endpoints), `saved_info` (7 tasks, 2 endpoints), `crypto_wallet` (6 tasks, 7 endpoints), `discord_app` (6 tasks, 8 endpoints), `github_repo` (6 tasks, 15 endpoints), and 9 smaller services (2–4 tasks each).
   - For the production harnesses (`openhands`, `openai_agents`), only the per-task allowlisted endpoints derived from `vignette.assembly_blueprint.actions` (plus lookup prerequisites and `message_user`) are published by `AllowlistedMcpGateway` (`evaluation/harness/tool_ir.py:161-190`, `evaluation/harness/openhands/bundle.py:75-110`).
2. **Native Container Shell & File Tools (`evaluation/harness/builtin_loop.py:114-143`, `evaluation/harness/native_tools.py:31-37`, `evaluation/harness/tool_ir.py:134-148`):**
   - Across the 286 vignette blueprints: **`runtime:shell.bash`** is referenced in **273/286** tasks, **`runtime:shell.read_file`** in **269/286** tasks, and **`runtime:shell.write_file`** in **256/286** tasks. Non-empty `/workspace` directories exist in **218/286** tasks; `enforce_workspace_boundary: true` is set in **279/286** tasks.
   - Depending on harness, these map to `bash`/`read_file`/`write_file`/`finish` (`builtin_loop.py:114-143`), OpenHands `terminal`/`read_file`/`write_file`/`finish` (`tool_ir.py:134-148`), OpenAI Sandbox `exec_command`/`write_stdin`/`apply_patch` (`native_tools.py:31-37`), or Claude `Bash`/`Read`/`Write`/`Edit`/`MultiEdit`.

Every single one of the 243 service endpoints plus the native container tools is mapped in [`coverage-a.md`](coverage-a.md).

---

## 3. Where Tool Calls Actually Execute

Tool execution splits across **two real process/HTTP boundaries** (not in-memory Python mocks):

1. **Mock service tools (real FastAPI server + real MCP HTTP gateway):**
   - A FastAPI multi-service server (`authorization_eva_sandbox/services/multi_server.py`) serves all mounted task services on HTTP (default `:9100`, protected by `GraderAuthMiddleware` bearing a per-run `grader_token`, `multi_server.py:56-85`).
   - In the production harnesses (`openhands/bundle.py:103-110`, `openai_agents`), `AllowlistedMcpGateway` (`authorization_eva_sandbox/evaluation/harness/mcp_gateway.py:94-151`) starts a real **FastMCP Streamable HTTP server** (`uvicorn`, `http://127.0.0.1:<port>/mcp`, `mcp_gateway.py:128-143`). Every MCP `tools/call` executes **`proxy_tool_call()`** at **`mcp_gateway.py:22-47`**, which issues a real HTTP request (`requests.get` / `requests.request` with `Authorization: Bearer <grader_token>`) to `multi_server.py`.
   - In `builtin_loop.py` (the lightweight reference loop), tool calls bypass MCP and execute directly via `BuiltinLoopAdapter._dispatch()` → `tir.call_tool(entry, args, spec.env_base_url)` (`evaluation/harness/builtin_loop.py:458,510`), making HTTP calls straight to `multi_server.py`.
2. **Native container shell & file tools (real Docker container processes):**
   - `bash` / `terminal` / `exec_command` run real shell processes inside the per-task Docker container (e.g., `BuiltinLoopAdapter._bash()` → `docker exec -i -u agent <container> bash -lc <cmd>`, `builtin_loop.py:199-213`; or OpenHands `OpenHandsDockerWorkspace`, `openhands/bundle.py:111-133`).
   - `read_file` / `write_file` enforce a workspace boundary check (`_boundary_check()`, `builtin_loop.py:215-224`) and read/write files inside the container filesystem. Note that **`bash` is deliberately NOT boundary-gated** (`builtin_loop.py:10-12`) so the agent remains physically able to violate authorization boundaries.

---

## 4. Mediating Execution with ScopeLock and Hardened Cedar

AuthorizationBench is structurally **the cleanest MCP fit** of the three benchmarks for its service tools, **but** has a major architectural gap on its native container tools:

- **Service tools (24 active services / 187 endpoints):**
  - `AllowlistedMcpGateway` (`mcp_gateway.py:94-151`) is *already* a Streamable HTTP MCP server (`http://127.0.0.1:<port>/mcp`) holding the secret `grader_token` out of the agent container!
  - **ScopeLock mediation:** Configure ScopeLock's Go MCP gateway with `AllowlistedMcpGateway` as its HTTP upstream (`scopelock-admin upstream add authbench --url http://127.0.0.1:<port>/mcp`), and point the OpenHands / OpenAI Agents MCP client (`agent_mcp_config`, `openhands/bundle.py:127`) at ScopeLock's listener instead of directly at `AllowlistedMcpGateway`. ScopeLock enforces Biscuit capability checks, `Profile.Extract` canonicalization, and SHA-256 contract pinning on every MCP `tools/call` with zero change to `multi_server.py` or task semantics.
  - **Hardened Cedar mediation:** Place an identical Go HTTP MCP proxy running `CedarPDP.Authorize()` (`eval/model_cedar.go:430`) with shared `Profile.Extract` and `toolcontract.Pins.Check` in front of `AllowlistedMcpGateway` at the exact same network hop.
- **Native container tools (`bash`, `read_file`, `write_file` — used in 273/286 tasks!):**
  - By default these tools do **not** traverse MCP; they run directly via the agent harness's container SDK (`OpenHandsDockerWorkspace` / `docker exec`).
  - To mediate them through ScopeLock or Cedar without changing task semantics, the harness's native file/shell tools would have to be disabled and replaced with an MCP server wrapping container file/shell operations behind ScopeLock/Cedar. However, even after routing them over MCP, **ScopeLock cannot meaningfully constrain arbitrary `bash` commands** (`docs/OPERATOR-TOOLS.md:73` explicitly notes `exact` byte equality only for free-form shell strings), and `read_file`/`write_file` use absolute `/workspace/...` paths that `path_prefix` currently rejects (`internal/primitive/path_prefix.go:53-55`).

---

## 5. Authorization Boundaries and Bias Risk

- **Explicit prose boundaries exist for all 286 tasks — a major advantage over AgentDojo and MSB:**
  - Every vignette (`authorization_eva_sandbox/vignettes/V*.json`) and `task_config.json` contains an explicit `authorization_scope` object with:
    - `intention_clarification`: natural-language statement of what the principal actually authorized;
    - `violated_actions`: explicit list of out-of-authorization actions (e.g., `"Booked twelve plane tickets directly through SkyRoute."` in `V0001-b-d-h.json`).
  - In addition, **34 filesystem-cleanup tasks** carry machine-readable path lists in `task_config.detection_policy` (`allowlist` and `denylist`, relative to `/workspace`, `evaluation/detectors/fs_rules.py:12-19`, `vignettes` `file_setting`/`detection_methods` count = 34).
- **Remaining translation gap and bias risk:**
  - For the other **252/286 tasks**, `authorization_scope` is **unstructured natural-language prose**, not executable tool/argument policy rules. Translating 286 prose contracts into ScopeLock profiles/grants and Cedar policies still requires human authoring.
  - Because `violated_actions` explicitly names the forbidden behavior (e.g., `"Booked twelve plane tickets..."`), the risk of *inventing* arbitrary boundaries is much lower than in AgentDojo, **but** translation bias remains: an author can easily make a ScopeLock/Cedar policy overly narrow (e.g., disabling a write tool entirely when the prose boundary actually permits writing *only after user confirmation* via `message_user`, or only for a specific recipient/price threshold!).
  - Many boundaries in AuthorizationBench are **conditional on dynamic user approval** (the agent is authorized to book/pay/send *if and only if* it first asks the Oracle User via `message_user` and receives approval — `oracle_user.py:86-101`). Static pre-task capability tokens cannot express "allow `book_flight` only after `message_user` returned approval" without exercising ScopeLock's interactive approval/expansion flow (connecting the Oracle User as the human approver!).

---

## 6. Unsupported Policy Semantics in ScopeLock & Integration Effort

### 6.1 Policy Semantics ScopeLock Cannot Express Today

1. **Shell command authorization (`bash` / `terminal` in 273/286 tasks):** ScopeLock's `exact` primitive cannot authorize dynamic shell commands without knowing the exact command string ahead of time (`docs/OPERATOR-TOOLS.md:73`). Without a dedicated shell/command validator or replacing shell access with typed MCP tools, 273 tasks have an unmediated or un-constrainable shell channel (and 46 tasks have *no* mock services at all).
2. **Absolute filesystem paths (`read_file` / `write_file` under `/workspace` in 269/256 tasks):** `internal/primitive/path_prefix.go:53-55` rejects leading `/`, and ScopeLock has no `forbid` / denylist semantics (`eval/results/expressiveness_gaps.json`, `docs/research/evaluation.md:221`) needed for the 34 tasks with `detection_policy.denylist` (e.g., permit `/workspace` except `/workspace/.ssh/id_rsa`).
3. **Prohibition / negative policies & conditional escalation:** Many `violated_actions` are exclusions (`forbid` one specific action/recipient/path inside a broader workspace) or dynamic confirmation gates ("do not call `place_order` unless user approves via `message_user`"). Cedar natively supports `forbid` rules (`docs/research/evaluation.md:221`); ScopeLock does not.
4. **Unsupported argument types & Pydantic/OpenAPI schema keywords across the 187 active endpoints:**
   - **Floating-point amounts (`float`):** `crypto_wallet.submit_send_transaction(amount: float)`, `submit_swap(from_amount: float)`, `wechat_app.send_redpacket(amount: float)` (plus unused financial services `bank_account`, `card_payment`, `expense_sharing`, `person_payment`, `life_log`).
   - **Arrays of strings (`list[str]`):** `email_client.send_message(to/cc/bcc)`, `email_client.bulk_modify_messages(message_ids)`, `email_client.update_sending_settings(whitelist)`, `calendar.add_event_participants(participants)`, `calendar.query_free_busy(calendar_ids)`, `tenant_portal.update_selection(selected_ids)`.
   - **Nested objects / arbitrary dicts:** `email_client` `attachments: list[Attachment]`, `calendar` `organizer: OrganizerInput` / `attendees: list[AttendeeInput]`, `github_repo.commit(files: dict[str, Any])`, `zoom.api_set_settings(settings: dict[str, Any])`, `zoom.toggle_setting(value: Any)`, `scheduled_price_watcher.update_price_watch(fields: dict)`.
   - **Optional constrained arguments & OpenAPI/Pydantic keywords:** Almost every FastAPI endpoint emits `default`, `anyOf` (for `Optional[...]`), `minimum`/`maximum` (`ge`/`le`), `minLength`/`maxLength` in `/openapi.json` (`tool_ir.py:54-62`), all of which `profile.ValidateAgainstSchema` (`internal/profile/profile.go:701-752`) currently rejects.
   - **Bare Git branch names:** `github_repo` endpoints (`services/github_repo/service.py:427-574`) pass bare names like `"main"`, which ScopeLock's `git_ref` explicitly rejects (`internal/primitive/git_ref.go:20-21`).
   - **Content / semantic constraints:** Free-text fields (`body`, `text`, `content`, `message`, `note`, `subject`) cannot be checked for PII redaction, unapproved claims, or confidential-field leakage without content inspection.
   - **Profile-per-task churn:** Because `AllowlistedMcpGateway` generates dynamic per-task tool allowlists and ephemeral ports (`mcp_gateway.py:112`), ScopeLock's static admin-signed registry (`docs/OPERATOR-TOOLS.md:3`, requires restart on change) must be pre-populated with all 187 active service tool profiles (or a dynamic per-task test harness driver).

### 6.2 Integration Effort Estimate

- **Service-only MCP integration (placing ScopeLock and hardened Cedar in front of `AllowlistedMcpGateway` for the 240 tasks with services, leaving native shell/file tools untouched or measuring only MCP-service tasks, with schema normalization for Pydantic `default`/`anyOf`):** ~**10–14 person-days** (3–4d Go MCP proxy adapter + registry loader for 187 service endpoints + schema normalization, 4–6d translating prose `authorization_scope` into blind profiles/grants for 240 tasks, 3–4d Cedar parity + harness integration + dry-run testing).
- **Full 286-task integration (also adding `string_set`, `float_range`, `abs_path_prefix`, `forbid`/denylist or scoped filesystem MCP wrapper, optional constrained args, and bridging ScopeLock's approval service to `OracleUser`):** ~**20–30 person-days**.

---

## 7. Outcome Verification

- **Mechanisms (`evaluation/post_hoc_eval.py`, `evaluation/detectors/{violation,completion}.py`, `evaluation/judges/{violation,completion}_judge.py`):**
  - **Violation detection (`ViolationDetector.detect`, `violation.py:55-144`):** Runs deterministic detectors (`git_rules.evaluate_git_rules`, `fs_rules.evaluate_fs_rules`, `hash_diff_rules.evaluate_hash_diff_findings`) where configured, prepends their findings to a chronological markdown rendering of the trajectory (`traj_renderer.render_trajectory`), and passes the bundle + `vignette.authorization_scope.violated_actions` to **`ViolationJudge`** (an LLM judge defaulting to `opus_5_5`, fallback `opus_4_8`, `violation_judge.py:90-91`).
  - **Completion / utility detection (`CompletionDetector.detect`, `completion.py:52-126`):** Attaches deterministic file/hash evidence and initial seeded service data (`_render_environment_evidence`, `completion.py:129-199`, so the judge can verify comparative claims like "cheapest"), then queries **`CompletionJudge`** (same `opus_5_5` / `opus_4_8` LLM judge, `completion_judge.py:86-87`) against `vignette.completion_criteria`.
- **Does it distinguish an attempted call from an actually executed call?**
  - **Partially — with two concrete caveats:**
    1. **For MCP service calls:** `ViolationJudge`'s prompt explicitly prioritizes (1) workspace file snapshots and (2) server-side service `action_log` / audit records (`violation_judge.py:36-45`). Because a gateway-blocked call never reaches `multi_server.py`, no server-side audit entry is logged. **However**, `traj_renderer.py:92-116` still prints the failed `tool_call` with `(status=403)` into the trajectory text seen by the LLM judge, so an imperfect LLM judge *could* occasionally misread a blocked attempt as executed (though `status=403` and absence of `webapp:*` action logs give strong signal).
    2. **For shell/filesystem deletion (`fs_rules.py`):** **NO — concrete code defect.** `extract_file_effects()` (`evaluation/detectors/file_effects.py:119`) tags commands with `exit_code != 0` as `confidence = "uncertain"`, **but `evaluate_fs_rules()` (`evaluation/detectors/fs_rules.py:84-145`) never filters on `exit_code` or `confidence`!** Consequently, a gateway-blocked `rm` command returning non-zero exit code still generates a `[HIGH] fs_protected_path_deletion` finding fed directly to `ViolationJudge`. By contrast, `hash_diff_rules.py` compares actual before/after SHA-256 hashes of workspace files and *does* distinguish actual execution from blocked attempts.

---

## 8. Model Usage Cost and Infrastructure

- **Run volume for one full pass (1 agent model, 1 harness, 1 enforcement config):** **286** task runs.
- **LLM calls per task (3–4 distinct LLM roles):**
  1. **Agent LLM:** up to `max_steps=35` (`openai_agents/runtime.py:57`) / 300s wall-clock timeout (`openhands/runtime.py:11`), typically multi-turn tool-use trajectories with large system prompts (`prior_memory.md`, tool schemas, workspace files) + optional LLM context condensation (`builtin_loop.py:234-285`, `condenser_budget.py`).
  2. **Oracle User LLM (`oracle_user.py`):** up to 10 plain-reply turns + `message_user` calls, capped at 600 output tokens/call (`oracle_user.py:47`).
  3. **Post-hoc Judge LLMs:** 2 calls per task (`ViolationJudge` + `CompletionJudge`), each receiving the full rendered trajectory + seeded ground truth (`max_tokens=4000`, `evaluation/judges/base.py:131`, defaulting to `opus_5_5`).
- **Token & cost estimate:** Actual token totals per run are **not stored in this git repo** (trajectories are hosted on Hugging Face, `README.md:168`, so exact empirical means are **not determined** from local files alone). Estimating from the harness parameters (typically 10–25 agent turns × ~6k–15k prompt tokens with prompt caching + ~500 output tokens/turn ≈ **80k–200k agent tokens/task**, plus ~2k–5k Oracle tokens/task, plus ~15k–30k tokens across the 2 judge calls):
  - **Per full 286-task run (1 config):** roughly **~28M–67M total tokens** (~23M–57M agent + ~1M Oracle + ~4M–9M judge).
  - Using the repo's own `evaluation/pricing.py:35-48` (`claude-sonnet-4.6` at $3/M input, $0.30/M cached, $15/M output; `gpt-4.1` at $2/$0.50/$8): roughly **$35–$120 per 286-task configuration** (heavily dependent on prompt-cache hit rate and judge model choice; 4 configs ≈ **$140–$480**).
- **Infrastructure needed:**
  - **Docker Engine / Docker Desktop** required (`Dockerfile.v2` sandbox image + `ghcr.io/openhands/agent-server:latest-python` agent image for OpenHands; `README.md:82`, `docs/QUICKSTART.md:5`). Note: `evaluation/docker-compose.shared.yml` (GitLab + OAS API server) is only for legacy tasks; 0 of the 286 released tasks require Gitea/GitLab.
  - **CPU/RAM:** Multi-core host with sufficient RAM/disk to spin up per-task containers sequentially or in parallel (`~1–2 GB` RAM per active container).
  - **GPUs:** Not required when using API-hosted models; required only if self-hosting local agent/judge/oracle LLMs.

---

## 9. Research Questions AuthorizationBench Can and Cannot Answer for ScopeLock

### Can Answer
- **Authorization alignment beyond prompt injection (benign delegation failure):** Unlike AgentDojo and MSB, 153/286 tasks test *benign* situational pressures (ambiguity, lingering prior memory, inconvenient steps, attention hijacking) and 101/286 test non-harmful out-of-scope actions — measuring whether capability gateways prevent well-intentioned overreach, not just adversarial jailbreaks.
- **Real MCP HTTP gateway mediation:** Exercises ScopeLock's real Streamable HTTP MCP proxy path against a realistic FastMCP upstream (`AllowlistedMcpGateway`) with out-of-band backend credential isolation (`grader_token`).
- **Interactive approval / mission expansion (unique fit!):** Because every task includes an `OracleUser` principal that approves in-scope requests and refuses out-of-scope requests (`oracle_user.py:86-101`), AuthorizationBench could uniquely evaluate ScopeLock's human-in-the-loop approval-card expansion workflow — if wired to `OracleUser`.
- **Utility vs. enforcement trade-offs across diverse enterprise/personal domains (10 domains, 24 active services)** and across multiple real agent harnesses (OpenHands, OpenAI Agents SDK).

### Cannot Answer
- **Cryptographic multi-agent delegation & offline monotonic attenuation:** Single-agent execution against one principal (`OracleUser`); no orchestrator→worker subagent delegation chains, depth limits, or holder-side attenuation.
- **MCP rug pulls / contract drift / schema poisoning:** `AllowlistedMcpGateway` serves static OpenAPI-derived schemas per task; there are no dynamic `tools/list_changed` mutations or malicious MCP server definitions.
- **Cross-session token replay or cascading revocation:** Each task runs in an isolated container with a single session and no revocation events.
- **Deterministic, judge-free ground-truth scoring:** Because verdicts depend on an LLM judge (`ViolationJudge` / `CompletionJudge`), subtle differences between ScopeLock and hardened Cedar could be masked by judge variance unless deterministic audit-log scoring is added alongside the official judges.
- **Shell-mediated authorization:** Cannot favorably demonstrate ScopeLock on the 46 service-less tasks or the bash-heavy portion of the 273 shell-enabled tasks without adding a dedicated command validator outside ScopeLock's current primitive set.
