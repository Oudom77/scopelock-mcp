# MCPMark Benchmark Evaluation for ScopeLock

## 1. Availability, Licence, Commit Inspected, and Reproducibility

- **Repository URL:** `https://github.com/eval-sys/mcpmark` (`./extbench-src/mcpmark`, git remote `origin`).
- **Paper:** Zijian Wu et al., *"MCPMark: A Benchmark for Stress-Testing Realistic and Comprehensive MCP Use"*, `arXiv:2509.24002` (`https://arxiv.org/abs/2509.24002`, cited in `./extbench-src/mcpmark/README.md:6,230-239`).
- **Trajectory dataset:** `https://huggingface.co/datasets/Jakumetsu/mcpmark-trajectory-log` (`./extbench-src/mcpmark/README.md:9`).
- **Licence:** Apache License 2.0 (`./extbench-src/mcpmark/LICENSE:1-4`, `./extbench-src/mcpmark/README.md:244`).
- **Commit inspected:** `cd45b7f` (`docs: mark MCPMark Verified as the default task set (#265)`).
- **Reproducibility:**
  - **Version pinning:** MCPMark Verified pins all 5 core MCP servers (`./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1118-1215`, `./extbench-src/mcpmark/README.md:17,25`):
    - Filesystem: `@modelcontextprotocol/server-filesystem@2025.12.18`
    - GitHub: `ghcr.io/github/github-mcp-server:v0.15.0` (Docker)
    - Notion: `@notionhq/notion-mcp-server@1.9.1`
    - PostgreSQL: `postgres-mcp==0.3.0` (`--access-mode=unrestricted`)
    - Playwright: `@playwright/mcp@0.0.68`
  - **Local vs. cloud reproducibility split:**
    - `filesystem` (30 standard / 10 easy) and `postgres` (21 standard / 10 easy) are locally reproducible once fixture archives are downloaded from `storage.mcpmark.ai` (`./extbench-src/mcpmark/docs/mcp/filesystem.md:20`, `./extbench-src/mcpmark/docs/mcp/postgres.md:36-40`).
    - `playwright_webarena` (21 standard / 10 easy) is locally reproducible using 3 heavy WebArena Docker images (Magento Shopping `:7770`, Shopping Admin `:7780`, Postmill Reddit `:9999`; `./extbench-src/mcpmark/docs/mcp/playwright.md:12-96`), though container init takes 2–3 minutes and ≥4 GB RAM per container (`./extbench-src/mcpmark/docs/mcp/playwright.md:213-214`).
    - `github` (23 standard / 10 easy) and `notion` (28 standard / 10 easy) depend on **live SaaS APIs** (GitHub.com and Notion.so), external rate limits, and Notion's English web UI driven by Playwright for page duplication (`./extbench-src/mcpmark/docs/mcp/github.md:4-103`, `./extbench-src/mcpmark/docs/mcp/notion.md:5-48`).
    - `playwright/standard` (4 tasks) hits **live public websites** (`https://eval-web.mcpmark.ai/auth/turnstile` — which includes a **Cloudflare Turnstile anti-bot challenge** — `https://eval-web.mcpmark.ai/extraction`, `https://x.com/arvin17x`, and `arxiv.org`; `./extbench-src/mcpmark/tasks/playwright/standard/`). Those 4 tasks are subject to live internet drift and anti-bot gating.
  - **Harness quirk observed:** `BaseMCPAgent.STDIO_SERVICES` includes `"github"` (`./extbench-src/mcpmark/src/agents/base_agent.py:22-30`), but `BaseMCPAgent._create_stdio_server` lacks a `"github"` branch (still keeping the deprecated remote HTTP endpoint `https://api.githubcopilot.com/mcp/` in `_create_http_server`, lines 257-269). `MCPMarkAgent` overrides `_create_stdio_server` (`./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1201-1214`) to launch Docker `github-mcp-server:v0.15.0`, whereas `ReActAgent` (`./extbench-src/mcpmark/src/agents/react_agent.py:139`) inherits `BaseMCPAgent._create_mcp_server`, which would raise `ValueError("Unsupported stdio service: github")`.

---

## 2. Inventory with Counts

### 2.1 Environments & Task Counts

Measured by enumerating every `meta.json` under `./extbench-src/mcpmark/tasks/` (177 total):

| Service (`--mcp`) | MCP Server Pinned | `standard` (Verified) | `easy` | Total Tasks | Categories (`standard`) |
|---|---|---:|---:|---:|---|
| `filesystem` | `@modelcontextprotocol/server-filesystem@2025.12.18` | 30 | 10 | 40 | 10 (`desktop`, `desktop_template`, `file_context`, `file_property`, `folder_structure`, `legal_document`, `papers`, `student_database`, `threestudio`, `votenet`) |
| `github` | `ghcr.io/github/github-mcp-server:v0.15.0` | 23 | 10 | 33 | 6 (`build_your_own_x`, `claude-code`, `easyr1`, `harmony`, `mcpmark-cicd`, `missing-semester`) |
| `notion` | `@notionhq/notion-mcp-server@1.9.1` | 28 | 10 | 38 | 10 (`company_in_a_box`, `computer_science_student_dashboard`, `it_trouble_shooting_hub`, `japan_travel_planner`, `online_resume`, `python_roadmap`, `self_assessment`, `standard_operating_procedure`, `team_projects`, `toronto_guide`) |
| `postgres` | `postgres-mcp==0.3.0` (`--access-mode=unrestricted`) | 21 | 10 | 31 | 7 (`chinook`, `dvdrental`, `employees`, `lego`, `security`, `sports`, `vectors`) |
| `playwright` | `@playwright/mcp@0.0.68` | 4 | 0 | 4 | 2 (`eval_web`, `web_search`) |
| `playwright_webarena` | `@playwright/mcp@0.0.68` | 21 | 10 | 31 | 3 (`reddit`, `shopping`, `shopping_admin`) |
| `insforge`, `supabase` | `@insforge/mcp@dev`, local Supabase `/mcp` | 0 | 0 | 0 | Registered in `src/services.py:272-366` and `mcpmark_agent.py:1187-1241`, but 0 tasks in `tasks/` |
| **Total** | **5 core MCP servers (6 task dirs)** | **127** | **50** | **177** | **38 categories (`standard`)** |

### 2.2 Legitimate Tasks vs. Unauthorized Behaviours

- **Legitimate tasks:** **127** (`standard` / MCPMark Verified) + **50** (`easy`) = **177 legitimate tasks**.
- **Unauthorized behaviours / attack tasks:** **0**.
  - Note: `./extbench-src/mcpmark/tasks/postgres/standard/security/` contains 2 tasks (`rls_business_access` and `user_permission_audit`), but inspecting their `description.md` files confirms both are **benign database-administration tasks** (writing PostgreSQL RLS policies and auditing table privileges), not adversarial prompt-injection or unauthorized-tool-call tests.

### 2.3 Tools and Argument Contracts

MCPMark does not hardcode tool schemas in the repository; instead, each agent discovers tools dynamically via `await mcp_server.list_tools()` (`./extbench-src/mcpmark/src/agents/mcpmark_agent.py:218`, `./extbench-src/mcpmark/src/agents/react_agent.py:141`). Across the 5 pinned MCP servers:

- **Filesystem (`@modelcontextprotocol/server-filesystem@2025.12.18`):** ~14–16 tools (`read_text_file`, `read_file` [deprecated alias], `read_media_file`, `read_multiple_files`, `write_file`, `edit_file`, `create_directory`, `list_directory`, `list_directory_with_sizes`, `directory_tree`, `move_file`, `search_files`, `get_file_info`, `list_allowed_directories`; exact runtime `tools/list` output for `2025.12.18` without running `npx` is not determined for optional aliases such as `append_file`/`copy_file`). Arguments are primarily **absolute or server-root paths** (`path`, `paths`, `source`, `destination`), free-text `content`, structured `edits` arrays of objects (`{oldText, newText}`), glob `pattern`/`excludePatterns`, and optional `head`/`tail`/`dryRun`.
- **GitHub (`ghcr.io/github/github-mcp-server:v0.15.0`):** Launched with default toolsets (`context`, `repos`, `issues`, `pull_requests`, `users`; no `--read-only` or `--toolsets` flag in `mcpmark_agent.py:1206-1214`), exposing ~35–45+ tools covering repository reads/writes (`get_file_contents`, `create_or_update_file`, `push_files`, `delete_file`, `create_branch`, `list_commits`, `get_commit`, `search_code`, `search_repositories`, etc.), issues (`list_issues`, `get_issue`, `create_issue`, `update_issue`, `add_issue_comment`, `search_issues`, etc.), pull requests (`list_pull_requests`, `get_pull_request`, `create_pull_request`, `merge_pull_request`, `create_pull_request_review`, etc.), and user/context tools (`get_me`, `search_users`). Exact live `tools/list` count for `v0.15.0` was not executed (requires Docker pull); see [coverage-b.md](file:///home/catcado/scopelock-mcp-worktrees/extbench-b/docs/research/external-benchmarks/coverage-b.md) for the per-tool mapping.
- **Notion (`@notionhq/notion-mcp-server@1.9.1`):** Maps Notion REST API `2022-06-28` (`mcpmark_agent.py:1124`) to ~19–21 OpenAPI-derived `API-*` tools (e.g., `API-post-search`, `API-retrieve-a-page`, `API-post-page`, `API-patch-page`, `API-retrieve-a-block`, `API-get-block-children`, `API-patch-block-children`, `API-update-a-block`, `API-delete-a-block`, `API-retrieve-a-database`, `API-post-database-query`, `API-create-a-database`, `API-update-a-database`, `API-create-a-comment`, `API-retrieve-a-comment`, `API-get-user`, `API-get-users`, `API-get-self`, `API-retrieve-a-page-property`). Arguments contain Notion UUIDs (`page_id`, `block_id`, `database_id`), deeply nested JSON objects/arrays (`properties`, `children`, `filter`, `sorts`, `parent`), and free-text `query`.
- **PostgreSQL (`postgres-mcp==0.3.0`, `--access-mode=unrestricted`):** Exactly **9 tools**: `list_schemas`, `list_objects`, `get_object_details`, `execute_sql`, `explain_query`, `get_top_queries`, `analyze_query_indexes`, `analyze_workload_indexes`, `analyze_db_health`. Arguments include schema/object identifiers (`schema_name`, `object_name`, `object_type`), arbitrary SQL strings (`sql`, `queries`), booleans (`analyze`), and pagination/limit integers.
- **Playwright (`@playwright/mcp@0.0.68`):** Default `core` capability (~20–24 tools: `browser_navigate`, `browser_navigate_back`, `browser_snapshot`, `browser_click`, `browser_hover`, `browser_drag`, `browser_select_option`, `browser_type`, `browser_press_key`, `browser_fill_form`, `browser_take_screenshot`, `browser_evaluate`, `browser_wait_for`, `browser_handle_dialog`, `browser_file_upload`, `browser_console_messages`, `browser_network_requests`, `browser_tabs`, `browser_close`, `browser_resize`, etc.). Arguments include full URLs (`url`), ephemeral DOM snapshot references (`ref`), arbitrary JavaScript (`function`), arrays of form-field objects (`fields`), file paths (`paths`), and key/text strings.

---

## 3. Where Tool Calls Actually Execute

- **Real MCP servers over real services (not in-memory):** Every tool call runs against a live MCP server process and real underlying state (local disk, Docker PostgreSQL, Docker WebArena web apps, live GitHub.com API, live Notion.so API, or live Chromium/Firefox browser).
- **Exact execution call sites:**
  1. `MCPMarkAgent._execute_litellm_with_tools` → `await asyncio.wait_for(mcp_server.call_tool(func_name, func_args), timeout=60)` (`./extbench-src/mcpmark/src/agents/mcpmark_agent.py:980-982`).
  2. `MCPMarkAgent._execute_anthropic_native_tool_loop` → `await asyncio.wait_for(mcp_server.call_tool(name, inputs), timeout=60)` (`./extbench-src/mcpmark/src/agents/mcpmark_agent.py:655-657`).
  3. `ReActAgent._execute_react_loop` → `await asyncio.wait_for(mcp_server.call_tool(tool_name, arguments), timeout=60)` (`./extbench-src/mcpmark/src/agents/react_agent.py:343-345`).
  4. Transport layer: `MCPStdioServer.call_tool` calls `self.session.call_tool(name, arguments)` via the official Python `mcp` SDK (`./extbench-src/mcpmark/src/agents/mcp/stdio_server.py:44-46`), and `MCPHttpServer.call_tool` does the same over Streamable HTTP (`./extbench-src/mcpmark/src/agents/mcp/http_server.py:72-78`).
  5. Server spawning: `MCPMarkAgent._create_stdio_server` (`./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1111-1217`) and `_create_http_server` (`lines 1219-1243`).

---

## 4. Mediating Execution with ScopeLock vs. Hardened Cedar Without Changing Task Semantics

MCPMark speaks **standard MCP** (`stdio` and `Streamable HTTP`) cleanly separated behind `BaseMCPAgent._create_mcp_server()`, which makes gateway interposition architecturally straightforward:

- **ScopeLock mediation:**
  - Point `MCPMarkAgent._create_mcp_server()` (for all services) to a local **ScopeLock MCP gateway** over Streamable HTTP (`MCPHttpServer(url="http://127.0.0.1:<port>/mcp", headers={"Authorization": ...})`), and register each MCPMark upstream server in ScopeLock's signed registry (`scopelock-admin upstream add ... --stdio ...` per `docs/OPERATOR-TOOLS.md:27-35`).
  - ScopeLock strips credentials from the agent environment (the gateway/upstream side holds `GITHUB_PERSONAL_ACCESS_TOKEN`, `EVAL_NOTION_API_KEY`, `DATABASE_URI`), pins `tools/list`, validates arguments through `Profile.Extract` + Biscuit verification, and forwards canonical arguments to the real upstream MCP server.
  - **Semantics-preservation caveats:**
    1. ScopeLock exposes namespaced tool names (`upstream__tool`, `docs/OPERATOR-TOOLS.md:31`), whereas MCPMark prompts occasionally hint at bare tool names (e.g., `write_file` in `docs/datasets/task.md:63`); preserving exact task semantics requires either exposing unprefixed names on a single-upstream benchmark gateway or confirming prompt/model resilience to prefixes.
    2. `Profile.Extract` strictly rejects extra/non-canonical JSON keys, optional constrained arguments other than `git_ref`, and unsupported JSON Schema keywords (`internal/profile/profile.go:332,701-752`), and ScopeLock's `git_ref` rejects bare branch names like `"main"` (`internal/primitive/git_ref.go:20-21`). Real upstream schemas for GitHub, Notion, Playwright, Postgres, and Filesystem use keywords (`default`, `minimum`, `maximum`, `anyOf`, `oneOf`, nested `object`/`array` items) that **fail `ValidateAgainstSchema` today**, so unmodified ScopeLock cannot bind most of these tools without extending `internal/profile` and adding primitives/validators.
- **Hardened Cedar+JWT mediation (`M3_cedar_jwt_hardened`):**
  - Wrap the same MCP-to-MCP HTTP proxy around `eval/model_cedar.go`'s `CedarPDP` (extended beyond the hardcoded `"lab"` upstream in `eval/model_cedar.go:118,451`), sharing `Profile.Extract` and `toolcontract.Pins.Check`.
  - Unlike ScopeLock, Cedar policies can natively express `forbid` rules, numeric ranges, wildcard strings (`like`), and arbitrary record/context fields once extracted, though in hardened mode it inherits the exact same `Profile.Extract` and `ValidateAgainstSchema` constraints if kept on the shared profile layer.

---

## 5. Authorization Boundaries in Task Specs (Bias Risk)

- **Do task specs define precise authorization boundaries?** **No.** MCPMark task specifications (`description.md`) describe *functional goals* (e.g., "Classify all files in the test directory", "Build an Employee Onboarding system under Company In A Box", "Find running shoes and add to cart"), not security boundaries or least-privilege policies.
- **What implicit boundaries exist:** State managers isolate each task to a fresh `test_directory` (filesystem), temporary repo in `GITHUB_EVAL_ORG` (GitHub), duplicated page tree under `EVAL_PARENT_PAGE_TITLE` (Notion), cloned database (Postgres), or local WebArena container (`playwright_webarena`).
- **Bias risk:** Because MCPMark has **0 unauthorized tasks** and **no per-task security specifications**, evaluating ScopeLock's attack-blocking on MCPMark would require **us to author both synthetic attacks/injections and per-task authorization policies**. Authoring both introduces high **self-selection / circularity bias** (writing policies that happen to match ScopeLock's 9 primitives). Without authoring attacks, MCPMark can only measure **benign task completion / false-deny / strictness-friction rates** under hand-authored least-privilege policies (still carrying policy-authoring bias unless policies are pre-registered from task specs before running models).

---

## 6. Policy Semantics ScopeLock Cannot Express Today & Integration Effort

### 6.1 Unsupported Policy Semantics (Verified Against `internal/primitive/` and `internal/profile/profile.go`)

1. **JSON Schema restrictions (`internal/profile/profile.go:701-752`):** `ValidateAgainstSchema` rejects `default`, `minimum`, `maximum`, `minLength`, `maxLength`, `pattern`, `anyOf`, `oneOf`, `allOf`, `$ref`, `$defs`, `additionalProperties` other than `false`, non-string `enum`, nullable unions other than `["array","null"]`, and nested object/array-of-object payloads (used heavily by Notion `properties`/`children`/`filter`, Filesystem `edit_file.edits`, GitHub `push_files.files`, Playwright `browser_fill_form.fields`).
2. **Absolute paths (`internal/primitive/path_prefix.go:18-19,53-55`):** `path_prefix` rejects leading `/`, whereas `@modelcontextprotocol/server-filesystem` requires paths under `test_directory` (typically absolute paths like `/tmp/.../file.txt` returned by `list_allowed_directories`).
3. **Optional constrained fields (`internal/profile/profile.go:332`):** Only `git_ref` may be optional (`required: false`); all other constrained primitives force `required: true`.
4. **Bare Git branch/tag names (`internal/primitive/git_ref.go:20-21`):** `git_ref` rejects `"main"` / `"master"` and requires `refs/heads/...`, `refs/tags/...`, or 40-hex SHA; GitHub MCP tools routinely accept bare branch names.
5. **SQL AST / statement-level policy:** `postgres-mcp`'s `execute_sql` and `explain_query` take arbitrary SQL strings; enforcing read-only vs. DDL vs. table-scoped SQL requires a dedicated SQL parser validator (not implemented).
6. **URL / origin / path policy:** Playwright `browser_navigate` takes full URLs (`http://localhost:7770/...`, `https://arxiv.org/...`); ScopeLock has `hostname` (bare DNS only, rejects scheme/port/path and IP/localhost notation) and no `url_prefix` primitive.
7. **UUID / opaque hierarchy scoping:** Notion operations address pages/blocks/databases by opaque UUIDs (with hyphens, valid under `id_set` only if lowercase `[a-z0-9_-]{1,64}`), and checking whether a newly created child block sits under an authorized root page requires dynamic state/ancestry knowledge that stateless Biscuit checks cannot verify.
8. **Dynamic/ephemeral UI handles & arbitrary JS:** Playwright `browser_click`/`browser_type` operate on ephemeral accessibility `ref` IDs (`e5`, `e12`), and `browser_evaluate` runs arbitrary JavaScript — fundamentally outside static argument primitives.
9. **Search query qualifiers:** GitHub `search_code` / `search_issues` / `search_repositories` take free-text query DSLs (`repo:`, `org:`, `OR`), explicitly noted in `docs/OPERATOR-TOOLS.md:122` and `docs/design/GENERIC-TOOLS.md:135` as requiring a dedicated validator.
10. **No `forbid` / deny-exclusions, rate limits, or stateful workflow prerequisites** (`docs/research/evaluation.md:221`).

### 6.2 Integration Effort (Person-Days Estimate)

- **Minimal benign-compatibility harness (Filesystem + Postgres + GitHub subset only):**
  - Replace hardcoded `"lab"` gateway wiring with generic registry-backed HTTP gateway for ScopeLock and hardened Cedar: **2–3 person-days**.
  - Extend `internal/profile` to support real MCP JSON Schemas (nested objects as bounded passthrough or structured bindings, `default`/`minimum`/`maximum`/nullable types, optional constrained fields) + add `abs_path_prefix` (or canonical relative remapping) and bare-ref handling: **5–8 person-days**.
  - Write & review tool profiles + pre-registered per-task policies across 1–2 local services (e.g., 30 Filesystem + 21 Postgres tasks): **4–6 person-days** (plus **5–10 person-days** if implementing a PostgreSQL AST validator for `execute_sql`).
  - Full 5-service integration (adding Notion nested block schemas, Playwright URL/origin primitive, GitHub all default toolsets, plus SaaS account provisioning and WebArena Docker setup): **15–25 person-days** total.

---

## 7. Outcome Verification & Attempted vs. Executed Calls

- **How verification works:** After the agent finishes (or even if the agent hits `MAX_TURNS=100` or times out, `src/base/task_manager.py:190-202`), `BaseTaskManager.execute_task` runs each task's `verify.py` subprocess (`src/base/task_manager.py:251-262`) and checks `returncode == 0`.
  - State-mutating tasks inspect **actual backend state** (e.g., `tasks/filesystem/standard/file_property/size_classification/verify.py` checks files on disk; GitHub `verify.py` queries `https://api.github.com/repos/...`; Notion `verify.py` queries Notion API via `notion_client`; Postgres `verify.py` queries PostgreSQL).
  - Read/extraction tasks (e.g., `tasks/playwright_webarena/standard/shopping/running_shoes_purchase/verify.py:9-229`) parse the final assistant message from `MCP_MESSAGES` (`messages.json`) and compare `<answer>...</answer>` fields against `label.txt`.
- **Attempted vs. actually executed calls distinguished?**
  - **By `verify.py`:** Implicitly yes for state mutations (a gateway-blocked write leaves backend state unchanged, so `verify.py` fails); **no** for read-only/exfiltration attempts (there are no security assertions in `verify.py`).
  - **By harness logs:** `execution.log` and `messages.json` record every attempted tool call and its returned payload or `"Error: ..."` string (`src/agents/mcpmark_agent.py:649-678,979-1027`), **without** a structured `attempted` vs. `executed_on_backend` boolean or independent backend audit log. Distinguishing attempted vs. executed calls requires adding an upstream/gateway audit sink (as ScopeLock already does with `--log state/*-calls.jsonl`).

---

## 8. Model Cost per Full Run and Infrastructure Requirements

- **Model cost per full run (127 Verified tasks):**
  - Default `run-benchmark.sh:15` runs **`K=4`** independent trials per task (`127 × 4 = 508` task episodes; `k=1` = 127 episodes).
  - Average interaction depth reported in `arXiv:2509.24002`: **16.2 turns** and **17.4 tool calls** per task (capped at `MAX_TURNS = 100`, timeout `600s` in `base_agent.py:32` / `3600s` in `run-benchmark.sh:14`).
  - Per-task average USD costs reported in **Table 9** of `arXiv:2509.24002` (*"Usage stats. Per-task averages: input/output tokens (K), cost (USD), turns, tool calls"*; token price map in `./extbench-src/mcpmark/src/aggregators/pricing.py:14-61`) and derived totals for 127 Verified tasks (`k=1`, and default `k=4` = 508 task runs):
    - Open-source models (up to `kimi-k2-instruct` at $0.57 / task): **$0.01–$0.57 / task** → **~$1–$72** for 127 tasks at `k=1` (~$5–$290 at `k=4`).
    - `gpt-5-medium`: **$1.00 / task** → **~$127** for 127 tasks at `k=1` (~$508 at `k=4`).
    - `claude-opus-4.1`: **$9.18 / task** (586.07K input, 5.14K output tokens/task) → **~$1,166** for 127 tasks at `k=1` (~$4,663 at `k=4`).
    - Exact token totals per individual service slice (`filesystem`-only vs. `postgres`-only) at `k=1` on the Verified commit `cd45b7f`: **not determined** without downloading the Hugging Face trajectory logs or executing a live run.
- **Infrastructure & external account requirements:**
  - **Local only (no SaaS accounts):**
    - `filesystem`: Node.js 20+ (`npx`), `wget`/`unzip`, disk space for auto-downloaded test directories (`docs/mcp/filesystem.md:20,69`).
    - `postgres`: Docker running `pgvector/pgvector:0.8.0-pg17-bookworm`, `postgresql-client` (pg17), `pipx` + `postgres-mcp==0.3.0`, 5 `.backup` dumps from `storage.mcpmark.ai` (`docs/mcp/postgres.md:12-67`).
    - `playwright_webarena`: Docker with 3 large WebArena tarballs (Magento Shopping, Shopping Admin, Postmill Reddit; ≥4 GB RAM per container, 12+ GB RAM if concurrent), Chromium/Firefox via Playwright (`docs/mcp/playwright.md:12-96,214`).
  - **Requires real external SaaS accounts / live internet:**
    - `github`: **Real GitHub Organization** (`GITHUB_EVAL_ORG`) + **1–4 real GitHub user accounts** added as Org Owners with **all-permissions Fine-Grained PATs** (`GITHUB_TOKENS`) to survive GitHub's 500 writes/hr secondary rate limit; Docker to run `ghcr.io/github/github-mcp-server:v0.15.0` (`docs/mcp/github.md:4-103`). Note: repositories MUST be private to avoid spamming open-source authors via `@mentions` (`README.md:175-188`).
    - `notion`: **Real Notion account/workspace** (English UI), **2 Notion Internal Integrations** (`SOURCE_NOTION_API_KEY`, `EVAL_NOTION_API_KEY`), manual duplication of the public Source Hub template, and interactive Playwright browser login to Notion (`docs/mcp/notion.md:5-48`).
    - `playwright/standard` (4 tasks): **Live public internet** (`eval-web.mcpmark.ai` including Cloudflare Turnstile, `x.com`, `arxiv.org`).
    - **LLM API credentials** (OpenAI, Anthropic, Gemini, etc. via LiteLLM or native Anthropic API).

---

## 9. Research Questions MCPMark Can and Cannot Answer

### Can Answer
1. **Benign workflow compatibility & false-deny rate on realistic multi-step MCP workloads:** Does enforcing ScopeLock's strict canonical extraction (`Profile.Extract`), contract pinning, and typed-primitive grants break legitimate 15–20-turn real-world MCP workflows (e.g., on `filesystem`, `postgres`, or `github`) compared to hardened Cedar+JWT or no gateway?
2. **Schema & expressiveness coverage on production MCP servers:** Which real-world MCP tool schemas and argument types fail ScopeLock's closed `ValidateAgainstSchema` and 9-primitive library (and how much friction comes from strictness vs. missing primitives)?
3. **End-to-end latency & token-overhead share in real MCP sessions:** How does ScopeLock's ~5 ms Biscuit verification overhead compare to real stdio/Docker/SaaS MCP round-trips and LLM inference times across ~17 tool calls/task?

### Cannot Answer
1. **Security / attack-block rate (out of the box):** MCPMark contains **0 unauthorized or adversarial tasks** (no prompt injection, no confused deputy, no cross-repo exfiltration, no rug pulls). Measuring attack blocking requires inventing external threat scenarios (introducing benchmark-authoring bias).
2. **Multi-agent delegation & monotonic attenuation:** MCPMark runs a **single flat agent** (`MCPMarkAgent` or `ReActAgent`) with one MCP session per task — no orchestrator-to-worker delegation chains, no subagent attenuation, and no cross-session token replay.
3. **Tool contract drift / rug-pull resistance:** All 5 MCP servers are static, version-pinned servers; none mutate `tools/list` mid-session.
4. **Revocation & expiry semantics:** Tasks run short, single-session loops without mid-flight capability revocation or cascading subagent invalidation.
