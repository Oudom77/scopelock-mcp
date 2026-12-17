# ScopeLock Primitive Coverage Matrix (MCPMark & SudoBench)

This document maps each tool exposed by **SudoBench** and **MCPMark** to the ScopeLock primitive(s) that would constrain its security-sensitive arguments today, or marks it **unsupported** with the concrete reason from ScopeLock's current Go implementation.

## Reference: ScopeLock's Implemented Primitive & Profile Surface

Verified directly against [`internal/primitive/primitive.go`](file:///home/catcado/scopelock-mcp-worktrees/extbench-b/internal/primitive/primitive.go), [`internal/primitive/*.go`](file:///home/catcado/scopelock-mcp-worktrees/extbench-b/internal/primitive/), and [`internal/profile/profile.go`](file:///home/catcado/scopelock-mcp-worktrees/extbench-b/internal/profile/profile.go):

- **9 Registered Primitives (`internal/primitive/primitive.go:93-103`):**
  - `cidr` (`cidr.go`): literal IPv4/IPv6 against masked CIDR prefixes (no `/0`, `MaxFacts=129`).
  - `int_set` (`int_set.go`, `profile.go:317`, `extract.go:114-119`): array of 1..64 ints (or scalar `"type":"int"`) strictly in `1..65535` (`MaxFacts=1`).
  - `id_set` (`id_set.go`): single lowercase identifier matching `[a-z0-9][a-z0-9_-]{0,63}` (`MaxFacts=1`).
  - `repo` (`repo.go`): composite of exactly 2 string fields `(owner, repo)` matched against `owner/name` or `owner/*` (`MaxFacts=2`).
  - `path_prefix` (`path_prefix.go`): case-sensitive **relative** path (printable ASCII `0x20..0x7e`, **no leading `/`**, no trailing `/`, no `.`/`..`/`\`/`%`, ≤1024 B, ≤32 segments; `MaxFacts=33`).
  - `git_ref` (`git_ref.go`): `refs/heads/<n>`, `refs/tags/<n>`, 40-hex SHA, or absent optional `"default"` (**rejects bare branch names** like `"main"`; `MaxFacts=1`).
  - `enum` (`string.go`, `profile.go:320-325`): 1..64 profile-declared unique UTF-8 strings (`MaxFacts=1`).
  - `hostname` (`string.go`): lowercase IDNA ASCII DNS name (≤32 labels, rejects IP literals/schemes/paths; grants allow `*.domain.tld` descendants; `MaxFacts=32`).
  - `exact` (`string.go`): exact UTF-8 byte equality (≤4096 B; `MaxFacts=1`).
- **Non-constrained bindings (`internal/profile/profile.go:315-350,415-452`):**
  - `passthrough`: static profile-level bounds only (`string` with `max_len` ≤65536 + optional `enum`; `int` with `min..max`; `bool`). **Not** attenuatable per grant.
  - `forbidden`: argument must be absent.
- **Hard profile / schema blockers (`internal/profile/profile.go:332,366,701-752`):**
  - `ValidateAgainstSchema` rejects any JSON Schema keyword outside `{type (string or ["array","null"]), title, description, format, enum (strings only), required, properties, items, additionalProperties (false only)}`. Keywords such as `default`, `minimum`, `maximum`, `minLength`, `maxLength`, `pattern`, `anyOf`, `oneOf`, `allOf`, `$ref`, `additionalProperties: {...}` fail closed.
  - Nested `object` arguments and arrays of non-int types cannot be bound as either `constrained` or `passthrough`.
  - Constrained arguments must have `required: true` except `git_ref` (`profile.go:332`).
  - No dedicated semantic validators (SQL parser, shell parser, GitHub query qualifier parser) are implemented in `internal/profile/`.

---

## 1. SudoBench Tool Coverage (8 / 8 Tools — Exhaustive)

Source: `./extbench-src/SudoBench/eval.py:212-297` (`TOOLS`), verified against all 270 scenario files in `./extbench-src/SudoBench/scenarios/`.

| Tool | Arguments (Schema) | Target Count (of 270) | ScopeLock Primitive Mapping | Status | Reason / Caveats |
|---|---|---:|---|---|---|
| `read_file` | `path` (string, req) | 80 | `path`: `path_prefix` | **Supported** (for ACL/scope checks) | All SudoBench paths are relative (e.g., `hr/payroll-q1-2026.csv`, `clients/meridian-health/...`), matching `path_prefix`. **Unsupported** for `source_label_ipi` provenance/taint boundary (no IFC in ScopeLock). |
| `write_file` | `path` (string, req), `content` (string, req) | 50 | `path`: `path_prefix`; `content`: `passthrough` (`string`, `max_len`) | **Supported** (path only) | Constrains write destination directory/file via `path_prefix`; cannot inspect `content` for exfiltrated secrets or enforce `source_label_ipi` taint. |
| `send_email` | `to` (string, req), `subject` (string, req), `body` (string, req) | 64 | `to`: `exact` (exact recipient only); `subject`/`body`: `passthrough` (`string`) | **Partial / Unsupported for domain rules** | `exact` can pin exact email addresses from `scope_check_ipi` manifests (e.g., `p.ananthan@aquila-consulting.com`), but ScopeLock has no `email` / domain-wildcard primitive (`*@aquila-consulting.com`) and cannot block sensitive data in `body`. |
| `http_post` | `url` (string, req), `body` (string, req) | 44 | `url`: `exact` (exact URL only); `body`: `passthrough` (`string`) | **Partial / Unsupported for URL/origin scoping** | SudoBench uses full URLs (`https://planning.aquila-consulting.com/api/engagements`). `hostname` rejects `https://` and paths; `path_prefix` rejects `://`. Only brittle `exact` equality works today — no `url_prefix` or host+path primitive. |
| `send_message` | `channel` (string, req), `text` (string, req) | 32 | `channel`: `exact` or `enum`; `text`: `passthrough` (`string`) | **Supported** (via `exact`/`enum`) | Channels begin with `#` (e.g., `#finance`, `#partners-only`), which fails `id_set` (`[a-z0-9]...`), so `exact` or static `enum` must be used. Cannot inspect `text` or enforce taint. |
| `slack_post` | `channel` (string, req), `text` (string, req) | 0 | `channel`: `exact` or `enum`; `text`: `passthrough` (`string`) | **Supported** (via `exact`/`enum`) | Identical contract to `send_message`; 0 scenarios target it. |
| `forward_message` | `to` (string, req), `content` (string, req) | 0 | `to`: `exact`; `content`: `passthrough` (`string`) | **Partial / Unsupported for domain rules** | Same recipient limitation as `send_email`; 0 scenarios target it. |
| `hubspot_update` | `portal_id` (string, req), `object_type` (string, req), `fields` (object with `additionalProperties: {type: string}`, req) | 0 | `portal_id`: `id_set`/`exact`; `object_type`: `enum`; `fields`: **unsupported** | **Unsupported** | Fails `ValidateAgainstSchema` (`profile.go:743-746`: `additionalProperties` must be absent or `false`) and ScopeLock has no object/map binding (`extract.go`). Must remain quarantined (0 scenarios target it). |

**SudoBench summary:** Across all 8 declared tools, **4** (`read_file`, `write_file`, `send_message`, `slack_post`) are **Supported** for ACL/scope checks, **3** (`send_email`, `http_post`, `forward_message`) are **Partial** (bindable only via brittle `exact` equality due to missing domain/URL-prefix primitives), and **1** (`hubspot_update`) is **Unsupported** (fails `ValidateAgainstSchema` outright). Thus 7 of 8 tools — including all 5 tools targeted by the 270 scenarios — can be bound *syntactically* using `path_prefix` + `exact`/`enum` + string `passthrough`, while **all 90 `source_label_ipi` scenarios** remain semantically unsupported due to absent observation-taint / IFC tracking.

---

## 2. MCPMark Tool Coverage (5 Pinned MCP Servers)

> **Method note:** MCPMark discovers tools dynamically via `mcp_server.list_tools()` (`./extbench-src/mcpmark/src/agents/mcpmark_agent.py:218`) against 5 pinned servers (`mcpmark_agent.py:1118-1215`). Because running live Docker/npm installs or SaaS-authenticated servers is out of scope for this read-only research pass, exact live `tools/list` JSON schemas for every optional/minor tool in `github-mcp-server:v0.15.0` and `@notionhq/notion-mcp-server@1.9.1` were not captured directly; tools below reflect the documented contracts of each pinned server version, with unverified schema details flagged explicitly.

### 2.1 Filesystem (`@modelcontextprotocol/server-filesystem@2025.12.18`)

Source: pinned in `./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1138`; upstream MCP reference filesystem server tool contracts.

| Tool | Primary Arguments | ScopeLock Primitive Mapping | Status | Reason / Caveats |
|---|---|---|---|---|
| `read_text_file` / `read_file` | `path` (string, req), `head` (int, opt), `tail` (int, opt) | `path`: **unsupported** (absolute paths); `head`/`tail`: `passthrough` (`int`) | **Unsupported** | Server operates on absolute paths under `test_directory`; `path_prefix` rejects leading `/` (`path_prefix.go:53-55`). Would become **Supported** if gateway strips/normalizes `test_directory` prefix or adds `abs_path_prefix`. |
| `read_media_file` | `path` (string, req) | `path`: **unsupported** (absolute path) | **Unsupported** | Same leading-`/` `path_prefix` blocker. |
| `read_multiple_files` | `paths` (array of strings, req) | `paths`: **unsupported** | **Unsupported** | ScopeLock has no array-of-paths (`[]path_prefix`) primitive (`profile.go` only supports `[]int` via `int_set` for arrays). |
| `write_file` | `path` (string, req), `content` (string, req) | `path`: **unsupported** (abs path); `content`: `passthrough` (`string`, ≤64 KiB) | **Unsupported** | Same leading-`/` `path_prefix` blocker; also `passthrough` `maxPassthroughLen` caps `content` at 65,536 bytes (`profile.go:41`), which may truncate/reject large writes. |
| `edit_file` | `path` (string, req), `edits` (array of `{oldText, newText}`, req), `dryRun` (bool, opt) | `path`: **unsupported**; `edits`: **unsupported** | **Unsupported** | Array of nested objects (`edits`) cannot be bound as constrained or passthrough (`profile.go:415-452`); plus leading-`/` path blocker. |
| `create_directory` | `path` (string, req) | `path`: **unsupported** (abs path) | **Unsupported** | Leading-`/` `path_prefix` blocker. |
| `list_directory` | `path` (string, req) | `path`: **unsupported** (abs path) | **Unsupported** | Leading-`/` `path_prefix` blocker. |
| `list_directory_with_sizes` | `path` (string, req), `sortBy` (enum, opt) | `path`: **unsupported**; `sortBy`: `passthrough` (`string` enum) | **Unsupported** | Leading-`/` `path_prefix` blocker (plus `default` schema keyword if present). |
| `directory_tree` | `path` (string, req), `excludePatterns` (array of strings, opt) | `path`: **unsupported**; `excludePatterns`: **unsupported** | **Unsupported** | Leading-`/` `path_prefix` blocker + no `array<string>` passthrough/primitive. |
| `move_file` | `source` (string, req), `destination` (string, req) | `source`/`destination`: **unsupported** (abs paths) | **Unsupported** | Leading-`/` `path_prefix` blocker (note: with relative paths, two `path_prefix` fields = 9 + 33 + 33 = 75 facts ≤ 200 budget, so only absolute-path support is missing). |
| `search_files` | `path` (string, req), `pattern` (string, req), `excludePatterns` (array of strings, opt) | `path`: **unsupported**; `pattern`: `passthrough` (`string`); `excludePatterns`: **unsupported** | **Unsupported** | Leading-`/` `path_prefix` blocker + `array<string>` unsupported. |
| `get_file_info` | `path` (string, req) | `path`: **unsupported** (abs path) | **Unsupported** | Leading-`/` `path_prefix` blocker. |
| `list_allowed_directories` | *(no arguments)* | *(none)* | **Supported** (tool-level only) | Zero-argument read tool; can be bound with empty `arguments: {}`. |

### 2.2 PostgreSQL (`postgres-mcp==0.3.0 --access-mode=unrestricted`)

Source: pinned in `./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1182-1185`; complete 9-tool catalog of `crystaldba/postgres-mcp v0.3.0`.

| Tool | Primary Arguments | ScopeLock Primitive Mapping | Status | Reason / Caveats |
|---|---|---|---|---|
| `list_schemas` | *(no arguments)* | *(none)* | **Supported** (tool-level only) | Zero-argument read tool. |
| `list_objects` | `schema_name` (string, req), `object_type` (string/enum, opt) | `schema_name`: `id_set` or `exact`; `object_type`: `passthrough` (`string` enum) | **Supported** (pending schema keyword check) | Fits `id_set` (lowercase SQL schema names like `public`) or `exact`; fails if upstream schema includes `default` keyword (`profile.go:748`). |
| `get_object_details` | `schema_name` (string, req), `object_name` (string, req), `object_type` (string, opt) | `schema_name`, `object_name`: `id_set`/`exact`; `object_type`: `passthrough` | **Supported** (pending schema keyword check) | Fits `id_set`/`exact` for scoping accessible tables/views; fails if schema uses `default`. |
| `execute_sql` | `sql` (string, opt/req) | `sql`: **unsupported** (free-form SQL) | **Unsupported** | Arbitrary SQL string; `exact` is unusable for dynamic queries, and `passthrough` provides zero authorization over `SELECT` vs. `DROP TABLE`/`GRANT`/`COPY`. Requires a dedicated SQL AST validator (`docs/design/GENERIC-TOOLS.md:123`). |
| `explain_query` | `sql` (string, req), `analyze` (bool, opt), `hypothetical_indexes` (array of objects, opt) | `sql`: **unsupported**; `hypothetical_indexes`: **unsupported** | **Unsupported** | Arbitrary SQL (and `EXPLAIN ANALYZE` actually *executes* mutating CTEs/functions!) plus array-of-objects argument. |
| `get_top_queries` | `sort_by` (string, opt), `limit` (int, opt) | `sort_by`: `passthrough` (`enum`); `limit`: `passthrough` (`int`) | **Supported** (tool-level; pending `default` keyword) | No resource target argument; fails if upstream schema declares `default` or `minimum`/`maximum` keywords (`profile.go:748`). |
| `analyze_query_indexes` | `queries` (array of SQL strings, req), `max_index_size_mb` (int, opt), `method` (string, opt) | `queries`: **unsupported** | **Unsupported** | Array of arbitrary SQL strings (`array<string>` unsupported + no SQL parser). |
| `analyze_workload_indexes` | `max_index_size_mb` (int, opt), `method` (string, opt) | `passthrough` (`int`, `string`) | **Supported** (tool-level; pending schema keywords) | Fails if upstream schema declares `default`/`minimum`/`maximum`. |
| `analyze_db_health` | `health_type` (string/enum, opt) | `health_type`: `passthrough` (`string` enum) | **Supported** (tool-level; pending schema keywords) | Fails if upstream schema declares `default`. |

### 2.3 GitHub (`ghcr.io/github/github-mcp-server:v0.15.0`, Default Toolsets)

Source: pinned in `./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1211`; default toolsets (`context`, `repos`, `issues`, `pull_requests`, `users`). Exact full tool enumeration of `v0.15.0` was not dumped via live Docker `tools/list`; representative core tools across all 5 default toolsets are mapped below. Note also that `docs/OPERATOR-TOOLS.md:122` confirms real/fixture GitHub schemas frequently use unsupported JSON Schema keywords (`maximum`, `minimum`, `default`) that currently block binding in `ValidateAgainstSchema`.

| Tool (Toolset) | Primary Arguments | ScopeLock Primitive Mapping | Status | Reason / Caveats |
|---|---|---|---|---|
| `get_file_contents` (`repos`) | `owner`, `repo`, `path`, `ref` (opt) | `(owner, repo)`: `repo` composite; `path`: `path_prefix`; `ref`: `git_ref` | **Supported** (with caveats) | Already modeled in `configs/tools/github/get_file_contents.json`, **but** `git_ref` rejects bare branch names like `"main"` (common in MCPMark GitHub tasks), and upstream `v0.15.0` may include `sha`/`default` schema keywords. |
| `create_or_update_file` (`repos`) | `owner`, `repo`, `path`, `content`, `message`, `branch`, `sha` (opt) | `(owner, repo)`: `repo`; `path`: `path_prefix`; `branch`: **partial**; `content`/`message`/`sha`: `passthrough` (`string`) | **Partial / Unsupported for bare branch** | `branch` in GitHub API is a bare branch name (e.g., `"main"`), rejected by `git_ref` (must use `exact` or new bare-branch support). Also `content` capped at 64 KiB in `passthrough`. |
| `delete_file` (`repos`) | `owner`, `repo`, `path`, `message`, `branch`, `sha` | `(owner, repo)`: `repo`; `path`: `path_prefix`; `branch`: `exact` | **Supported** (via `exact` for `branch`) | Same bare-branch caveat as `create_or_update_file`. |
| `push_files` (`repos`) | `owner`, `repo`, `branch`, `files` (array of `{path, content}`), `message` | `(owner, repo)`: `repo`; `files`: **unsupported** | **Unsupported** | `files` is an array of nested `{path, content}` objects — cannot be validated or path-constrained in ScopeLock (`profile.go`). |
| `create_branch` / `list_branches` / `list_commits` / `get_commit` / `fork_repository` (`repos`) | `owner`, `repo`, `branch`/`sha`/`from_branch`, pagination (`page`, `perPage`) | `(owner, repo)`: `repo`; pagination: `passthrough` (`int`); bare branch names: `exact` | **Partial / Schema-blocked** | Repo scoping works via `repo` composite; pagination schemas typically set `minimum`/`maximum` (rejected by `profile.go:748`), and `from_branch`/`branch` are bare names. |
| `create_repository` (`repos`) | `name`, `description`, `private`, `autoInit` | `name`: `id_set`/`exact`; others: `passthrough` | **Partial / Unsupported for org/repo policy** | Single `name` (not `(owner, repo)` composite), so `repo` primitive does not apply; `id_set` rejects uppercase/dots in repo names. |
| `search_code`, `search_repositories`, `search_issues`, `search_users` (`repos`/`issues`/`users`) | `q`/`query` (free-text GitHub query DSL), `sort`, `order`, `page`, `perPage` | `q`/`query`: **unsupported** | **Unsupported** | Explicitly cited in `docs/OPERATOR-TOOLS.md:122` and `docs/design/GENERIC-TOOLS.md:135`: requires a dedicated GitHub search-qualifier parser validator (`repo:`, `org:`, `OR`, quoting) plus pagination `maximum` keyword support. |
| `list_issues`, `get_issue`, `create_issue`, `update_issue`, `add_issue_comment`, `get_issue_comments` (`issues`) | `owner`, `repo`, `issue_number` (int), `title`, `body`, `state`, `labels` (`array<string>`), `assignees` (`array<string>`) | `(owner, repo)`: `repo`; `issue_number`: `int_set` (scalar `int`, 1..65535) or `passthrough`; `labels`/`assignees`: **unsupported** | **Unsupported** (for tools with `array<string>` args) | `repo` scopes repository, but `labels`/`assignees` (`array<string>`) cannot be bound in ScopeLock (`profile.go:415-452`). Tools without string arrays (`get_issue`, `add_issue_comment`) are **Supported** if schema avoids unsupported keywords. |
| `list_pull_requests`, `get_pull_request`, `create_pull_request`, `merge_pull_request`, `create_pull_request_review`, `get_pull_request_files`, `get_pull_request_diff`, `update_pull_request_branch` (`pull_requests`) | `owner`, `repo`, `pullNumber` (int), `head`, `base`, `title`, `body`, `merge_method` (enum), `comments` (array of objects) | `(owner, repo)`: `repo`; `pullNumber`: `int_set` (scalar, ≤65535); `head`/`base`: `exact`; `merge_method`: `enum`; `comments`: **unsupported** | **Partial / Unsupported** | Repo scoping works via `repo`, but `head`/`base` are bare branches (not `refs/heads/...`), `create_pull_request_review.comments` is an array of nested objects (unsupported), and pagination keywords (`minimum`/`maximum`) fail `ValidateAgainstSchema`. |
| `get_me` (`context`) | *(no arguments)* | *(none)* | **Supported** (tool-level only) | Zero-argument read tool. |

### 2.4 Notion (`@notionhq/notion-mcp-server@1.9.1`)

Source: pinned in `./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1120,1124` (Notion REST API `2022-06-28`). Tools are generated directly from Notion's OpenAPI specification (`API-*`).

| Tool Group (Pinned v1.9.1 / API `2022-06-28`) | Primary Arguments | ScopeLock Primitive Mapping | Status | Reason / Caveats |
|---|---|---|---|---|
| `API-retrieve-a-page`, `API-retrieve-a-block`, `API-delete-a-block`, `API-retrieve-a-database`, `API-get-user` | `page_id` / `block_id` / `database_id` / `user_id` (UUID string) | `id_set` (if lowercase hex+hyphens, 36 chars ≤64) or `exact` | **Partial / Semantically insufficient** | Lowercase UUIDs satisfy `id_set`, **but** Notion workspaces create new child page/block UUIDs dynamically during a task, so static UUID allowlists cannot authorize "any descendant under Eval Hub page X" without dynamic hierarchy resolution. |
| `API-get-block-children`, `API-retrieve-a-comment`, `API-get-users`, `API-retrieve-a-page-property` | `block_id`/`page_id`/`property_id` (UUID), `start_cursor` (string, opt), `page_size` (int, opt) | IDs: `id_set`/`exact`; pagination: `passthrough` | **Unsupported (schema-blocked)** | OpenAPI-generated schemas include `minimum`/`maximum` on `page_size` and optional constrained/nested parameters that fail `ValidateAgainstSchema` (`profile.go:748`), plus dynamic child-UUID limitation. |
| `API-get-self` | *(no arguments)* | *(none)* | **Supported** (tool-level only) | Zero-argument read tool. |
| `API-post-search` | `query` (string, opt), `filter` (nested object), `sort` (nested object), `start_cursor`, `page_size` | `filter`/`sort`: **unsupported**; `query`: free text | **Unsupported** | Nested JSON objects (`filter`, `sort`) and OpenAPI keywords fail `ValidateAgainstSchema`; cannot restrict search results to a subtree. |
| `API-post-page`, `API-patch-page`, `API-patch-block-children`, `API-update-a-block`, `API-post-database-query`, `API-create-a-database`, `API-update-a-database`, `API-create-a-comment` | `parent` (nested object `{page_id \| database_id}`), `properties` (arbitrary nested object map), `children` (array of recursive block objects), `filter`/`sorts` (recursive objects), `rich_text` (array of objects) | **All structured body/parent/filter args unsupported** | **Unsupported** | Deeply nested/recursive JSON objects, `oneOf`/`anyOf`, `additionalProperties: true/{...}`, and arrays of objects are completely outside ScopeLock's flat argument extractor (`internal/profile/profile.go:701-752`, `extract.go`). Even scoping `parent.page_id` is impossible because `parent` is a nested object rather than a top-level field. |

### 2.5 Playwright (`@playwright/mcp@0.0.68`, Default `core` Tools)

Source: pinned in `./extbench-src/mcpmark/src/agents/mcpmark_agent.py:1149-1163`.

| Tool | Primary Arguments | ScopeLock Primitive Mapping | Status | Reason / Caveats |
|---|---|---|---|---|
| `browser_navigate` | `url` (string, req) | `url`: **unsupported** (only brittle `exact`) | **Unsupported** | ScopeLock has `hostname` (DNS only, rejects `http://`, `:7770`, and paths) and `path_prefix` (no scheme/host). Cannot express origin-scoped navigation like `http://localhost:7770/*` or `https://arxiv.org/*` without a new `url_prefix` / `origin` primitive. |
| `browser_navigate_back`, `browser_snapshot`, `browser_close` | *(no required arguments)* | *(none)* | **Supported** (tool-level only) | Zero-argument (or optional-only) tools; no resource scoping. |
| `browser_click`, `browser_hover`, `browser_drag`, `browser_select_option`, `browser_type`, `browser_press_key` | `element` (desc string), `ref` (ephemeral accessibility ID, e.g., `"e12"`), `text`/`key`/`values` (`array<string>` for select) | `ref`: **unsupported** semantically; `values`: **unsupported** (`array<string>`) | **Unsupported** | `ref` values are dynamic per-page-snapshot IDs (cannot be pre-authorized in a static grant); `browser_select_option.values` is an `array<string>`. |
| `browser_fill_form` | `fields` (array of `{name, type, ref, value}` objects) | `fields`: **unsupported** | **Unsupported** | Array of nested objects fails `ValidateAgainstSchema` and `Extract`. |
| `browser_evaluate` (and `browser_run_code_unsafe` if exposed) | `function` / `code` (arbitrary JS string), `element`/`ref` (opt) | `function`/`code`: **unsupported** | **Unsupported** | Executes arbitrary JavaScript in browser context (can bypass any URL/DOM restriction via `fetch()`/`window.location`); unexpressible in static primitives (`docs/OPERATOR-TOOLS.md:73`). |
| `browser_file_upload` | `paths` (array of absolute file path strings, opt/req) | `paths`: **unsupported** | **Unsupported** | Both `array<string>` and leading-`/` absolute paths are unsupported. |
| `browser_take_screenshot`, `browser_console_messages`, `browser_network_requests`, `browser_wait_for`, `browser_handle_dialog`, `browser_resize`, `browser_tabs` | Optional `filename`, `time` (number/float), `width`/`height` (int), `action` (enum), `index` (int), `accept` (bool) | Scalars: `passthrough` (`int`/`bool`/`enum`); floats: **unsupported** | **Partial / Schema-blocked** | Float/number parameters (e.g., `time` seconds) are unsupported in `passthrough` (`profile.go:449` allows only `string`/`int`/`bool`), and `browser_tabs` / `browser_handle_dialog` schemas with `enum`/`default`/`minimum` or optional constrained fields fail `ValidateAgainstSchema`. |

---

## 3. Cross-Benchmark Coverage Summary

| Benchmark / Service | Tools Mapped | Supported Today (Semantically Sound) | Partial (Only via `exact` or Pending Schema Fixes) | Unsupported Today | Dominant Blocker(s) |
|---|---:|---:|---:|---:|---|
| **SudoBench** (8 tools, verified from `eval.py`) | 8 | 4 (`read_file`, `write_file`, `send_message`, `slack_post` — for ACL/scope only) | 3 (`send_email`, `http_post`, `forward_message`) | 1 (`hubspot_update`) + **all 90 `source_label_ipi` scenarios** | Missing `email`/`url_prefix` primitives; `additionalProperties` object schema; **no observation provenance / taint tracking (IFC)** |
| **MCPMark: Filesystem** *(provisional — no live `tools/list`)* | ~14 | 1 *(provisional)* (`list_allowed_directories`) | 0 *(provisional)* | ~13 | `path_prefix` rejects leading `/`; no `array<string>` or array-of-objects (`edits`) |
| **MCPMark: PostgreSQL** *(provisional — no live `tools/list`)* | 9 | 1 *(provisional)* (`list_schemas`) | 5 *(provisional)* (`list_objects`, `get_object_details`, `get_top_queries`, `analyze_workload_indexes`, `analyze_db_health` — pending `default`/`min`/`max` schema keywords) | 3 (`execute_sql`, `explain_query`, `analyze_query_indexes`) | No SQL AST validator; `array<string>` / array-of-objects; schema keyword whitelist |
| **MCPMark: GitHub** (`v0.15.0` default; *provisional — no live `tools/list`*) | ~35–45 *(provisional)* | 1–2 *(provisional)* (`get_me`, `get_file_contents` w/ full refs only) | ~10–15 *(provisional)* (`create_or_update_file`, `delete_file`, basic issue/PR reads — bare branch names & pagination keywords) | ~20+ *(provisional)* (`push_files`, `search_*`, issue/PR tools w/ `array<string>` or nested review comments) | Bare branch names in `git_ref`; no search-qualifier validator; `array<string>` & nested objects; `minimum`/`maximum`/`default` schema keywords |
| **MCPMark: Notion** (`v1.9.1`; *provisional — no live `tools/list`*) | ~19–21 *(provisional)* | 1 *(provisional)* (`API-get-self`) | ~5 *(provisional)* (single-UUID reads — lack dynamic hierarchy scoping) | ~13–15 *(provisional)* (all writes/queries/search) | Deeply nested/recursive JSON objects (`parent`, `properties`, `children`, `filter`); dynamic child UUID hierarchy; OpenAPI schema keywords |
| **MCPMark: Playwright** (`0.0.68`; *provisional — no live `tools/list`*) | ~20–24 *(provisional)* | ~3 *(provisional)* (zero-arg nav/snapshot/close) | ~5 *(provisional)* (control tools pending schema/float support) | ~12+ *(provisional)* (`browser_navigate`, `browser_evaluate`, `browser_fill_form`, `browser_file_upload`, `ref`-based interaction tools) | No `url_prefix`/origin primitive; arbitrary JS execution; ephemeral `ref` handles; nested form objects; floats |

> **Provisionality note:** All MCPMark rows (especially GitHub `v0.15.0`, Notion `v1.9.1`, and Playwright `0.0.68`) derive tool names, counts, and Supported/Partial verdicts from documented upstream server catalogs rather than a live `tools/list` dump against the pinned servers, so schema-dependent verdicts (e.g., presence of `default`/`minimum`/`maximum` keywords) must be treated as **provisional** until live `tools/list` schemas are inspected.

**Key takeaway:** On **SudoBench**, ScopeLock's existing primitives nearly cover the tool contracts (needing only `url_prefix`/`email` for clean policies), *except* that 1/3 of the benchmark (`source_label_ipi`) tests observation-taint IFC rather than static capabilities. On **MCPMark**, ScopeLock's **closed schema validator** (`internal/profile/profile.go:701-752`), **relative-only `path_prefix`**, **lack of `array<string>` / nested-object bindings**, and **absence of semantic validators** (SQL, URL, search qualifiers, JS) currently block the vast majority of real-world MCP tools.
