# Real MCP Server Inventory for Automatic Onboarding

Status: **complete** — mapping rules in Section 1 were frozen before inspecting or counting `extbench-src/`; inventory data lives in [`servers.json`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json).

This study measures how realistic automatic tool profiling is for ScopeLock on established, real-world MCP servers. All upstream repositories under `extbench-src/` are inspected statically (read-only); no upstream code is executed, installed, or built.

---

## 1. Deterministic Schema-to-Primitive Mapping Rules (Pre-Registered)

These rules are written **before** inspecting or counting tools in `extbench-src/`.

### 1.1 ScopeLock Primitive Baseline

- **Existing primitives (`existing`)** — implemented in [`internal/primitive/primitive.go`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/primitive/primitive.go#L93-L103) and bound by [`internal/profile/profile.go`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L315-L386):
  - `cidr`: literal IPv4/IPv6 address against masked CIDR prefixes (no `/0`).
  - `int_set`: non-empty JSON integer array (1..64 elements) or scalar integer (`type: "int"`), strictly in `1..65535`.
  - `id_set`: single lowercase identifier matching `[a-z0-9][a-z0-9_-]{0,63}`.
  - `repo`: composite of two required string fields `(owner, repo)` matched against `owner/name` or `owner/*`.
  - `path_prefix`: case-sensitive **relative** POSIX path (printable ASCII `0x20..0x7e`, no leading/trailing `/`, no `.`/`..`/`\`/`%`, ≤1024 B, ≤32 segments).
  - `git_ref`: `refs/heads/<name>`, `refs/tags/<name>`, 40-hex commit SHA, or absent optional arg (`"default"`). Rejects bare branch names (e.g., `"main"`).
  - `enum`: 1..64 profile-declared unique UTF-8 strings (≤4096 B).
  - `hostname`: lowercase IDNA ASCII DNS name (≤32 labels; grants allow `*.domain.tld`; rejects IPs, schemes, and paths).
  - `exact`: exact UTF-8 string equality (≤4096 B).
  - *Existing core constraints*: all `constrained` arguments except `git_ref` must be `required: true` ([`profile.go:332-334`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L332-L334)); `ValidateAgainstSchema` ([`profile.go:701-752`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L701-L752)) rejects JSON Schema keywords outside `{type, title, description, format, enum, required, properties, items, additionalProperties:false}`; `passthrough` is static profile-level validation only (not grant-attenuatable).
- **Proposed Core v2 primitives and features (`v2`)**:
  - `number`: numeric range / comparison primitive (integers outside `1..65535`, signed/zero integers, floats, min/max bounds).
  - `bool`: grant-constrainable boolean primitive.
  - `list`: subset/element-wise/size-bounded list primitive (arrays of strings, numbers, enums, paths, IDs, or nested records).
  - `optional/nested`: optional constrained fields (beyond `git_ref`), nullable wrappers, and nested object/record field bindings.
  - `path (fs)`: filesystem path primitive supporting absolute paths (leading `/`) and OS path normalization.
  - `path (url)`: URL/origin/path-prefix primitive supporting `scheme://host[:port]/path...`.
  - `time_window`: date, time, or datetime range/window primitive (ISO-8601 dates/timestamps, epoch windows).
  - `email/domain`: email address and `@domain` wildcard primitive.
  - `relational`: cross-field or relational authorization constraint (e.g., `start <= end`, multi-field relation beyond `repo`).

### 1.2 Trust Boundary of a Deterministic Mapper

A deterministic mapper inspects **only structural JSON Schema keywords**:
`type`, `format`, `enum`, `const`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `minLength`, `maxLength`, `pattern`, `items`, `prefixItems`, `minItems`, `maxItems`, `uniqueItems`, `properties`, `required`, `additionalProperties`, `anyOf`, `oneOf`, `allOf`, `default`.

It does **not** trust `description`, `title`, or argument names as proof of type or safety.

### 1.3 Three-Class Argument Taxonomy

Every top-level tool argument is assigned to exactly one class using this deterministic two-stage procedure:

1. **`AUTO`** — A faithful ScopeLock primitive (`existing` or `v2`) is derivable from the JSON Schema structure **alone**, without inspecting descriptions, names, or server documentation.
2. **`LABEL`** — The JSON Schema alone is underspecified (e.g., plain `string`, unbounded `integer`/`number`, `array` of plain `string`, closed `object` with underspecified fields, `pattern`, or union), so a human or trusted semantic label is required to identify what the field represents — **and** once labeled, a faithful `existing` or `v2` ScopeLock primitive exists.
3. **`UNSUPPORTED`** — No faithful `existing` or `v2` ScopeLock primitive exists to express meaningful authorization over the argument's domain. (Even after semantic labeling identifies the argument as free text, arbitrary SQL, code/script, shell, search DSL, DOM selector, or untyped object/payload, ScopeLock cannot faithfully constrain it; `passthrough` only caps byte length and `exact` cannot authorize dynamically generated content.)

### 1.4 Schema Shape -> Primitive Mapping Table

| Schema Shape (Structural JSON Schema Only) | Class | Proposed Primitive | Existing vs v2 | Notes |
|---|---|---|---|---|
| `type: "string"` with `enum` (1..64 strings) or `const` | `AUTO` | `enum` | `existing` if required; `v2` if optional (`optional`) or >64 values | Schema enumerates the closed universe. |
| `type: "boolean"` | `AUTO` | `bool` | `v2` | Schema unambiguously fixes boolean domain. |
| `type: "integer"` or `"number"` **with** bounds (`minimum`/`maximum`/`exclusive*`) or numeric `enum` | `AUTO` | `number` | `v2` | Bounded numeric range derivable from schema alone. |
| `type: "string"`, `format: "uri"` / `"uri-reference"` / `"iri"` | `AUTO` | `path (url)` | `v2` | Standard URL format. |
| `type: "string"`, `format: "hostname"` / `"idn-hostname"` | `AUTO` | `hostname` | `existing` if required; `v2` if optional | Standard DNS hostname format. |
| `type: "string"`, `format: "ipv4"` / `"ipv6"` | `AUTO` | `cidr` | `existing` if required; `v2` if optional | Standard IP literal format. |
| `type: "string"`, `format: "email"` / `"idn-email"` | `AUTO` | `email/domain` | `v2` | Standard email format. |
| `type: "string"`, `format: "date"` / `"date-time"` / `"time"` | `AUTO` | `time_window` | `v2` | Standard temporal format. |
| `type: "string"`, `format: "uuid"` | `AUTO` | `id_set` (or `exact`) | `existing` if required; `v2` if optional | Lowercase UUID matches `id_set`; mixed-case uses `exact`. |
| `type: "array"`, `items: {type: "integer", minimum: >=1, maximum: <=65535}` (`maxItems <= 64`) | `AUTO` | `int_set` | `existing` if required; `v2` if optional | Matches `int_set` directly. |
| `type: "array"`, `items` is an `AUTO` scalar (`enum`, `bool`, bounded `number`, formatted `string`) | `AUTO` | `list` (of item primitive) | `v2` | Homogeneous list of schema-typed elements. |
| `type: "object"` with fixed `properties` where **every** property is `AUTO` | `AUTO` | `nested` | `v2` | Closed record with all-`AUTO` fields. |
| `type: "integer"` or `"number"` **without** bounds | `LABEL` | `number` (or `time_window` for epoch; `int_set` only if required discrete `1..65535`) | `v2` (or `existing` if required `int_set`) | Unbounded numeric schema cannot distinguish IDs, limits, coordinates, or timestamps. |
| Plain `type: "string"` (no `enum`/`const`/recognized `format`), or `pattern` — semantic domain is relative POSIX path | `LABEL` | `path_prefix` | `existing` if required; `v2` if optional | Rejects leading `/`. |
| Plain `type: "string"` — semantic domain is absolute or general OS filesystem path | `LABEL` | `path (fs)` | `v2` | Existing `path_prefix` rejects leading `/`. |
| Plain `type: "string"` — semantic domain is URL / URI / origin | `LABEL` | `path (url)` | `v2` | Existing `hostname` rejects scheme and path. |
| Plain `type: "string"` — semantic domain is DNS hostname | `LABEL` | `hostname` | `existing` if required; `v2` if optional | Domain / wildcard hostname. |
| Plain `type: "string"` — semantic domain is IP literal | `LABEL` | `cidr` | `existing` if required; `v2` if optional | Literal IPv4/IPv6. |
| Plain `type: "string"` — semantic domain is email address | `LABEL` | `email/domain` | `v2` | Supports exact or `@domain` scoping. |
| Plain `type: "string"` pair `(owner, repo)` — semantic domain is repository selector | `LABEL` | `repo` | `existing` if both required; `v2` if optional or single combined `"owner/repo"` string | Existing `repo` requires a 2-field required composite. |
| Plain `type: "string"` — semantic domain is unambiguous Git ref (`refs/heads/...`, `refs/tags/...`, 40-hex SHA) | `LABEL` | `git_ref` | `existing` (required or optional) | Existing `git_ref` supports optional absent -> `"default"`. |
| Plain `type: "string"` — semantic domain is bare Git branch/tag/revspec, exact resource ID/key/name/handle/channel/table/timezone/cursor | `LABEL` | `id_set` (strict lowercase `[a-z0-9][a-z0-9_-]{0,63}`) or `exact` (case-sensitive / punctuation / bare branch) | `existing` if required; `v2` if optional | Note: `id_set` rejects uppercase, `.`, `/`, `:`, `#`. |
| Plain `type: "string"` — semantic domain is closed enum not declared in schema | `LABEL` | `enum` | `existing` if required & ≤64 values; `v2` if optional or >64 | Needs human/doc enum extraction. |
| Plain `type: "string"` — semantic domain is date / timestamp / duration | `LABEL` | `time_window` | `v2` | ISO-8601 or temporal filter without `format`. |
| `type: "array"` of plain `string` — items are semantically bindable (paths, IDs, names, labels, emails, URLs) | `LABEL` | `list` | `v2` | Element-wise + size bounds. |
| `type: "object"` with fixed `properties` (or `array` of such objects) where all sub-fields are `AUTO` or `LABEL` (at least one `LABEL`, zero `UNSUPPORTED`) | `LABEL` | `nested` (or `list` + `nested`) | `v2` | Every sub-field must be faithfully bindable. |
| Plain `type: "string"` — semantic domain is free-form prose/content/body/message/title/comment/annotation/observation, arbitrary SQL, search query / DSL, glob/regex pattern, code/script/shell, CSS/DOM selector, or arbitrary payload value | `UNSUPPORTED` | `none` | `none` | No faithful primitive; `passthrough` does not authorize semantics and `exact` cannot pre-approve dynamic content. |
| `type: "array"` whose items are `UNSUPPORTED` (e.g., free text, SQL, glob patterns, arbitrary objects) | `UNSUPPORTED` | `none` | `none` | Unbindable element domain. |
| `type: "object"` without fixed `properties` (open map / `additionalProperties: true` / arbitrary JSON), or closed `object` containing any `UNSUPPORTED` sub-field | `UNSUPPORTED` | `none` | `none` | Fail-closed: every property must be bindable. |
| Nullable/union wrapper (`anyOf` / `oneOf` / `type: [T, "null"]`) | Same as underlying branch `T` (or `UNSUPPORTED` if polymorphic/untyped) | Same as `T` | `v2` (`optional/nested`) if `AUTO`/`LABEL`; `none` if `UNSUPPORTED` | Nullable unions require core v2 schema and primitive support. |

### 1.5 Tool-Level Metrics Definitions

- **Existing vs v2 (`existing_or_v2`)**:
  - `existing`: Argument is `AUTO` or `LABEL` and can be bound by an existing primitive in `internal/primitive/` under current requiredness rules (`required: true`, or optional `git_ref`). (Note: JSON Schema keyword strictness in `ValidateAgainstSchema` — such as rejecting `default`, `minimum`, `maximum`, `anyOf` — is tracked separately as a schema-compatibility blocker so primitive expressiveness and schema-parser strictness are not conflated.)
  - `v2`: Argument is `AUTO` or `LABEL` and requires at least one proposed Core v2 primitive or feature (`number`, `bool`, `list`, `optional`, `nested`, `path (fs)`, `path (url)`, `time_window`, `email/domain`, `relational`).
  - `none`: Argument is `UNSUPPORTED`.
- **Fully-bindable tool**: A tool where **every** declared argument is `AUTO` or `LABEL` (zero `UNSUPPORTED` arguments). Zero-argument tools are vacuously fully bindable via an op-level right (`right(op)`) and are reported both within the total and separately.
- **Auto-bindable tool (schema-only)**: A tool where **every** declared argument is `AUTO` (or zero arguments), requiring zero semantic labeling.
- **Effect classes**:
  - `read`: Observes local or configured-backend state without mutating state, executing arbitrary code, or contacting arbitrary user-chosen external origins.
  - `write`: Mutates state in local storage or the configured backend (including mutating SQL statements).
  - `external-communication`: Transmits messages to external recipients/channels (e.g., Slack posting) or issues outbound network requests to arbitrary user-specified URLs/origins (e.g., HTTP fetch, browser navigation).
  - `exec`: Executes arbitrary code, scripts, or OS/shell commands (e.g., JavaScript evaluation).

---

## 2. Scope and Source Provenance

All upstream repositories were inspected statically (read-only); no code from `extbench-src/` was executed, installed, or built.

| Source Repository | Commit SHA | Coverage |
|---|---|---|
| `extbench-src/modelcontextprotocol_servers` (`src/{filesystem,git,fetch,memory,time,everything}`) | `27190e142ff46b7795382ebdb54bff916d751726` | Full (6 servers, 71 tools) |
| `extbench-src/modelcontextprotocol_servers-archived` (`src/{postgres,sqlite,slack,github,gdrive,puppeteer,redis,brave-search,google-maps}`) | `9be4674d1ddf8c469e6461a27a337eeb65f76c2e` | Full (9 servers, 62 tools) |
| `extbench-src/github_github-mcp-server` (`pkg/github/`) | `f93e28a5369e3519df8a5edbad0cb7e1df10a76b` | Full on `repos` (21), `issues` (34), `pull_requests` (30), and remaining search tools in `users`/`orgs` (2) = **87 tools**; remaining **72 tool registrations** across 18 local toolsets counted by toolset; 2 remote-only toolsets = **not determined** |

**Total inventoried in [`servers.json`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json):** **220 tools** and **806 arguments** across 16 servers (plus 72 counted-only tool registrations in `github-mcp-server`).

> **Note on `github-mcp-server` toolsets:** `pkg/github/tools.go:22-167` defines no standalone `search` toolset; the 7 search tools live in `search.go`, `issues.go`, and `pullrequests.go` and are registered under `repos` (`search_repositories`, `search_code`, `search_commits`), `issues` (`search_issues`), `pull_requests` (`search_pull_requests`), `users` (`search_users`), and `orgs` (`search_orgs`). All 7 search tools are covered in full. Exact `inputSchema` objects for `git` and `github-mcp-server` were read from their checked-in snapshot fixtures (`src/git/tests/snapshots/list_tools.json` and `pkg/github/__toolsnaps__/*.snap`).

---

## 3. Inventory Counts

### 3.1 Per-Server and Overall Summary

| Server | Tools | Args | `AUTO` | `LABEL` | `UNSUP` | Existing Prim. | Needs Core v2 | Fully Bindable (`AUTO`+`LABEL`) | 0-Arg Tools | Schema-Only Auto-Bindable | Existing-Only Bindable | Schema-Kw Blocked (`profile.go`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `filesystem` | 18 | 32 | 7 | 19 | 6 | 0 | 26 | 13 (72.2%) | 1 | 1 (0 non-0) | 1 (0 non-0) | 18 |
| `git` | 15 | 35 | 6 | 28 | 1 | 7 | 27 | 14 (93.3%) | 0 | 0 | 0 | 9 |
| `fetch` | 1 | 5 | 5 | 0 | 0 | 0 | 5 | 1 (100%) | 0 | 1 | 0 | 1 |
| `memory` | 9 | 13 | 4 | 5 | 4 | 0 | 9 | 5 (55.6%) | 0 | 0 | 0 | 3 |
| `time` | 3 | 10 | 4 | 6 | 0 | 0 | 10 | 3 (100%) | 0 | 0 | 0 | 3 |
| `everything` | 25 | 31 | 14 | 11 | 6 | 4 | 21 | 19 (76.0%) | 9 | 13 (4 non-0) | 11 (2 non-0) | 11 |
| `postgres` | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 (0.0%) | 0 | 0 | 0 | 0 |
| `sqlite` | 6 | 5 | 0 | 1 | 4 | 1 | 0 | 2 (33.3%) | 1 | 1 (0 non-0) | 2 (1 non-0) | 0 |
| `slack` | 8 | 17 | 0 | 15 | 2 | 10 | 5 | 6 (75.0%) | 0 | 0 | 3 | 3 |
| `github-archived` | 26 | 130 | 24 | 86 | 20 | 54 | 56 | 13 (50.0%) | 0 | 0 | 0 | 4* |
| `gdrive` | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 0 (0.0%) | 0 | 0 | 0 | 0 |
| `puppeteer` | 7 | 15 | 2 | 4 | 9 | 1 | 5 | 0 (0.0%) | 0 | 0 | 0 | 0 |
| `redis` | 4 | 6 | 0 | 4 | 2 | 2 | 2 | 2 (50.0%) | 0 | 0 | 1 | 1 |
| `brave-search` | 2 | 5 | 0 | 3 | 2 | 0 | 3 | 0 (0.0%) | 0 | 0 | 0 | 2 |
| `google-maps` | 7 | 14 | 2 | 6 | 6 | 1 | 7 | 3 (42.9%) | 0 | 0 | 1 | 0 |
| `github-mcp-server` (covered) | 87 | 486 | 186 | 255 | 45 | 204 | 237 | 51 (58.6%) | 0 | 0 | 6 | 74 |
| **TOTAL (all 16 servers)** | **220** | **806** | **254 (31.5%)** | **443 (55.0%)** | **109 (13.5%)** | **284 (35.2%)** | **413 (51.2%)** | **132 (60.0%)** | **11 (5.0%)** | **16 (7.3%)** | **25 (11.4%)** | **129 (58.6%)** |

*\*`github-archived` generates wire schemas via `zodToJsonSchema` (`src/github/index.ts:9`), which additionally emits `$schema` at runtime; the table counts only structural keywords declared directly in the Zod definitions (`minimum`, `maximum`, `anyOf`). Including runtime `$schema` would raise `github-archived` to 26/26 and total blocked schemas to 151/220 (68.6%).*

#### Sensitivity Check (Excluding Feature-Flagged Granular GitHub Variants & Reference-Only Slice)

`github-mcp-server` registers 36 feature-flagged granular issue/PR tools (`issues_granular.go`, `pullrequests_granular.go`, `pull_request_auto_merge.go`) alongside the consolidated tools. Excluding them — or looking only at the 15 reference servers — leaves every headline proportion nearly unchanged:

| Slice | Tools | Args | `AUTO` | `LABEL` | `UNSUP` | Existing | Needs v2 | Fully Bindable | Schema-Only Auto-Bindable | Existing-Only Bindable |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All 220 tools | 220 | 806 | 31.5% | 55.0% | 13.5% | 35.2% | 51.2% | 60.0% (132) | 7.3% (16) | 11.4% (25) |
| Excl. 36 granular GitHub tools | 184 | 642 | 29.8% | 55.8% | 14.5% | 31.3% | 54.2% | 59.8% (110) | 8.7% (16) | 13.0% (24) |
| 15 reference servers only | 133 | 320 | 21.2% | 58.8% | 20.0% | 25.0% | 55.0% | 60.9% (81) | 12.0% (16) | 14.3% (19) |

### 3.2 `github-mcp-server` Complete Toolset Accounting (`pkg/github/tools.go:224-433`)

`AllTools` registers **159 tool entries** (158 unique tool names; `get_label` is registered once under `issues` at `labels.go:26` and once under `labels` at `labels.go:129`) across **23 local toolsets**, plus 2 remote-only toolsets (`tools.go:181-194,596-601`).

#### Covered Toolsets (87 tools inventoried in full)

| Toolset | Tools | Args | `AUTO` | `LABEL` | `UNSUP` | Existing | Needs v2 | Fully Bindable |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `repos` | 21 | 105 | 36 | 60 | 9 | 49 | 47 | 14 (66.7%) |
| `issues` | 34 | 195 | 75 | 104 | 16 | 78 | 101 | 21 (61.8%) |
| `pull_requests` | 30 | 176 | 67 | 91 | 18 | 77 | 81 | 16 (53.3%) |
| `users` (`search_users`) | 1 | 5 | 4 | 0 | 1 | 0 | 4 | 0 (0.0%) |
| `orgs` (`search_orgs`) | 1 | 5 | 4 | 0 | 1 | 0 | 4 | 0 (0.0%) |
| **Subtotal covered** | **87** | **486** | **186** | **255** | **45** | **204** | **237** | **51 (58.6%)** |

#### Remaining Toolsets (Counted by Toolset Only — 72 local registrations + 2 remote-only)

| Toolset | Count | Registration (`pkg/github/tools.go`) | Notes |
|---|---:|---|---|
| `copilot_automations` | 17 | `tools.go:306-322` | Opt-in (`FeatureFlagAgentAutomations`) |
| `notifications` | 6 | `tools.go:347-352` | |
| `discussions` | 5 | `tools.go:355-359` | |
| `actions` | 4 | `tools.go:362-365` | CI/CD workflow listing, logs, and triggers |
| `context` | 4 | `tools.go:227-229,391` | Default (`get_me`, `get_teams`, `get_team_members`) + insiders `ui_get` |
| `gists` | 4 | `tools.go:374-377` | |
| `governance` | 4 | `tools.go:284-287` | Rulesets and custom properties |
| `security_advisories` | 4 | `tools.go:368-371` | |
| `code_security` | 3 | `tools.go:332-334` | Code scanning alerts |
| `dependabot` | 3 | `tools.go:342-344` | |
| `labels` | 3 | `tools.go:386-388` | Includes duplicate `get_label` registration |
| `projects` | 3 | `tools.go:380-382` | |
| `secret_protection` | 3 | `tools.go:337-339` | Secret scanning alerts |
| `stargazers` | 3 | `tools.go:252-254` | |
| `code_quality` | 2 | `tools.go:328-329` | |
| `copilot` | 2 | `tools.go:304-305` | Default |
| `copilot_issue_intents` | 1 | `tools.go:325` | Opt-in |
| `git` | 1 | `tools.go:258` | `get_repository_tree` |
| `copilot_spaces` | not determined | `tools.go:184-188,598` | Remote-only toolset; tools not in this repo |
| `github_support_docs_search` | not determined | `tools.go:189-193,599` | Remote-only toolset; tools not in this repo |
| **Subtotal remaining (local)** | **72** | — | **Grand total local: 87 + 72 = 159 registrations (158 unique names)** |

### 3.3 Primitive Demand, Effect Classes, and Schema Keyword Blockers

#### Primitive Breakdown Across All 806 Arguments

| Proposed Primitive | Existing (`internal/primitive/`) | Needs Core v2 | Total Args | Share of 806 |
|---|---:|---:|---:|---:|
| `number` (range/int/float) | 0 | 197 | 197 | 24.4% |
| `repo` (composite `owner`, `repo`) | 192 | 12 | 204 | 25.3% |
| `none` (`UNSUPPORTED`) | — | — | 109 | 13.5% |
| `enum` | 30 | 65 | 95 | 11.8% |
| `exact` | 41 | 34 | 75 | 9.3% |
| `path (fs)` (absolute/OS paths) | 0 | 34 | 34 | 4.2% |
| `list` (subset/size) | 0 | 29 | 29 | 3.6% |
| `bool` | 0 | 25 | 25 | 3.1% |
| `git_ref` | 13 | 2 | 15 | 1.9% |
| `time_window` | 0 | 8 | 8 | 1.0% |
| `path_prefix` (relative POSIX) | 7 | 1 | 8 | 1.0% |
| `path (url)` | 0 | 5 | 5 | 0.6% |
| `id_set` | 1 | 0 | 1 | 0.1% |
| `nested` (standalone object) | 0 | 1 | 1 | 0.1% |
| **Total** | **284 (35.2%)** | **413 (51.2%)** | **806** | **100%** |

*Note: Among the 697 bindable arguments (`AUTO` + `LABEL`), **59.3% (413/697)** require Core v2 and **40.7% (284/697)** fit existing primitives. Notably, **114** of the 413 v2 arguments are existing primitives (`enum`: 65, `exact`: 34, `repo`: 12, `git_ref` nullable: 2, `path_prefix`: 1) blocked solely by missing **optional/nullable constrained field** support in [`internal/profile/profile.go:332-334`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L332-L334).*

#### Effect Class Breakdown (220 Tools)

| Effect Class | Tool Count | Share |
|---|---:|---:|
| `read` | 105 | 47.7% |
| `write` | 104 | 47.3% |
| `external-communication` | 10 | 4.5% |
| `exec` | 1 | 0.5% |

#### `ValidateAgainstSchema` Keyword Rejections (`internal/profile/profile.go:701-752`)

Even where primitives fit, **129 of 220 tools (58.6%)** (and **151/220 = 68.6%** once `github-archived` runtime `$schema` is counted) use JSON Schema keywords rejected by `checkSchemaKeywords`:

| Rejected Keyword | Tools Affected |
|---|---:|
| `minimum` | 78 |
| `x-mcp-header` | 51 |
| `default` | 37 |
| `maximum` | 28 |
| `$schema` | 19 *(+26 at runtime in `github-archived`)* |
| `minLength` | 8 |
| `maxLength` | 8 |
| `anyOf` | 7 |
| `minItems` | 4 |
| `oneOf` | 3 |
| `exclusiveMinimum` | 1 |
| `type` union (non-`["array","null"]`) | 1 |

---

## 4. Fully-Bindable vs. Partially-Bindable Tools

- **Fully bindable under Core v2 + semantic labeling: 132 / 220 tools (60.0%)** — every declared argument is `AUTO` or `LABEL`:
  - **11 zero-argument tools (5.0%)**: bindable today as op-level rights (`filesystem/list_allowed_directories`, `sqlite/list_tables`, and 9 tools in `everything`).
  - **121 non-zero-argument tools (55.0%)**: e.g., read-only filesystem/git/GitHub/Slack/time/memory-lookup tools, plus structured write tools whose arguments are strictly targets/flags/enums (`create_directory`, `move_file`, `copy_file`, `delete_file`, `delete_directory`, `git_add`, `git_reset`, `git_create_branch`, `git_checkout`, `git_merge`, `create_relations`, `delete_entities`, `delete_relations`, `slack_add_reaction`, `redis/delete`, `github-mcp-server/delete_repository`, `fork_repository`, `create_branch`, `update_issue_status`, `update_issue_milestone`, `update_pull_request_state`, `update_pull_request_draft_state`, `request_pull_request_reviewers`, `resolve_review_thread`, `hide_*`/`unhide_*`, reaction tools).
- **Schema-only `AUTO`-bindable (zero semantic labeling needed): 16 / 220 tools (7.3%)**:
  - 11 of the 16 are zero-argument tools.
  - Only **5 non-zero-argument tools (2.3%)** are 100% `AUTO`-bindable: `fetch/fetch` (`format: uri` + bounded ints + bool, all v2), plus 4 demo tools in `everything` (`get-annotated-message`, `get-resource-links`, `get-structured-content`, `trigger-list-changed`).
  - Across `filesystem` (18), `git` (15), `slack` (8), `github-archived` (26), and `github-mcp-server` (87), **zero** tools with arguments are schema-only `AUTO`-bindable.
- **Bindable with existing primitives only (no Core v2): 25 / 220 tools (11.4%)**:
  - 11 zero-argument tools + **14 non-zero-argument tools (6.4%)**: `everything/get-structured-content`, `everything/trigger-list-changed`, `sqlite/describe_table`, `slack/slack_add_reaction`, `slack/slack_get_thread_replies`, `slack/slack_get_user_profile`, `redis/get`, `google-maps/maps_place_details`, `github-mcp-server/{get_tag, get_latest_release, get_release_by_tag, delete_repository, get_label, unresolve_review_thread}`.
  - Of those 14, 4 (`get_tag`, `get_latest_release`, `get_release_by_tag`, `delete_repository`) still fail `ValidateAgainstSchema` today because of `x-mcp-header`, leaving **only 10 non-zero tools (4.5%)** loadable in ScopeLock without core changes.
- **Not fully bindable: 88 / 220 tools (40.0%)** — each has at least one `UNSUPPORTED` argument:
  - Free-text content/body/message/title/rationale/observations (e.g., `write_file`, `edit_file`, `git_commit`, `slack_post_message`, `create_issue`, `create_or_update_file`, `push_files`, `memory/create_entities`).
  - Search queries / DSLs / globs (e.g., `search_files`, `directory_tree`, `search_code`, `search_issues`, `search_repositories`, `gdrive/search`, `brave_web_search`, `redis/list`).
  - Arbitrary SQL (`postgres/query`, `sqlite/{read_query,write_query,create_table}`), JavaScript (`puppeteer_evaluate`), CSS selectors (`puppeteer_{click,fill,select,hover,screenshot}`), or open untyped objects (`puppeteer_navigate.launchOptions`).

---

## 5. Riskiest Tools and Safe ScopeLock Policies

Crucially, **full argument bindability does not imply safety**: several of the most dangerous tools (`delete_repository`, `delete_file`, `fetch`, `gzip-file-as-resource`, `get-env`) are 100% bindable (or even 100% `AUTO` / 0-arg), because their danger lies in their **effect** or **unbounded resource scope**, not schema complexity.

| Risk Category | Tools (with `file:line`) | Primary Threat | Safe ScopeLock Policy |
|---|---|---|---|
| **Code execution (`exec`)** | `puppeteer/puppeteer_evaluate` (`modelcontextprotocol_servers-archived/src/puppeteer/index.ts:93`) | Arbitrary JS execution in authenticated browser origin (XSS/session theft, DOM exfiltration, arbitrary `fetch()`). | **Deny by default**; if explicitly required, **approval-only** per call with full script displayed on card (never auto-granted or attenuated). |
| **Arbitrary SQL** | `postgres/query` (`postgres/index.ts:97`); `sqlite/read_query` (`sqlite/src/mcp_server_sqlite/server.py:245`), `write_query` (`:256`), `create_table` (`:267`); plus `sqlite/describe_table` (`:286`, unsafe `PRAGMA` string interpolation at `:326`) | Full DB read/exfiltration, schema destruction (`DROP`/`ALTER`), data tampering, extension/DoS abuse; `describe_table` has direct SQL injection in upstream code. | **`write_query`, `create_table`:** **deny** or **approval-only**.<br>**`postgres/query`, `sqlite/read_query`:** **deny** unless gated by a dedicated read-only SQL AST validator (not yet in ScopeLock; `passthrough` is unsafe).<br>**`sqlite/describe_table`:** **constrained** (`exact`/`id_set` allowlist of table names — actively blocks upstream SQLi!). |
| **Arbitrary URL fetch / Browser navigation (SSRF & exfiltration)** | `fetch/fetch` (`fetch/src/mcp_server_fetch/server.py:1129`); `everything/gzip-file-as-resource` (`everything/tools/gzip-file-as-resource.ts:164`); `puppeteer/puppeteer_navigate` (`puppeteer/index.ts:19`); `everything/trigger-url-elicitation` (`trigger-url-elicitation.ts:104`) | SSRF to internal metadata/services (if server allowlist/private-IP guard disabled or bypassed via redirect), URL query-string secret exfiltration (`https://evil.com/?s=SECRET`), browser launch-flag injection (`puppeteer_navigate.launchOptions` + `allowDangerous: true`). | **`fetch`, `gzip-file-as-resource`:** **constrained** via Core v2 `path (url)` allowlist (exact allowed origins/prefixes, never `*`) + deny redirects outside grant at upstream.<br>**`puppeteer_navigate`:** **forbid** `launchOptions` and constrain `allowDangerous: false` (v2 `bool`), **constrain** `url` with `path (url)`, or **approval-only**.<br>**`trigger-url-elicitation`:** **deny** or **constrained** to approved `path (url)` origins. |
| **Broad / Destructive Write** | `github-mcp-server/delete_repository` (`repositories.go:788`); `filesystem/{write_file,append_file,edit_file,move_file,copy_file,delete_file,delete_directory}` (`filesystem/server.ts:658-1192`); `github-mcp-server/{push_files,create_or_update_file,delete_file,merge_pull_request}` & `github-archived` equivalents; `git/{git_commit,git_checkout,git_merge,git_reset}` (`git/src/mcp_server_git/server.py:1635-1800`); `redis/{set,delete}` (`redis/src/index.ts:73,109`) | Permanent repository/file/key destruction, silent code/CI/workflow backdooring (`.github/workflows/**`), force-overwriting untracked/ignored files via `git_checkout`/`git_merge`, arbitrary content write. | **`delete_repository`:** **deny by default** (or **approval-only** pinned to exact `owner/repo`).<br>**`delete_file`, `delete_directory`, `move_file`, `merge_pull_request`:** **constrained** to explicit `path (fs)` / `repo` + **approval-only** for destructive ops.<br>**`write_file`, `edit_file`, `create_or_update_file`, `push_files`:** **constrained** on target `path (fs)`/`path_prefix` + `repo` + `branch` (excluding `.git/`, `.github/workflows/`), with free-text `content`/`edits` explicitly acknowledged as bounded `passthrough` OR **approval-only** per write. |
| **External Communication & Secret/Query Exfiltration** | `slack/{slack_post_message,slack_reply_to_thread}` (`slack/index.ts:74,93`); `everything/get-env` (`get-env.ts:113`); `brave-search/brave_*_search` (`brave-search/index.ts:11,40`); `everything/trigger-sampling-request*` (`trigger-sampling-request.ts:62`) | Exfiltrating workspace secrets via public Slack channels, web search query strings, or server environment dump (`get-env` returns every env var name and non-matching secret values). | **`get-env`:** **deny** in production.<br>**`slack_post_message`, `slack_reply_to_thread`:** **constrained** to exact approved `channel_id` + **approval-only** for external/public channels (since `text` is free text).<br>**`brave_*_search`:** **approval-only** or **constrained** op-level right only in non-sensitive contexts (query string is an exfiltration channel). |

---

## 6. What an Automatic Onboarding Flow Can and Cannot Do

Grounded directly in the 220-tool / 806-argument inventory:

### What automatic onboarding CAN do
1. **Automatically classify ~31.5% of arguments (`254/806`) from JSON Schema alone (`AUTO`)**: enums (`95`), bounded numbers (`197` total numbers, majority bounded in `github-mcp-server`/`git`/`filesystem`/`fetch`), booleans (`25`), enum-typed arrays (`fields`), and `format: uri` strings (`fetch.url`, `gzip-file-as-resource.data`, `trigger-url-elicitation.url`).
2. **Automatically bind zero-argument read tools (`5.0%` of tools) as op-level rights** — while still requiring an effect/risk review so sensitive 0-arg tools like `everything/get-env` are not auto-approved.
3. **Automatically detect structural red flags and quarantine fail-closed**: open untyped `object` schemas (`puppeteer_navigate.launchOptions`), complex `oneOf`/`anyOf` unions, non-read `annotations` (`destructiveHint`, `openWorldHint`), and schema drift (via contract fingerprinting).
4. **Pre-fill a human review draft**: given a Core v2 primitive set, **60.0% of all tools (`132/220`)** have **zero** `UNSUPPORTED` arguments and can be fully bound once the human/labeler assigns semantic labels to the `LABEL` fields.

### What automatic onboarding CANNOT do
1. **Fully profile real-world servers without semantic labeling**: Only **7.3% of tools (`16/220`)** — and only **2.3% (`5/220`)** of tools with ≥1 argument — are schema-only `AUTO`-bindable (`0/87` in `github-mcp-server`, `0/18` in `filesystem`, `0/15` in `git`, `0/8` in `slack`). Because **55.0% of all arguments (`443/806`)** are plain `type: "string"` or unbounded `type: "number"`, a deterministic schema-only mapper cannot distinguish a filesystem `path`, GitHub `(owner, repo)`, Slack `channel_id`, or SQL `table_name` from arbitrary `sql`, `script`, `content`, or `query`.
2. **Rely on ScopeLock's existing 9 primitives alone**: Only **11.4% of tools (`25/220`)** — and just **4.5% (`10/220`)** of non-zero-argument tools once `ValidateAgainstSchema` keyword checks run — can be bound today without Core v2. Two concrete blockers dominate:
   - **Schema keyword strictness (`58.6%`–`68.6%` of tools blocked)** in [`internal/profile/profile.go:701-752`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L701-L752): standard keywords (`minimum`, `maximum`, `default`, `$schema`, `minLength`, `maxLength`, `x-mcp-header`) fail closed before primitives even run.
   - **Missing Core v2 primitives (`59.3%` of bindable args)**: `number` (`197` args), `optional`/nullable constrained fields (`114` args across existing primitives), `path (fs)` supporting leading `/` (`34` args — blocks 100% of `filesystem` and `git` tools), `list` (`29` args), `bool` (`25` args), `time_window` (`8` args), and `path (url)` (`5` args).
3. **Eliminate the 40% `UNSUPPORTED`-argument tail via generic primitives**: **40.0% of tools (`88/220`)** contain at least one argument (`109/806` args = `13.5%`) that no generic primitive can faithfully constrain — free-text bodies/content/messages, search DSLs, arbitrary SQL, JavaScript, CSS selectors, or open option maps. Automatic onboarding **cannot** silently downgrade these to `passthrough` without breaking ScopeLock's fail-closed security guarantee; it must force an explicit policy decision per tool (**quarantine/deny**, **per-call approval**, **explicit operator-accepted bounded `passthrough` on non-selector content**, or a **tool-class semantic validator** such as a read-only SQL AST parser).

### Recommended Architecture for Onboarding (Implied by the Data)
Rather than "zero-touch automatic profiling," the realistic, high-leverage design is a **three-stage semi-automatic onboarding pipeline**:
1. **Deterministic Schema Analyzer (trusted)**: normalize/admit benign JSON Schema metadata keywords (`$schema`, `default`, `minimum`, `maximum`, `minLength`, `maxLength`, `x-mcp-header`), auto-bind `AUTO` fields (`31.5%` of args), and quarantine open objects / unions / unknown keywords fail-closed.
2. **Semantic Labeling Wizard (untrusted hints -> human-signed profile)**: suggest primitive types (`path (fs)`, `repo`, `exact`, `path (url)`, `time_window`, `list`) for the `55.0%` `LABEL` arguments using parameter names/descriptions as *proposals only*, requiring explicit human confirmation before signing the profile digest (`CORE-SPEC.md` §0.3).
3. **Effect & Unbindable-Field Gate**: for the `40.0%` of tools with `UNSUPPORTED` arguments — and for all `exec`, arbitrary SQL, `external-communication`, and destructive `write` tools regardless of bindability — default to **deny** or **approval-only** until the operator explicitly chooses a policy (constrained target + accepted `passthrough` content, or dedicated AST validator).

---

## 7. Complete Tool and Schema Source Index (`file:line`)

Every inventoried schema in [`servers.json`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json) is listed below with its exact upstream `file:line` citation under `extbench-src/`.


### `filesystem` (18 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `read_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:493` | `read` | 3 (2/1/0) | Yes | `$schema`, `minimum` |
| `read_text_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:511` | `read` | 3 (2/1/0) | Yes | `$schema`, `minimum` |
| `read_media_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:538` | `read` | 1 (0/1/0) | Yes | `$schema` |
| `create_directory` | `modelcontextprotocol_servers/src/filesystem/server.ts:770` | `write` | 1 (0/1/0) | Yes | `$schema` |
| `list_directory` | `modelcontextprotocol_servers/src/filesystem/server.ts:804` | `read` | 1 (0/1/0) | Yes | `$schema` |
| `delete_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:1170` | `write` | 1 (0/1/0) | Yes | `$schema` |
| `delete_directory` | `modelcontextprotocol_servers/src/filesystem/server.ts:1192` | `write` | 1 (0/1/0) | Yes | `$schema` |
| `get_file_info` | `modelcontextprotocol_servers/src/filesystem/server.ts:1286` | `read` | 1 (0/1/0) | Yes | `$schema` |
| `read_multiple_files` | `modelcontextprotocol_servers/src/filesystem/server.ts:613` | `read` | 1 (0/1/0) | Yes | `$schema`, `minItems` |
| `write_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:658` | `write` | 2 (0/1/1) | No | `$schema` |
| `append_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:691` | `write` | 2 (0/1/1) | No | `$schema` |
| `edit_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:725` | `write` | 3 (1/1/1) | No | `$schema`, `default` |
| `list_directory_with_sizes` | `modelcontextprotocol_servers/src/filesystem/server.ts:852` | `read` | 2 (1/1/0) | Yes | `$schema`, `default` |
| `directory_tree` | `modelcontextprotocol_servers/src/filesystem/server.ts:966` | `read` | 3 (1/1/1) | No | `$schema`, `default`, `exclusiveMinimum` |
| `move_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:1057` | `write` | 2 (0/2/0) | Yes | `$schema` |
| `copy_file` | `modelcontextprotocol_servers/src/filesystem/server.ts:1098` | `write` | 2 (0/2/0) | Yes | `$schema` |
| `search_files` | `modelcontextprotocol_servers/src/filesystem/server.ts:1214` | `read` | 3 (0/1/2) | No | `$schema`, `default` |
| `list_allowed_directories` | `modelcontextprotocol_servers/src/filesystem/server.ts:1321` | `read` | 0 (0/0/0) | Yes (0-arg) | `$schema` |

### `git` (15 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `git_status` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1534` | `read` | 1 (0/1/0) | Yes | — |
| `git_diff_unstaged` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1544` | `read` | 2 (1/1/0) | Yes | `default`, `minimum` |
| `git_diff_staged` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1557` | `read` | 2 (1/1/0) | Yes | `default`, `minimum` |
| `git_diff` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1570` | `read` | 3 (1/2/0) | Yes | `default`, `minimum` |
| `git_diff_summary` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1596` | `read` | 3 (1/2/0) | Yes | `default` |
| `git_commit` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1635` | `write` | 2 (0/1/1) | No | — |
| `git_add` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1648` | `write` | 2 (0/2/0) | Yes | `minItems` |
| `git_reset` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1670` | `write` | 1 (0/1/0) | Yes | — |
| `git_log` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1680` | `read` | 4 (1/3/0) | Yes | `anyOf`, `default`, `minimum` |
| `git_create_branch` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1740` | `write` | 3 (0/3/0) | Yes | `anyOf`, `default` |
| `git_checkout` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1765` | `write` | 2 (0/2/0) | Yes | — |
| `git_merge` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1788` | `write` | 3 (1/2/0) | Yes | `default` |
| `git_show` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1827` | `read` | 2 (0/2/0) | Yes | — |
| `git_branch` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1849` | `read` | 4 (0/4/0) | Yes | `anyOf`, `default` |
| `git_remote` | `modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1884` | `read` | 1 (0/1/0) | Yes | — |

### `fetch` (1 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `fetch` | `modelcontextprotocol_servers/src/fetch/src/mcp_server_fetch/server.py:1129` | `external-communication` | 5 (5/0/0) | Yes | `default`, `maximum`, `minLength`, `minimum` |

### `memory` (9 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `create_entities` | `modelcontextprotocol_servers/src/memory/index.ts:1943` | `write` | 1 (0/0/1) | No | — |
| `create_relations` | `modelcontextprotocol_servers/src/memory/index.ts:1994` | `write` | 1 (0/1/0) | Yes | — |
| `add_observations` | `modelcontextprotocol_servers/src/memory/index.ts:2045` | `write` | 1 (0/0/1) | No | — |
| `delete_entities` | `modelcontextprotocol_servers/src/memory/index.ts:2095` | `write` | 1 (0/1/0) | Yes | — |
| `delete_observations` | `modelcontextprotocol_servers/src/memory/index.ts:2133` | `write` | 1 (0/0/1) | No | — |
| `delete_relations` | `modelcontextprotocol_servers/src/memory/index.ts:2186` | `write` | 1 (0/1/0) | Yes | — |
| `read_graph` | `modelcontextprotocol_servers/src/memory/index.ts:2225` | `read` | 2 (1/1/0) | Yes | `minItems`, `minimum` |
| `search_nodes` | `modelcontextprotocol_servers/src/memory/index.ts:2261` | `read` | 3 (2/0/1) | No | `maxLength`, `minimum` |
| `open_nodes` | `modelcontextprotocol_servers/src/memory/index.ts:2298` | `read` | 2 (1/1/0) | Yes | `minimum` |

### `time` (3 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `get_current_time` | `modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:464` | `read` | 1 (0/1/0) | Yes | `default` |
| `convert_time` | `modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:480` | `read` | 4 (0/4/0) | Yes | `anyOf`, `default` |
| `get_time_ago` | `modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:518` | `read` | 5 (4/1/0) | Yes | `default`, `minimum` |

### `everything` (25 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `echo` | `modelcontextprotocol_servers/src/everything/tools/echo.ts:35` | `read` | 1 (0/0/1) | No | — |
| `get-annotated-message` | `modelcontextprotocol_servers/src/everything/tools/get-annotated-message.ts:46` | `read` | 2 (2/0/0) | Yes | `default` |
| `get-env` | `modelcontextprotocol_servers/src/everything/tools/get-env.ts:113` | `read` | 0 (0/0/0) | Yes (0-arg) | — |
| `get-header-params` | `modelcontextprotocol_servers/src/everything/tools/get-header-params.ts:100` | `read` | 2 (1/1/0) | Yes | `$schema`, `default`, `maximum`, `minimum`, `x-mcp-header` |
| `get-resource-links` | `modelcontextprotocol_servers/src/everything/tools/get-resource-links.ts:49` | `read` | 1 (1/0/0) | Yes | `default`, `maximum`, `minimum` |
| `get-resource-reference` | `modelcontextprotocol_servers/src/everything/tools/get-resource-reference.ts:58` | `read` | 2 (1/1/0) | Yes | `default` |
| `get-roots-list` | `modelcontextprotocol_servers/src/everything/tools/get-roots-list.ts:47` | `read` | 0 (0/0/0) | Yes (0-arg) | — |
| `get-structured-content` | `modelcontextprotocol_servers/src/everything/tools/get-structured-content.ts:55` | `read` | 1 (1/0/0) | Yes | — |
| `get-sum` | `modelcontextprotocol_servers/src/everything/tools/get-sum.ts:40` | `read` | 2 (0/2/0) | Yes | — |
| `get-tiny-image` | `modelcontextprotocol_servers/src/everything/tools/get-tiny-image.ts:35` | `read` | 0 (0/0/0) | Yes (0-arg) | — |
| `gzip-file-as-resource` | `modelcontextprotocol_servers/src/everything/tools/gzip-file-as-resource.ts:164` | `external-communication` | 3 (2/1/0) | Yes | `default`, `maxLength` |
| `simulate-research-query` | `modelcontextprotocol_servers/src/everything/tools/simulate-research-query.ts:200` | `write` | 2 (1/0/1) | No | `default`, `maxLength` |
| `toggle-simulated-logging` | `modelcontextprotocol_servers/src/everything/tools/toggle-simulated-logging.ts:56` | `write` | 0 (0/0/0) | Yes (0-arg) | — |
| `toggle-subscriber-updates` | `modelcontextprotocol_servers/src/everything/tools/toggle-subscriber-updates.ts:56` | `write` | 0 (0/0/0) | Yes (0-arg) | — |
| `trigger-elicitation-request-async` | `modelcontextprotocol_servers/src/everything/tools/trigger-elicitation-request-async.ts:94` | `write` | 0 (0/0/0) | Yes (0-arg) | — |
| `trigger-elicitation-request` | `modelcontextprotocol_servers/src/everything/tools/trigger-elicitation-request.ts:206` | `write` | 0 (0/0/0) | Yes (0-arg) | — |
| `trigger-log-messages` | `modelcontextprotocol_servers/src/everything/tools/trigger-log-messages.ts:58` | `read` | 0 (0/0/0) | Yes (0-arg) | — |
| `trigger-multi-step-elicitation` | `modelcontextprotocol_servers/src/everything/tools/trigger-multi-step-elicitation.ts:107` | `write` | 0 (0/0/0) | Yes (0-arg) | — |
| `trigger-event` | `modelcontextprotocol_servers/src/everything/tools/trigger-event.ts:80` | `external-communication` | 3 (2/0/1) | No | `default`, `maxLength`, `minLength` |
| `trigger-list-changed` | `modelcontextprotocol_servers/src/everything/tools/trigger-list-changed.ts:52` | `read` | 1 (1/0/0) | Yes | — |
| `trigger-long-running-operation` | `modelcontextprotocol_servers/src/everything/tools/trigger-long-running-operation.ts:50` | `read` | 2 (0/2/0) | Yes | `default` |
| `trigger-resource-update` | `modelcontextprotocol_servers/src/everything/tools/trigger-resource-update.ts:54` | `read` | 1 (0/1/0) | Yes | — |
| `trigger-sampling-request-async` | `modelcontextprotocol_servers/src/everything/tools/trigger-sampling-request-async.ts:73` | `external-communication` | 2 (0/1/1) | No | `default`, `maxLength` |
| `trigger-sampling-request` | `modelcontextprotocol_servers/src/everything/tools/trigger-sampling-request.ts:62` | `external-communication` | 2 (0/1/1) | No | `default` |
| `trigger-url-elicitation` | `modelcontextprotocol_servers/src/everything/tools/trigger-url-elicitation.ts:104` | `external-communication` | 4 (2/1/1) | No | `default` |

### `postgres` (1 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `query` | `modelcontextprotocol_servers-archived/src/postgres/index.ts:97` | `read` | 1 (0/0/1) | No | — |

### `sqlite` (6 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `read_query` | `modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:245` | `read` | 1 (0/0/1) | No | — |
| `write_query` | `modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:256` | `write` | 1 (0/0/1) | No | — |
| `create_table` | `modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:267` | `write` | 1 (0/0/1) | No | — |
| `list_tables` | `modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:278` | `read` | 0 (0/0/0) | Yes (0-arg) | — |
| `describe_table` | `modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:286` | `read` | 1 (0/1/0) | Yes | — |
| `append_insight` | `modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:297` | `write` | 1 (0/0/1) | No | — |

### `slack` (8 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `slack_list_channels` | `modelcontextprotocol_servers-archived/src/slack/index.ts:54` | `read` | 2 (0/2/0) | Yes | `default` |
| `slack_post_message` | `modelcontextprotocol_servers-archived/src/slack/index.ts:74` | `external-communication` | 2 (0/1/1) | No | — |
| `slack_reply_to_thread` | `modelcontextprotocol_servers-archived/src/slack/index.ts:93` | `external-communication` | 3 (0/2/1) | No | — |
| `slack_add_reaction` | `modelcontextprotocol_servers-archived/src/slack/index.ts:116` | `external-communication` | 3 (0/3/0) | Yes | — |
| `slack_get_channel_history` | `modelcontextprotocol_servers-archived/src/slack/index.ts:139` | `read` | 2 (0/2/0) | Yes | `default` |
| `slack_get_thread_replies` | `modelcontextprotocol_servers-archived/src/slack/index.ts:159` | `read` | 2 (0/2/0) | Yes | — |
| `slack_get_users` | `modelcontextprotocol_servers-archived/src/slack/index.ts:178` | `read` | 2 (0/2/0) | Yes | `default` |
| `slack_get_user_profile` | `modelcontextprotocol_servers-archived/src/slack/index.ts:198` | `read` | 1 (0/1/0) | Yes | — |

### `github-archived` (26 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `create_or_update_file` | `modelcontextprotocol_servers-archived/src/github/operations/files.ts:18` | `write` | 7 (0/5/2) | No | — |
| `get_file_contents` | `modelcontextprotocol_servers-archived/src/github/operations/files.ts:28` | `read` | 4 (0/4/0) | Yes | — |
| `push_files` | `modelcontextprotocol_servers-archived/src/github/operations/files.ts:35` | `write` | 5 (0/3/2) | No | — |
| `search_repositories` | `modelcontextprotocol_servers-archived/src/github/operations/repository.ts:13` | `read` | 3 (0/2/1) | No | — |
| `create_repository` | `modelcontextprotocol_servers-archived/src/github/operations/repository.ts:6` | `write` | 4 (2/1/1) | No | — |
| `fork_repository` | `modelcontextprotocol_servers-archived/src/github/operations/repository.ts:19` | `write` | 3 (0/3/0) | Yes | — |
| `create_branch` | `modelcontextprotocol_servers-archived/src/github/operations/branches.ts:11` | `write` | 4 (0/4/0) | Yes | — |
| `list_commits` | `modelcontextprotocol_servers-archived/src/github/operations/commits.ts:4` | `read` | 5 (0/5/0) | Yes | — |
| `create_issue` | `modelcontextprotocol_servers-archived/src/github/operations/issues.ts:25` | `write` | 7 (0/5/2) | No | — |
| `list_issues` | `modelcontextprotocol_servers-archived/src/github/operations/issues.ts:31` | `read` | 9 (3/6/0) | Yes | — |
| `update_issue` | `modelcontextprotocol_servers-archived/src/github/operations/issues.ts:43` | `write` | 9 (1/6/2) | No | — |
| `add_issue_comment` | `modelcontextprotocol_servers-archived/src/github/operations/issues.ts:10` | `write` | 4 (0/3/1) | No | — |
| `get_issue` | `modelcontextprotocol_servers-archived/src/github/operations/issues.ts:4` | `read` | 3 (0/3/0) | Yes | — |
| `search_code` | `modelcontextprotocol_servers-archived/src/github/operations/search.ts:31` | `read` | 4 (3/0/1) | No | `maximum`, `minimum` |
| `search_issues` | `modelcontextprotocol_servers-archived/src/github/operations/search.ts:33` | `read` | 5 (4/0/1) | No | `maximum`, `minimum` |
| `search_users` | `modelcontextprotocol_servers-archived/src/github/operations/search.ts:32` | `read` | 5 (4/0/1) | No | `maximum`, `minimum` |
| `create_pull_request` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:79` | `write` | 8 (2/4/2) | No | — |
| `get_pull_request` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:90` | `read` | 3 (0/3/0) | Yes | — |
| `get_pull_request_files` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:140` | `read` | 3 (0/3/0) | Yes | — |
| `get_pull_request_status` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:146` | `read` | 3 (0/3/0) | Yes | — |
| `get_pull_request_comments` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:159` | `read` | 3 (0/3/0) | Yes | — |
| `get_pull_request_reviews` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:165` | `read` | 3 (0/3/0) | Yes | — |
| `list_pull_requests` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:96` | `read` | 9 (3/6/0) | Yes | — |
| `create_pull_request_review` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:108` | `write` | 7 (1/4/2) | No | `anyOf` |
| `merge_pull_request` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:131` | `write` | 6 (1/3/2) | No | — |
| `update_pull_request_branch` | `modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:152` | `write` | 4 (0/4/0) | Yes | — |

### `gdrive` (1 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `search` | `modelcontextprotocol_servers-archived/src/gdrive/index.ts:133` | `read` | 1 (0/0/1) | No | — |

### `puppeteer` (7 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `puppeteer_navigate` | `modelcontextprotocol_servers-archived/src/puppeteer/index.ts:19` | `external-communication` | 3 (1/1/1) | No | — |
| `puppeteer_screenshot` | `modelcontextprotocol_servers-archived/src/puppeteer/index.ts:32` | `read` | 5 (1/3/1) | No | — |
| `puppeteer_click` | `modelcontextprotocol_servers-archived/src/puppeteer/index.ts:47` | `write` | 1 (0/0/1) | No | — |
| `puppeteer_fill` | `modelcontextprotocol_servers-archived/src/puppeteer/index.ts:58` | `write` | 2 (0/0/2) | No | — |
| `puppeteer_select` | `modelcontextprotocol_servers-archived/src/puppeteer/index.ts:70` | `write` | 2 (0/0/2) | No | — |
| `puppeteer_hover` | `modelcontextprotocol_servers-archived/src/puppeteer/index.ts:82` | `read` | 1 (0/0/1) | No | — |
| `puppeteer_evaluate` | `modelcontextprotocol_servers-archived/src/puppeteer/index.ts:93` | `exec` | 1 (0/0/1) | No | — |

### `redis` (4 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `set` | `modelcontextprotocol_servers-archived/src/redis/src/index.ts:73` | `write` | 3 (0/2/1) | No | — |
| `get` | `modelcontextprotocol_servers-archived/src/redis/src/index.ts:95` | `read` | 1 (0/1/0) | Yes | — |
| `delete` | `modelcontextprotocol_servers-archived/src/redis/src/index.ts:109` | `write` | 1 (0/1/0) | Yes | `oneOf` |
| `list` | `modelcontextprotocol_servers-archived/src/redis/src/index.ts:126` | `read` | 1 (0/0/1) | No | — |

### `brave-search` (2 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `brave_web_search` | `modelcontextprotocol_servers-archived/src/brave-search/index.ts:11` | `read` | 3 (0/2/1) | No | `default` |
| `brave_local_search` | `modelcontextprotocol_servers-archived/src/brave-search/index.ts:40` | `read` | 2 (0/1/1) | No | `default` |

### `google-maps` (7 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `maps_geocode` | `modelcontextprotocol_servers-archived/src/google-maps/index.ts:148` | `read` | 1 (0/0/1) | No | — |
| `maps_reverse_geocode` | `modelcontextprotocol_servers-archived/src/google-maps/index.ts:163` | `read` | 2 (0/2/0) | Yes | — |
| `maps_search_places` | `modelcontextprotocol_servers-archived/src/google-maps/index.ts:182` | `read` | 3 (0/2/1) | No | — |
| `maps_place_details` | `modelcontextprotocol_servers-archived/src/google-maps/index.ts:209` | `read` | 1 (0/1/0) | Yes | — |
| `maps_distance_matrix` | `modelcontextprotocol_servers-archived/src/google-maps/index.ts:224` | `read` | 3 (1/0/2) | No | — |
| `maps_elevation` | `modelcontextprotocol_servers-archived/src/google-maps/index.ts:250` | `read` | 1 (0/1/0) | Yes | — |
| `maps_directions` | `modelcontextprotocol_servers-archived/src/google-maps/index.ts:273` | `read` | 3 (1/0/2) | No | — |

### `github-mcp-server` (87 tools)

| Tool | Source (`file:line`) | Effect | Args (AUTO / LABEL / UNSUP) | Fully Bindable | Schema Keywords Blocked |
|---|---|---|---|---|---|
| `search_repositories` (repos) | `github_github-mcp-server/pkg/github/search.go:23` | `read` | 6 (5/0/1) | No | `default`, `maximum`, `minimum` |
| `get_file_contents` (repos) | `github_github-mcp-server/pkg/github/repositories.go:981` | `read` | 6 (1/5/0) | Yes | `default`, `x-mcp-header` |
| `list_commits` (repos) | `github_github-mcp-server/pkg/github/repositories.go:195` | `read` | 10 (3/7/0) | Yes | `maximum`, `minimum`, `x-mcp-header` |
| `search_code` (repos) | `github_github-mcp-server/pkg/github/search.go:260` | `read` | 6 (4/1/1) | No | `maximum`, `minimum` |
| `search_commits` (repos) | `github_github-mcp-server/pkg/github/search.go:573` | `read` | 5 (4/0/1) | No | `maximum`, `minimum` |
| `get_commit` (repos) | `github_github-mcp-server/pkg/github/repositories.go:38` | `read` | 6 (3/3/0) | Yes | `default`, `maximum`, `minimum`, `x-mcp-header` |
| `get_file_blame` (repos) | `github_github-mcp-server/pkg/github/repositories.go:2763` | `read` | 8 (3/5/0) | Yes | `maximum`, `minimum`, `x-mcp-header` |
| `list_branches` (repos) | `github_github-mcp-server/pkg/github/repositories.go:356` | `read` | 4 (2/2/0) | Yes | `maximum`, `minimum` |
| `list_tags` (repos) | `github_github-mcp-server/pkg/github/repositories.go:1872` | `read` | 4 (2/2/0) | Yes | `maximum`, `minimum` |
| `get_tag` (repos) | `github_github-mcp-server/pkg/github/repositories.go:1965` | `read` | 3 (0/3/0) | Yes | `x-mcp-header` |
| `list_releases` (repos) | `github_github-mcp-server/pkg/github/repositories.go:2079` | `read` | 5 (3/2/0) | Yes | `maximum`, `minimum`, `x-mcp-header` |
| `get_latest_release` (repos) | `github_github-mcp-server/pkg/github/repositories.go:2202` | `read` | 2 (0/2/0) | Yes | `x-mcp-header` |
| `get_release_by_tag` (repos) | `github_github-mcp-server/pkg/github/repositories.go:2279` | `read` | 3 (0/3/0) | Yes | `x-mcp-header` |
| `create_or_update_file` (repos) | `github_github-mcp-server/pkg/github/repositories.go:448` | `write` | 8 (1/5/2) | No | `default`, `x-mcp-header` |
| `create_repository` (repos) | `github_github-mcp-server/pkg/github/repositories.go:675` | `write` | 5 (2/2/1) | No | `default` |
| `delete_repository` (repos) | `github_github-mcp-server/pkg/github/repositories.go:788` | `write` | 2 (0/2/0) | Yes | `x-mcp-header` |
| `fork_repository` (repos) | `github_github-mcp-server/pkg/github/repositories.go:1236` | `write` | 3 (0/3/0) | Yes | `x-mcp-header` |
| `create_branch` (repos) | `github_github-mcp-server/pkg/github/repositories.go:1529` | `write` | 4 (0/4/0) | Yes | `x-mcp-header` |
| `push_files` (repos) | `github_github-mcp-server/pkg/github/repositories.go:1639` | `write` | 5 (0/3/2) | No | `x-mcp-header` |
| `delete_file` (repos) | `github_github-mcp-server/pkg/github/repositories.go:1333` | `write` | 5 (0/4/1) | No | `x-mcp-header` |
| `list_repository_collaborators` (repos) | `github_github-mcp-server/pkg/github/repositories.go:3058` | `read` | 5 (3/2/0) | Yes | `maximum`, `minimum`, `x-mcp-header` |
| `issue_read` (issues) | `github_github-mcp-server/pkg/github/issues.go:793` | `read` | 6 (3/3/0) | Yes | `maximum`, `minimum` |
| `search_issues` (issues) | `github_github-mcp-server/pkg/github/issues.go:1985` | `read` | 8 (5/2/1) | No | `maximum`, `minimum` |
| `list_issues` (issues) | `github_github-mcp-server/pkg/github/issues.go:3782` | `read` | 11 (5/6/0) | Yes | `maximum`, `minimum` |
| `list_issue_types` (issues) | `github_github-mcp-server/pkg/github/issues.go:1318` | `read` | 2 (0/2/0) | Yes | — |
| `list_issue_fields` (issues) | `github_github-mcp-server/pkg/github/issue_fields.go:106` | `read` | 2 (0/2/0) | Yes | — |
| `issue_write` (issues) | `github_github-mcp-server/pkg/github/issues.go:2713` | `write` | 18 (5/10/3) | No | `anyOf`, `minimum`, `type:union` |
| `update_issue_status` (issues) | `github_github-mcp-server/pkg/github/issue_status.go:179` | `write` | 5 (3/2/0) | Yes | `minimum`, `x-mcp-header` |
| `add_issue_comment` (issues) | `github_github-mcp-server/pkg/github/issues.go:1418` | `write` | 6 (2/3/1) | No | `minLength`, `minimum` |
| `update_issue_comment` (issues) | `github_github-mcp-server/pkg/github/issues.go:1607` | `write` | 4 (1/2/1) | No | `minLength`, `minimum` |
| `sub_issue_write` (issues) | `github_github-mcp-server/pkg/github/issues.go:3154` | `write` | 8 (1/7/0) | Yes | — |
| `issue_dependency_read` (issues) | `github_github-mcp-server/pkg/github/issue_dependencies.go:39` | `read` | 6 (3/3/0) | Yes | `maximum`, `minimum` |
| `issue_dependency_write` (issues) | `github_github-mcp-server/pkg/github/issue_dependencies.go:148` | `write` | 8 (2/6/0) | Yes | — |
| `issue_artifact_read` (issues) | `github_github-mcp-server/pkg/github/issue_artifacts.go:138` | `read` | 8 (6/2/0) | Yes | `maximum`, `minLength`, `minimum`, `x-mcp-header` |
| `issue_artifact_write` (issues) | `github_github-mcp-server/pkg/github/issue_artifacts.go:64` | `write` | 8 (4/3/1) | No | `minLength`, `minimum`, `x-mcp-header` |
| `find_duplicate` (issues) | `github_github-mcp-server/pkg/github/find_duplicate.go:42` | `read` | 6 (2/4/0) | Yes | `maximum`, `minimum` |
| `get_label` (issues) | `github_github-mcp-server/pkg/github/labels.go:26` | `read` | 3 (0/3/0) | Yes | — |
| `create_issue` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:101` | `write` | 8 (2/4/2) | No | `minimum`, `x-mcp-header` |
| `update_issue_title` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:199` | `write` | 4 (1/2/1) | No | `minimum`, `x-mcp-header` |
| `update_issue_body` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:216` | `write` | 4 (1/2/1) | No | `minimum`, `x-mcp-header` |
| `update_issue_assignees` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:233` | `write` | 4 (1/2/1) | No | `minimum`, `oneOf`, `x-mcp-header` |
| `update_issue_labels` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:368` | `write` | 4 (1/2/1) | No | `minimum`, `oneOf`, `x-mcp-header` |
| `update_issue_milestone` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:471` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `update_issue_type` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:507` | `write` | 7 (3/3/1) | No | `anyOf`, `maxLength`, `minimum`, `x-mcp-header` |
| `update_issue_state` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:631` | `write` | 9 (6/2/1) | No | `maxLength`, `minimum`, `x-mcp-header` |
| `add_sub_issue` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:759` | `write` | 5 (2/3/0) | Yes | `minimum`, `x-mcp-header` |
| `remove_sub_issue` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:819` | `write` | 4 (1/3/0) | Yes | `minimum`, `x-mcp-header` |
| `reprioritize_sub_issue` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:875` | `write` | 6 (1/5/0) | Yes | `minimum`, `x-mcp-header` |
| `set_issue_fields` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:980` | `write` | 4 (1/2/1) | No | `maxLength`, `minItems`, `minimum`, `x-mcp-header` |
| `add_issue_reaction` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:1101` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `remove_issue_reaction` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:1165` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `add_issue_comment_reaction` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:1228` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `remove_issue_comment_reaction` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:1292` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `hide_issue_comment` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:1355` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `unhide_issue_comment` (issues) | `github_github-mcp-server/pkg/github/issues_granular.go:1360` | `write` | 3 (1/2/0) | Yes | `minimum`, `x-mcp-header` |
| `pull_request_read` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:28` | `read` | 7 (3/4/0) | Yes | `maximum`, `minimum` |
| `list_pull_requests` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:1540` | `read` | 10 (6/4/0) | Yes | `maximum`, `minimum` |
| `search_pull_requests` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:1806` | `read` | 8 (5/2/1) | No | `maximum`, `minimum` |
| `merge_pull_request` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:1679` | `write` | 7 (1/4/2) | No | — |
| `update_pull_request_branch` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:1876` | `write` | 4 (0/4/0) | Yes | — |
| `create_pull_request` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:708` | `write` | 9 (2/5/2) | No | — |
| `update_pull_request` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:927` | `write` | 10 (3/5/2) | No | — |
| `pull_request_artifact_read` (pull_requests) | `github_github-mcp-server/pkg/github/pull_request_artifacts.go:82` | `read` | 8 (5/3/0) | Yes | `maximum`, `minLength`, `minimum`, `x-mcp-header` |
| `pull_request_artifact_write` (pull_requests) | `github_github-mcp-server/pkg/github/pull_request_artifacts.go:169` | `write` | 10 (4/5/1) | No | `minLength`, `minimum`, `x-mcp-header` |
| `pull_request_review_write` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:1994` | `write` | 9 (3/5/1) | No | — |
| `add_comment_to_pending_review` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:2463` | `write` | 10 (3/6/1) | No | — |
| `add_reply_to_pull_request_comment` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests.go:1253` | `write` | 6 (2/3/1) | No | `minimum` |
| `update_pull_request_title` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:125` | `write` | 4 (1/2/1) | No | `minimum`, `x-mcp-header` |
| `update_pull_request_body` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:142` | `write` | 4 (1/2/1) | No | `minimum`, `x-mcp-header` |
| `update_pull_request_state` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:159` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `update_pull_request_draft_state` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:181` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `enable_pull_request_auto_merge` (pull_requests) | `github_github-mcp-server/pkg/github/pull_request_auto_merge.go:29` | `write` | 7 (1/4/2) | No | `x-mcp-header` |
| `request_pull_request_reviewers` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:268` | `write` | 4 (1/3/0) | Yes | `minimum`, `x-mcp-header` |
| `create_pull_request_review` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:347` | `write` | 6 (2/3/1) | No | `minimum`, `x-mcp-header` |
| `submit_pending_pull_request_review` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:404` | `write` | 5 (2/2/1) | No | `minimum`, `x-mcp-header` |
| `delete_pending_pull_request_review` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:453` | `write` | 3 (1/2/0) | Yes | `minimum`, `x-mcp-header` |
| `add_pull_request_review_comment` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:498` | `write` | 10 (4/5/1) | No | `minimum`, `x-mcp-header` |
| `resolve_review_thread` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:580` | `write` | 2 (1/1/0) | Yes | — |
| `unresolve_review_thread` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:641` | `write` | 1 (0/1/0) | Yes | — |
| `add_pull_request_review_comment_reaction` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:683` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `remove_pull_request_review_comment_reaction` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:753` | `write` | 4 (2/2/0) | Yes | `minimum`, `x-mcp-header` |
| `hide_pull_request_review_comment` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:816` | `write` | 4 (2/2/0) | Yes | `minimum` |
| `unhide_pull_request_review_comment` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:821` | `write` | 3 (1/2/0) | Yes | `minimum` |
| `hide_pull_request_review` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:826` | `write` | 5 (3/2/0) | Yes | `minimum` |
| `unhide_pull_request_review` (pull_requests) | `github_github-mcp-server/pkg/github/pullrequests_granular.go:831` | `write` | 4 (2/2/0) | Yes | `minimum` |
| `search_users` (users) | `github_github-mcp-server/pkg/github/search.go:487` | `read` | 5 (4/0/1) | No | `maximum`, `minimum` |
| `search_orgs` (orgs) | `github_github-mcp-server/pkg/github/search.go:530` | `read` | 5 (4/0/1) | No | `maximum`, `minimum` |

