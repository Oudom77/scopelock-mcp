# Real MCP Server Inventory for Automatic Onboarding

Status: **rework round 1 — complete** (revised rules and authorization-strength taxonomy frozen in §1 before recounting; every count verified by [`calc.py`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/calc.py)).

This study measures how realistic automatic tool profiling is for ScopeLock on established, real-world MCP servers, and how many tools achieve **meaningful authorization protection** rather than merely passing schema validation. All upstream repositories under `extbench-src/` are inspected statically (read-only); no upstream code is executed, installed, or built.

---

## 1. Deterministic Schema-to-Primitive & Authorization-Strength Rules (Pre-Registered)

These rules incorporate rework-round-1 fixes (strict two-sided numeric bounds, consistent polymorphic-union rejection, explicit effect-class boundaries, runtime wire-schema accounting, and existing `passthrough`/`forbidden` capabilities) and add the **Authorization Strength** rubric (§1.6) **before** recounting `servers.json`.

### 1.1 ScopeLock Primitive and Profile Baseline

- **Existing constrained primitives (`existing`)** — registered in [`internal/primitive/primitive.go`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/primitive/primitive.go#L93-L103) and bound by [`internal/profile/profile.go`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L315-L386):
  - `cidr`: literal IPv4/IPv6 address against masked CIDR prefixes (no `/0`).
  - `int_set`: non-empty JSON integer array (1..64 elements) or scalar integer (`type: "int"`), strictly in `1..65535`.
  - `id_set`: single lowercase identifier matching `[a-z0-9][a-z0-9_-]{0,63}`.
  - `repo`: composite of two required string fields `(owner, repo)` matched against `owner/name` or `owner/*`.
  - `path_prefix`: case-sensitive **relative** POSIX path (printable ASCII `0x20..0x7e`, no leading/trailing `/`, no `.`/`..`/`\`/`%`, ≤1024 B, ≤32 segments; does **not** special-case `.git` or support negative exclusions).
  - `git_ref`: `refs/heads/<name>`, `refs/tags/<name>`, 40-hex commit SHA, or absent optional arg (`"default"`). Rejects bare branch names (e.g., `"main"`), revspecs (`HEAD~1`), ranges (`a..b`), and explicit JSON `null`.
  - `enum`: 1..64 profile-declared unique UTF-8 strings (≤4096 B).
  - `hostname`: lowercase IDNA ASCII DNS name (≤32 labels; grants allow `*.domain.tld`; rejects IPs, schemes, and paths).
  - `exact`: exact UTF-8 string equality (≤4096 B).
- **Existing non-constrained profile bindings** ([`internal/profile/profile.go:315-350,415-452`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L315-L350), [`internal/profile/extract.go:191-244`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/extract.go#L191-L244)):
  - `passthrough`: static profile-level validation only (**not** grant-attenuatable): `string` (`max_len ≤ 65536`, optional static `enum`), exact JSON `int` (`min <= max`, rejects floats), or `bool` (cannot pin a single boolean value). Does **not** support `float`, `array`, nested `object`, `null`, or unions.
  - `forbidden`: statically forbids an optional argument from being supplied at all (`required` must be `false`).
- **Existing profile & schema gates**:
  - Every `constrained` argument except `git_ref` must have `required: true` ([`internal/profile/profile.go:332-334`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L332-L334)).
  - `ValidateAgainstSchema` ([`internal/profile/profile.go:545-645`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L545-L645)) requires top-level `type: "object"`, requires every schema property to be bound, enforces `required` consistency, and delegates keyword validation to `checkSchemaKeywords` ([`internal/profile/profile.go:701-752`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L701-L752)), which rejects any keyword outside `{type (string or ["array","null"]), title, description, format, enum (strings only), required, properties, items, additionalProperties:false}`.
- **Proposed Core v2 primitives and features (`v2`)**:
  - `number`: grant-constrainable numeric range / discrete set primitive (arbitrary ints outside `1..65535`, signed/zero ints, floats).
  - `bool`: grant-constrainable boolean primitive (can pin `true` or `false` per grant).
  - `list`: subset / element-wise / size-bounded list primitive (arrays of strings, numbers, enums, paths, IDs, or nested records) plus nested `passthrough` for content-only arrays of objects.
  - `optional/nested`: optional constrained fields (beyond `git_ref`), nullable wrappers (`anyOf: [T, null]`), and nested object/record bindings.
  - `path (fs)`: canonicalized OS filesystem path primitive supporting absolute paths (leading `/`), explicitly requiring lexical normalization, `..`/NUL/control rejection, symlink-free resolution against allowed roots, and case-sensitivity enforcement matching the host filesystem.
  - `path (url)`: component-wise URL/origin/path primitive (parsed scheme + IDNA host + explicit port + normalized path; forbids userinfo `@`, dot-segments, and raw string prefix matching).
  - `time_window`: date, time, or datetime range/window primitive (ISO-8601 dates/timestamps, epoch windows).
  - `email/domain`: email address and `@domain` wildcard primitive.
  - `relational`: cross-field or relational authorization constraint beyond `(owner, repo)`.

### 1.2 Trust Boundary of a Deterministic Mapper

A deterministic mapper inspects **only structural JSON Schema keywords** from the **actual runtime wire `inputSchema`** advertised in `tools/list`:
`type`, `format`, `enum`, `const`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`, `minLength`, `maxLength`, `pattern`, `items`, `prefixItems`, `minItems`, `maxItems`, `uniqueItems`, `properties`, `required`, `additionalProperties`, `anyOf`, `oneOf`, `allOf`, `default`, `$schema`, `x-mcp-header`.

It does **not** trust `description`, `title`, or argument names as proof of type or safety.

### 1.3 Three-Class Schema Derivation Taxonomy (`AUTO` / `LABEL` / `UNSUPPORTED`)

1. **`AUTO`** — A faithful ScopeLock primitive (`existing` or `v2`) is derivable from the runtime JSON Schema structure **alone**, without inspecting descriptions, names, or server documentation.
2. **`LABEL`** — The JSON Schema alone is underspecified (plain `string`, unbounded or one-sided-bounded `integer`/`number`, `array` of plain `string`, closed `object` with underspecified fields, `pattern`, or pure nullable wrapper), so a human or trusted semantic label is required to identify what the field represents — **and** once labeled, a faithful `existing` or `v2` ScopeLock primitive exists.
3. **`UNSUPPORTED`** — No faithful `existing` or `v2` ScopeLock primitive exists to constrain the argument's domain (free text, arbitrary SQL, code/script/shell, search DSL, CSS selector, open untyped object, polymorphic multi-type union, or compound structure containing an `UNSUPPORTED` sub-field).

### 1.4 Schema Shape -> Primitive Mapping Table (Revised)

| Schema Shape (Runtime Structural JSON Schema Only) | Class | Proposed Primitive | Grant-Constrainable Tier (`existing` vs `v2`) | Notes |
|---|---|---|---|---|
| `type: "string"` with `enum` (1..64 strings) or `const` | `AUTO` | `enum` | `existing` if required; `v2` if optional or >64 values | Optional static `enum` can use `passthrough` today (non-attenuatable). |
| `type: "boolean"` | `AUTO` | `bool` | `v2` | `passthrough(bool)` exists today but cannot pin `true`/`false`. |
| `type: "integer"` or `"number"` with **both** lower and meaningful upper bounds (`minimum`/`exclusiveMinimum` **and** `maximum`/`exclusiveMaximum`, excluding JS technical cap `Number.MAX_SAFE_INTEGER = 9007199254740991`), or numeric `enum` | `AUTO` | `number` | `v2` | **Revised (M1):** one-sided bounds (`minimum: 1` alone) or `MAX_SAFE_INTEGER` do not define an authorization range and classify as `LABEL`. |
| `type: "string"`, `format: "uri"` / `"uri-reference"` / `"iri"` | `AUTO` | `path (url)` | `v2` | Standard URL format. |
| `type: "string"`, `format: "hostname"` / `"idn-hostname"` | `AUTO` | `hostname` | `existing` if required; `v2` if optional | Standard DNS hostname format. |
| `type: "string"`, `format: "ipv4"` / `"ipv6"` | `AUTO` | `cidr` | `existing` if required; `v2` if optional | Standard IP literal format. |
| `type: "string"`, `format: "email"` / `"idn-email"` | `AUTO` | `email/domain` | `v2` | Standard email format. |
| `type: "string"`, `format: "date"` / `"date-time"` / `"time"` | `AUTO` | `time_window` | `v2` | Standard temporal format. |
| `type: "string"`, `format: "uuid"` | `AUTO` | `id_set` / `exact` | `existing` if required; `v2` if optional | Lowercase UUID -> `id_set`; mixed-case -> `exact`. |
| `type: "array"`, `items` is an `AUTO` scalar (`enum`, `bool`, two-sided bounded `number`, formatted `string`) | `AUTO` | `list` (or `int_set` if req int `1..65535`, ≤64 items) | `v2` (`existing` for `int_set`) | Homogeneous list of schema-typed elements. |
| `type: "integer"` or `"number"` unbounded or one-sided bounded (incl. `minimum: 1` alone or `MAX_SAFE_INTEGER`) | `LABEL` | `number` | `v2` | Cannot distinguish opaque IDs, pagination, limits, or coordinates from schema alone. |
| Plain `type: "string"` — repo-relative POSIX path | `LABEL` | `path_prefix` | `existing` if required; `v2` if optional (or default `"/"`) | Consistent across all GitHub repo paths (L3). |
| Plain `type: "string"` — local OS filesystem path (accepts leading `/`) | `LABEL` | `path (fs)` | `v2` | Could use `path_prefix` only behind a fixed-root relative-path adapter (M8). |
| Plain `type: "string"` — URL / URI / origin | `LABEL` | `path (url)` | `v2` | Component-wise URL primitive required. |
| Plain `type: "string"` pair `(owner, repo)` — repository selector | `LABEL` | `repo` | `existing` if both required; `v2` if optional | Existing `repo` composite requires both fields. |
| Plain `type: "string"` — strictly 40-hex commit SHA or unambiguous `refs/heads/<n>` / `refs/tags/<n>` | `LABEL` | `git_ref` | `existing` (required or optional, non-nullable) | **Revised (L3):** bare branch names, revspecs, ranges, and `"current"`/`"all"` use `exact`, not `git_ref`. |
| Plain `type: "string"` — bare Git branch/revspec/range, exact ID/key/name/channel/table/timezone/cursor | `LABEL` | `id_set` (strict `[a-z0-9][a-z0-9_-]{0,63}`) or `exact` | `existing` if required; `v2` if optional | `exact` handles uppercase, punctuation, slashes, and bare branch names. |
| Plain `type: "string"` — closed enum omitted from schema | `LABEL` | `enum` | `existing` if required & ≤64; `v2` if optional | Needs human/doc enum extraction. |
| Plain `type: "string"` — date / timestamp / time | `LABEL` | `time_window` | `v2` | Temporal filter without schema `format`. |
| `type: "array"` of plain `string` — bindable targets (paths, names, labels, users) | `LABEL` | `list` | `v2` | Element-wise + size bounds. |
| Closed `type: "object"` (or `array` thereof) whose sub-fields are all `AUTO`/`LABEL` | `LABEL` | `nested` / `list` | `v2` | Every sub-field must be faithfully bindable. |
| Pure nullable wrapper (`anyOf: [T, {type: "null"}]` or `type: [T, "null"]`) | Same as `T` | Same as `T` | `v2` if bindable; `none` if `UNSUPPORTED` | Explicit `null` rejected by v1 primitives (`git_ref` included). |
| Polymorphic multi-type union (`oneOf`/`anyOf` of distinct non-null types, e.g., `string \| array<string>`, `string \| object`, `string \| number \| boolean`) | `UNSUPPORTED` | `none` | `none` | **Revised (M2):** consistently `UNSUPPORTED` (includes `redis/delete.key`, `update_issue_assignees`, `update_issue_labels`, `issue_write.issue_fields`). |
| Plain `type: "string"` / `array` / open `object` — free-form text/body/content/message/title/rationale/observations, arbitrary SQL, search DSL, glob/regex, JS/code/shell, CSS selector, open map, or closed object with any `UNSUPPORTED` sub-field | `UNSUPPORTED` | `none` | `none` | No faithful authorization primitive exists. |

### 1.5 Explicit Effect-Class Rules (Revised — M4)

Every tool is assigned to exactly one effect class using fixed recipient/mutation boundaries:

- **`exec`**: Executes caller-supplied arbitrary code, scripts, or OS commands (`puppeteer/puppeteer_evaluate`).
- **`external-communication`**: Either (a) transmits a message, reply, or reaction to an **external human/channel recipient** (`slack/{slack_post_message, slack_reply_to_thread, slack_add_reaction}`), or (b) initiates an **outbound HTTP request or browser navigation to a caller-specified arbitrary origin** (`fetch/fetch`, `everything/gzip-file-as-resource`, `puppeteer/puppeteer_navigate`, `everything/trigger-url-elicitation`).
  - *Explicit boundaries*: MCP client-facing protocol callbacks (`everything/trigger-sampling-request*`, `trigger-event`, `trigger-log-messages`, `trigger-list-changed`, `trigger-resource-update`) are classified as `write` (when mutating server task/timer/event state or triggering client LLM generation) or `read` (pure protocol notification triggers without persistent state mutation), not `external-communication` (noting `trigger-event`'s opt-in principal-scoped webhook delivery in §5). Fixed-API read-only searches (`brave-search`, `gdrive/search`, `google-maps`, GitHub `search_*`) are `read` (no backend state mutation; query-string exfiltration risk is tracked in §5). GitHub repo/issue/PR mutations are `write` (public-repo notification/publication side-effects are noted in §5).
- **`write`**: Mutates persistent or session state in local storage, the configured backend, browser DOM, or server task/subscription state.
- **`read`**: Observes local or configured-backend state without mutating state, executing code, or contacting caller-chosen external origins.

### 1.6 Authorization-Strength Rubric (New Requirement — Frozen Before Recounting)

Schema bindability alone overstates security because a binding can be vacuous (`passthrough`), unscoped (opaque IDs with no repo/owner boundary), or bypassable (redirects, env-var overrides, unbindable nested arrays). We therefore classify every argument and every tool by **authorization strength**, evaluated both for **today's ScopeLock core (`today`)** and **after proposed Core v2 (`v2`)**:

#### Per-Argument Attributes
1. **`security_relevant` (`true` | `false`)**:
   - **`true`**: Chooses **WHAT** is acted on (target repo/owner/org, path/dir, URL/URI, channel/user/recipient/assignee/reviewer, branch/ref/tag/commit, table/key/entity/relation, issue/PR/comment/review/thread/artifact ID, SQL/search query, JS script, CSS selector, multi-operation `method`/`event`/`state`/`status`/`classifier`/`merge_method`, or launch options) or **HOW MUCH** destructive/external effect occurs (`dryRun`, `fast_forward_only`, `allow_symlink_write`, `private`, `replace_parent`, `allowDangerous`, `expireSeconds`, `maxTokens`, numeric operands/coordinates).
   - **`false`**: Pure **content** payloads (`content`, `edits`, `body`, `title`, `description`, `message`, `text`, `rationale`, `commit_title`, `commit_message`, `value` in `redis/set`, `insight`) or **formatting / pagination / read-limit / display** options (`page`, `perPage`, `cursor`, `after`, `sort`, `order`, `direction`, read-projection `fields`, `detail`, `minimal_output`, `context_lines`, `head`, `tail`, `depth`, `pattern`/`excludePatterns` inside a `filesystem` `path`, read-only `limit`/`observationLimit`/`max_count`/`count`/`offset`, `max_length`/`start_index`/`raw`/`timeout_ms`, screenshot `name`/`width`/`height`/`encoded`, `outputType`, `includeImage`, `repeat`, `duration`/`steps`, `autoInit`, `draft`, `maintainer_can_modify`, diff-line comment placement `side`/`line`/`startLine`/`subjectType`, `confidence`/`is_suggestion`, Maps `mode`).
2. **`auth_strength` (evaluated separately for `today` and `v2`)**:
   - **`RESTRICTIVE`**: Grant-constrainable binding that limits the target, resource, recipient, scope, operation, or amount to a user-chosen allowlist, canonicalized subtree, enum subset, boolean pin, or bounded range.
   - **`OPAQUE`**: Exact allowlist of opaque identifiers (GraphQL node IDs `threadID`/`threadId`, global numeric DB IDs `sub_issue_id`/`after_id`/`before_id`, Google `place_id`, Slack `thread_ts`/`timestamp`, or numeric sub-item IDs `issue_number`/`pull_number`/`comment_id`/`reaction_id`/`review_id`/`artifact_number`/`milestone`/`duplicate_of`/`resourceId`) that does not by itself express a human-meaningful repo, folder, or owner boundary.
   - **`PERMISSIVE`**: Any/free-text `passthrough`, unbounded `passthrough(int)`, unpinnable `passthrough(bool)`, or non-security formatting/pagination binding. Harmless for content/formatting fields (`security_relevant: false`), but provides zero restriction on a `security_relevant` argument.
   - **`UNSUPPORTED`**: Cannot be bound at all in that tier (in `today`, this includes all non-int arrays, nested objects, floats, explicit-null `anyOf`, `oneOf`, absolute `path (fs)`, full `path (url)`, raw SQL, JS, CSS selectors, and search DSLs; in `v2`, it includes raw SQL, JS, CSS selectors, search DSLs, open objects, polymorphic unions, and unbindable nested target arrays such as `push_files.files`).

#### Per-Tool Protection Classes (Evaluated Separately for `today` and `v2`)
- **Zero-argument tools** are never counted as "protected by arguments"; they are classified separately by effect:
  - **`ZERO-ARG READ`**: Zero-argument read of the server's own configured scope (op-level allow/deny only).
  - **`ZERO-ARG WRITE`**: Zero-argument state mutation / session toggle / elicitation trigger (op-level allow/deny only).
- **Tools with ≥1 argument**:
  - **`MEANINGFULLY PROTECTED`**: Every argument is bindable in that tier (zero `UNSUPPORTED`), at least one `security_relevant` argument exists and **every** `security_relevant` argument is **`RESTRICTIVE`**, the tool's effect is bounded by those arguments, and **no known bypass** applies (no HTTP/browser redirects outside the grant, no env-var security override such as `ALLOW_DANGEROUS`, no server-side default escaping scope, no nested unbindable target array, no ignored scope argument such as `pull_request_review_write.threadId`).
  - **`WEAKLY PROTECTED`**: Every argument is bindable in that tier (zero `UNSUPPORTED`) and no bypass completely defeats execution, **but** at least one `security_relevant` argument is only **`OPAQUE`** or **`PERMISSIVE`** (or a read-only tool has no target-scoping argument at all). Reported with two transparent sub-buckets: *(a) repo/channel-scoped + opaque item ID* vs. *(b) unscoped / cross-repo opaque or permissive*.
  - **`DENY/APPROVAL ONLY`**: At least one argument is **`UNSUPPORTED`** in that tier, **or** a known bypass defeats argument restriction (`fetch`, `gzip-file-as-resource`, `puppeteer_navigate`, `trigger-url-elicitation` via redirects/`data:`/`ALLOW_DANGEROUS`), **or** a mutating tool has zero restrictive/opaque scope arguments (`sqlite/append_insight`). The only safe policies are **deny** or **per-call human approval**.

#### Separate Metric: `LOADABLE TODAY`
- **`loadable_today`** (`true` | `false`): True **iff** (1) the tool's **actual runtime wire `inputSchema`** passes `ValidateAgainstSchema` / `checkSchemaKeywords` (`profile.go:545-645,701-752`) with **zero** rejected keywords (including runtime `x-mcp-header` injected by `AnnotateHeaderParams` on all 79 `github-mcp-server` tools with `owner`/`repo`, runtime `$schema` stamped by MCP TS SDK v2 on all `filesystem`/`memory`/`everything` tools and by `zodToJsonSchema` on all `github-archived` tools), **AND** (2) every required property can be bound by `profile.go` today (no required `array` of non-ints, `object`, `float`, or `oneOf`/`anyOf`; optional unbindable properties such as `puppeteer_navigate.launchOptions` can be disabled via `bind: "forbidden"`).

---

## 2. Scope, Source Provenance, and Runtime Wire Schema Accounting

All upstream repositories under `extbench-src/` were inspected statically (read-only); no upstream code was executed, installed, or built.

| Source Repository | Commit SHA | Coverage |
|---|---|---|
| `extbench-src/modelcontextprotocol_servers` (`src/{filesystem,git,fetch,memory,time,everything}`) | `27190e142ff46b7795382ebdb54bff916d751726` | Full (6 servers, 71 tools) |
| `extbench-src/modelcontextprotocol_servers-archived` (`src/{postgres,sqlite,slack,github,gdrive,puppeteer,redis,brave-search,google-maps}`) | `9be4674d1ddf8c469e6461a27a337eeb65f76c2e` | Full (9 servers, 62 tools) |
| `extbench-src/github_github-mcp-server` (`pkg/github/`) | `f93e28a5369e3519df8a5edbad0cb7e1df10a76b` | Full on `repos` (21), `issues` (34), `pull_requests` (30), and remaining search tools in `users`/`orgs` (2) = **87 tools**; remaining **72 tool registrations** across 18 local toolsets counted by toolset; 2 remote-only toolsets = **not determined** |

**Total inventoried in [`servers.json`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json):** **220 tools** and **806 arguments** across 16 servers (plus 72 counted-only local registrations in `github-mcp-server`).

### Runtime Wire Schema Methodology (H1 Fix)

To measure `loadable_today` and `checkSchemaKeywords` (`profile.go:701-752`) honestly, every tool record in `servers.json` reconstructs the **actual runtime wire `inputSchema`** returned by `tools/list`, not stripped source definitions:

1. **`github-mcp-server` (87 tools):** Base schemas are loaded verbatim from `pkg/github/__toolsnaps__/*.snap` — including all 7 feature-flagged tools, which **do** have checked-in `*_ff_*.snap` snapshots (`find_duplicate_ff_duplicate_detection.snap`, `issue_artifact_{read,write}_ff_issue_artifacts.snap`, `issue_dependency_{read,write}_ff_issue_dependencies.snap`, `pull_request_artifact_{read,write}_ff_pull_request_artifacts.snap`). We then apply the server's runtime `AnnotateHeaderParams` pass (`pkg/inventory/server_tool.go:243,279,312-343`, verified by `pkg/github/header_params_test.go:17-48`), which stamps `"x-mcp-header": "owner"` / `"repo"` on every tool declaring `owner` or `repo` (**79 of 87** covered tools; only the 6 search tools without `owner`/`repo` and the 2 granular `resolve_review_thread`/`unresolve_review_thread` tools omit it).
2. **`filesystem` (18), `memory` (9), `everything` (25):** MCP TypeScript SDK v2 + Zod v4 stamps `"$schema": "https://json-schema.org/draft/2020-12/schema"` on **every** registered tool (including all zero-argument tools) and emits `"maximum": 9007199254740991` (`Number.MAX_SAFE_INTEGER`) on `.int()` fields — verified directly against upstream wire-schema tests (`src/filesystem/__tests__/server-tools.test.ts:195-325`, `src/memory/__tests__/tools.test.ts:50-160`, `src/everything/__tests__/surface.test.ts:430-719`).
3. **`github-archived` (26 tools):** Uses `zod-to-json-schema@^3.23.5` (`src/github/index.ts:9`), which stamps `"$schema": "http://json-schema.org/draft-07/schema#"` and `"additionalProperties": false` on all 26 tools at runtime.
4. **`git` (15 tools):** Loaded directly from the checked-in wire snapshot `src/git/tests/snapshots/list_tools.json`.
5. **Remaining 10 servers:** Schemas are declared directly as JSON Schema objects in TypeScript (`postgres`, `slack`, `gdrive`, `puppeteer`, `redis`, `brave-search`, `google-maps`) or Python Pydantic/JSON Schema (`fetch`, `time`, `sqlite`).

---

## 3. Inventory Counts

Every count in this section is computed from [`servers.json`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json) and verified by [`calc.py`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/calc.py).

### 3.1 Headline Comparison: Old (`f8ce0db`) Syntactic Bindability vs. New Meaningful Protection

Counting only **meaningful protection** — and evaluating runtime wire schemas consistently — sharply lowers the headline numbers compared to the initial syntactic inventory (`f8ce0db`):

| Metric | Old (`f8ce0db`) Syntactic | New Rework (`today`) | New Rework (Core `v2`) | What Changed |
|---|---:|---:|---:|---|
| **Tools / Arguments** | 220 / 806 | 220 / 806 | 220 / 806 | Same corpus (16 servers) |
| **Schema-only `AUTO` args** | 254 (31.5%) | 157 (19.5%) | 157 (19.5%) | Two-sided finite numeric bounds (M1); unions rejected (M2) |
| **`LABEL` args** | 443 (55.0%) | 539 (66.9%) | 539 (66.9%) | Unbounded/one-sided ints moved from `AUTO` to `LABEL` |
| **`UNSUPPORTED` args** | 109 (13.5%) | 110 (13.6%) | 110 (13.6%) | `redis/delete.key` polymorphic `oneOf` moved to `UNSUPPORTED` |
| **Arg strength: `RESTRICTIVE`** | *not measured* | 275 (34.1%) | 435 (54.0%) | Grant-constrainable target/scope/op/amount bounds |
| **Arg strength: `OPAQUE`** | *not measured* | 6 (0.7%) | 101 (12.5%) | Exact allowlist of opaque IDs (`issue_number`, `threadID`, `place_id`, etc.) |
| **Arg strength: `PERMISSIVE`** | *not measured* | 391 (48.5%) | 221 (27.4%) | Content/formatting passthrough + unpinnable bool/int/optional in `today` |
| **Arg strength: `UNSUPPORTED`** | *not measured* | 134 (16.6%) | 49 (6.1%) | Unbindable in that tier (`today` lacks arrays/objects/floats/unions/fs+url paths) |
| **Tools syntactically fully bindable (`AUTO`+`LABEL`)** | 132 (60.0%) | 131 (59.5%) | 131 (59.5%) | Includes 11 zero-arg tools, opaque-ID tools, and bypassable URL tools |
| **Tools `MEANINGFULLY PROTECTED`** | *not measured* | **20 (9.1%)** | **87 (39.5%)** | Every security-relevant arg `RESTRICTIVE`, zero `UNSUPPORTED`, zero known bypass |
| **Tools `WEAKLY PROTECTED`** | *not measured* | **84 (38.2%)** | **73 (33.2%)** | `today`: 66 repo/chan/key-scoped + 18 unscoped; `v2`: 59 repo/chan-scoped + 14 unscoped |
| **Tools `DENY/APPROVAL ONLY`** | *not measured* | **105 (47.7%)** | **49 (22.3%)** | `v2`: 44 unbindable args + 4 URL/browser bypasses + 1 zero-scope mutator |
| **Zero-arg tools (`ZERO-ARG READ` / `WRITE`)** | 11 (5.0%) *(lumped into bindable)* | **6 / 5** (5.0%) | **6 / 5** (5.0%) | Op-level allow/deny only; never counted as argument-protected |
| **Schema-keyword-blocked (`checkSchemaKeywords`)** | 129 (58.6%) | **182 (82.7%)** | *(needs schema parser relaxation)* | Runtime `x-mcp-header` (80) + runtime `$schema` (78) applied consistently (H1) |
| **`LOADABLE TODAY` (runtime wire schema + `profile.go`)** | *not separated* | **35 (15.9%)** | — | 38 pass `checkSchemaKeywords`; 3 fail on required float/array |
| **`LOADABLE TODAY` AND `MEANINGFULLY PROTECTED`** | *not measured* | **4 (1.8%)** | — | `sqlite/describe_table`, `slack/slack_post_message`, `slack/slack_get_user_profile`, `redis/get` |

### 3.2 Per-Server Authorization Strength and Loadability

<!-- TABLE:PROTECTION_BY_SERVER -->
| Server | Tools | Args | MP (today) | WP (today) | D/A (today) | 0R/0W | MP (v2) | WP (v2) | D/A (v2) | Loadable | Loadable+MP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `filesystem` | 18 | 32 | 0 | 0 | 17 | 1/0 | 17 | 0 | 0 | 0 | 0 |
| `git` | 15 | 35 | 0 | 0 | 15 | 0/0 | 15 | 0 | 0 | 6 | 0 |
| `memory` | 9 | 13 | 0 | 0 | 9 | 0/0 | 5 | 0 | 4 | 0 | 0 |
| `fetch` | 1 | 5 | 0 | 0 | 1 | 0/0 | 0 | 0 | 1 | 0 | 0 |
| `time` | 3 | 10 | 0 | 2 | 1 | 0/0 | 3 | 0 | 0 | 0 | 0 |
| `everything` | 25 | 31 | 4 | 4 | 8 | 4/5 | 7 | 4 | 5 | 0 | 0 |
| `postgres` | 1 | 1 | 0 | 0 | 1 | 0/0 | 0 | 0 | 1 | 1 | 0 |
| `sqlite` | 6 | 5 | 1 | 0 | 4 | 1/0 | 1 | 0 | 4 | 6 | 1 |
| `slack` | 8 | 17 | 3 | 5 | 0 | 0/0 | 3 | 5 | 0 | 5 | 2 |
| `gdrive` | 1 | 1 | 0 | 0 | 1 | 0/0 | 0 | 0 | 1 | 1 | 0 |
| `puppeteer` | 7 | 15 | 0 | 0 | 7 | 0/0 | 0 | 0 | 7 | 7 | 0 |
| `redis` | 4 | 6 | 1 | 1 | 2 | 0/0 | 2 | 0 | 2 | 3 | 1 |
| `brave-search` | 2 | 5 | 0 | 0 | 2 | 0/0 | 0 | 0 | 2 | 0 | 0 |
| `google-maps` | 7 | 14 | 0 | 1 | 6 | 0/0 | 2 | 1 | 4 | 4 | 0 |
| `github-archived` | 26 | 130 | 2 | 15 | 9 | 0/0 | 9 | 11 | 6 | 0 | 0 |
| `github-mcp-server` | 87 | 486 | 9 | 56 | 22 | 0/0 | 23 | 52 | 12 | 2 | 0 |
| **TOTAL** | **220** | **806** | **20** | **84** | **105** | **6/5** | **87** | **73** | **49** | **35** | **4** |

*Legend:* `MP` = `MEANINGFULLY PROTECTED`, `WP` = `WEAKLY PROTECTED`, `D/A` = `DENY/APPROVAL ONLY`, `0R/0W` = `ZERO-ARG READ` / `ZERO-ARG WRITE`, `Loadable` = `loadable_today`, `Loadable+MP` = both `loadable_today` and `MEANINGFULLY PROTECTED` today. Note that 2 of the 35 `Loadable` tools (`puppeteer/puppeteer_navigate` and `google-maps/maps_search_places`) require disabling an optional `object` property (`launchOptions`, `location`) via `bind: "forbidden"`, and both are `DENY/APPROVAL ONLY`.

### 3.3 Per-Server Schema Derivation (`AUTO` / `LABEL` / `UNSUPPORTED`)

<!-- TABLE:DERIVATION_BY_SERVER -->
| Server | Tools | Args | AUTO | LABEL | UNSUP | Existing | v2 | None | Full-Bind | AUTO-only (nz) | KW-Blocked |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `filesystem` | 18 | 32 | 2 | 24 | 6 | 0 | 26 | 6 | 13 | 0 | 18 |
| `git` | 15 | 35 | 2 | 32 | 1 | 7 | 27 | 1 | 14 | 0 | 9 |
| `memory` | 9 | 13 | 0 | 9 | 4 | 0 | 9 | 4 | 5 | 0 | 9 |
| `fetch` | 1 | 5 | 4 | 1 | 0 | 0 | 5 | 0 | 1 | 0 | 1 |
| `time` | 3 | 10 | 0 | 10 | 0 | 0 | 10 | 0 | 3 | 0 | 3 |
| `everything` | 25 | 31 | 14 | 11 | 6 | 4 | 21 | 6 | 19 | 4 | 25 |
| `postgres` | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 0 | 0 | 0 |
| `sqlite` | 6 | 5 | 0 | 1 | 4 | 1 | 0 | 4 | 2 | 0 | 0 |
| `slack` | 8 | 17 | 0 | 15 | 2 | 10 | 5 | 2 | 6 | 0 | 3 |
| `gdrive` | 1 | 1 | 0 | 0 | 1 | 0 | 0 | 1 | 0 | 0 | 0 |
| `puppeteer` | 7 | 15 | 2 | 4 | 9 | 1 | 5 | 9 | 0 | 0 | 0 |
| `redis` | 4 | 6 | 0 | 3 | 3 | 2 | 1 | 3 | 1 | 0 | 1 |
| `brave-search` | 2 | 5 | 0 | 3 | 2 | 0 | 3 | 2 | 0 | 0 | 2 |
| `google-maps` | 7 | 14 | 2 | 6 | 6 | 1 | 7 | 6 | 3 | 0 | 0 |
| `github-archived` | 26 | 130 | 21 | 89 | 20 | 54 | 56 | 20 | 13 | 0 | 26 |
| `github-mcp-server` | 87 | 486 | 110 | 331 | 45 | 204 | 237 | 45 | 51 | 0 | 85 |
| **TOTAL** | **220** | **806** | **157** | **539** | **110** | **284** | **412** | **110** | **131** | **4** | **182** |

*Note:* Only **4 non-zero-arg tools** out of 220 (1.8%) are schema-only `AUTO`-bindable (`everything/{get-annotated-message, get-structured-content, trigger-list-changed, trigger-long-running-operation}` — all 4 are toy test tools in the `everything` server; zero production tools are schema-only `AUTO`-bindable).

### 3.4 Sensitivity Slices (Controlling for `github-mcp-server` Dominance — M8)

`github-mcp-server` accounts for 87/220 tools (39.5%) and 486/806 arguments (60.3%), including 36 feature-flagged granular issue/PR tools (`pkg/github/tools.go:394-431`: 18 in `issues_granular.go`, 17 in `pullrequests_granular.go`, and `enable_pull_request_auto_merge` in `pull_request_auto_merge.go`). Reporting all three slices shows that the **low meaningful-protection rate today** holds across every slice, while Core v2 raises meaningful protection higher on the 15 reference servers (48.1%) than on `github-mcp-server` (26.4%) because GitHub issue/PR tools are dominated by opaque numeric/node IDs:

<!-- TABLE:SENSITIVITY_SLICES -->
| Slice | Tools | Args | AUTO | LABEL | UNSUP | MP (today) | MP (v2) | WP (v2) | D/A (v2) | Loadable (today) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All 16 servers | 220 | 806 | 157 (19.5%) | 539 (66.9%) | 110 (13.6%) | 20 (9.1%) | 87 (39.5%) | 73 (33.2%) | 49 (22.3%) | 35 (4 MP) |
| Excl. 36 granular GH tools | 184 | 642 | 134 (20.9%) | 414 (64.5%) | 94 (14.6%) | 20 (10.9%) | 87 (47.3%) | 40 (21.7%) | 46 (25.0%) | 33 (4 MP) |
| 15 reference servers | 133 | 320 | 47 (14.7%) | 208 (65.0%) | 65 (20.3%) | 11 (8.3%) | 64 (48.1%) | 21 (15.8%) | 37 (27.8%) | 33 (4 MP) |

### 3.5 `github-mcp-server` Complete Toolset Accounting (`pkg/github/tools.go:224-433`)

`AllTools` registers **159 local tool entries** (158 unique names; `get_label` is registered once under `issues` at `labels.go:26` and once under `labels` at `labels.go:129`) across 23 local toolsets, plus 2 remote-only toolsets (`tools.go:181-194,596-601`).

#### Covered Toolsets (87 tools inventoried in full)

| Toolset | Tools | Args | AUTO | LABEL | UNSUP | MP (today) | MP (v2) | WP (v2) | D/A (v2) | Loadable |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `repos` | 21 | 105 | 25 | 71 | 9 | 8 | 17 | 0 | 4 | 0 |
| `issues` | 34 | 195 | 39 | 140 | 16 | 1 | 4 | 25 | 5 | 0 |
| `pull_requests` | 30 | 176 | 40 | 118 | 18 | 0 | 2 | 27 | 1 | 2 |
| `users` (`search_users`) | 1 | 5 | 3 | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| `orgs` (`search_orgs`) | 1 | 5 | 3 | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| **Subtotal covered** | **87** | **486** | **110** | **331** | **45** | **9** | **23** | **52** | **12** | **2** |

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

### 3.6 Primitive Demand and Existing `passthrough`/`forbidden` Framing (M6, M7)

Across all **696** bindable arguments (`157 AUTO + 539 LABEL`; the remaining 110 are `UNSUPPORTED`):

- **Exact `AUTO` breakdown (M7 — sums strictly to 157):** `enum` = **92** (58.6%), `number` (two-sided finite bounds) = **29** (18.5%), `bool` = **25** (15.9%), `list` (array of schema-declared enums) = **8** (5.1%), `path (url)` (`format: "uri"`) = **3** (1.9%). **Sum: `92 + 29 + 25 + 8 + 3 = 157`.**
- **Framing of Core v2 demand (M6):** The `v2` column below counts arguments requiring Core v2 for **grant-attenuatable constraints** (an **upper bound** on hard blockers). Specifically, **157** of the 412 `v2`-tier arguments are **non-security** formatting/pagination/display options (`89 number` such as `page`/`perPage`/`limit`, `38 enum` such as `sort`/`order`/`direction`, `15 bool` such as `draft`/`minimal_output`, `8 list` such as read-projection `fields`, and `7 exact` such as `cursor`/`after`; sum = `157`, plus `3` required non-security `existing` args = `160` total non-security bindable args). Existing `passthrough` (`profile.go:415-452`) already handles static `string`, `int`, and `bool` bounds on scalar non-security arguments (once `checkSchemaKeywords` accepts their schema keywords), and `bind: "forbidden"` already disables optional non-security or dangerous fields. Only the **255 security-relevant `v2` arguments** actually require Core v2 primitives for authorization enforcement: `number` (108, mostly opaque IDs + limits/coords), `exact` (35 optional targets), `path (fs)` (33), `enum` (27 optional enums like `event`/`state`/`merge_method`), `list` (20 target lists), `bool` (10 security flags like `dryRun`/`private`/`allow_symlink_write`/`fast_forward_only`), `time_window` (8), `repo` (6 optional secondary pairs), `path (url)` (5), `path_prefix` (2 optional), and `nested` (1) — sum = **`255`** (`255 + 157 = 412`).

<!-- TABLE:PRIMITIVE_DEMAND -->
| Primitive | Total | Existing | Needs v2 (grant-attenuatable) | Security-Relevant | Non-Security | AUTO | LABEL |
|---|---:|---:|---:|---:|---:|---:|---:|
| `repo` | 198 | 192 | 6 | 198 | 0 | 0 | 198 |
| `number` | 197 | 0 | 197 | 108 | 89 | 29 | 168 |
| `enum` | 95 | 30 | 65 | 55 | 40 | 92 | 3 |
| `exact` | 83 | 41 | 42 | 75 | 8 | 0 | 83 |
| `path (fs)` | 33 | 0 | 33 | 33 | 0 | 0 | 33 |
| `list` | 28 | 0 | 28 | 20 | 8 | 8 | 20 |
| `bool` | 25 | 0 | 25 | 10 | 15 | 25 | 0 |
| `git_ref` | 13 | 13 | 0 | 13 | 0 | 0 | 13 |
| `path_prefix` | 9 | 7 | 2 | 9 | 0 | 0 | 9 |
| `time_window` | 8 | 0 | 8 | 8 | 0 | 0 | 8 |
| `path (url)` | 5 | 0 | 5 | 5 | 0 | 3 | 2 |
| `id_set` | 1 | 1 | 0 | 1 | 0 | 0 | 1 |
| `nested` | 1 | 0 | 1 | 1 | 0 | 0 | 1 |

*Check: `198 + 197 + 95 + 83 + 33 + 28 + 25 + 13 + 9 + 8 + 5 + 1 + 1 = 696` bindable args (`284 existing + 412 v2 = 696`; `157 AUTO + 539 LABEL = 696`; `+ 110 UNSUPPORTED = 806`).*

### 3.7 Effect Classes vs. Protection Strength (M4)

<!-- TABLE:EFFECT_CLASSES -->
| Effect Class | Total | MP (today) | WP (today) | D/A (today) | 0-Arg | MP (v2) | WP (v2) | D/A (v2) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `read` | 105 | 15 | 27 | 57 | 6 | 55 | 20 | 24 |
| `write` | 107 | 4 | 55 | 43 | 5 | 31 | 51 | 20 |
| `external-communication` | 7 | 1 | 2 | 4 | 0 | 1 | 2 | 4 |
| `exec` | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 1 |

- **Writes are the hardest gap:** Today only **4/107 write tools (3.7%)** are meaningfully protected (and **0/107** are both loadable and meaningfully protected!). Even after Core v2, only **31/107 (29.0%)** write tools are meaningfully protected; **51/107 (47.7%)** remain `WEAKLY PROTECTED` (mostly GitHub issue/PR/comment mutations scoped by repo + opaque numeric/node IDs) and **20/107 (18.7%)** remain `DENY/APPROVAL ONLY`.
- **External communication & exec:** Only **1/7** `external-communication` tools (`slack/slack_post_message`) reaches `MEANINGFULLY PROTECTED` (restricting recipient channel, with free-text `text` residual risk); **4/7** (`fetch`, `gzip-file-as-resource`, `trigger-url-elicitation`, `puppeteer_navigate`) remain `DENY/APPROVAL ONLY` even under v2 due to redirects/`data:`/`ALLOW_DANGEROUS`, and **2/7** (`slack_reply_to_thread`, `slack_add_reaction`) are `WEAKLY PROTECTED` (channel-scoped + opaque `thread_ts`/`timestamp`). The sole `exec` tool (`puppeteer_evaluate`) is `DENY/APPROVAL ONLY`.

### 3.8 Runtime `checkSchemaKeywords` Rejections (`internal/profile/profile.go:701-752`, H1)

Applying runtime wire schemas consistently causes **182/220 tools (82.7%)** to be rejected immediately by `checkSchemaKeywords` before any primitive is even evaluated:

<!-- TABLE:BLOCKED_KEYWORDS -->
| Keyword | Tools Blocked | Primary Source |
|---|---:|---|
| `x-mcp-header` | 80 | Runtime `AnnotateHeaderParams` on 79 `github-mcp-server` tools + `everything/get-header-params` |
| `$schema` | 78 | Runtime MCP TS SDK v2 (`filesystem` 18, `memory` 9, `everything` 25) + `zodToJsonSchema` (`github-archived` 26) |
| `minimum` | 78 | Pagination/ID lower bounds (`github-mcp-server`, `git`, `filesystem`, `time`, `everything`, `brave-search`, `github-archived`) |
| `default` | 37 | Default field values (`github-mcp-server`, `git`, `filesystem`, `slack`, `everything`, `fetch`, `time`, `brave-search`, `redis`) |
| `maximum` | 34 | Bounded counts/limits + Zod v4 `.int()` `MAX_SAFE_INTEGER` (`github-mcp-server`, `everything`, `filesystem`, `fetch`, `time`, `brave-search`) |
| `minLength` | 8 | `github-mcp-server` (`add_comment_to_pending_review`, etc.) and `everything` |
| `maxLength` | 8 | `github-mcp-server` and `everything` |
| `anyOf` | 7 | Nullable wrappers (`git` 4, `github-mcp-server` 2, `github-archived` 1) |
| `minItems` | 4 | `filesystem/read_multiple_files`, `memory` (3) |
| `oneOf` | 3 | `redis/delete`, `github-mcp-server/{update_issue_assignees, update_issue_labels}` |
| `exclusiveMinimum` | 1 | `fetch/fetch` (`max_length`) |
| `type:union` | 1 | `github-mcp-server/issue_write` (`issue_fields` polymorphic value) |

Of the **38/220 tools** that pass `checkSchemaKeywords`, **3** (`google-maps/{maps_reverse_geocode, maps_distance_matrix, maps_elevation}`) have required `float` or `array` properties unbindable by `profile.go` today, leaving **35/220 (15.9%)** `LOADABLE TODAY`.

---

## 4. Authorization-Strength Deep Dive

### 4.1 The Only 4 Tools That Are BOTH `LOADABLE TODAY` and `MEANINGFULLY PROTECTED`

Out of 220 real-world MCP tools, **only 4 (1.8%)** can be loaded against their actual runtime wire schema in ScopeLock today **and** meaningfully restrict their target:

1. [`sqlite/describe_table`](file:///home/catcado/extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py#L140) (`read`): `table_name` constrained by `exact` allowlist. *(Bonus: constraining `table_name` to validated literal identifiers also neutralizes the upstream string-interpolated SQLi in `PRAGMA table_info(...)`.)*
2. [`slack/slack_post_message`](file:///home/catcado/extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts#L50) (`external-communication`): `channel_id` constrained by `exact` allowlist; `text` is `passthrough(string)` content *(residual risk: message body content and `@channel`/`@here` mentions are unconstrained)*.
3. [`slack/slack_get_user_profile`](file:///home/catcado/extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts#L168) (`read`): `user_id` constrained by `exact` allowlist.
4. [`redis/get`](file:///home/catcado/extbench-src/modelcontextprotocol_servers-archived/src/redis/src/index.ts#L78) (`read`): `key` constrained by `exact` allowlist.

The other **31 `LOADABLE TODAY` tools** break down as:
- **23 `DENY/APPROVAL ONLY`**: `git` (6 tools — `repo_path` cannot use relative `path_prefix`), `puppeteer` (7 tools — `selector`/`script` unbindable; `puppeteer_navigate` bypassable via redirects & `ALLOW_DANGEROUS`), `sqlite` (4 tools — raw SQL or zero-scope `append_insight`), `google-maps` (3 tools — free-text addresses/queries), `postgres/query` (raw SQL), `gdrive/search` (search DSL), `redis/list` (glob `pattern`).
- **7 `WEAKLY PROTECTED`**: `slack/{slack_reply_to_thread, slack_add_reaction, slack_get_thread_replies}` (channel-scoped + opaque `thread_ts`/`timestamp`), `redis/set` (key-scoped + permissive `expireSeconds`), `google-maps/maps_place_details` (unscoped opaque `place_id`), `github-mcp-server/{resolve_review_thread, unresolve_review_thread}` (unscoped opaque GraphQL `threadID` + permissive `resolutionReason`).
- **1 `ZERO-ARG READ`**: `sqlite/list_tables` (op-level allow/deny only).

The other **16 `MEANINGFULLY PROTECTED` (today) tools** are blocked from loading today solely by `checkSchemaKeywords` (`$schema`, `x-mcp-header`, `default`, `minimum`, `maximum`):
- `github-mcp-server` (9): `get_commit`, `list_branches`, `list_tags`, `get_tag`, `get_latest_release`, `get_release_by_tag`, `delete_repository`, `delete_file`, `get_label`.
- `everything` (4): `get-annotated-message`, `get-header-params`, `get-structured-content`, `trigger-list-changed`.
- `github-archived` (2): `create_or_update_file`, `create_pull_request`.
- `slack` (1): `slack_get_channel_history` (blocked only by `default: 10`).

### 4.2 Splitting `WEAKLY PROTECTED` (M3): Repo/Channel-Scoped vs. Unscoped/Cross-Repo

Not all `WEAKLY PROTECTED` tools carry the same residual risk. Under **Core v2**, the **73 `WEAKLY PROTECTED` tools** split cleanly into two distinct sub-buckets:

1. **Bucket (a) — Repo/Channel-Scoped + Opaque Item ID (`59` tools in `v2`; `66` in `today`):**
   - `github-mcp-server` (45 in `v2`): e.g., `issue_read`, `pull_request_read`, `merge_pull_request`, `enable_pull_request_auto_merge`, `update_pull_request_*`, `hide_issue_comment`, `hide_pull_request_review_comment`, `hide_pull_request_review`, `*_reaction`, `add_issue_comment`, `update_issue_comment`. Note that `hide_*`/`unhide_*` in `pkg/github/comment_minimize.go:77,100,128` **do** resolve the target comment/review under `owner`/`repo` via REST before minimizing it, so `(owner, repo)` is genuinely enforced — the weakness is that within an allowed repo, any numeric `issue_number`/`pullNumber`/`comment_id`/`review_id` is an opaque integer rather than a human-meaningful resource boundary (e.g., an agent granted `acme/app` cannot be limited to "only PRs opened by me" or "only draft PRs").
   - `github-archived` (11 in `v2`): `create_issue` (opaque `milestone`), `update_issue`, `add_issue_comment`, `get_issue`, `get_pull_request*` (5), `merge_pull_request`, `update_pull_request_branch`.
   - `slack` (3 in `v2`): `slack_reply_to_thread`, `slack_add_reaction`, `slack_get_thread_replies` (channel-scoped via `channel_id`, opaque `thread_ts`/`timestamp`).
   - *(In `today`, 7 additional tools sit in Bucket (a) because optional `branch`/`path`/`from_branch`/`allow_symlink_write`/`organization`/`expireSeconds` are `PERMISSIVE`, and move up to `MEANINGFULLY PROTECTED` in `v2`.)*
2. **Bucket (b) — Unscoped / Cross-Repo (`14` tools in `v2`; `18` in `today`):**
   - **Cross-repo / ignored-scope GitHub mutations (7 tools — highest risk in `WEAKLY PROTECTED`):**
     - `github-mcp-server/{resolve_review_thread, unresolve_review_thread}`: take **only** a global GraphQL node ID `threadID` (no `owner`/`repo` argument at all).
     - `github-mcp-server/pull_request_review_write`: consolidated tool taking `owner`/`repo`, `pullNumber`, `method`, and `threadId` — when `method` is `resolve_thread` or `unresolve_thread`, `ResolveReviewThreadWithReason` (`pkg/github/pullrequests.go:2254-2300`) **completely ignores `owner` and `repo`** and sends only `threadId` to GraphQL!
     - `github-mcp-server/{sub_issue_write, add_sub_issue, remove_sub_issue, reprioritize_sub_issue}`: accept global GitHub database IDs (`sub_issue_id`, `after_id`, `before_id`) that can reference issues in **other repositories** outside `(owner, repo)`.
   - **Unscoped opaque read IDs (2 tools):** `google-maps/maps_place_details` (`place_id`), `everything/get-resource-reference` (`resourceId`).
   - **Read-only tools with only formatting/pagination/content args (5 tools):** `everything/{echo, get-resource-links, trigger-long-running-operation}`, `slack/{slack_list_channels, slack_get_users}` (scope is the entire workspace/server, not an argument).

### 4.3 Zero-Argument Tools (`11` tools — Never Counted as Argument-Protected)

- **`ZERO-ARG READ` (6):** `filesystem/list_allowed_directories`, `sqlite/list_tables` *(only one loadable today)*, `everything/{get-env, get-roots-list, get-tiny-image, trigger-log-messages}`. Note that `everything/get-env` dumps **all server environment variables** (`process.env`) with zero arguments — proving that zero-arg reads are not automatically safe!
- **`ZERO-ARG WRITE` (5):** `everything/{toggle-simulated-logging, toggle-subscriber-updates, trigger-elicitation-request, trigger-elicitation-request-async, trigger-multi-step-elicitation}`.

---

## 5. Riskiest Tools and Enforceable ScopeLock Policies (H2, M5, M8, L4)

Every policy below states **(1) what ScopeLock can enforce today**, **(2) what requires Core v2 or upstream/proxy fixes ("deny until built")**, and **(3) plain residual risks** that argument filtering alone cannot eliminate.

| Risk Category & Tools | Enforceable Today | After Core v2 / Required Controls | Residual Risks & Known Bypasses |
|---|---|---|---|
| **1. Arbitrary Code Execution** — `puppeteer/puppeteer_evaluate` (`script`) | **Deny** (or per-call human approval). `script` is arbitrary JavaScript (`UNSUPPORTED`). | **Deny** (or per-call human approval). Never allow autonomous grants. | Even read-only JS snippets can exfiltrate cookies/DOM/tokens or trigger side effects via `fetch()`. |
| **2. Arbitrary SQL Execution** — `postgres/query` (`sql`), `sqlite/{read_query, write_query, create_table}` (`query`) | **Deny** (or per-call human approval). `sql`/`query` is arbitrary SQL (`UNSUPPORTED`). Only `sqlite/describe_table` (`exact` on `table_name`) and `sqlite/list_tables` (op-level) are safely allowlistable today. | **Deny until replaced by parameterized/typed tools** (or per-call human approval). Do not attempt regex SQL filtering. | Note (L4): `postgres/query` wraps execution in `BEGIN TRANSACTION READ ONLY` (`postgres/index.ts:117`), which prevents writes on standard setups but still permits arbitrary `SELECT` exfiltration across all tables/schemas and expensive DoS queries; `sqlite/describe_table` interpolates `table_name` directly, so `exact` allowlists must contain only validated literal table names. |
| **3. Arbitrary URL Fetch & Browser Navigation** — `fetch/fetch`, `everything/gzip-file-as-resource`, `everything/trigger-url-elicitation`, `puppeteer/puppeteer_navigate` | **Deny** (or per-call human approval). No `path (url)` primitive exists today; `hostname` rejects full URLs. For `puppeteer_navigate`, `bind: "forbidden"` **can** disable `launchOptions` today (`profile.go:343-346`), but `url` and `allowDangerous` remain unenforceable. | **Deny until built:** even with a Core v2 component-wise `path (url)` primitive (parsed scheme + IDNA host + explicit port + normalized path; forbidding userinfo `@` and dot-segments) + `bool` pinning `allowDangerous: false`, **argument checks alone are insufficient**. Safe autonomous use requires a redirect-blocking / origin-enforcing HTTP/browser proxy. | **Concrete bypasses (H2):** (1) `fetch` (`fetch/server.py:517-552`) and `gzip-file-as-resource` follow HTTP `3xx` redirects to arbitrary hosts/internal metadata IPs without re-checking ScopeLock; (2) `gzip-file-as-resource.ts:236` also accepts `data:` URLs outside the origin model; (3) `puppeteer_navigate` follows HTTP/JS redirects, and `process.env.ALLOW_DANGEROUS === 'true'` (`puppeteer/index.ts:140`) **overrides** `allowDangerous: false` at runtime (deployment must enforce `ALLOW_DANGEROUS` unset); (4) `trigger-url-elicitation` opens a user's browser where open redirects/phishing on an allowed origin escape URL checks. |
| **4. Multi-Operation & Approval-Escalation Tools (M5)** — `github-mcp-server/{pull_request_review_write, merge_pull_request, enable_pull_request_auto_merge, issue_write, sub_issue_write}`, `github-archived/merge_pull_request` | **Deny** (all blocked by `x-mcp-header` / `$schema` today; `pull_request_review_write` also has permissive optional `event`/`threadId`, `merge_pull_request` has permissive optional `merge_method`, `issue_write` has unbindable `issue_fields`). | **Split/restrict by operation + deny bypass paths:** (a) For `pull_request_review_write`: **deny until built** or bind `method` (`enum` excluding `resolve_thread`/`unresolve_thread`), set `threadId` to `bind: "forbidden"`, and restrict `event` (`enum` **excluding `APPROVE`** so an agent cannot self-approve PRs). (b) For `merge_pull_request` and `enable_pull_request_auto_merge`: **deny or approval-only** in autonomous sessions (notice `merge_pull_request` has **no** `path` argument — it merges an entire PR identified only by opaque `pullNumber`/`pull_number`, constrained at best to `(owner, repo)` + `merge_method` `enum` + optional `expected_head_sha` `git_ref`). (c) For `issue_write` (`issue_fields` polymorphic union) and `sub_issue_write` (cross-repo `sub_issue_id`): **deny or approval-only** (or restrict `sub_issue_write` to approval-only since `sub_issue_id` is cross-repo). | **Concrete bypass (M3/M5):** In `pull_request_review_write`, `ResolveReviewThreadWithReason` (`pullrequests.go:2254-2300`) **ignores `owner`/`repo`** and resolves any GraphQL `threadId` accessible to the token. Granular `resolve_review_thread`/`unresolve_review_thread` have no `owner`/`repo` argument at all — **deny** unless per-call approved. Allowing `event=APPROVE`, `merge_pull_request`, or `enable_pull_request_auto_merge` within an allowed repo lets an agent bypass branch-protection review gates on any PR in that repo. |
| **5. Destructive & Broad Repo/File Writes** — `github-mcp-server/{delete_repository, delete_file, create_or_update_file, push_files}`, `github-archived/{push_files, create_or_update_file}`, `filesystem/{write_file, edit_file, delete_file, delete_directory, move_file, copy_file}`, `git/{git_commit, git_reset, git_checkout, git_merge, git_add}` | **Deny** for all `filesystem`/`git` writes (`path (fs)` does not exist; relative `path_prefix` rejects leading `/`) and for `push_files` (`files` array is `UNSUPPORTED`). GitHub `delete_file` / `delete_repository` are blocked by `x-mcp-header` today. | (a) **`push_files`**: **deny or per-call human approval** — target file paths live inside an unbindable `files: array<{path, content}>` (`UNSUPPORTED` even under v2; **cannot** constrain which files are overwritten). (b) **`delete_repository`**: **deny** (or per-call approval) even though `(owner, repo)` is `RESTRICTIVE` — irreversible destructive blast radius. (c) **`create_or_update_file` / `delete_file`**: once `x-mcp-header` is handled and Core v2 adds `bool` (`allow_symlink_write: false`), constrain `(owner, repo)` via `repo`, `branch` via `exact`, and `path` via explicit safe sub-prefixes (e.g., `docs/`, `src/`) — **never** grant repo root. (d) **`filesystem` & `git` writes**: **deny until built** (`path (fs)` with mandatory canonicalization: lexical `..`/NUL/control rejection, symlink-free resolution against allowed roots, and host case-sensitivity enforcement; **or** wrap behind a fixed-root relative-path adapter so existing `path_prefix` applies). | **No negative path exclusions (H2):** ScopeLock's `path_prefix` (`internal/primitive/path_prefix.go`) does **not** support negative exclusions ("allow repo root excluding `.git/` and `.github/workflows/`"). Granting repo root or a directory containing `.git/` or `.github/workflows/` permits workflow/hook injection and RCE in CI. Operators must grant **only explicit safe subdirectories**. For `filesystem`, symlink TOCTOU races exist unless the server or OS enforces `O_NOFOLLOW`/openat2 relative to the canonical root. |
| **6. External Communication, Secret Disclosure & Query Exfiltration** — `slack/{slack_post_message, slack_reply_to_thread}`, `everything/{get-env, trigger-event}`, `brave-search/*`, `gdrive/search`, `github-*/search_*`, `sqlite/append_insight` | **Enforceable today for `slack_post_message`:** bind `channel_id` with `exact` allowlist of safe internal channels + `passthrough(string)` on `text` (`max_len`). **Deny** `everything/get-env` (op-level deny; dumps `process.env`), `sqlite/append_insight` (mutating tool with zero target scope), and all arbitrary-query search tools (`brave_*`, `gdrive/search`, `github-*/search_*`) for untrusted/secret-bearing agents. | Keep `everything/get-env`, `sqlite/append_insight`, and open-query search tools **denied** (or approval-only) when the agent holds secrets. For `everything/trigger-event` (write), pin `kind`/`severity` via Core v2 `enum` and note that when `context.principal` is set it emits to registered principal webhooks. For `slack_reply_to_thread`, bind `channel_id` (`exact`) + require approval or accept channel-wide thread scope (`thread_ts` is `OPAQUE`). | **Content & query exfiltration:** `slack_post_message.text` is unconstrained free text — a prompt-injected agent can leak secrets into an allowed channel or abuse `@channel`/`@here` mentions. Similarly, fixed-API read-only searches (`brave_web_search`, `brave_local_search`, `google-maps/maps_geocode`, GitHub `search_*`) can exfiltrate sensitive data in the `query`/`address` string to third-party logs even without mutating state. |

---

## 6. What Automatic Onboarding Can and Cannot Do (Grounded in Meaningful Protection)

### 6.1 Empirical Findings (Derived Directly from `servers.json`)

1. **Zero-configuration schema-only onboarding achieves meaningful protection on 0 production tools (and 0 loadable tools today):**
   - Strictly structural JSON Schema keywords yield only **157/806 `AUTO` arguments (19.5%)** across all 16 servers — and only **14.7% (47/320)** across the 15 reference servers (20.9% excluding the 36 granular GitHub tools).
   - That 157 decomposes strictly into **`92 enum + 29 two-sided bounded number + 25 bool + 8 list-of-enum + 3 format:uri = 157`** (M7). Real authorization targets — `owner`/`repo` pairs (198), local paths (33), repo paths (9), exact identifiers/branches/channels/tables/keys (83), git refs (13), and dates (8) — almost universally arrive over the wire as **plain `type: "string"`** (or plain `array<string>`), requiring semantic labeling (`539/806 = 66.9% LABEL`).
   - Only **4/220 non-zero-arg tools (1.8%)** have all arguments `AUTO`, and all 4 live in the `everything` test server (`get-annotated-message`, `get-structured-content`, `trigger-list-changed`, `trigger-long-running-operation`).

2. **Schema-keyword rejection (`checkSchemaKeywords`) is the #1 immediate blocker today:**
   - **182/220 tools (82.7%)** fail `ValidateAgainstSchema` / `checkSchemaKeywords` (`profile.go:701-752`) on their actual runtime wire schema — primarily because of runtime `x-mcp-header` (80 tools), runtime `$schema` (78 tools), `minimum` (78), `default` (37), and `maximum` (34).
   - Only **35/220 tools (15.9%)** are `LOADABLE TODAY`, and only **4/220 (1.8%)** are **both** `LOADABLE TODAY` **and** `MEANINGFULLY PROTECTED` (`sqlite/describe_table`, `slack/slack_post_message`, `slack/slack_get_user_profile`, `redis/get`). Zero `write` tools (0/107) are both loadable and meaningfully protected today.

3. **Core v2 primitives lift meaningful protection from 9.1% to 39.5% overall — and ~48% outside GitHub's opaque-ID tools:**
   - Across all 220 tools, `MEANINGFULLY PROTECTED` jumps from **20 (9.1%)** today to **87 (39.5%)** under Core v2 (specifically **87/184 = 47.3%** excluding the 36 granular GitHub tools, and **64/133 = 48.1%** across the 15 reference servers).
   - The biggest single jump comes from `path (fs)` + `list` + `bool` + `optional` on `filesystem` (`0 -> 17/18`), `git` (`0 -> 15/15`), `github-mcp-server/repos` (`8 -> 17/21`), and `github-archived` (`2 -> 9/26`).

4. **Over half of real-world MCP tools (60.5% overall; 51.9% on the 15 reference servers) STILL cannot be meaningfully protected by Core v2 argument primitives alone:**
   - **73/220 (33.2%) remain `WEAKLY PROTECTED`** (`40/184 = 21.7%` excl. granular GH; `21/133 = 15.8%` on the 15 reference servers): 59 are repo/channel-scoped with opaque item IDs (`issue_number`, `pullNumber`, `comment_id`, `thread_ts`), and 14 are unscoped or cross-repo (including 7 GitHub tools accepting global `threadID`/`threadId`/`sub_issue_id`, plus 5 read-only tools with no target scope).
   - **49/220 (22.3%) remain `DENY/APPROVAL ONLY`** (`46/184 = 25.0%` excl. granular GH; `37/133 = 27.8%` on the 15 reference servers): 44 carry fundamentally unbindable arguments (raw SQL, JS, CSS selectors, search DSLs, polymorphic unions, or nested target arrays like `push_files.files`), 4 have transport/environment bypasses (`fetch`, `gzip-file-as-resource`, `trigger-url-elicitation`, `puppeteer_navigate`), and 1 is a zero-scope mutator (`sqlite/append_insight`).
   - **11/220 (5.0%) are zero-argument tools** (`6 ZERO-ARG READ`, `5 ZERO-ARG WRITE`) governed only by op-level allow/deny.

### 6.2 Engineering Conclusions and Design Implications (Opinion / Roadmap Guidance — M8)

Separating engineering recommendations from the empirical counts above:

1. **Relax `checkSchemaKeywords` (safe metadata/annotation admission) first:** Admitting well-defined non-semantic metadata keywords (`$schema`, `default`, `x-mcp-header`, and numeric/length/item hints `minimum`/`maximum`/`minLength`/`maxLength`/`minItems` when explicitly handled or pinned by the profile) unblocks **16 additional `MEANINGFULLY PROTECTED` tools immediately** (raising loadable + meaningfully protected from **4** to **20** before adding a single new primitive).
2. **Prioritize 4 Core v2 capabilities that drive almost all of the `20 -> 87` meaningful-protection gain:**
   - **`path (fs)`** with strict canonicalization (lexical normalization, symlink-free resolution, host case-sensitivity) — unlocks 32 tools across `filesystem` (17) and `git` (15). *(Alternatively, deployments that can wrap `filesystem`/`git` behind a fixed-root relative-path adapter can reuse existing `path_prefix` today.)*
   - **Optional constrained fields** (beyond `git_ref`) — unlocks optional `branch`, `path`, `organization`, `head`, `base`, `ref`, `from_branch`, `affiliation`, `state`, and `timezone` across GitHub, `git`, and `time`.
   - **Grant-constrainable `bool` and `list`** — unlocks `dryRun`, `allow_symlink_write`, `fast_forward_only`, `private`, `paths`, `files`, `labels`, `reviewers`, `entityNames`, and `relations`.
   - **Grant-constrainable `number` and `time_window`** — unlocks bounded amounts/timestamps (`expireSeconds`, `start_timestamp`/`end_timestamp`, `since`/`until`, coordinates).
3. **Expect human-reviewed semantic profiles, not autonomous schema-only profiling:** Because 66.9% of arguments are `LABEL` and multi-operation tools (`pull_request_review_write`, `issue_write`, `sub_issue_write`) hide authorization decisions inside `method`/`event` enums or silently ignore scope fields (`ResolveReviewThreadWithReason`), automatic onboarding can **draft** a profile (auto-binding `enum`/`bool`/bounded `number` and flagging every plain `string`, array, union, and high-risk tool), **never** silently approve one without human review.
4. **Keep `DENY/APPROVAL ONLY` tools fail-closed — do not fake protection:** For raw SQL, `puppeteer_evaluate`, `push_files`, open search DSLs, and redirect-following HTTP/browser fetchers, ScopeLock should default to **deny** or **per-call human approval** rather than shipping brittle regex or URL-prefix checks that create false confidence.

---

## 7. Complete Tool & Schema Source Index (220 Tools)

*Legend:* `Prot (today)` / `Prot (v2)`: `MP` = `MEANINGFULLY PROTECTED`, `WP` = `WEAKLY PROTECTED`, `D/A` = `DENY/APPROVAL ONLY`, `0R` = `ZERO-ARG READ`, `0W` = `ZERO-ARG WRITE`. `Load` = `loadable_today` (`Y`/`N`).

<!-- TABLE:TOOL_INDEX -->

| Server | Tool | Source (`file:line`) | Effect | Args (A/L/U) | Load | Prot (today) | Prot (v2) | Runtime Blocked Keywords |
|---|---|---|---|---|---:|---|---|---|
| `filesystem` | `read_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:493` | `read` | 3 (0/3/0) | N | D/A | MP | `$schema`, `maximum`, `minimum` |
| `filesystem` | `read_text_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:511` | `read` | 3 (0/3/0) | N | D/A | MP | `$schema`, `maximum`, `minimum` |
| `filesystem` | `read_media_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:538` | `read` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `filesystem` | `create_directory` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:770` | `write` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `filesystem` | `list_directory` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:804` | `read` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `filesystem` | `delete_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1170` | `write` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `filesystem` | `delete_directory` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1192` | `write` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `filesystem` | `get_file_info` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1286` | `read` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `filesystem` | `read_multiple_files` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:613` | `read` | 1 (0/1/0) | N | D/A | MP | `$schema`, `minItems` |
| `filesystem` | `write_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:658` | `write` | 2 (0/1/1) | N | D/A | MP | `$schema` |
| `filesystem` | `append_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:691` | `write` | 2 (0/1/1) | N | D/A | MP | `$schema` |
| `filesystem` | `edit_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:725` | `write` | 3 (1/1/1) | N | D/A | MP | `$schema`, `default` |
| `filesystem` | `list_directory_with_sizes` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:852` | `read` | 2 (1/1/0) | N | D/A | MP | `$schema`, `default` |
| `filesystem` | `directory_tree` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:966` | `read` | 3 (0/2/1) | N | D/A | MP | `$schema`, `default`, `exclusiveMinimum`, `maximum` |
| `filesystem` | `move_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1057` | `write` | 2 (0/2/0) | N | D/A | MP | `$schema` |
| `filesystem` | `copy_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1098` | `write` | 2 (0/2/0) | N | D/A | MP | `$schema` |
| `filesystem` | `search_files` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1214` | `read` | 3 (0/1/2) | N | D/A | MP | `$schema`, `default` |
| `filesystem` | `list_allowed_directories` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1321` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `git` | `git_status` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1534` | `read` | 1 (0/1/0) | Y | D/A | MP | — |
| `git` | `git_diff_unstaged` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1544` | `read` | 2 (0/2/0) | N | D/A | MP | `default`, `minimum` |
| `git` | `git_diff_staged` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1557` | `read` | 2 (0/2/0) | N | D/A | MP | `default`, `minimum` |
| `git` | `git_diff` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1570` | `read` | 3 (0/3/0) | N | D/A | MP | `default`, `minimum` |
| `git` | `git_diff_summary` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1596` | `read` | 3 (1/2/0) | N | D/A | MP | `default` |
| `git` | `git_commit` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1635` | `write` | 2 (0/1/1) | Y | D/A | MP | — |
| `git` | `git_add` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1648` | `write` | 2 (0/2/0) | N | D/A | MP | `minItems` |
| `git` | `git_reset` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1670` | `write` | 1 (0/1/0) | Y | D/A | MP | — |
| `git` | `git_log` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1680` | `read` | 4 (0/4/0) | N | D/A | MP | `anyOf`, `default`, `minimum` |
| `git` | `git_create_branch` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1740` | `write` | 3 (0/3/0) | N | D/A | MP | `anyOf`, `default` |
| `git` | `git_checkout` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1765` | `write` | 2 (0/2/0) | Y | D/A | MP | — |
| `git` | `git_merge` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1788` | `write` | 3 (1/2/0) | N | D/A | MP | `default` |
| `git` | `git_show` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1827` | `read` | 2 (0/2/0) | Y | D/A | MP | — |
| `git` | `git_branch` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1849` | `read` | 4 (0/4/0) | N | D/A | MP | `anyOf`, `default` |
| `git` | `git_remote` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1884` | `read` | 1 (0/1/0) | Y | D/A | MP | — |
| `fetch` | `fetch` | `extbench-src/modelcontextprotocol_servers/src/fetch/src/mcp_server_fetch/server.py:1129` | `external-communication` | 5 (4/1/0) | N | D/A | D/A | `default`, `maximum`, `minLength`, `minimum` |
| `memory` | `create_entities` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:1943` | `write` | 1 (0/0/1) | N | D/A | D/A | `$schema` |
| `memory` | `create_relations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:1994` | `write` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `memory` | `add_observations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2045` | `write` | 1 (0/0/1) | N | D/A | D/A | `$schema` |
| `memory` | `delete_entities` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2095` | `write` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `memory` | `delete_observations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2133` | `write` | 1 (0/0/1) | N | D/A | D/A | `$schema` |
| `memory` | `delete_relations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2186` | `write` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `memory` | `read_graph` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2225` | `read` | 2 (0/2/0) | N | D/A | MP | `$schema`, `maximum`, `minItems`, `minimum` |
| `memory` | `search_nodes` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2261` | `read` | 3 (0/2/1) | N | D/A | D/A | `$schema`, `maxLength`, `maximum`, `minimum` |
| `memory` | `open_nodes` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2298` | `read` | 2 (0/2/0) | N | D/A | MP | `$schema`, `maximum`, `minimum` |
| `time` | `get_current_time` | `extbench-src/modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:464` | `read` | 1 (0/1/0) | N | WP | MP | `default` |
| `time` | `convert_time` | `extbench-src/modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:480` | `read` | 4 (0/4/0) | N | D/A | MP | `anyOf`, `default` |
| `time` | `get_time_ago` | `extbench-src/modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:518` | `read` | 5 (0/5/0) | N | WP | MP | `default`, `minimum` |
| `everything` | `echo` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/echo.ts:35` | `read` | 1 (0/0/1) | N | WP | WP | `$schema` |
| `everything` | `get-annotated-message` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-annotated-message.ts:46` | `read` | 2 (2/0/0) | N | MP | MP | `$schema`, `default` |
| `everything` | `get-env` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-env.ts:113` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `get-header-params` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-header-params.ts:100` | `read` | 2 (1/1/0) | N | MP | MP | `$schema`, `default`, `maximum`, `minimum`, `x-mcp-header` |
| `everything` | `get-resource-links` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-resource-links.ts:49` | `read` | 1 (1/0/0) | N | WP | WP | `$schema`, `default`, `maximum`, `minimum` |
| `everything` | `get-resource-reference` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-resource-reference.ts:58` | `read` | 2 (1/1/0) | N | WP | WP | `$schema`, `default` |
| `everything` | `get-roots-list` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-roots-list.ts:47` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `get-structured-content` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-structured-content.ts:55` | `read` | 1 (1/0/0) | N | MP | MP | `$schema` |
| `everything` | `get-sum` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-sum.ts:40` | `read` | 2 (0/2/0) | N | D/A | MP | `$schema` |
| `everything` | `get-tiny-image` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-tiny-image.ts:35` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `gzip-file-as-resource` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/gzip-file-as-resource.ts:164` | `external-communication` | 3 (2/1/0) | N | D/A | D/A | `$schema`, `default`, `maxLength` |
| `everything` | `simulate-research-query` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/simulate-research-query.ts:200` | `write` | 2 (1/0/1) | N | D/A | D/A | `$schema`, `default`, `maxLength` |
| `everything` | `toggle-simulated-logging` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/toggle-simulated-logging.ts:56` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `toggle-subscriber-updates` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/toggle-subscriber-updates.ts:56` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-elicitation-request-async` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-elicitation-request-async.ts:94` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-elicitation-request` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-elicitation-request.ts:206` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-log-messages` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-log-messages.ts:58` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `trigger-multi-step-elicitation` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-multi-step-elicitation.ts:107` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-event` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-event.ts:80` | `write` | 3 (2/0/1) | N | WP | MP | `$schema`, `default`, `maxLength`, `minLength` |
| `everything` | `trigger-list-changed` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-list-changed.ts:52` | `read` | 1 (1/0/0) | N | MP | MP | `$schema` |
| `everything` | `trigger-long-running-operation` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-long-running-operation.ts:50` | `read` | 2 (0/2/0) | N | D/A | WP | `$schema`, `default` |
| `everything` | `trigger-resource-update` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-resource-update.ts:54` | `read` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `everything` | `trigger-sampling-request-async` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-sampling-request-async.ts:73` | `write` | 2 (0/1/1) | N | D/A | D/A | `$schema`, `default`, `maxLength` |
| `everything` | `trigger-sampling-request` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-sampling-request.ts:62` | `write` | 2 (0/1/1) | N | D/A | D/A | `$schema`, `default` |
| `everything` | `trigger-url-elicitation` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-url-elicitation.ts:104` | `external-communication` | 4 (2/1/1) | N | D/A | D/A | `$schema`, `default` |
| `postgres` | `query` | `extbench-src/modelcontextprotocol_servers-archived/src/postgres/index.ts:97` | `read` | 1 (0/0/1) | Y | D/A | D/A | — |
| `sqlite` | `read_query` | `extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:245` | `read` | 1 (0/0/1) | Y | D/A | D/A | — |
| `sqlite` | `write_query` | `extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:256` | `write` | 1 (0/0/1) | Y | D/A | D/A | — |
| `sqlite` | `create_table` | `extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:267` | `write` | 1 (0/0/1) | Y | D/A | D/A | — |
| `sqlite` | `list_tables` | `extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:278` | `read` | 0 (0/0/0) | Y | 0R | 0R | — |
| `sqlite` | `describe_table` | `extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:286` | `read` | 1 (0/1/0) | Y | MP | MP | — |
| `sqlite` | `append_insight` | `extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py:297` | `write` | 1 (0/0/1) | Y | D/A | D/A | — |
| `slack` | `slack_list_channels` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:54` | `read` | 2 (0/2/0) | N | WP | WP | `default` |
| `slack` | `slack_post_message` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:74` | `external-communication` | 2 (0/1/1) | Y | MP | MP | — |
| `slack` | `slack_reply_to_thread` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:93` | `external-communication` | 3 (0/2/1) | Y | WP | WP | — |
| `slack` | `slack_add_reaction` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:116` | `external-communication` | 3 (0/3/0) | Y | WP | WP | — |
| `slack` | `slack_get_channel_history` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:139` | `read` | 2 (0/2/0) | N | MP | MP | `default` |
| `slack` | `slack_get_thread_replies` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:159` | `read` | 2 (0/2/0) | Y | WP | WP | — |
| `slack` | `slack_get_users` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:178` | `read` | 2 (0/2/0) | N | WP | WP | `default` |
| `slack` | `slack_get_user_profile` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:198` | `read` | 1 (0/1/0) | Y | MP | MP | — |
| `gdrive` | `search` | `extbench-src/modelcontextprotocol_servers-archived/src/gdrive/index.ts:133` | `read` | 1 (0/0/1) | Y | D/A | D/A | — |
| `puppeteer` | `puppeteer_navigate` | `extbench-src/modelcontextprotocol_servers-archived/src/puppeteer/index.ts:19` | `external-communication` | 3 (1/1/1) | Y | D/A | D/A | — |
| `puppeteer` | `puppeteer_screenshot` | `extbench-src/modelcontextprotocol_servers-archived/src/puppeteer/index.ts:32` | `read` | 5 (1/3/1) | Y | D/A | D/A | — |
| `puppeteer` | `puppeteer_click` | `extbench-src/modelcontextprotocol_servers-archived/src/puppeteer/index.ts:47` | `write` | 1 (0/0/1) | Y | D/A | D/A | — |
| `puppeteer` | `puppeteer_fill` | `extbench-src/modelcontextprotocol_servers-archived/src/puppeteer/index.ts:58` | `write` | 2 (0/0/2) | Y | D/A | D/A | — |
| `puppeteer` | `puppeteer_select` | `extbench-src/modelcontextprotocol_servers-archived/src/puppeteer/index.ts:70` | `write` | 2 (0/0/2) | Y | D/A | D/A | — |
| `puppeteer` | `puppeteer_hover` | `extbench-src/modelcontextprotocol_servers-archived/src/puppeteer/index.ts:82` | `read` | 1 (0/0/1) | Y | D/A | D/A | — |
| `puppeteer` | `puppeteer_evaluate` | `extbench-src/modelcontextprotocol_servers-archived/src/puppeteer/index.ts:93` | `exec` | 1 (0/0/1) | Y | D/A | D/A | — |
| `redis` | `set` | `extbench-src/modelcontextprotocol_servers-archived/src/redis/src/index.ts:73` | `write` | 3 (0/2/1) | Y | WP | MP | — |
| `redis` | `get` | `extbench-src/modelcontextprotocol_servers-archived/src/redis/src/index.ts:95` | `read` | 1 (0/1/0) | Y | MP | MP | — |
| `redis` | `delete` | `extbench-src/modelcontextprotocol_servers-archived/src/redis/src/index.ts:109` | `write` | 1 (0/0/1) | N | D/A | D/A | `oneOf` |
| `redis` | `list` | `extbench-src/modelcontextprotocol_servers-archived/src/redis/src/index.ts:126` | `read` | 1 (0/0/1) | Y | D/A | D/A | — |
| `brave-search` | `brave_web_search` | `extbench-src/modelcontextprotocol_servers-archived/src/brave-search/index.ts:11` | `read` | 3 (0/2/1) | N | D/A | D/A | `default` |
| `brave-search` | `brave_local_search` | `extbench-src/modelcontextprotocol_servers-archived/src/brave-search/index.ts:40` | `read` | 2 (0/1/1) | N | D/A | D/A | `default` |
| `google-maps` | `maps_geocode` | `extbench-src/modelcontextprotocol_servers-archived/src/google-maps/index.ts:148` | `read` | 1 (0/0/1) | Y | D/A | D/A | — |
| `google-maps` | `maps_reverse_geocode` | `extbench-src/modelcontextprotocol_servers-archived/src/google-maps/index.ts:163` | `read` | 2 (0/2/0) | N | D/A | MP | — |
| `google-maps` | `maps_search_places` | `extbench-src/modelcontextprotocol_servers-archived/src/google-maps/index.ts:182` | `read` | 3 (0/2/1) | Y | D/A | D/A | — |
| `google-maps` | `maps_place_details` | `extbench-src/modelcontextprotocol_servers-archived/src/google-maps/index.ts:209` | `read` | 1 (0/1/0) | Y | WP | WP | — |
| `google-maps` | `maps_distance_matrix` | `extbench-src/modelcontextprotocol_servers-archived/src/google-maps/index.ts:224` | `read` | 3 (1/0/2) | N | D/A | D/A | — |
| `google-maps` | `maps_elevation` | `extbench-src/modelcontextprotocol_servers-archived/src/google-maps/index.ts:250` | `read` | 1 (0/1/0) | N | D/A | MP | — |
| `google-maps` | `maps_directions` | `extbench-src/modelcontextprotocol_servers-archived/src/google-maps/index.ts:273` | `read` | 3 (1/0/2) | Y | D/A | D/A | — |
| `github-archived` | `create_or_update_file` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/files.ts:18` | `write` | 7 (0/5/2) | N | MP | MP | `$schema` |
| `github-archived` | `get_file_contents` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/files.ts:28` | `read` | 4 (0/4/0) | N | WP | MP | `$schema` |
| `github-archived` | `push_files` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/files.ts:35` | `write` | 5 (0/3/2) | N | D/A | D/A | `$schema` |
| `github-archived` | `search_repositories` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/repository.ts:13` | `read` | 3 (0/2/1) | N | D/A | D/A | `$schema` |
| `github-archived` | `create_repository` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/repository.ts:6` | `write` | 4 (2/1/1) | N | WP | MP | `$schema` |
| `github-archived` | `fork_repository` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/repository.ts:19` | `write` | 3 (0/3/0) | N | WP | MP | `$schema` |
| `github-archived` | `create_branch` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/branches.ts:11` | `write` | 4 (0/4/0) | N | WP | MP | `$schema` |
| `github-archived` | `list_commits` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/commits.ts:4` | `read` | 5 (0/5/0) | N | WP | MP | `$schema` |
| `github-archived` | `create_issue` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:25` | `write` | 7 (0/5/2) | N | D/A | WP | `$schema` |
| `github-archived` | `list_issues` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:31` | `read` | 9 (3/6/0) | N | D/A | MP | `$schema` |
| `github-archived` | `update_issue` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:43` | `write` | 9 (1/6/2) | N | D/A | WP | `$schema` |
| `github-archived` | `add_issue_comment` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:10` | `write` | 4 (0/3/1) | N | WP | WP | `$schema` |
| `github-archived` | `get_issue` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:4` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `search_code` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/search.ts:31` | `read` | 4 (2/1/1) | N | D/A | D/A | `$schema`, `maximum`, `minimum` |
| `github-archived` | `search_issues` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/search.ts:33` | `read` | 5 (3/1/1) | N | D/A | D/A | `$schema`, `maximum`, `minimum` |
| `github-archived` | `search_users` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/search.ts:32` | `read` | 5 (3/1/1) | N | D/A | D/A | `$schema`, `maximum`, `minimum` |
| `github-archived` | `create_pull_request` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:79` | `write` | 8 (2/4/2) | N | MP | MP | `$schema` |
| `github-archived` | `get_pull_request` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:90` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_files` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:140` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_status` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:146` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_comments` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:159` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_reviews` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:165` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `list_pull_requests` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:96` | `read` | 9 (3/6/0) | N | WP | MP | `$schema` |
| `github-archived` | `create_pull_request_review` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:108` | `write` | 7 (1/4/2) | N | D/A | D/A | `$schema`, `anyOf` |
| `github-archived` | `merge_pull_request` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:131` | `write` | 6 (1/3/2) | N | WP | WP | `$schema` |
| `github-archived` | `update_pull_request_branch` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:152` | `write` | 4 (0/4/0) | N | WP | WP | `$schema` |
| `github-mcp-server` | `search_repositories` | `extbench-src/github_github-mcp-server/pkg/github/search.go:23` | `read` | 6 (4/1/1) | N | D/A | D/A | `default`, `maximum`, `minimum` |
| `github-mcp-server` | `get_file_contents` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:981` | `read` | 6 (1/5/0) | N | D/A | MP | `default`, `x-mcp-header` |
| `github-mcp-server` | `list_commits` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:195` | `read` | 10 (2/8/0) | N | D/A | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `search_code` | `extbench-src/github_github-mcp-server/pkg/github/search.go:260` | `read` | 6 (3/2/1) | N | D/A | D/A | `maximum`, `minimum` |
| `github-mcp-server` | `search_commits` | `extbench-src/github_github-mcp-server/pkg/github/search.go:573` | `read` | 5 (3/1/1) | N | D/A | D/A | `maximum`, `minimum` |
| `github-mcp-server` | `get_commit` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:38` | `read` | 6 (2/4/0) | N | MP | MP | `default`, `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `get_file_blame` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2763` | `read` | 8 (1/7/0) | N | WP | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_branches` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:356` | `read` | 4 (1/3/0) | N | MP | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_tags` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1872` | `read` | 4 (1/3/0) | N | MP | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `get_tag` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1965` | `read` | 3 (0/3/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `list_releases` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2079` | `read` | 5 (2/3/0) | N | D/A | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `get_latest_release` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2202` | `read` | 2 (0/2/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `get_release_by_tag` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2279` | `read` | 3 (0/3/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `create_or_update_file` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:448` | `write` | 8 (1/5/2) | N | WP | MP | `default`, `x-mcp-header` |
| `github-mcp-server` | `create_repository` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:675` | `write` | 5 (2/2/1) | N | WP | MP | `default` |
| `github-mcp-server` | `delete_repository` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:788` | `write` | 2 (0/2/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `fork_repository` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1236` | `write` | 3 (0/3/0) | N | WP | MP | `x-mcp-header` |
| `github-mcp-server` | `create_branch` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1529` | `write` | 4 (0/4/0) | N | WP | MP | `x-mcp-header` |
| `github-mcp-server` | `push_files` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1639` | `write` | 5 (0/3/2) | N | D/A | D/A | `x-mcp-header` |
| `github-mcp-server` | `delete_file` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1333` | `write` | 5 (0/4/1) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `list_repository_collaborators` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:3058` | `read` | 5 (2/3/0) | N | WP | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `issue_read` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:793` | `read` | 6 (2/4/0) | N | WP | WP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `search_issues` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:1985` | `read` | 8 (4/3/1) | N | D/A | D/A | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_issues` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:3782` | `read` | 11 (5/6/0) | N | D/A | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_issue_types` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:1318` | `read` | 2 (0/2/0) | N | WP | MP | `x-mcp-header` |
| `github-mcp-server` | `list_issue_fields` | `extbench-src/github_github-mcp-server/pkg/github/issue_fields.go:106` | `read` | 2 (0/2/0) | N | WP | MP | `x-mcp-header` |
| `github-mcp-server` | `issue_write` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:2713` | `write` | 18 (4/11/3) | N | D/A | D/A | `anyOf`, `minimum`, `type:union`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_status` | `extbench-src/github_github-mcp-server/pkg/github/issue_status.go:179` | `write` | 5 (1/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `add_issue_comment` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:1418` | `write` | 6 (1/4/1) | N | WP | WP | `minLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_comment` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:1607` | `write` | 4 (0/3/1) | N | WP | WP | `minLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `sub_issue_write` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:1715` | `write` | 8 (1/7/0) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `issue_dependency_read` | `extbench-src/github_github-mcp-server/pkg/github/issue_dependencies.go:24` | `read` | 6 (2/4/0) | N | WP | WP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `issue_dependency_write` | `extbench-src/github_github-mcp-server/pkg/github/issue_dependencies.go:214` | `write` | 8 (2/6/0) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `issue_artifact_read` | `extbench-src/github_github-mcp-server/pkg/github/issue_artifacts.go:138` | `read` | 8 (3/5/0) | N | WP | WP | `maximum`, `minLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `issue_artifact_write` | `extbench-src/github_github-mcp-server/pkg/github/issue_artifacts.go:64` | `write` | 8 (2/5/1) | N | WP | WP | `minLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `find_duplicate` | `extbench-src/github_github-mcp-server/pkg/github/find_duplicate.go:41` | `read` | 6 (1/5/0) | N | D/A | WP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `get_label` | `extbench-src/github_github-mcp-server/pkg/github/labels.go:26` | `read` | 3 (0/3/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `create_issue` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:101` | `write` | 8 (1/5/2) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_title` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:199` | `write` | 4 (0/3/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_body` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:216` | `write` | 4 (0/3/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_assignees` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:233` | `write` | 4 (0/3/1) | N | D/A | D/A | `minimum`, `oneOf`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_labels` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:368` | `write` | 4 (0/3/1) | N | D/A | D/A | `minimum`, `oneOf`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_milestone` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:471` | `write` | 4 (0/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_type` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:507` | `write` | 7 (2/4/1) | N | D/A | WP | `anyOf`, `maxLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_issue_state` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:631` | `write` | 9 (4/4/1) | N | WP | WP | `maxLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `add_sub_issue` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:759` | `write` | 5 (1/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `remove_sub_issue` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:819` | `write` | 4 (0/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `reprioritize_sub_issue` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:875` | `write` | 6 (0/6/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `set_issue_fields` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:980` | `write` | 4 (0/3/1) | N | D/A | D/A | `maxLength`, `minItems`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `add_issue_reaction` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:1101` | `write` | 4 (1/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `remove_issue_reaction` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:1165` | `write` | 4 (0/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `add_issue_comment_reaction` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:1228` | `write` | 4 (1/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `remove_issue_comment_reaction` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:1292` | `write` | 4 (0/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `hide_issue_comment` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:1355` | `write` | 4 (1/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `unhide_issue_comment` | `extbench-src/github_github-mcp-server/pkg/github/issues_granular.go:1360` | `write` | 3 (0/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `pull_request_read` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:28` | `read` | 7 (2/5/0) | N | WP | WP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_pull_requests` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1540` | `read` | 10 (5/5/0) | N | D/A | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `search_pull_requests` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1806` | `read` | 8 (4/3/1) | N | D/A | D/A | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `merge_pull_request` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1679` | `write` | 7 (1/4/2) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `update_pull_request_branch` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1876` | `write` | 4 (0/4/0) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `create_pull_request` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:708` | `write` | 9 (2/5/2) | N | D/A | MP | `x-mcp-header` |
| `github-mcp-server` | `update_pull_request` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:927` | `write` | 10 (3/5/2) | N | D/A | WP | `x-mcp-header` |
| `github-mcp-server` | `pull_request_artifact_read` | `extbench-src/github_github-mcp-server/pkg/github/pull_request_artifacts.go:82` | `read` | 8 (2/6/0) | N | WP | WP | `maximum`, `minLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `pull_request_artifact_write` | `extbench-src/github_github-mcp-server/pkg/github/pull_request_artifacts.go:169` | `write` | 10 (2/7/1) | N | WP | WP | `minLength`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `pull_request_review_write` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1994` | `write` | 9 (3/5/1) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `add_comment_to_pending_review` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:2463` | `write` | 10 (3/6/1) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `add_reply_to_pull_request_comment` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1253` | `write` | 6 (1/4/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_pull_request_title` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:125` | `write` | 4 (0/3/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_pull_request_body` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:142` | `write` | 4 (0/3/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_pull_request_state` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:159` | `write` | 4 (1/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `update_pull_request_draft_state` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:181` | `write` | 4 (1/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `enable_pull_request_auto_merge` | `extbench-src/github_github-mcp-server/pkg/github/pull_request_auto_merge.go:29` | `write` | 7 (1/4/2) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `request_pull_request_reviewers` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:268` | `write` | 4 (0/4/0) | N | D/A | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `create_pull_request_review` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:347` | `write` | 6 (1/4/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `submit_pending_pull_request_review` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:404` | `write` | 5 (1/3/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `delete_pending_pull_request_review` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:453` | `write` | 3 (0/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `add_pull_request_review_comment` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:498` | `write` | 10 (3/6/1) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `resolve_review_thread` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:580` | `write` | 2 (1/1/0) | Y | WP | WP | — |
| `github-mcp-server` | `unresolve_review_thread` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:641` | `write` | 1 (0/1/0) | Y | WP | WP | — |
| `github-mcp-server` | `add_pull_request_review_comment_reaction` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:683` | `write` | 4 (1/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `remove_pull_request_review_comment_reaction` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:753` | `write` | 4 (0/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `hide_pull_request_review_comment` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:816` | `write` | 4 (1/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `unhide_pull_request_review_comment` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:821` | `write` | 3 (0/3/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `hide_pull_request_review` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:826` | `write` | 5 (1/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `unhide_pull_request_review` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests_granular.go:831` | `write` | 4 (0/4/0) | N | WP | WP | `minimum`, `x-mcp-header` |
| `github-mcp-server` | `search_users` | `extbench-src/github_github-mcp-server/pkg/github/search.go:487` | `read` | 5 (3/1/1) | N | D/A | D/A | `maximum`, `minimum` |
| `github-mcp-server` | `search_orgs` | `extbench-src/github_github-mcp-server/pkg/github/search.go:530` | `read` | 5 (3/1/1) | N | D/A | D/A | `maximum`, `minimum` |
