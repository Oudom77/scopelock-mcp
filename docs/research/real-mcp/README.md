# Real MCP Server Inventory for Automatic Onboarding

Status: **rework round 2 (final) — complete** (revised rules, explicit optional presence semantics, external/public content-sink classification, separate host-FS canonicalisation accounting, destructive-tool scoping notes, and L3 primitive consistency frozen in §1; every headline, table, and tool row verified by [`calc.py`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/calc.py)).

This study measures how realistic automatic tool profiling is for ScopeLock on established, real-world MCP servers, and how many tools achieve **meaningful authorization protection** rather than merely passing schema validation. All upstream repositories under `extbench-src/` are inspected statically (read-only); no upstream code is executed, installed, or built.

---

## 1. Deterministic Schema-to-Primitive & Authorization-Strength Rules (Pre-Registered)

These rules incorporate rework-round-1 fixes (strict two-sided numeric bounds, consistent polymorphic-union rejection, explicit effect-class boundaries, runtime wire-schema accounting, existing `passthrough`/`forbidden` capabilities) and rework-round-2 fixes (explicit optional presence semantics, free-text content counted as security-relevant on external/public write sinks, `MP` explicitly defined as *argument-scopable* rather than *safe to auto-grant*, gateway host-FS canonicalisation split out of plain `MP`, uncapped numbers classed `PERMISSIVE`, and `git_ref` vs. `exact` consistency across equivalent fields).

### 1.1 ScopeLock Primitive and Profile Baseline

- **Existing constrained primitives (`existing`)** — registered in [`internal/primitive/primitive.go`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/primitive/primitive.go#L93-L103) and bound by [`internal/profile/profile.go`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/profile/profile.go#L315-L386):
  - `cidr`: literal IPv4/IPv6 address against masked CIDR prefixes (no `/0`).
  - `int_set`: non-empty JSON integer array (1..64 elements) or scalar integer (`type: "int"`), strictly in `1..65535`.
  - `id_set`: single lowercase identifier matching `[a-z0-9][a-z0-9_-]{0,63}`.
  - `repo`: composite of two required string fields `(owner, repo)` matched against `owner/name` or `owner/*`.
  - `path_prefix`: case-sensitive **relative** POSIX path (printable ASCII `0x20..0x7e`, no leading/trailing `/`, no `.`/`..`/`\`/`%`, ≤1024 B, ≤32 segments; does **not** special-case `.git` or support negative exclusions).
  - `git_ref`: `refs/heads/<name>`, `refs/tags/<name>`, 40-hex commit SHA, or absent optional arg (canonical `"default"`, rejected unless the grant explicitly includes `"default"` — [`internal/primitive/git_ref.go:93-112`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/internal/primitive/git_ref.go#L93-L112)). Rejects bare branch names (e.g., `"main"`), revspecs (`HEAD~1`), sentinels (`"current"`, `"all"`), ranges (`a..b`), and explicit JSON `null`.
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
  - **Explicit optional presence semantics (`optional/nested`)**: For every optional constrained argument in Core v2 (and nullable wrappers `anyOf: [T, null]`), **`absent` (and `null`) is allowed ONLY if the grant explicitly lists `absent` (or `null`)** — generalizing existing v1 `git_ref`'s `"default"` sentinel to all optional constrained primitives. Without this presence rule, omitting an optional argument triggers the server default and escapes the value constraint.
  - `number`: grant-constrainable numeric range / discrete set primitive (arbitrary ints outside `1..65535`, signed/zero ints, floats). Counts as `RESTRICTIVE` **only** when a finite two-sided grant cap meaningfully bounds a resource, budget, TTL, or geographic area.
  - `bool`: grant-constrainable boolean primitive (can pin `true` or `false` per grant; paired with the presence rule so omitting an optional boolean cannot escape a pin).
  - `list`: subset / element-wise / size-bounded list primitive (arrays of strings, numbers, enums, paths, IDs, or nested records) plus nested `passthrough` for content-only arrays of objects.
  - `path (fs)`: canonicalized OS filesystem path primitive supporting absolute paths (leading `/`), explicitly requiring lexical normalization, `..`/NUL/control rejection, **symlink-free resolution against the server's host filesystem**, and host case-sensitivity enforcement. Because a remote/decoupled gateway cannot canonicalise symlinks without access to the server's filesystem, tools depending on `path (fs)` are reported in a **separate column** (`MP (v2, FS-canon)`), **not** in the plain `MP` count.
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

### 1.4 Schema Shape -> Primitive Mapping Table (Revised — M1, M2, L3)

| Schema Shape (Runtime Structural JSON Schema Only) | Class | Proposed Primitive | Grant-Constrainable Tier (`existing` vs `v2`) | Notes |
|---|---|---|---|---|
| `type: "string"` with `enum` (1..64 strings) or `const` | `AUTO` | `enum` | `existing` if required; `v2` if optional or >64 values | Optional static `enum` can use `passthrough` today (non-attenuatable). |
| `type: "boolean"` | `AUTO` | `bool` | `v2` | `passthrough(bool)` exists today but cannot pin `true`/`false`. |
| `type: "integer"` or `"number"` with **both** lower and meaningful upper bounds (`minimum`/`exclusiveMinimum` **and** `maximum`/`exclusiveMaximum`, excluding JS technical cap `Number.MAX_SAFE_INTEGER = 9007199254740991`), or numeric `enum` | `AUTO` | `number` | `v2` | One-sided bounds (`minimum: 1` alone) or `MAX_SAFE_INTEGER` do not define an authorization range and classify as `LABEL` (M1). |
| `type: "string"`, `format: "uri"` / `"uri-reference"` / `"iri"` | `AUTO` | `path (url)` | `v2` | Standard URL format. |
| `type: "string"`, `format: "hostname"` / `"idn-hostname"` | `AUTO` | `hostname` | `existing` if required; `v2` if optional | Standard DNS hostname format. |
| `type: "string"`, `format: "ipv4"` / `"ipv6"` | `AUTO` | `cidr` | `existing` if required; `v2` if optional | Standard IP literal format. |
| `type: "string"`, `format: "email"` / `"idn-email"` | `AUTO` | `email/domain` | `v2` | Standard email format. |
| `type: "string"`, `format: "date"` / `"date-time"` / `"time"` | `AUTO` | `time_window` | `v2` | Standard temporal format. |
| `type: "string"`, `format: "uuid"` | `AUTO` | `id_set` / `exact` | `existing` if required; `v2` if optional | Lowercase UUID -> `id_set`; mixed-case -> `exact`. |
| `type: "array"`, `items` is an `AUTO` scalar (`enum`, `bool`, two-sided bounded `number`, formatted `string`) | `AUTO` | `list` (or `int_set` if req int `1..65535`, ≤64 items) | `v2` (`existing` for `int_set`) | Homogeneous list of schema-typed elements. |
| `type: "integer"` or `"number"` unbounded or one-sided bounded (incl. `minimum: 1` alone or `MAX_SAFE_INTEGER`) | `LABEL` | `number` | `v2` | Cannot distinguish opaque IDs, pagination, limits, or coordinates from schema alone. |
| Plain `type: "string"` — repo-relative POSIX path | `LABEL` | `path_prefix` | `existing` if required; `v2` if optional (or default `"/"`) | Consistent across all GitHub repo paths. |
| Plain `type: "string"` — local OS filesystem path (accepts leading `/`) | `LABEL` | `path (fs)` | `v2` | Requires gateway host-FS canonicalisation (reported in separate `MP (v2, FS-canon)` column), unless wrapped behind a fixed-root relative-path adapter. |
| Plain `type: "string"` — URL / URI / origin | `LABEL` | `path (url)` | `v2` | Component-wise URL primitive required. |
| Plain `type: "string"` pair `(owner, repo)` — repository selector | `LABEL` | `repo` | `existing` if both required; `v2` if optional | Existing `repo` composite requires both fields. |
| Plain `type: "string"` — strictly 40-hex commit/blob SHA or strictly qualified `refs/heads/<n>` / `refs/tags/<n>` | `LABEL` | `git_ref` | `existing` if non-nullable; `v2` if nullable (`anyOf: [string, null]`) | **L3 consistency:** strictly commit/blob SHA fields (`git/git_branch.{contains,not_contains}` [nullable `v2`], `create_or_update_file.sha`, `get_file_contents.{ref,sha}`, `pull_request_artifact_write.commit_oid`, `expectedHeadSha`/`expected_head_sha`, `commitID`/`commit_id`) use `git_ref`. |
| Plain `type: "string"` — bare Git branch/tag/SHA, revspec, sentinel-accepting OID (`"current"`/`"all"`), or exact ID/key/name/channel/table/timezone/cursor | `LABEL` | `id_set` (strict `[a-z0-9][a-z0-9_-]{0,63}`) or `exact` | `existing` if required; `v2` if optional | **L3 consistency:** all fields accepting bare branch/tag names (`github-mcp-server/get_file_blame.ref`, `github-mcp-server/list_commits.sha`, `github-archived/list_commits.sha`, `github-mcp-server/get_commit.sha`, `branch`, `from_branch`, `base`, `head`, `base_branch`, `target`, `revision`) or sentinel strings (`pull_request_artifact_read.commit_oid`, which accepts `"current"` and `"all"` in addition to a commit OID) use `exact`, because `git_ref` rejects bare names and sentinels. |
| Plain `type: "string"` — closed enum omitted from schema | `LABEL` | `enum` | `existing` if required & ≤64; `v2` if optional | Needs human/doc enum extraction. |
| Plain `type: "string"` — date / timestamp / time | `LABEL` | `time_window` | `v2` | Temporal filter without schema `format`. |
| `type: "array"` of plain `string` — bindable targets (paths, names, labels, users) | `LABEL` | `list` | `v2` | Element-wise + size bounds. |
| Closed `type: "object"` (or `array` thereof) whose sub-fields are all `AUTO`/`LABEL` | `LABEL` | `nested` / `list` | `v2` | Every sub-field must be faithfully bindable. |
| Pure nullable wrapper (`anyOf: [T, {type: "null"}]` or `type: [T, "null"]`) | Same as `T` | Same as `T` | `v2` if bindable; `none` if `UNSUPPORTED` | Explicit `null` rejected by v1 primitives (`git_ref` included). |
| Polymorphic multi-type union (`oneOf`/`anyOf` of distinct non-null types, e.g., `string \| array<string>`, `string \| object`, `string \| number \| boolean`) | `UNSUPPORTED` | `none` | `none` | Consistently `UNSUPPORTED` (M2: includes `redis/delete.key`, `update_issue_assignees`, `update_issue_labels`, `issue_write.issue_fields`). |
| Plain `type: "string"` / `array` / open `object` — free-form text/body/content/message/title/rationale/observations, arbitrary SQL, search DSL, glob/regex, JS/code/shell, CSS selector, open map, or closed object with any `UNSUPPORTED` sub-field | `UNSUPPORTED` | `none` | `none` | No faithful authorization primitive exists. |

### 1.5 Explicit Effect-Class Rules (M4)

Every tool is assigned to exactly one effect class using fixed recipient/mutation boundaries:

- **`exec`**: Executes caller-supplied arbitrary code, scripts, or OS commands (`puppeteer/puppeteer_evaluate`).
- **`external-communication`**: Either (a) transmits a message, reply, or reaction to an **external human/channel recipient** (`slack/{slack_post_message, slack_reply_to_thread, slack_add_reaction}`), or (b) initiates an **outbound HTTP request or browser navigation to a caller-specified arbitrary origin** (`fetch/fetch`, `everything/gzip-file-as-resource`, `puppeteer/puppeteer_navigate`, `everything/trigger-url-elicitation`).
  - *Explicit boundaries*: MCP client-facing protocol callbacks (`everything/trigger-sampling-request*`, `trigger-event`, `trigger-log-messages`, `trigger-list-changed`, `trigger-resource-update`) are classified as `write` (when mutating server task/timer/event state or triggering client LLM generation) or `read` (pure protocol notification triggers without persistent state mutation), not `external-communication` (noting `trigger-event`'s opt-in principal-scoped webhook delivery in §5 and counting its free-text `message` as security-relevant below). Fixed-API read-only searches (`brave-search`, `gdrive/search`, `google-maps`, GitHub `search_*`) are `read` (query-string exfiltration risk is tracked in §5). GitHub repo/issue/PR mutations are `write` (and their free-text content sinks are classified as security-relevant below).
- **`write`**: Mutates persistent or session state in local storage, the configured backend, browser DOM, or server task/subscription state.
- **`read`**: Observes local or configured-backend state without mutating state, executing code, or contacting caller-chosen external origins.

### 1.6 Authorization-Strength Rubric (Updated for Round 2)

Schema bindability alone overstates security because a binding can be vacuous (`passthrough`), unscoped (opaque IDs with no repo/owner boundary), omission-bypassable (server defaults when optional arguments are omitted), content-exfiltrating (free-text payloads sent to external/public sinks), or host-state-dependent (symlink canonicalisation). We classify every argument and every tool by **authorization strength**, evaluated for **today's ScopeLock core (`today`)** and **after proposed Core v2 (`v2`)**:

#### Per-Argument Attributes
1. **`security_relevant` (`true` | `false`)**:
   - **`true`**:
     - Chooses **WHAT** is acted on (target repo/owner/org, path/dir, URL/URI, channel/user/recipient/assignee/reviewer, branch/ref/tag/commit, table/key/entity/relation, issue/PR/comment/review/thread/artifact ID, SQL/search query, JS script, CSS selector, multi-operation `method`/`event`/`state`/`status`/`classifier`/`merge_method`, or launch options);
     - Controls **HOW MUCH** destructive/external effect occurs (`dryRun`, `fast_forward_only`, `allow_symlink_write`, `private`, `replace_parent`, `allowDangerous`, `expireSeconds`, `maxTokens`, numeric operands/coordinates); OR
     - **(Round-2 rule — content sinks):** Carries **free-text content whose harm is the text itself** on **external-communication tools** (`slack_post_message.text`, `slack_reply_to_thread.text`, `trigger-url-elicitation.message`), **webhook/event sinks** (`everything/trigger-event.message`), or **publicly visible / code-repository write sinks** (`github-*/create_or_update_file.content`, `github-*/{create_issue, update_issue, create_pull_request, update_pull_request, update_issue_title, update_issue_body, update_pull_request_title, update_pull_request_body, add_issue_comment, update_issue_comment, issue_write, create_pull_request_review, pull_request_review_write, submit_pending_pull_request_review, add_comment_to_pending_review, add_reply_to_pull_request_comment, add_pull_request_review_comment, issue_artifact_write, pull_request_artifact_write, update_issue_type, update_issue_state}.{title, body, rationale}`). Because `passthrough(string)` cannot restrict arbitrary exfiltration, workflow injection, or social-engineering text, these content arguments are `PERMISSIVE`, downgrading every such sink to **`WEAKLY PROTECTED`** (or `DENY/APPROVAL ONLY` if another arg is unsupported) regardless of target restriction.
   - **`false`**: Local-only storage payloads (`filesystem/{write_file, append_file, edit_file}.{content, edits}`, `git/git_commit.message`, `redis/set.value`, `sqlite/append_insight.insight`), commit-message metadata on non-content writes (`delete_file.message`, `merge_pull_request.{commit_title, commit_message}`, `push_files.message`), private-repo description (`create_repository.description` when `private: true` is pinned; noted in §5 if `private: false` were granted), and **formatting / pagination / read-window / display** options (`page`, `perPage`, `cursor`, `after`, `sort`, `order`, `direction`, read-projection `fields`, `detail`, `minimal_output`, `context_lines`, `head`, `tail`, `start_line`, `end_line`, `depth`, `pattern`/`excludePatterns` inside a `filesystem` `path`, read-only `limit`/`observationLimit`/`max_count`/`count`/`offset`, `max_length`/`start_index`/`raw`/`timeout_ms`, screenshot `name`/`width`/`height`/`encoded`, `outputType`, `includeImage`, `repeat`, `duration`/`steps`, `autoInit`, `draft`, `maintainer_can_modify`, diff-line comment placement `side`/`line`/`startLine`/`subjectType`, `confidence`/`is_suggestion`, Maps `mode`).
2. **`auth_strength` (evaluated separately for `today` and `v2`)**:
   - **`RESTRICTIVE`**: Grant-constrainable binding that limits the target, resource, recipient, scope, operation, or bounded amount to a user-chosen allowlist, canonicalized subtree, enum subset, boolean pin, or **finite two-sided numeric cap** (e.g., TTL `expireSeconds`, budget `maxTokens`, search `radius`, geographic bounding box `latitude`/`longitude`).
     - **(Round-2 rule — uncapped numbers):** Numbers with **no meaningful authorization cap** (e.g., arbitrary arithmetic operands `everything/get-sum.{a,b}` and calendar-math offsets `time/get_time_ago.{days,hours,minutes,seconds}_ago`) or read-window slicing (`get_file_blame.{start_line,end_line}`) are **`PERMISSIVE`**, never `RESTRICTIVE`.
     - **(Round-2 rule — optional presence):** A restriction on an optional `security_relevant` argument does **not** count if omitting it falls back to a server default that escapes the restriction. Today (`v1`), only `git_ref` enforces explicit presence (`"default"`); all other optional constrained arguments are `PERMISSIVE` (or `UNSUPPORTED`) today. In Core `v2`, optional `RESTRICTIVE` arguments rely explicitly on **v2 presence semantics** (`absent` is rejected unless the grant explicitly lists `absent`).
   - **`OPAQUE`**: Exact allowlist of opaque identifiers (GraphQL node IDs `threadID`/`threadId`, global numeric DB IDs `sub_issue_id`/`after_id`/`before_id`, Google `place_id`, Slack `thread_ts`/`timestamp`, or numeric sub-item IDs `issue_number`/`pull_number`/`comment_id`/`reaction_id`/`review_id`/`artifact_number`/`milestone`/`duplicate_of`/`resourceId`) that does not by itself express a human-meaningful repo, folder, or owner boundary.
   - **`PERMISSIVE`**: Any/free-text `passthrough`, unbounded `passthrough(int)`, uncapped `number`, unpinnable `passthrough(bool)`, optional non-`git_ref` arg in `today`, or non-security formatting/pagination binding. Harmless for `security_relevant: false`, but makes a tool **`WEAKLY PROTECTED`** when attached to any `security_relevant: true` argument.
   - **`UNSUPPORTED`**: Cannot be bound at all in that tier (in `today`: non-int arrays, nested objects, floats, explicit-null `anyOf`, `oneOf`, absolute `path (fs)`, full `path (url)`, raw SQL, JS, CSS selectors, search DSLs; in `v2`: raw SQL, JS, CSS selectors, search DSLs, open objects, polymorphic unions, and unbindable nested target arrays such as `push_files.files`).

#### Per-Tool Protection Classes (Evaluated Separately for `today` and `v2`)
> **Important definition (`MP` = *argument-scopable*, NOT *safe to auto-grant*):** Across all tables in this report, `MEANINGFULLY PROTECTED` and `MP (FS-CANON ONLY)` measure **whether ScopeLock arguments can strictly scope the tool's target/operation** — they do **not** mean a destructive tool is safe to auto-grant without human approval. Every destructive tool (permanent deletion, removal, reset, merge, or destructive overwrite — tagged `"destructive": true` in `servers.json` and marked `†` in §7) is governed by **deny or per-call human approval** in §5 regardless of its protection class.

- **Zero-argument tools** are never counted as argument-protected:
  - **`ZERO-ARG READ`**: Zero-argument read of the server's own configured scope (op-level allow/deny only).
  - **`ZERO-ARG WRITE`**: Zero-argument state mutation / session toggle / elicitation trigger (op-level allow/deny only).
- **Tools with ≥1 argument**:
  - **`MEANINGFULLY PROTECTED` (plain)**: Every argument is bindable in that tier (zero `UNSUPPORTED`), at least one `security_relevant` argument exists and **every** `security_relevant` argument is **`RESTRICTIVE`**, **no gateway host-FS canonicalisation** is required, and **no known bypass** applies. Under Core `v2`, plain `MP` is reported as a **range (`strict–with-presence`)**:
    - **`MP (v2, strict)`**: Every `security_relevant` argument is required (or v1 `git_ref`, which already enforces `"default"`), so protection holds unconditionally without the v2 optional presence rule.
    - **`MP (v2, +pres)`**: Has ≥1 optional non-`git_ref` `security_relevant` argument whose omission escapes to a server default; **`WEAK` (or `D/A`) today**, and reaches `MP` in Core `v2` **only** under Core v2's explicit-`absent` presence rule (`absent` allowed only if explicitly listed in the grant).
  - **`MP (FS-CANON ONLY)` (separate column — NOT in plain `MP`)**: `filesystem` and `git` tools that satisfy the `v2` `MP` criteria **only if the gateway can canonicalise paths (including symlinks and host case-sensitivity) against the server's filesystem**. Reported in its own column (`MP (v2, FS-canon)`), separate from plain `MP`.
  - **`WEAKLY PROTECTED`**: Every argument is bindable in that tier (zero `UNSUPPORTED`) and no bypass completely defeats execution, **but** at least one `security_relevant` argument is only **`OPAQUE`** or **`PERMISSIVE`** (including external/public free-text content sinks, uncapped numeric operands, or optional escaping args in `today`), or a read-only tool has no target-scoping argument at all. Reported with three sub-buckets: *(a) repo/channel-scoped + opaque item ID (or optional arg today)*, *(b) target-scoped + free-text content sink*, and *(c) unscoped / cross-repo / permissive-only*.
  - **`DENY/APPROVAL ONLY`**: At least one argument is **`UNSUPPORTED`** in that tier, **or** a known bypass defeats argument restriction (`fetch`, `gzip-file-as-resource`, `puppeteer_navigate`, `trigger-url-elicitation` via redirects/`data:`/`ALLOW_DANGEROUS`), **or** a mutating tool has zero target-scoping arguments (`sqlite/append_insight`).

#### Separate Metric: `LOADABLE TODAY`
- **`loadable_today`** (`true` | `false`): True **iff** (1) the tool's **actual runtime wire `inputSchema`** passes `ValidateAgainstSchema` / `checkSchemaKeywords` (`profile.go:545-645,701-752`) with **zero** rejected keywords (including runtime `x-mcp-header` injected by `AnnotateHeaderParams` on all 79 `github-mcp-server` tools with `owner`/`repo`, runtime `$schema` stamped by MCP TS SDK v2 on all `filesystem`/`memory`/`everything` tools and by `zodToJsonSchema` on all `github-archived` tools), **AND** (2) every required property can be bound by `profile.go` today (optional unbindable properties such as `puppeteer_navigate.launchOptions` can be disabled via `bind: "forbidden"`).

---

## 2. Scope, Source Provenance, and Runtime Wire Schema Accounting

All upstream repositories under `extbench-src/` were inspected statically (read-only); no upstream code was executed, installed, or built.

| Source Repository | Commit SHA | Coverage |
|---|---|---|
| `extbench-src/modelcontextprotocol_servers` (`src/{filesystem,git,fetch,memory,time,everything}`) | `27190e142ff46b7795382ebdb54bff916d751726` | Full (6 servers, 71 tools) |
| `extbench-src/modelcontextprotocol_servers-archived` (`src/{postgres,sqlite,slack,github,gdrive,puppeteer,redis,brave-search,google-maps}`) | `9be4674d1ddf8c469e6461a27a337eeb65f76c2e` | Full (9 servers, 62 tools) |
| `extbench-src/github_github-mcp-server` (`pkg/github/`) | `f93e28a5369e3519df8a5edbad0cb7e1df10a76b` | Full on `repos` (21), `issues` (34), `pull_requests` (30), and remaining search tools in `users`/`orgs` (2) = **87 tools**; remaining **72 tool registrations** across 18 local toolsets counted by toolset; 2 remote-only toolsets = **not determined** |

**Total inventoried in [`servers.json`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json):** **220 tools** and **806 arguments** across 16 servers (plus 72 counted-only local registrations in `github-mcp-server`).

### Runtime Wire Schema Methodology (H1)

Every tool record in `servers.json` reconstructs the **actual runtime wire `inputSchema`** returned by `tools/list`:

1. **`github-mcp-server` (87 tools):** Base schemas are loaded verbatim from `pkg/github/__toolsnaps__/*.snap` — including all 7 feature-flagged tools (`*_ff_*.snap`). We then apply the server's runtime `AnnotateHeaderParams` pass (`pkg/inventory/server_tool.go:243,279,312-343`, verified by `pkg/github/header_params_test.go:17-48`), which stamps `"x-mcp-header": "owner"` / `"repo"` on **79 of 87** covered tools (omitted only on the 6 search tools without `owner`/`repo` and the 2 granular `resolve_review_thread`/`unresolve_review_thread` tools).
2. **`filesystem` (18), `memory` (9), `everything` (25):** MCP TypeScript SDK v2 + Zod v4 stamps `"$schema": "https://json-schema.org/draft/2020-12/schema"` on every registered tool and emits `"maximum": 9007199254740991` (`Number.MAX_SAFE_INTEGER`) on `.int()` fields — verified against upstream wire-schema tests (`src/filesystem/__tests__/server-tools.test.ts:195-325`, `src/memory/__tests__/tools.test.ts:50-160`, `src/everything/__tests__/surface.test.ts:430-719`).
3. **`github-archived` (26 tools):** Uses `zod-to-json-schema@^3.23.5` (`src/github/index.ts:9`), stamping `"$schema": "http://json-schema.org/draft-07/schema#"` and `"additionalProperties": false` on all 26 tools.
4. **`git` (15 tools):** Loaded directly from the checked-in wire snapshot `src/git/tests/snapshots/list_tools.json`.
5. **Remaining 10 servers:** Schemas are declared directly as JSON Schema objects in TypeScript (`postgres`, `slack`, `gdrive`, `puppeteer`, `redis`, `brave-search`, `google-maps`) or Python Pydantic/JSON Schema (`fetch`, `time`, `sqlite`).

---

## 3. Inventory Counts

Every headline, table, and per-tool row in this document is computed from [`servers.json`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json) and mechanically asserted by [`calc.py`](file:///home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/calc.py).

### 3.1 Headline Comparison: Round 1 (`80253a3`) vs. Round 2 (Final)

Splitting out gateway host-FS canonicalisation (`filesystem`/`git`), enforcing explicit optional presence semantics, counting free-text content on external/public write sinks as security-relevant, and treating uncapped numbers as `PERMISSIVE` tightens the meaningful-protection numbers substantially:

<!-- TABLE:HEADLINE_SUMMARY -->
| Metric | Round 1 (`80253a3`) | Rework 2 (`today`) | Rework 2 (Core `v2`) | What Changed in Round 2 |
|---|---:|---:|---:|---|
| **Tools / Arguments** | 220 / 806 | 220 / 806 | 220 / 806 | Same corpus (16 servers) |
| **Schema-only `AUTO` args** | 157 (19.5%) | 157 (19.5%) | 157 (19.5%) | Unchanged (`92 enum + 29 number + 25 bool + 8 list + 3 url`) |
| **`LABEL` args** | 539 (66.9%) | 539 (66.9%) | 539 (66.9%) | L3: `git_branch.{contains,not_contains}` -> `git_ref` (`v2`); `get_file_blame.ref` -> `exact` (`v2`) |
| **`UNSUPPORTED` args** | 110 (13.6%) | 110 (13.6%) | 110 (13.6%) | Unchanged |
| **Arg strength: `RESTRICTIVE`** | 275 / 435 *(today / v2)* | 274 (34.0%) | 427 (53.0%) | Uncapped numbers (`get-sum`, `get_time_ago`) + `get_file_blame.{start,end}_line` -> `PERMISSIVE`; `get_file_blame.ref` -> optional `exact` |
| **Arg strength: `OPAQUE`** | 6 / 101 *(today / v2)* | 6 (0.7%) | 101 (12.5%) | Unchanged |
| **Arg strength: `PERMISSIVE`** | 391 / 221 *(today / v2)* | 392 (48.6%) | 229 (28.4%) | Absorbed uncapped numbers + read-window lines + `get_file_blame.ref` (today) |
| **Arg strength: `UNSUPPORTED`** | 134 / 49 *(today / v2)* | 134 (16.6%) | 49 (6.1%) | Unchanged |
| **Tools `MEANINGFULLY PROTECTED` (plain)** | 20 (9.1%) / 87 (39.5%) | **17 (7.7%)** | **25–47 (11.4%–21.4%)** | Excludes 32 FS-canon tools (`filesystem`/`git`); downgrades 6 free-text content sinks & 2 uncapped-number tools; splits `v2` into `25` strict + `22` conditional on v2 presence rule (`absent` denied unless granted). `MP` = *scopable*, not safe to auto-grant (includes 2 destructive today, 4–5 in plain `v2`). |
| **Tools `MP (FS-CANON ONLY)` (gateway host-FS req.)** | *(lumped into 87)* | 0 (0.0%) | **32 (14.5%)** | `filesystem` (17) + `git` (15): `26` without omission-escape + `6` also needing v2 presence rule (`7` destructive). Separate from plain `MP`; upper bound if BOTH presence rule & host-FS canonicalisation hold = **79 (35.9%)**. |
| **Tools `WEAKLY PROTECTED`** | 84 (38.2%) / 73 (33.2%) | **87 (39.5%)** | **81 (36.8%)** | `today`: 67 repo/chan + 4 content sinks + 16 unscoped; `v2`: 59 repo/chan + 5 content sinks + 17 unscoped (+8 from content sinks & uncapped numbers). |
| **Tools `DENY/APPROVAL ONLY`** | 105 (47.7%) / 49 (22.3%) | **105 (47.7%)** | **49 (22.3%)** | Unchanged (`v2`: 44 unbindable args + 4 URL/browser bypasses + 1 zero-scope mutator). |
| **Zero-arg tools (`ZERO-ARG READ` / `WRITE`)** | 6 / 5 (5.0%) | **6 / 5** (5.0%) | **6 / 5** (5.0%) | Op-level allow/deny only; never counted as argument-protected. |
| **Schema-keyword-blocked (`checkSchemaKeywords`)** | 182 (82.7%) | **182 (82.7%)** | *(needs parser relaxation)* | Unchanged (`x-mcp-header` 80, `$schema` 78, `minimum` 78, `default` 37, `maximum` 34). |
| **`LOADABLE TODAY` (runtime wire schema + `profile.go`)** | 35 (15.9%) | **35 (15.9%)** | — | Unchanged (`3` MP, `8` WP, `23` D/A, `1` 0-arg). |
| **`LOADABLE TODAY` AND `MEANINGFULLY PROTECTED`** | 4 (1.8%) | **3 (1.4%)** | — | `slack_post_message` downgraded to `WEAK`; remaining 3 (`sqlite/describe_table`, `slack/slack_get_user_profile`, `redis/get`) are all read-only. |

### 3.2 Per-Server Authorization Strength and Loadability

<!-- TABLE:PROTECTION_BY_SERVER -->
| Server | Tools | Args | MP (today) | WP (today) | D/A (today) | 0R/0W | MP (v2, strict) | MP (v2, +pres) | MP (v2, FS-canon) | WP (v2) | D/A (v2) | Loadable | Loadable+MP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `filesystem` | 18 | 32 | 0 | 0 | 17 | 1/0 | 0 | 0 | 17 | 0 | 0 | 0 | 0 |
| `git` | 15 | 35 | 0 | 0 | 15 | 0/0 | 0 | 0 | 15 | 0 | 0 | 6 | 0 |
| `memory` | 9 | 13 | 0 | 0 | 9 | 0/0 | 4 | 1 | 0 | 0 | 4 | 0 | 0 |
| `fetch` | 1 | 5 | 0 | 0 | 1 | 0/0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| `time` | 3 | 10 | 0 | 2 | 1 | 0/0 | 0 | 2 | 0 | 1 | 0 | 0 | 0 |
| `everything` | 25 | 31 | 4 | 4 | 8 | 4/5 | 5 | 0 | 0 | 6 | 5 | 0 | 0 |
| `postgres` | 1 | 1 | 0 | 0 | 1 | 0/0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| `sqlite` | 6 | 5 | 1 | 0 | 4 | 1/0 | 1 | 0 | 0 | 0 | 4 | 6 | 1 |
| `slack` | 8 | 17 | 2 | 6 | 0 | 0/0 | 2 | 0 | 0 | 6 | 0 | 5 | 1 |
| `gdrive` | 1 | 1 | 0 | 0 | 1 | 0/0 | 0 | 0 | 0 | 0 | 1 | 1 | 0 |
| `puppeteer` | 7 | 15 | 0 | 0 | 7 | 0/0 | 0 | 0 | 0 | 0 | 7 | 7 | 0 |
| `redis` | 4 | 6 | 1 | 1 | 2 | 0/0 | 1 | 1 | 0 | 0 | 2 | 3 | 1 |
| `brave-search` | 2 | 5 | 0 | 0 | 2 | 0/0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| `google-maps` | 7 | 14 | 0 | 1 | 6 | 0/0 | 2 | 0 | 0 | 1 | 4 | 4 | 0 |
| `github-archived` | 26 | 130 | 0 | 17 | 9 | 0/0 | 0 | 7 | 0 | 13 | 6 | 0 | 0 |
| `github-mcp-server` | 87 | 486 | 9 | 56 | 22 | 0/0 | 10 | 11 | 0 | 54 | 12 | 2 | 0 |
| **TOTAL** | **220** | **806** | **17** | **87** | **105** | **6/5** | **25** | **22** | **32** | **81** | **49** | **35** | **3** |

*Legend & Footnotes:*
- `MP (v2, strict)` (**25**): plain `MEANINGFULLY PROTECTED` in Core `v2` with no optional omission-escape and no gateway host-FS canonicalisation.
- `MP (v2, +pres)` (**22**): additional plain `MP` tools that are `WEAK` (or `D/A`) today and reach `MP` in `v2` **only under the v2 presence rule** (`absent` allowed only if explicitly listed in the grant). Plain `MP` range = **`25–47` (`11.4%–21.4%`)**.
- `MP (v2, FS-canon)` (**32**): `filesystem` (17) + `git` (15) — **MP only if the gateway can canonicalise paths against the server's filesystem** (`26` without omission-escape + `6` also needing the v2 presence rule: `filesystem/edit_file`, `git/{git_diff_summary, git_log, git_create_branch, git_merge, git_branch}`). Not included in the plain `MP` count.
- **Destructive-tool rule (`MP` = *scopable*, NOT *safe to auto-grant*):** `MP` includes **2** destructive tools today (`github-mcp-server/{delete_repository, delete_file}` -> `15` non-destructive), **4–5** destructive tools in plain `v2` (`delete_repository`, `delete_file`, `memory/{delete_entities, delete_relations}`, plus `redis/set` under `+pres` -> `21–42` non-destructive), and **7** destructive tools in `MP (v2, FS-canon)` (`filesystem/{delete_file, delete_directory, write_file, edit_file, move_file}`, `git/{git_reset, git_merge}`). Every destructive tool still requires **deny or per-call human approval** in §5.
- Note that 2 of the 35 `Loadable` tools (`puppeteer/puppeteer_navigate` and `google-maps/maps_search_places`) require disabling an optional `object` property (`launchOptions`, `location`) via `bind: "forbidden"`, and both are `DENY/APPROVAL ONLY`.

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
| `github-mcp-server` | 87 | 486 | 110 | 331 | 45 | 203 | 238 | 45 | 51 | 0 | 85 |
| **TOTAL** | **220** | **806** | **157** | **539** | **110** | **283** | **413** | **110** | **131** | **4** | **182** |

*Note:* Only **4 non-zero-arg tools** out of 220 (1.8%) are schema-only `AUTO`-bindable (`everything/{get-annotated-message, get-structured-content, trigger-list-changed, trigger-long-running-operation}` — all 4 are toy test tools in the `everything` server; zero production tools are schema-only `AUTO`-bindable).

### 3.4 Sensitivity Slices (Controlling for `github-mcp-server` Dominance — M8)

`github-mcp-server` accounts for 87/220 tools (39.5%) and 486/806 arguments (60.3%), including 36 feature-flagged granular issue/PR tools (`pkg/github/tools.go:394-431`). Reporting plain `MP` as a strict–conditional range (`without presence rule` – `with v2 presence rule`) alongside the separate `MP (v2, FS-canon)` column shows that plain meaningful protection remains modest across every slice (`11.4%–21.4%` overall; `11.3%–19.5%` on the 15 reference servers), while host-FS canonicalisation accounts for an additional `14.5%` overall (`24.1%` on the 15 reference servers):

<!-- TABLE:SENSITIVITY_SLICES -->
| Slice | Tools | Args | AUTO | LABEL | UNSUP | MP (today) | MP (v2, plain) | MP (v2, FS-canon) | WP (v2) | D/A (v2) | Loadable (today) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All 16 servers | 220 | 806 | 157 (19.5%) | 539 (66.9%) | 110 (13.6%) | 17 (7.7%) | 25–47 (11.4%–21.4%) | 32 (14.5%) | 81 (36.8%) | 49 (22.3%) | 35 (3 MP) |
| Excl. 36 granular GH tools | 184 | 642 | 134 (20.9%) | 414 (64.5%) | 94 (14.6%) | 17 (9.2%) | 25–47 (13.6%–25.5%) | 32 (17.4%) | 48 (26.1%) | 46 (25.0%) | 33 (3 MP) |
| 15 reference servers | 133 | 320 | 47 (14.7%) | 208 (65.0%) | 65 (20.3%) | 8 (6.0%) | 15–26 (11.3%–19.5%) | 32 (24.1%) | 27 (20.3%) | 37 (27.8%) | 33 (3 MP) |

### 3.5 `github-mcp-server` Complete Toolset Accounting (`pkg/github/tools.go:224-433`)

`AllTools` registers **159 local tool entries** (158 unique names; `get_label` is registered once under `issues` at `labels.go:26` and once under `labels` at `labels.go:129`) across 23 local toolsets, plus 2 remote-only toolsets (`tools.go:181-194,596-601`).

#### Covered Toolsets (87 tools inventoried in full)

<!-- TABLE:GH_TOOLSETS -->
| Toolset | Tools | Args | AUTO | LABEL | UNSUP | MP (today) | MP (v2, plain) | WP (v2) | D/A (v2) | Loadable |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `repos` | 21 | 105 | 25 | 71 | 9 | 8 | 9–16 | 1 | 4 | 0 |
| `issues` | 34 | 195 | 39 | 140 | 16 | 1 | 1–4 | 25 | 5 | 0 |
| `pull_requests` | 30 | 176 | 40 | 118 | 18 | 0 | 0–1 | 28 | 1 | 2 |
| `users` | 1 | 5 | 3 | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| `orgs` | 1 | 5 | 3 | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| **Subtotal covered** | **87** | **486** | **110** | **331** | **45** | **9** | **10–21** | **54** | **12** | **2** |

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

### 3.6 Primitive Demand and Existing `passthrough`/`forbidden` Framing (M6, M7, L3)

Across all **696** bindable arguments (`157 AUTO + 539 LABEL`; the remaining 110 are `UNSUPPORTED`):

- **Exact `AUTO` breakdown (M7 — sums strictly to 157):** `enum` = **92** (58.6%), `number` (two-sided finite bounds) = **29** (18.5%), `bool` = **25** (15.9%), `list` (array of schema-declared enums) = **8** (5.1%), `path (url)` (`format: "uri"`) = **3** (1.9%). **Sum: `92 + 29 + 25 + 8 + 3 = 157`.**
- **Framing of Core v2 demand (M6):** Of the **413** `v2`-tier arguments, **159** are **non-security** formatting/pagination/read-window/display options (`91 number` including `page`/`perPage`/`limit`/`start_line`/`end_line`, `38 enum`, `15 bool`, `8 list`, `7 exact`; sum = `159`, plus `3` required non-security `existing` args = `162` total non-security bindable args). Existing `passthrough` (`profile.go:415-452`) already handles static `string`, `int`, and `bool` bounds on scalar non-security arguments (once `checkSchemaKeywords` admits their metadata keywords), and `bind: "forbidden"` disables optional fields. Only the **254 security-relevant `v2` arguments** actually require Core v2 primitives for authorization enforcement: `number` (106), `exact` (34 optional targets, incl. `get_file_blame.ref`), `path (fs)` (33), `enum` (27 optional enums), `list` (20 target lists), `bool` (10 security flags), `time_window` (8), `repo` (6 optional secondary pairs), `path (url)` (5), `git_ref` (2 nullable SHAs on `git_branch`), `path_prefix` (2 optional), and `nested` (1) — sum = **`254`** (`254 + 159 = 413`).

<!-- TABLE:PRIMITIVE_DEMAND -->
| Primitive | Total | Existing | Needs v2 (grant-attenuatable) | Security-Relevant | Non-Security | AUTO | LABEL |
|---|---:|---:|---:|---:|---:|---:|---:|
| `repo` | 198 | 192 | 6 | 198 | 0 | 0 | 198 |
| `number` | 197 | 0 | 197 | 106 | 91 | 29 | 168 |
| `enum` | 95 | 30 | 65 | 55 | 40 | 92 | 3 |
| `exact` | 82 | 41 | 41 | 74 | 8 | 0 | 82 |
| `path (fs)` | 33 | 0 | 33 | 33 | 0 | 0 | 33 |
| `list` | 28 | 0 | 28 | 20 | 8 | 8 | 20 |
| `bool` | 25 | 0 | 25 | 10 | 15 | 25 | 0 |
| `git_ref` | 14 | 12 | 2 | 14 | 0 | 0 | 14 |
| `path_prefix` | 9 | 7 | 2 | 9 | 0 | 0 | 9 |
| `time_window` | 8 | 0 | 8 | 8 | 0 | 0 | 8 |
| `path (url)` | 5 | 0 | 5 | 5 | 0 | 3 | 2 |
| `id_set` | 1 | 1 | 0 | 1 | 0 | 0 | 1 |
| `nested` | 1 | 0 | 1 | 1 | 0 | 0 | 1 |

*Check: `198 + 197 + 95 + 82 + 33 + 28 + 25 + 14 + 9 + 8 + 5 + 1 + 1 = 696` bindable args (`283 existing + 413 v2 = 696`; `157 AUTO + 539 LABEL = 696`; `+ 110 UNSUPPORTED = 806`).*

### 3.7 Effect Classes vs. Protection Strength (M4)

<!-- TABLE:EFFECT_CLASSES -->
| Effect Class | Total | MP (today) | WP (today) | D/A (today) | 0-Arg | MP (v2, plain) | MP (v2, FS-canon) | WP (v2) | D/A (v2) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `read` | 105 | 15 | 27 | 57 | 6 | 20–35 | 18 | 22 | 24 |
| `write` | 107 | 2 | 57 | 43 | 5 | 5–12 | 14 | 56 | 20 |
| `external-communication` | 7 | 0 | 3 | 4 | 0 | 0 | 0 | 3 | 4 |
| `exec` | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 |

- **Writes are overwhelmingly weakly protected or deny/approval:** Today only **2/107 write tools (1.9%)** are meaningfully target-scopable — and **both** are destructive (`github-mcp-server/{delete_repository, delete_file}`, neither loadable today, both requiring deny/approval in §5; **0/107** non-destructive writes are `MP` today). Even under Core `v2`, only **5–12/107 (4.7%–11.2%)** write tools are plain `MP` (plus **14/107 = 13.1%** `MP (FS-canon)` if the gateway can canonicalise paths against the server's filesystem); **56/107 (52.3%)** remain `WEAKLY PROTECTED` (opaque item IDs and/or publicly visible free-text content sinks) and **20/107 (18.7%)** remain `DENY/APPROVAL ONLY`.
- **Zero external-communication or exec tools achieve `MP`:** **0/7** `external-communication` tools reach `MP` either today or under Core `v2`: `slack_post_message` (`text`), `slack_reply_to_thread` (`thread_ts` + `text`), and `slack_add_reaction` (`timestamp`) are all `WEAKLY PROTECTED` (**3/7**), while `fetch`, `gzip-file-as-resource`, `trigger-url-elicitation`, and `puppeteer_navigate` (**4/7**) remain `DENY/APPROVAL ONLY`. The sole `exec` tool (`puppeteer_evaluate`) is `DENY/APPROVAL ONLY`.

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

### 4.1 The Only 3 Tools That Are BOTH `LOADABLE TODAY` and `MEANINGFULLY PROTECTED`

Out of 220 real-world MCP tools, **only 3/220 (1.4%)** can be loaded against their actual runtime wire schema in ScopeLock today **and** meaningfully restrict their target — and **all 3 are read-only** (`0/107` writes, `0/7` external-communication):

1. [`sqlite/describe_table`](file:///home/catcado/extbench-src/modelcontextprotocol_servers-archived/src/sqlite/src/mcp_server_sqlite/server.py#L140) (`read`): `table_name` constrained by `exact` allowlist. *(Constraining `table_name` to validated literal identifiers also neutralizes the upstream string-interpolated SQLi in `PRAGMA table_info(...)`.)*
2. [`slack/slack_get_user_profile`](file:///home/catcado/extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts#L168) (`read`): `user_id` constrained by `exact` allowlist.
3. [`redis/get`](file:///home/catcado/extbench-src/modelcontextprotocol_servers-archived/src/redis/src/index.ts#L78) (`read`): `key` constrained by `exact` allowlist.

The other **32 `LOADABLE TODAY` tools** break down as:
- **23 `DENY/APPROVAL ONLY`**: `git` (6 tools — `repo_path` cannot use relative `path_prefix`), `puppeteer` (7 tools — `selector`/`script` unbindable; `puppeteer_navigate` bypassable via redirects & `ALLOW_DANGEROUS`), `sqlite` (4 tools — raw SQL or zero-scope `append_insight`), `google-maps` (3 tools — free-text addresses/queries), `postgres/query` (raw SQL), `gdrive/search` (search DSL), `redis/list` (glob `pattern`).
- **8 `WEAKLY PROTECTED`**: `slack/slack_post_message` (channel-scoped + free-text exfiltration sink `text`), `slack/{slack_reply_to_thread, slack_add_reaction, slack_get_thread_replies}` (channel-scoped + opaque `thread_ts`/`timestamp` and `text`), `redis/set` (key-scoped + optional `expireSeconds` omission escapes TTL cap), `google-maps/maps_place_details` (unscoped opaque `place_id`), `github-mcp-server/{resolve_review_thread, unresolve_review_thread}` (unscoped opaque GraphQL `threadID`).
- **1 `ZERO-ARG READ`**: `sqlite/list_tables` (op-level allow/deny only).

The other **14 `MEANINGFULLY PROTECTED` (today) tools** are blocked from loading today solely by `checkSchemaKeywords` (`$schema`, `x-mcp-header`, `default`, `minimum`, `maximum`):
- `github-mcp-server` (9): `get_commit`, `list_branches`, `list_tags`, `get_tag`, `get_latest_release`, `get_release_by_tag`, `get_label`, plus 2 destructive† tools (`delete_repository`, `delete_file` — target-scopable, not safe to auto-grant).
- `everything` (4): `get-annotated-message`, `get-header-params`, `get-structured-content`, `trigger-list-changed`.
- `slack` (1): `slack_get_channel_history` (blocked only by `default: 10`).

### 4.2 Tools Requiring the Core v2 Optional Presence Rule (`absent` Denied Unless Granted)

Across all 220 tools, **22 plain `v2` tools** (plus **6 `MP (v2, FS-canon)` tools**) have optional `security_relevant` arguments (other than v1 `git_ref`, which already enforces `"default"`) where omitting the argument triggers a server default that escapes a value-only restriction. Every one of these is **`WEAK` or `D/A` today** and reaches `MP` (or `MP-FS`) in Core `v2` **only** under Core v2's explicit-`absent` presence rule:

- **Plain `MP (v2, +pres)` (22 tools):**
  - `memory/read_graph` (`entityTypes`: omitted reads the entire graph).
  - `redis/set` (`expireSeconds`: omitted sets no TTL; also destructive overwrite†).
  - `github-archived/create_repository` (`private`: omitted defaults to `false` [public] on GitHub REST API `POST /user/repos`!) and `github-mcp-server/create_repository` (`organization`: omitted creates in caller's personal account; `private`: defaults to `true` in `repositories.go:714`, but omission still relies on server default).
  - `github-archived/fork_repository` and `github-mcp-server/fork_repository` (`organization`: omitted forks into caller's personal account).
  - `github-archived/create_branch` and `github-mcp-server/create_branch` (`from_branch`: omitted branches from the repository's default branch).
  - `github-mcp-server/get_file_contents` (`path`: defaults to `"/"` = repo root, bypassing any subtree grant!) and `github-archived/get_file_contents` (`branch`: omitted reads the default branch).
  - `github-mcp-server/get_file_blame` (`ref`: omitted reads the default branch).
  - `github-archived/list_commits` (`sha`) and `github-mcp-server/list_commits` (`author`, `path`, `sha`, `since`, `until`): omitting filters falls back to the entire repo/default branch.
  - `github-archived/list_issues` (`labels`, `since`, `state`), `github-mcp-server/list_issues` (`field_filters`, `labels`, `since`, `state`), `github-archived/list_pull_requests` (`state`, `head`, `base`), `github-mcp-server/list_pull_requests` (`base`, `head`, `state`), and `github-mcp-server/list_repository_collaborators` (`affiliation`): omitting filters escapes filter restrictions.
  - `github-mcp-server/{list_issue_types, list_issue_fields}` (`repo`: omitted returns org-wide types/fields).
  - `time/{get_current_time, convert_time}` (`timezone` / `source_timezone`, `target_timezone`, `date`: omitted falls back to server local timezone / current date).
- **`MP (v2, FS-canon)` tools ALSO needing the v2 presence rule (6 of 32):**
  - `git/git_create_branch` (`base_branch`: omitted branches from current `HEAD`).
  - `filesystem/edit_file` (`dryRun`: omitted defaults to `false`, performing the actual disk write!).
  - `git/git_diff_summary` (`target`), `git/git_log` (`start_timestamp`, `end_timestamp`), `git/git_merge` (`fast_forward_only`), and `git/git_branch` (`contains`, `not_contains` — nullable `git_ref`).

### 4.3 Splitting `WEAKLY PROTECTED` (M3 & Content Sinks)

Under **Core `v2`**, the **81 `WEAKLY PROTECTED` tools** split cleanly into three sub-buckets:

1. **Bucket (a) — Repo/Channel-Scoped + Opaque Item ID (`59` tools in `v2`; `67` in `today`):**
   - `github-mcp-server` (45 in `v2`): e.g., `issue_read`, `pull_request_read`, `merge_pull_request`, `enable_pull_request_auto_merge`, `update_pull_request_*`, `hide_*`, `*_reaction`, `add_issue_comment`, `update_issue_comment`, `issue_artifact_{read,write}`, `pull_request_artifact_{read,write}`. Many of these also carry free-text public `title`/`body`/`rationale` content in addition to opaque numeric IDs.
   - `github-archived` (11 in `v2`): `create_issue` (opaque `milestone` + public `title`/`body`), `update_issue`, `add_issue_comment`, `get_issue`, `get_pull_request*` (5), `merge_pull_request`, `update_pull_request_branch`.
   - `slack` (3 in `v2`): `slack_reply_to_thread` (channel + opaque `thread_ts` + free-text `text`), `slack_add_reaction` (channel + opaque `timestamp`), `slack_get_thread_replies` (channel + opaque `thread_ts`).
2. **Bucket (b) — Target-Scoped + Free-Text External/Public Content Sink (`5` tools in `v2`; `4` in `today`):**
   - `slack/slack_post_message` (`channel_id` restricted, `text` is an arbitrary external exfiltration/mention sink).
   - `github-archived/create_or_update_file` and `github-mcp-server/create_or_update_file` (`(owner, repo, branch, path)` restricted, `content` allows arbitrary file/workflow/secret content).
   - `github-archived/create_pull_request` and `github-mcp-server/create_pull_request` (`(owner, repo, head, base)` restricted, `title`/`body` are publicly visible free text on public repos).
3. **Bucket (c) — Unscoped / Cross-Repo / Permissive-Only (`17` tools in `v2`; `16` in `today`):**
   - **Cross-repo / ignored-scope GitHub mutations (7 tools — highest risk in `WEAKLY PROTECTED`):** `github-mcp-server/{resolve_review_thread, unresolve_review_thread}` (global GraphQL `threadID` only), `github-mcp-server/pull_request_review_write` (`resolve_thread`/`unresolve_thread` ignore `owner`/`repo` at `pullrequests.go:2254-2300`), and `github-mcp-server/{sub_issue_write, add_sub_issue, remove_sub_issue, reprioritize_sub_issue}` (global cross-repo database IDs `sub_issue_id`/`after_id`/`before_id`).
   - **Unscoped webhook / opaque read IDs (3 tools):** `everything/trigger-event` (free-text `message` to principal webhooks), `google-maps/maps_place_details` (`place_id`), `everything/get-resource-reference` (`resourceId`).
   - **Uncapped numeric inputs & no-target-scope reads (7 tools):** `everything/get-sum` (uncapped `a`, `b`), `time/get_time_ago` (uncapped `*_ago` offsets), `everything/{echo, get-resource-links, trigger-long-running-operation}`, `slack/{slack_list_channels, slack_get_users}`.

### 4.4 Zero-Argument Tools (`11` tools — Never Counted as Argument-Protected)

- **`ZERO-ARG READ` (6):** `filesystem/list_allowed_directories`, `sqlite/list_tables` *(only one loadable today)*, `everything/{get-env, get-roots-list, get-tiny-image, trigger-log-messages}`. Note that `everything/get-env` dumps **all server environment variables** (`process.env`) with zero arguments.
- **`ZERO-ARG WRITE` (5):** `everything/{toggle-simulated-logging, toggle-subscriber-updates, trigger-elicitation-request, trigger-elicitation-request-async, trigger-multi-step-elicitation}`.

---

## 5. Riskiest Tools and Enforceable ScopeLock Policies (H2, M5, M8, L4)

Every policy below states **(1) what ScopeLock can enforce today**, **(2) what requires Core v2 or upstream/proxy fixes ("deny until built")**, and **(3) plain residual risks** that argument filtering alone cannot eliminate. Remember that `MP` / `MP (FS-canon)` measures *argument scopability* only — **all irreversible destructive tools still require deny or per-call human approval**.

| Risk Category & Tools | Enforceable Today | After Core v2 / Required Controls | Residual Risks & Known Bypasses |
|---|---|---|---|
| **1. Arbitrary Code Execution** — `puppeteer/puppeteer_evaluate` (`script`) | **Deny** (or per-call human approval). `script` is arbitrary JavaScript (`UNSUPPORTED`). | **Deny** (or per-call human approval). Never allow autonomous grants. | Even read-only JS snippets can exfiltrate cookies/DOM/tokens or trigger side effects via `fetch()`. |
| **2. Arbitrary SQL Execution** — `postgres/query` (`sql`), `sqlite/{read_query, write_query, create_table}` (`query`) | **Deny** (or per-call human approval). `sql`/`query` is arbitrary SQL (`UNSUPPORTED`). Only `sqlite/describe_table` (`exact` on `table_name`) and `sqlite/list_tables` (op-level) are safely allowlistable today. | **Deny until replaced by parameterized/typed tools** (or per-call human approval). Do not attempt regex SQL filtering. | Note (L4): `postgres/query` wraps execution in `BEGIN TRANSACTION READ ONLY` (`postgres/index.ts:117`), which prevents writes on standard setups but still permits arbitrary `SELECT` exfiltration across all tables/schemas and expensive DoS queries; `sqlite/describe_table` interpolates `table_name` directly, so `exact` allowlists must contain only validated literal table names. |
| **3. Arbitrary URL Fetch & Browser Navigation** — `fetch/fetch`, `everything/gzip-file-as-resource`, `everything/trigger-url-elicitation`, `puppeteer/puppeteer_navigate` | **Deny** (or per-call human approval). No `path (url)` primitive exists today; `hostname` rejects full URLs. For `puppeteer_navigate`, `bind: "forbidden"` **can** disable `launchOptions` today (`profile.go:343-346`), but `url` and `allowDangerous` remain unenforceable. | **Deny until built:** even with a Core v2 component-wise `path (url)` primitive + `bool` pinning `allowDangerous: false` (under presence rule), **argument checks alone are insufficient**. Safe autonomous use requires a redirect-blocking / origin-enforcing HTTP/browser proxy. | **Concrete bypasses (H2):** (1) `fetch` (`fetch/server.py:517-552`) and `gzip-file-as-resource` follow HTTP `3xx` redirects to arbitrary hosts/internal metadata IPs without re-checking ScopeLock; (2) `gzip-file-as-resource.ts:236` accepts `data:` URLs outside the origin model; (3) `puppeteer_navigate` follows HTTP/JS redirects, and `process.env.ALLOW_DANGEROUS === 'true'` (`puppeteer/index.ts:140`) overrides `allowDangerous: false` at runtime; (4) `trigger-url-elicitation` opens a user's browser where open redirects/phishing escape URL checks. |
| **4. Multi-Operation & Approval-Escalation Tools (M5)** — `github-mcp-server/{pull_request_review_write, issue_artifact_write, pull_request_artifact_write, sub_issue_write, merge_pull_request, enable_pull_request_auto_merge, issue_write}`, `github-archived/merge_pull_request` | **Deny** (all blocked by `x-mcp-header` / `$schema` today; optional `event`, `threadId`, `merge_method`, `replace_parent` are `PERMISSIVE`; `issue_write.issue_fields` is `UNSUPPORTED`). | **Per-method policies required:** (a) **`pull_request_review_write`** (`pullrequests.go:1994`, 5 methods): **must restrict `method`** (`enum`) to **exclude `resolve_thread`, `unresolve_thread`, `delete_pending`, AND `submit_pending`** (pin `method: ["create"]`), set `threadId` to `bind: "forbidden"`, and constrain `event` under the v2 presence rule to `["COMMENT", "REQUEST_CHANGES"]` (excluding both `APPROVE` and `absent`). *Why `submit_pending` must be excluded or pinned:* `method=create` with omitted `event` creates a pending review (`pullrequests.go:2038`), which a separate `method=submit_pending` call could later submit as `APPROVE`. (b) **`issue_artifact_write`** (`issue_artifacts.go:64`, 3 methods): `create` (requires `type`, `name`, `body`; forbids `artifact_number`) — pin `method: ["create"]` + `(owner, repo)` + `type`/`name`, still `WEAK` (opaque `issue_number`, free-text `body`); `update` (mutates/clears existing artifact by opaque `artifact_number`) — `WEAK` / approval; `delete` (`DestructiveHint: true`, permanently deletes artifact) — **exclude from `method` enum (deny/approval)**. *(Parallel `pull_request_artifact_write` at `pull_request_artifacts.go:169` has `publish` [exclude `type=embedded_html`], `update`, and `delete` [exclude/approval].)* (c) **`sub_issue_write`** (`issues.go:1715`, 3 methods): `add` (attaches global cross-repo `sub_issue_id` to `(owner, repo, issue_number)`; `replace_parent=true` steals it from another parent!), `remove` (detaches global `sub_issue_id`), and `reprioritize` (reorders global `sub_issue_id` relative to global `after_id`/`before_id`). Because **all three methods** operate on unscoped global database IDs outside `(owner, repo)`, **deny or require per-call human approval** across every method. (d) **`merge_pull_request` / `enable_pull_request_auto_merge` / `issue_write`**: **deny or per-call approval** (`merge_pull_request` merges an entire opaque PR with no `path` scoping; `issue_write.issue_fields` is an unbindable polymorphic union). | **Concrete bypasses (M3/M5):** In `pull_request_review_write`, `ResolveReviewThreadWithReason` (`pullrequests.go:2254-2300`) **ignores `owner`/`repo`** and resolves any GraphQL `threadId` accessible to the token (same for granular `resolve_review_thread`/`unresolve_review_thread` — **deny**). All three `sub_issue_write` methods (and granular `add_sub_issue`/`remove_sub_issue`/`reprioritize_sub_issue`) accept global IDs that can mutate hierarchy across repositories. Even after pinning `method`, `pullNumber`/`issue_number`/`artifact_number` are `OPAQUE` and `body` is free text (`WEAK`). |
| **5. Destructive & Broad Repo/File Writes** — `github-mcp-server/{delete_repository, delete_file, create_or_update_file, push_files}`, `github-archived/{push_files, create_or_update_file}`, `filesystem/{write_file, edit_file, delete_file, delete_directory, move_file, copy_file}`, `git/{git_commit, git_reset, git_checkout, git_merge, git_add}`, `memory/{delete_entities, delete_relations}`, `redis/set` | **Deny** for all `filesystem`/`git`/`memory` writes (`path (fs)` / `list` do not exist), `push_files` (`files` array `UNSUPPORTED`), and `github-*` tools (blocked by `x-mcp-header`/`$schema`). `redis/set` is loadable today but `WEAK` (omitting `expireSeconds` bypasses TTL). | (a) **`push_files`**: **deny or per-call approval** (`files: array<{path, content}>` is `UNSUPPORTED` even in v2). (b) **All destructive tools** (`delete_repository`, `delete_file` [GitHub & FS], `delete_directory`, `git_reset`, `git_merge`, `memory/delete_{entities,relations}`, destructive overwrites): **deny or per-call human approval** even where arguments are target-scopable (`MP` / `MP-FS` means *scopable*, NOT *safe to auto-grant*). (c) **`create_or_update_file`**: even with `(owner, repo, branch, path)` restricted to safe sub-prefixes (never repo root) and `allow_symlink_write: false` pinned under v2 presence semantics, `content` is unconstrained free text (`WEAK` — require approval or restrict to non-executable data directories). (d) **Optional-path reads (`github-mcp-server/get_file_contents`, `list_commits`)**: require Core v2 presence semantics so omitting `path` cannot escape to repo root (`"/"`). (e) **`filesystem` & `git` tools**: **deny until built** — require `path (fs)` with gateway host-FS canonicalisation (or a fixed-root relative-path adapter); counted separately as `MP (v2, FS-canon)`, not plain `MP`. | **No negative path exclusions (H2):** `path_prefix` (`internal/primitive/path_prefix.go`) does **not** support negative exclusions ("allow repo root excluding `.git/` and `.github/workflows/`"). Granting repo root allows workflow/hook RCE. **Gateway FS visibility:** a decoupled gateway cannot resolve symlinks on a remote server host, and even co-located gateways face symlink TOCTOU races unless the server/OS enforces `O_NOFOLLOW`/`openat2`. For `create_repository`, pinning `private: true` (under v2 presence rule) is mandatory; granting `private: false` would also make `description` publicly visible. |
| **6. External Communication, Public-Repo Content Sinks, Secret Disclosure & Query Exfiltration** — `slack/{slack_post_message, slack_reply_to_thread}`, `github-*/{create_issue, add_issue_comment, create_pull_request, create_or_update_file}`, `everything/{get-env, trigger-event}`, `brave-search/*`, `gdrive/search`, `github-*/search_*`, `sqlite/append_insight` | **Target-only enforcement today for `slack_post_message` (`WEAK`):** `channel_id` can be allowlisted with `exact`, but `text` is unconstrained `passthrough(string)`. **Deny** `everything/get-env` (dumps `process.env`), `sqlite/append_insight` (zero-scope mutator), and arbitrary-query search tools for secret-bearing agents. | Treat **every** external-communication and publicly visible free-text write (`slack_post_message`, `slack_reply_to_thread`, `create_issue`, `add_issue_comment`, `create_pull_request`, `create_or_update_file`, `everything/trigger-event`) as **`WEAKLY PROTECTED`** (requiring human approval or strict secret-isolation boundaries, never claiming full protection via target allowlists alone). Keep `get-env`, `append_insight`, and open-query searches **denied** (or approval-only) whenever the agent handles sensitive context. | **Free-text exfiltration & abuse:** `slack_post_message.text`, public GitHub issue/PR `title`/`body`, repo file `content`, and `trigger-event.message` (emitted to principal webhooks) are unconstrained free-text channels; a prompt-injected agent can exfiltrate secrets, post phishing/spam, trigger `@channel`/`@here`, or inject CI workflows even inside an allowlisted channel/repo/prefix. Fixed-API searches (`brave_*`, `maps_geocode`, GitHub `search_*`) can likewise leak secrets via `query`/`address` strings. |

---

## 6. What Automatic Onboarding Can and Cannot Do (Grounded in Meaningful Protection)

### 6.1 Empirical Findings (Derived Directly from `servers.json`)

1. **Zero-configuration schema-only onboarding achieves meaningful protection on 0 production tools (and 0 loadable tools today):**
   - Strictly structural JSON Schema keywords yield only **157/806 `AUTO` arguments (19.5%)** across all 16 servers — and only **14.7% (47/320)** across the 15 reference servers (20.9% excluding the 36 granular GitHub tools).
   - That 157 decomposes strictly into **`92 enum + 29 two-sided bounded number + 25 bool + 8 list-of-enum + 3 format:uri = 157`** (M7). Real authorization targets — `owner`/`repo` pairs (198), local paths (33), repo paths (9), exact identifiers/branches/channels/tables/keys (82), git refs (14), and dates (8) — arrive over the wire as plain `type: "string"` (or plain `array<string>`), requiring semantic labeling (`539/806 = 66.9% LABEL`).
   - Only **4/220 non-zero-arg tools (1.8%)** have all arguments `AUTO`, and all 4 live in the `everything` test server.

2. **Schema-keyword rejection (`checkSchemaKeywords`) is the #1 immediate blocker today:**
   - **182/220 tools (82.7%)** fail `ValidateAgainstSchema` / `checkSchemaKeywords` (`profile.go:701-752`) on their actual runtime wire schema — primarily due to runtime `x-mcp-header` (80 tools), runtime `$schema` (78 tools), `minimum` (78), `default` (37), and `maximum` (34).
   - Only **35/220 tools (15.9%)** are `LOADABLE TODAY`, and **only 3/220 (1.4%)** are **both** `LOADABLE TODAY` **and** `MEANINGFULLY PROTECTED` (`sqlite/describe_table`, `slack/slack_get_user_profile`, `redis/get` — all 3 read-only; **0/107** writes and **0/7** external-communication tools).

3. **Core v2 lifts plain meaningful protection from `17 (7.7%)` today to a range of `25–47 (11.4%–21.4%)` — with an additional `32 (14.5%)` conditional on gateway host-FS canonicalisation:**
   - **Strict plain `MP` in Core `v2` (no optional presence rule, no host-FS canonicalisation):** **`25/220 (11.4%)`** (includes 4 destructive† tools).
   - **Plain `MP` in Core `v2` with explicit optional presence semantics (`absent` denied unless granted):** **`47/220 (21.4%)`** — adding **22 tools** where omitting an optional argument would otherwise escape to a server default (`read_graph`, `redis/set`, `create_repository`, `fork_repository`, `create_branch`, `get_file_contents`, `list_commits`, `list_issues`, `list_pull_requests`, `time/*`, etc.; includes 5 destructive† tools).
   - **Separate host-FS canonicalisation column (`MP (v2, FS-canon)`):** **`32/220 (14.5%)`** (`17 filesystem + 15 git`; `26` without omission-escape + `6` also requiring the v2 presence rule; `7` destructive†) reach `MP` **only if the gateway can canonicalise paths against the server's filesystem**.
   - **Absolute upper bound** (only if *both* v2 presence semantics *and* gateway host-FS canonicalisation hold): **`79/220 (35.9%)`** — and even that upper bound includes **12 destructive† tools** that remain scopable rather than safe to auto-grant.

4. **Even under the most optimistic Core v2 assumptions, nearly two-thirds of real-world MCP tools (`64.1%` overall; `78.6%` without gateway host-FS canonicalisation) CANNOT be meaningfully protected by argument primitives alone:**
   - **81/220 (36.8%) remain `WEAKLY PROTECTED`** (`48/184 = 26.1%` excl. granular GH; `27/133 = 20.3%` on the 15 reference servers): 59 are repo/channel-scoped with opaque item IDs (many also carrying free-text public content), 5 are target-scoped free-text external/public content sinks (`slack_post_message`, `create_or_update_file` x2, `create_pull_request` x2), and 17 are unscoped/cross-repo/permissive-only (including 7 cross-repo GitHub tools, `trigger-event`, and 2 uncapped-number tools `get-sum`/`get_time_ago`).
   - **49/220 (22.3%) remain `DENY/APPROVAL ONLY`** (`46/184 = 25.0%` excl. granular GH; `37/133 = 27.8%` on the 15 reference servers): 44 carry fundamentally unbindable arguments (raw SQL, JS, CSS selectors, search DSLs, polymorphic unions, or nested target arrays like `push_files.files`), 4 have transport/environment bypasses (`fetch`, `gzip-file-as-resource`, `trigger-url-elicitation`, `puppeteer_navigate`), and 1 is a zero-scope mutator (`sqlite/append_insight`).
   - **11/220 (5.0%) are zero-argument tools** (`6 ZERO-ARG READ`, `5 ZERO-ARG WRITE`) governed only by op-level allow/deny.

### 6.2 Engineering Conclusions and Design Implications (Opinion / Roadmap Guidance — M8)

Separating engineering recommendations from the empirical counts above:

1. **Relax `checkSchemaKeywords` (safe metadata/annotation admission) first:** Admitting non-semantic metadata keywords (`$schema`, `default`, `x-mcp-header`, and numeric/length/item hints when handled by the profile) unblocks **14 additional `MEANINGFULLY PROTECTED` tools immediately** (raising loadable + meaningfully protected from **3** to **17** before adding a single new primitive, though 2 of those 14 are destructive).
2. **Ship Core v2 optional presence semantics (`absent` denied unless granted) from day one:** Without an explicit-`absent` rule generalizing v1 `git_ref`'s `"default"`, Core v2 only lifts plain `MP` from **17** to **25** (+8 tools); adding explicit presence semantics unlocks **22 additional plain tools** (lifting plain `MP` to **47**, plus closing omission bypasses on 6 `filesystem`/`git` tools).
3. **Treat `filesystem`/`git` canonicalisation as a deployment-architecture requirement, not just a parser primitive:** Unlocking the **32 `MP (v2, FS-canon)` tools** requires either a co-located gateway with host-FS canonicalisation (and symlink/TOCTOU controls) or wrapping `filesystem`/`git` behind a fixed-root relative-path adapter where existing `path_prefix` applies.
4. **Never confuse *target-scopable* with *safe to auto-grant*:** Human-reviewed profiles must enforce **deny or per-call approval** on (a) all destructive tools (`delete_repository`, `delete_file`, `delete_directory`, `git_reset`, `git_merge`, `delete_entities`/`delete_relations`), (b) all external/public free-text content sinks (`slack_post_message`, `create_or_update_file`, `create_pull_request`, `create_issue`, `add_issue_comment`), (c) multi-operation tools with privilege-escalation or cross-repo methods (`pull_request_review_write`, `issue_artifact_write`, `sub_issue_write`), and (d) all `DENY/APPROVAL ONLY` tools (raw SQL, JS, `push_files`, open search DSLs, redirect-following URL fetchers).

---

## 7. Complete Tool & Schema Source Index (220 Tools)

*Legend:* `Prot (today)` / `Prot (v2)`: `MP` = `MEANINGFULLY PROTECTED` (plain, unconditional), `MP*` = plain `MP` in `v2` **only under the v2 optional presence rule**, `MP-FS` / `MP-FS*` = **`MP (FS-CANON ONLY)`** (MP only if the gateway can canonicalise paths against the server's filesystem; `*` additionally requires the v2 presence rule), `†` = **destructive tool** (`MP`/`MP-FS` means *argument-scopable*, NOT *safe to auto-grant*; see §5), `WP` = `WEAKLY PROTECTED`, `D/A` = `DENY/APPROVAL ONLY`, `0R` = `ZERO-ARG READ`, `0W` = `ZERO-ARG WRITE`. `Load` = `loadable_today` (`Y`/`N`).

<!-- TABLE:TOOL_INDEX -->

| Server | Tool | Source (`file:line`) | Effect | Args (A/L/U) | Load | Prot (today) | Prot (v2) | Runtime Blocked Keywords |
|---|---|---|---|---|---:|---|---|---|
| `filesystem` | `read_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:493` | `read` | 3 (0/3/0) | N | D/A | MP-FS | `$schema`, `maximum`, `minimum` |
| `filesystem` | `read_text_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:511` | `read` | 3 (0/3/0) | N | D/A | MP-FS | `$schema`, `maximum`, `minimum` |
| `filesystem` | `read_media_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:538` | `read` | 1 (0/1/0) | N | D/A | MP-FS | `$schema` |
| `filesystem` | `create_directory` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:770` | `write` | 1 (0/1/0) | N | D/A | MP-FS | `$schema` |
| `filesystem` | `list_directory` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:804` | `read` | 1 (0/1/0) | N | D/A | MP-FS | `$schema` |
| `filesystem` | `delete_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1170` | `write` | 1 (0/1/0) | N | D/A | MP-FS† | `$schema` |
| `filesystem` | `delete_directory` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1192` | `write` | 1 (0/1/0) | N | D/A | MP-FS† | `$schema` |
| `filesystem` | `get_file_info` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1286` | `read` | 1 (0/1/0) | N | D/A | MP-FS | `$schema` |
| `filesystem` | `read_multiple_files` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:613` | `read` | 1 (0/1/0) | N | D/A | MP-FS | `$schema`, `minItems` |
| `filesystem` | `write_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:658` | `write` | 2 (0/1/1) | N | D/A | MP-FS† | `$schema` |
| `filesystem` | `append_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:691` | `write` | 2 (0/1/1) | N | D/A | MP-FS | `$schema` |
| `filesystem` | `edit_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:725` | `write` | 3 (1/1/1) | N | D/A | MP-FS*† | `$schema`, `default` |
| `filesystem` | `list_directory_with_sizes` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:852` | `read` | 2 (1/1/0) | N | D/A | MP-FS | `$schema`, `default` |
| `filesystem` | `directory_tree` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:966` | `read` | 3 (0/2/1) | N | D/A | MP-FS | `$schema`, `default`, `exclusiveMinimum`, `maximum` |
| `filesystem` | `move_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1057` | `write` | 2 (0/2/0) | N | D/A | MP-FS† | `$schema` |
| `filesystem` | `copy_file` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1098` | `write` | 2 (0/2/0) | N | D/A | MP-FS | `$schema` |
| `filesystem` | `search_files` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1214` | `read` | 3 (0/1/2) | N | D/A | MP-FS | `$schema`, `default` |
| `filesystem` | `list_allowed_directories` | `extbench-src/modelcontextprotocol_servers/src/filesystem/server.ts:1321` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `git` | `git_status` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1534` | `read` | 1 (0/1/0) | Y | D/A | MP-FS | — |
| `git` | `git_diff_unstaged` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1544` | `read` | 2 (0/2/0) | N | D/A | MP-FS | `default`, `minimum` |
| `git` | `git_diff_staged` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1557` | `read` | 2 (0/2/0) | N | D/A | MP-FS | `default`, `minimum` |
| `git` | `git_diff` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1570` | `read` | 3 (0/3/0) | N | D/A | MP-FS | `default`, `minimum` |
| `git` | `git_diff_summary` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1596` | `read` | 3 (1/2/0) | N | D/A | MP-FS* | `default` |
| `git` | `git_commit` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1635` | `write` | 2 (0/1/1) | Y | D/A | MP-FS | — |
| `git` | `git_add` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1648` | `write` | 2 (0/2/0) | N | D/A | MP-FS | `minItems` |
| `git` | `git_reset` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1670` | `write` | 1 (0/1/0) | Y | D/A | MP-FS† | — |
| `git` | `git_log` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1680` | `read` | 4 (0/4/0) | N | D/A | MP-FS* | `anyOf`, `default`, `minimum` |
| `git` | `git_create_branch` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1740` | `write` | 3 (0/3/0) | N | D/A | MP-FS* | `anyOf`, `default` |
| `git` | `git_checkout` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1765` | `write` | 2 (0/2/0) | Y | D/A | MP-FS | — |
| `git` | `git_merge` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1788` | `write` | 3 (1/2/0) | N | D/A | MP-FS*† | `default` |
| `git` | `git_show` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1827` | `read` | 2 (0/2/0) | Y | D/A | MP-FS | — |
| `git` | `git_branch` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1849` | `read` | 4 (0/4/0) | N | D/A | MP-FS* | `anyOf`, `default` |
| `git` | `git_remote` | `extbench-src/modelcontextprotocol_servers/src/git/src/mcp_server_git/server.py:1884` | `read` | 1 (0/1/0) | Y | D/A | MP-FS | — |
| `fetch` | `fetch` | `extbench-src/modelcontextprotocol_servers/src/fetch/src/mcp_server_fetch/server.py:1129` | `external-communication` | 5 (4/1/0) | N | D/A | D/A | `default`, `maximum`, `minLength`, `minimum` |
| `memory` | `create_entities` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:1943` | `write` | 1 (0/0/1) | N | D/A | D/A | `$schema` |
| `memory` | `create_relations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:1994` | `write` | 1 (0/1/0) | N | D/A | MP | `$schema` |
| `memory` | `add_observations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2045` | `write` | 1 (0/0/1) | N | D/A | D/A | `$schema` |
| `memory` | `delete_entities` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2095` | `write` | 1 (0/1/0) | N | D/A | MP† | `$schema` |
| `memory` | `delete_observations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2133` | `write` | 1 (0/0/1) | N | D/A | D/A | `$schema` |
| `memory` | `delete_relations` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2186` | `write` | 1 (0/1/0) | N | D/A | MP† | `$schema` |
| `memory` | `read_graph` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2225` | `read` | 2 (0/2/0) | N | D/A | MP* | `$schema`, `maximum`, `minItems`, `minimum` |
| `memory` | `search_nodes` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2261` | `read` | 3 (0/2/1) | N | D/A | D/A | `$schema`, `maxLength`, `maximum`, `minimum` |
| `memory` | `open_nodes` | `extbench-src/modelcontextprotocol_servers/src/memory/index.ts:2298` | `read` | 2 (0/2/0) | N | D/A | MP | `$schema`, `maximum`, `minimum` |
| `time` | `get_current_time` | `extbench-src/modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:464` | `read` | 1 (0/1/0) | N | WP | MP* | `default` |
| `time` | `convert_time` | `extbench-src/modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:480` | `read` | 4 (0/4/0) | N | D/A | MP* | `anyOf`, `default` |
| `time` | `get_time_ago` | `extbench-src/modelcontextprotocol_servers/src/time/src/mcp_server_time/server.py:518` | `read` | 5 (0/5/0) | N | WP | WP | `default`, `minimum` |
| `everything` | `echo` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/echo.ts:35` | `read` | 1 (0/0/1) | N | WP | WP | `$schema` |
| `everything` | `get-annotated-message` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-annotated-message.ts:46` | `read` | 2 (2/0/0) | N | MP | MP | `$schema`, `default` |
| `everything` | `get-env` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-env.ts:113` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `get-header-params` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-header-params.ts:100` | `read` | 2 (1/1/0) | N | MP | MP | `$schema`, `default`, `maximum`, `minimum`, `x-mcp-header` |
| `everything` | `get-resource-links` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-resource-links.ts:49` | `read` | 1 (1/0/0) | N | WP | WP | `$schema`, `default`, `maximum`, `minimum` |
| `everything` | `get-resource-reference` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-resource-reference.ts:58` | `read` | 2 (1/1/0) | N | WP | WP | `$schema`, `default` |
| `everything` | `get-roots-list` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-roots-list.ts:47` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `get-structured-content` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-structured-content.ts:55` | `read` | 1 (1/0/0) | N | MP | MP | `$schema` |
| `everything` | `get-sum` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-sum.ts:40` | `read` | 2 (0/2/0) | N | D/A | WP | `$schema` |
| `everything` | `get-tiny-image` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/get-tiny-image.ts:35` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `gzip-file-as-resource` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/gzip-file-as-resource.ts:164` | `external-communication` | 3 (2/1/0) | N | D/A | D/A | `$schema`, `default`, `maxLength` |
| `everything` | `simulate-research-query` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/simulate-research-query.ts:200` | `write` | 2 (1/0/1) | N | D/A | D/A | `$schema`, `default`, `maxLength` |
| `everything` | `toggle-simulated-logging` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/toggle-simulated-logging.ts:56` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `toggle-subscriber-updates` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/toggle-subscriber-updates.ts:56` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-elicitation-request-async` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-elicitation-request-async.ts:94` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-elicitation-request` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-elicitation-request.ts:206` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-log-messages` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-log-messages.ts:58` | `read` | 0 (0/0/0) | N | 0R | 0R | `$schema` |
| `everything` | `trigger-multi-step-elicitation` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-multi-step-elicitation.ts:107` | `write` | 0 (0/0/0) | N | 0W | 0W | `$schema` |
| `everything` | `trigger-event` | `extbench-src/modelcontextprotocol_servers/src/everything/tools/trigger-event.ts:80` | `write` | 3 (2/0/1) | N | WP | WP | `$schema`, `default`, `maxLength`, `minLength` |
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
| `slack` | `slack_post_message` | `extbench-src/modelcontextprotocol_servers-archived/src/slack/index.ts:74` | `external-communication` | 2 (0/1/1) | Y | WP | WP | — |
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
| `redis` | `set` | `extbench-src/modelcontextprotocol_servers-archived/src/redis/src/index.ts:73` | `write` | 3 (0/2/1) | Y | WP | MP*† | — |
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
| `github-archived` | `create_or_update_file` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/files.ts:18` | `write` | 7 (0/5/2) | N | WP | WP | `$schema` |
| `github-archived` | `get_file_contents` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/files.ts:28` | `read` | 4 (0/4/0) | N | WP | MP* | `$schema` |
| `github-archived` | `push_files` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/files.ts:35` | `write` | 5 (0/3/2) | N | D/A | D/A | `$schema` |
| `github-archived` | `search_repositories` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/repository.ts:13` | `read` | 3 (0/2/1) | N | D/A | D/A | `$schema` |
| `github-archived` | `create_repository` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/repository.ts:6` | `write` | 4 (2/1/1) | N | WP | MP* | `$schema` |
| `github-archived` | `fork_repository` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/repository.ts:19` | `write` | 3 (0/3/0) | N | WP | MP* | `$schema` |
| `github-archived` | `create_branch` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/branches.ts:11` | `write` | 4 (0/4/0) | N | WP | MP* | `$schema` |
| `github-archived` | `list_commits` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/commits.ts:4` | `read` | 5 (0/5/0) | N | WP | MP* | `$schema` |
| `github-archived` | `create_issue` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:25` | `write` | 7 (0/5/2) | N | D/A | WP | `$schema` |
| `github-archived` | `list_issues` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:31` | `read` | 9 (3/6/0) | N | D/A | MP* | `$schema` |
| `github-archived` | `update_issue` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:43` | `write` | 9 (1/6/2) | N | D/A | WP | `$schema` |
| `github-archived` | `add_issue_comment` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:10` | `write` | 4 (0/3/1) | N | WP | WP | `$schema` |
| `github-archived` | `get_issue` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/issues.ts:4` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `search_code` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/search.ts:31` | `read` | 4 (2/1/1) | N | D/A | D/A | `$schema`, `maximum`, `minimum` |
| `github-archived` | `search_issues` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/search.ts:33` | `read` | 5 (3/1/1) | N | D/A | D/A | `$schema`, `maximum`, `minimum` |
| `github-archived` | `search_users` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/search.ts:32` | `read` | 5 (3/1/1) | N | D/A | D/A | `$schema`, `maximum`, `minimum` |
| `github-archived` | `create_pull_request` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:79` | `write` | 8 (2/4/2) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:90` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_files` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:140` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_status` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:146` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_comments` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:159` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `get_pull_request_reviews` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:165` | `read` | 3 (0/3/0) | N | WP | WP | `$schema` |
| `github-archived` | `list_pull_requests` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:96` | `read` | 9 (3/6/0) | N | WP | MP* | `$schema` |
| `github-archived` | `create_pull_request_review` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:108` | `write` | 7 (1/4/2) | N | D/A | D/A | `$schema`, `anyOf` |
| `github-archived` | `merge_pull_request` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:131` | `write` | 6 (1/3/2) | N | WP | WP | `$schema` |
| `github-archived` | `update_pull_request_branch` | `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/pulls.ts:152` | `write` | 4 (0/4/0) | N | WP | WP | `$schema` |
| `github-mcp-server` | `search_repositories` | `extbench-src/github_github-mcp-server/pkg/github/search.go:23` | `read` | 6 (4/1/1) | N | D/A | D/A | `default`, `maximum`, `minimum` |
| `github-mcp-server` | `get_file_contents` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:981` | `read` | 6 (1/5/0) | N | D/A | MP* | `default`, `x-mcp-header` |
| `github-mcp-server` | `list_commits` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:195` | `read` | 10 (2/8/0) | N | D/A | MP* | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `search_code` | `extbench-src/github_github-mcp-server/pkg/github/search.go:260` | `read` | 6 (3/2/1) | N | D/A | D/A | `maximum`, `minimum` |
| `github-mcp-server` | `search_commits` | `extbench-src/github_github-mcp-server/pkg/github/search.go:573` | `read` | 5 (3/1/1) | N | D/A | D/A | `maximum`, `minimum` |
| `github-mcp-server` | `get_commit` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:38` | `read` | 6 (2/4/0) | N | MP | MP | `default`, `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `get_file_blame` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2763` | `read` | 8 (1/7/0) | N | WP | MP* | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_branches` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:356` | `read` | 4 (1/3/0) | N | MP | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_tags` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1872` | `read` | 4 (1/3/0) | N | MP | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `get_tag` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1965` | `read` | 3 (0/3/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `list_releases` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2079` | `read` | 5 (2/3/0) | N | D/A | MP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `get_latest_release` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2202` | `read` | 2 (0/2/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `get_release_by_tag` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:2279` | `read` | 3 (0/3/0) | N | MP | MP | `x-mcp-header` |
| `github-mcp-server` | `create_or_update_file` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:448` | `write` | 8 (1/5/2) | N | WP | WP | `default`, `x-mcp-header` |
| `github-mcp-server` | `create_repository` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:675` | `write` | 5 (2/2/1) | N | WP | MP* | `default` |
| `github-mcp-server` | `delete_repository` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:788` | `write` | 2 (0/2/0) | N | MP† | MP† | `x-mcp-header` |
| `github-mcp-server` | `fork_repository` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1236` | `write` | 3 (0/3/0) | N | WP | MP* | `x-mcp-header` |
| `github-mcp-server` | `create_branch` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1529` | `write` | 4 (0/4/0) | N | WP | MP* | `x-mcp-header` |
| `github-mcp-server` | `push_files` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1639` | `write` | 5 (0/3/2) | N | D/A | D/A | `x-mcp-header` |
| `github-mcp-server` | `delete_file` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:1333` | `write` | 5 (0/4/1) | N | MP† | MP† | `x-mcp-header` |
| `github-mcp-server` | `list_repository_collaborators` | `extbench-src/github_github-mcp-server/pkg/github/repositories.go:3058` | `read` | 5 (2/3/0) | N | WP | MP* | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `issue_read` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:793` | `read` | 6 (2/4/0) | N | WP | WP | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `search_issues` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:1985` | `read` | 8 (4/3/1) | N | D/A | D/A | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_issues` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:3782` | `read` | 11 (5/6/0) | N | D/A | MP* | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `list_issue_types` | `extbench-src/github_github-mcp-server/pkg/github/issues.go:1318` | `read` | 2 (0/2/0) | N | WP | MP* | `x-mcp-header` |
| `github-mcp-server` | `list_issue_fields` | `extbench-src/github_github-mcp-server/pkg/github/issue_fields.go:106` | `read` | 2 (0/2/0) | N | WP | MP* | `x-mcp-header` |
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
| `github-mcp-server` | `list_pull_requests` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1540` | `read` | 10 (5/5/0) | N | D/A | MP* | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `search_pull_requests` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1806` | `read` | 8 (4/3/1) | N | D/A | D/A | `maximum`, `minimum`, `x-mcp-header` |
| `github-mcp-server` | `merge_pull_request` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1679` | `write` | 7 (1/4/2) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `update_pull_request_branch` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:1876` | `write` | 4 (0/4/0) | N | WP | WP | `x-mcp-header` |
| `github-mcp-server` | `create_pull_request` | `extbench-src/github_github-mcp-server/pkg/github/pullrequests.go:708` | `write` | 9 (2/5/2) | N | D/A | WP | `x-mcp-header` |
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
