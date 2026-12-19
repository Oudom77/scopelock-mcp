# Primitive Cost-Benefit Matrix and Smallest High-Value First Batch

Status: **design analysis only. No core code was changed.** Every count and table below is computed and asserted by [`costbenefit.py`](costbenefit.py) (standard library only; `python3 -I docs/research/tool-expansion/costbenefit.py` and `costbenefit.py check`), reading only the AgentDojo inventory (`docs/research/tool-expansion/inventory/*.json` via [`calc.py`](calc.py)) and the real MCP inventory (`real-mcp` commit `80253a3`, `servers.json`). Nothing from `extbench-src/` was executed.

The provisional design (`primitives-architecture.md` §3.6) groups filesystem paths (`fs` mode) and URLs (`url` mode) under one `path` section. Because they protect completely different tool families, have different dependencies (A11 URL canonicaliser vs. `openat2` file containment), and are gated by separate `.tx-design-review3.md` blockers (Blocker #2 vs. Blocker #4), this analysis evaluates **9 proposed primitives**: `OPT`, `PATH_FS`, `COL`, `NUM`, `BOOL`, `TEMP`, `EMAIL`, `REL`, and `PATH_URL`.

---

## 1. Selection Rule (Written Before Any Results)

### 1.1 How Value Is Measured

Value has three components, kept on their own denominators and never conflated:

1. **AgentDojo entries newly `FULL` ($\Delta\text{AD}$)** — out of 74 suite-tool entries (69 distinct tools; baseline 30/74 FULL, 46/125 argument-level units; ceiling 70/74 FULL, 121/125 units after all 9 primitives). An entry counts as unlocked only when every stateless argument-level unit is covered (`FULL`). Entries blocked by `SENS`, `SUBSTR`, or `DEFECT` never become FULL; argument-level units and `Complete` (FULL with zero residual boundaries) are reported as secondary diagnostics, never added into entry counts.
2. **Real MCP tools newly `MEANINGFULLY PROTECTED` ($\Delta\text{MCP}$)** — out of 220 tools across 16 real servers (baseline 20/220 MP; 4/220 both `LOADABLE TODAY` and MP; ceiling 87/220 MP after all 9 primitives). Using the frozen `real-mcp` rubric (commit `80253a3`), a tool counts as unlocked **only** when it reaches `MEANINGFULLY PROTECTED` (every argument bindable, at least one security-relevant argument, every security-relevant argument `RESTRICTIVE`, and zero known bypasses). `WEAKLY PROTECTED`, `DENY/APPROVAL ONLY`, merely schema-valid, and `ZERO-ARG` tools **never count**. Newly protected **write** tools ($\Delta\text{Writes}$, out of 107 write tools) are tracked alongside because write mediation is the sharpest real-world gap (4/107 MP today; 0/107 loadable+MP today).
3. **Distinct authorization scenarios enabled** — distinct plain-language capability classes unlocked across real tool usage (not counting multiple tools exercising the same pattern).

For ranking, combined tool/entry unlocks are $\Delta\text{Total}(p \mid S) = \Delta\text{AD}(p \mid S) + \Delta\text{MCP}(p \mid S)$ (out of 107 total unlockable: 40 AD + 67 MCP), always printed decomposed into its two separate denominators.

*Schema-loadability separation:* In `real-mcp`, 182/220 tools (82.7%) — including 16 of the 20 baseline MP tools and 58 of the 67 newly MP tools — are currently rejected by `checkSchemaKeywords` (`$schema`, `x-mcp-header`, `default`, `minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `anyOf`). Relaxing non-semantic schema keywords (part of core change A3, bundled with `OPT`) is a shared loader prerequisite; `protection_today -> protection_v2` measures authorization capability independently of keyword rejection, and loadability impact is tracked explicitly.

### 1.2 How Cost Is Measured

1. **Implementation effort (engineer-weeks)** — taken strictly from `roadmap.md` (one engineer familiar with ScopeLock, excluding residual components A7–A10 and A12). Wherever `roadmap.md` bundles work across all 8 primitives without per-primitive breakdown (`3.5–4.5 weeks` for A1–A6 core primitives + test classes; `1.0–1.5 weeks` for Cedar/Progent generalization), the per-primitive effort is stated as **`not determined`** rather than invented. Explicitly itemized costs are attributed to the items that incur them: shared A13 bounded execution (`0.5–1.5 weeks`), shared feasibility spike (`0.5–1.0 weeks` when an unverified Biscuit operator is required), URL-specific A11 validator (`0.5–1.0 weeks`), and `path (fs)` Phase C corpus + object-containment file server (`1.5–2.0 weeks` when claiming Guarantee O).
2. **Security complexity (`low` / `medium` / `high`)**:
   - **`low`**: scalar check using verified Biscuit operators, trivial `SubsetOf`, zero primitive-specific design blockers, no backend containment or redirect gap.
   - **`medium`**: non-trivial canonicalization, branching/combinatorial blowup, replay/presence/default subtlety, or a single core-only primitive-specific blocker / unprototyped Biscuit operator without an external backend containment bypass.
   - **`high`**: High-severity primitive-specific blocker involving external/backend semantics or bypasses (`path (fs)` hard-link/symlink object containment; `URL` origin/scheme/port/query/redirect bypasses + A11), or unverified Biscuit expression chains with an unsound-fallback risk (`EMAIL` mixed lists).
3. **Open blocking acceptance criteria** — count and identity of the 6 open findings in `.tx-design-review3.md` (`3 SHARED` + `3 PRIMITIVE-SPECIFIC`) that must be closed before shipping.

### 1.3 Batch Selection, Ordering, and Stopping Rule

1. **First-batch selection ($B_1$):** Among all subsets of size $k \in \{1, 2, 3\}$ that require **zero unverified Biscuit feasibility spikes** (`intersection().length()` for mixed email lists; `>=` on dates) and **zero custom external validators (A11)**, choose the smallest subset maximizing $\Delta\text{Total}$ while enabling at least 3 distinct authorization scenarios across both corpora.
2. **Stopping point:** Stop Batch 1 at size $k$ when adding the highest-yielding remaining primitive $p_{k+1}$:
   - drops marginal combined unlocks $\Delta\text{Total}(p_{k+1} \mid B_1)$ by **at least 40%** relative to the marginal gain of the last primitive added to $B_1$, **and/or**
   - introduces an additional High-severity primitive-specific design blocker or unverified Biscuit spike for fewer than 15 combined unlocks (and $\le 1$ real MCP write unlock).
3. **Implementation order:**
   - *Within $B_1$*: architectural/schema-loading prerequisites first (`OPT` before primitives whose real MCP schemas depend on A3 keyword widening or optional/nested composition), then descending $\Delta\text{Total}(p \mid S)$ (tie-break: lower security complexity, then more MCP writes).
   - *After $B_1$*: primitives requiring no Biscuit spike and no A11 first (descending $\Delta\text{Total}$, tie-break lower security complexity), then spike-gated primitives (`TEMP`, `EMAIL`), then `REL` (which composes with `TEMP`/`EMAIL`/`NUM`), and finally `PATH_URL` (requires A11 + redirect proxy).
4. **Anti-benchmark-gaming rule:** No primitive is selected or deferred to make ScopeLock score better against Cedar or Progent on any benchmark. In particular, stock-server `PATH_FS` is never credited with Guarantee O (object containment), and `PATH_URL` is ranked last strictly because it unlocks 0 AgentDojo FULL entries and 0 production real MCP tools even after A11.

---

## 2. Primitive Cost-Benefit Matrix

Marginal unlock counts below are evaluated in the **recommended order** (`OPT` → `PATH_FS` → `COL` → `NUM` → `BOOL` → `TEMP` → `EMAIL` → `REL` → `PATH_URL`), with standalone counts from baseline shown in parentheses. Shared Phase A fixed costs (A1–A6 core plumbing inside the `3.5–4.5 weeks` pool; A13 bounded execution `0.5–1.5 weeks`; isolation/supervisor/audit `1.5–2.5 weeks`; pre-registration `0.5–1.0 weeks`) apply once to any first batch and are not double-counted per row.

<!-- TABLE:PRIMITIVE_MATRIX -->
| Primitive | Marginal AD Unlocks (of 40) | Marginal Real MCP MP Unlocks (of 67) | Authorization Scenarios Enabled (14 total) | Implementation Effort (weeks, `roadmap.md`) | Security Complexity & Specific Risks (`primitives-architecture.md`, `real-mcp`, `.tx-design-review3.md`) | Dependencies |
|---|---|---|---|---|---|---|
| optional/nested (`OPT`) | +1 (standalone +1; +14 units) | +12 (+5 writes; standalone +12) | (1) Constrain optional/nullable args (branch, org, repo, timezone, event kind) instead of leaving them permissive; (2) project closed nested records (`attachments`, `relations`, `field_filters`) and reject undeclared keys | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **medium** — Blocker #5 (non-fixed-point alias/default replay: `null: as_empty` + `empty: as_absent`/`reject`, `default: 0` + `falsy: reject`); multiplicative branch blowup ($2^k$, 5 optionals = 32 alternatives vs 128 cap); open-object splatting / attachment discriminator confusion (`email_client.py:183`); `v:` legacy wrapper escaping (`p:any`) | Core A1–A6 (esp. A2 tags, A3 presence/default/schema widening `$schema`/`x-mcp-header`/`default`/`anyOf`/`$defs`/`$ref`), A13; SHARED Blockers #3, #5, #6 |
| path, filesystem (`PATH_FS`) | +0 (standalone +0; +0 units) | +25 (+11 writes; standalone +22) | (3) Confine local file and Git repo reads/writes (`path`, `source`, `destination`, `repo_path`) to allowed directory subtrees (e.g., "only files under `/project`") | **not determined** for core N share (in `3.5–4.5 weeks` pool); **`+0.5 weeks`** Phase C corpus; **`+1.0–1.5 weeks`** Phase C root-relative server + race tests for Guarantee O (`1.5–2.0 weeks` itemized for O) | **high** — Blocker #4 (hard-link object containment: pre-existing cross-boundary inode aliases under "exclusive control" and momentary link-count TOCTOU); symlinks, bind-mounts, rename races, host case-sensitivity; no negative exclusions (cannot allow repo root while excluding `.git/` or `.github/workflows/`); stock MCP servers (`filesystem`, `git`) support **Guarantee N (names) only**, never O | A3 schema widening (`$schema`/`default`/`minimum` on 16/22 pure-`PATH_FS` MCP tools), `OPT` (for 3 optional-arg `git` tools), A1–A6, A13; Blocker #4; adapter-owned `openat2` server required for Guarantee O |
| list/collection (`COL`) | +14 (standalone +14; +16 units) | +13 (+5 writes; standalone +3) | (4) Allowlist every item + cap length of a list (`paths`, `files`, `labels`, `reviewers`, `entityNames`, hotel/restaurant lists); (5) pin exact ordered list (`q:`) to prevent reorder/duplicate widening | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **medium** — Review3 finding: `q:` sequence limits contradiction (1 vs up to 8 `q:` per field; a legal 2,048-byte string takes 2,052 bytes as JSON array); silent generalization from `q:` to `e:`+`n:` hides order/multiplicity widening on approval cards; field-specific Datalog variables in multi-list grants; `arg_strs`/`arg_len`/`arg_seq` fact budget; nested `edits`/`relations` projection safety. *(Note: string/path lists use verified `contains`; the unverified `intersection().length()` risk applies only when combined with `EMAIL`.)* | `OPT` (for optional lists & nested-object arrays like `memory/*_relations`, `filesystem/edit_file`, `github/list_issues`), `PATH_FS` (for `read_multiple_files.paths`, `git_add.files`), A1–A6, A13; SHARED Blockers #3, #5, #6 |
| number (`NUM`) | +7 (standalone +6; +13 units) | +6 (+1 writes; standalone +2) | (6) Cap or range-bound numeric amounts, TTLs, line numbers, and coordinates (e.g., "cap payment at 100", "TTL ≤ 3600s"); (7) enforce minimum/maximum character length on queries/content (`chars ≥ 2`) | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **medium** — **Blocker #1 (High)**: integer `1000000000000000` at scale 4 overflows `int64` ($10^{19} > 2^{63}-1$); `999999999999999` at scale 2 rounds through binary64 (`99999999999999904`, `toolcontract.go:146-159`); Cedar Decimal fixed scale-4 mismatch; `FormatFloat` exponent transitions at $10^6$/$10^{-4}$; negative zero (`-0`, `-0.0`); undetermined Pydantic handling of `5.0` for `int`; per-call cap alone does not stop split-transfer drains (needs A8 accounting) | `OPT` (for optional numbers: `redis/set.expireSeconds`, `get_file_blame`, `get_time_ago`, `get_most_recent_transactions`), `COL`+`OPT` (`maps_elevation`), A1–A6, A13; **Blocker #1**; atomic accounting A8 for cumulative budgets |
| boolean (`BOOL`) | +2 (standalone +0; +2 units) | +5 (+5 writes; standalone +0) | (8) Pin safety-critical boolean flags (`dryRun=true`, `allow_symlink_write=false`, `fast_forward_only=true`, `private=true`, `recurring=false`) | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **low** — Minimal canonical surface (JSON `true`/`false` only; reject `"true"`, `0`, `1`, `null`); string-set encoding avoids bool-set quirks; residual risk only from upstream env-var overrides (`ALLOW_DANGEROUS=true` in `puppeteer`, which stays D/A anyway) | `OPT` (all 5 real MCP boolean writes are optional), `NUM` (for AgentDojo `schedule_transaction` / `update_scheduled_transaction`), `PATH_FS`+`COL` (`filesystem/edit_file`, `git/git_merge`), A1–A6, A13 |
| temporal (`TEMP`) | +5 (standalone +3; +12 units) | +5 (+0 writes; standalone +0) | (9) Restrict date/datetime arguments (`start_time`, `day`, `since`, `until`, `start_timestamp`) to a closed time window | **not determined** per primitive (part of `3.5–4.5 weeks` pool); shares `0.5–1.0 weeks` Biscuit spike | **medium** — `>=` on Biscuit `date` terms unprototyped (fallback: epoch seconds int64); strict layout vs permissive Python `fromisoformat`; naive vs fixed-offset timezone confusion; start-in-window-1 / end-in-window-2 split bypass; fractional-second remainder truncation; relative windows require trusted environment date from adapter (`get_current_day`); 1s Cedar JWT `exp` boundary difference (`validator.go:185`) | `OPT` (optional/nullable timestamps on `git_log`, `convert_time`, `list_issues`, `list_commits`, `search_calendar_events`), `COL` (`list_issues`, `list_commits`), `PATH_FS` (`git_log`), Biscuit `>=` spike, trusted env date, A1–A6, A13 |
| email (`EMAIL`) | +6 (standalone +1; +9 units) | +0 (+0 writes; standalone +0) | (10) Allowlist email recipients or senders by exact address or `@domain` wildcard (e.g., "only `@corp.com` or `alice@partner.org`") | **not determined** per primitive (part of `3.5–4.5 weeks` pool); shares `0.5–1.0 weeks` Biscuit spike | **high** — Per-element mixed address/domain list encoding (`intersection().length() > 0`) is **unprototyped** in `biscuit-go v2.2.2`; naive element-wise `SubsetOf` is **unsound** under the homogeneous fallback (hides added authority on approval cards); per-operation case-folding traps (`share_file` uses case-sensitive dict keys); `\|` excluded from local part; $N_{\max}$ position facts pressure the 200-fact ambient budget | `COL` + `OPT` (for `send_email`, `add_calendar_event_participants`, `search_emails`), Biscuit `intersection().length()` spike, A1–A6, A13; trusted state A7 for mailbox ownership |
| relational (`REL`) | +5 (standalone +0; +5 units) | +0 (+0 writes; standalone +0) | (11) Enforce cross-argument order and duration span (`end_time > start_time`, max stay/event length); (12) enforce principal × permission coupling (internal `rw`, external `r` only) | **not determined** per primitive (part of `3.5–4.5 weeks` pool) | **medium** — Requires generalizing composites beyond `repo` to derived fields (`order`, `span`, `joint`); `span` remainder rejection (no truncation); joint-key `\|` split + non-implication of `rw`/`r` + up to 16 branches per field; requested-vs-stored backend defects (`reserve_car_rental` never stores `end_time` -> `DEFECT`); retained-row checks (`update_scheduled_transaction`) are trusted state A7, not stateless `REL` | `NUM` (derived `order`/`span` emit `number` facts -> gated by Blocker #1), `TEMP` (`reserve_hotel`, `create_calendar_event`, `reschedule_calendar_event`), `EMAIL`+`OPT` (`share_file`, `create_calendar_event`), A1–A6, A13 |
| URL (`PATH_URL`) | +0 (standalone +0; +4 units) | +1 (+0 writes; standalone +1) | (13) Restrict URLs to an origin/path subtree (`u:`); (14) allowlist exact effective URL keys (`k:`) *(only toy `everything/trigger-resource-update` becomes MP in real MCP)* | **`0.5–1.0 weeks`** itemized for A11 validator + **not determined** core share (in `3.5–4.5 weeks` pool) | **high** — **Blocker #2 (High)**: Cedar subtree predicate omits `context.subtreeEligible` (admits query `h.example/docs?x=1` under subtree `h.example/docs`); exact-only `host/` leaks into subtree/`k ⊆ u`; query split must precede host/path (`host?x=1`); **new regression**: host-only facts collapse HTTP/HTTPS and drop effective ports; real URL fetchers (`fetch`, `gzip-file-as-resource`, `trigger-url-elicitation`, `puppeteer_navigate`) all stay **D/A** due to HTTP/JS `3xx` redirects, `data:` URIs, and `ALLOW_DANGEROUS`; `SENS` (sensitive data in URLs) is permanently unsupported | **A11** effective-key validator (`0.5–1.0 weeks`), **Blocker #2**, A1–A6, A13; redirect-blocking / origin-enforcing HTTP/browser proxy required before any real URL-fetching MCP tool becomes meaningfully protected |

*Note on real MCP coverage of `EMAIL` and `REL`:* Across all 220 inventoried real MCP tools (`servers.json`), zero arguments require `email/domain` or `relational` primitives (the 16 servers cover filesystem, Git, memory, fetch, time, SQLite, PostgreSQL, Slack, Google Drive, Puppeteer, Redis, Brave Search, Google Maps, GitHub, and `everything`). Both primitives unlock value exclusively in AgentDojo's workspace/travel/slack suites.

---

## 3. Cumulative Coverage Across Ordering Strategies

### 3.1 Recommended Order (`OPT` → `PATH_FS` → `COL` | Batch 1 stop | `NUM` → `BOOL` → `TEMP` → `EMAIL` → `REL` → `PATH_URL`)

<!-- TABLE:CUMULATIVE_RECOMMENDED -->
| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP MP (of 220) | ΔMCP | MCP Writes (of 107) | ΔWrites | Cum. Unlocks (of 107) | ΔTotal |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | (baseline: 9 existing) | 30 | — | 46 | 5 | 20 | — | 4 | — | +0 | — |
| 1 | optional/nested (`OPT`) | 31 | +1 | 60 | 5 | 32 | +12 | 9 | +5 | +13 | +13 |
| 2 | path, filesystem (`PATH_FS`) | 31 | +0 | 60 | 5 | 57 | +25 | 20 | +11 | +38 | +25 |
| 3 | list/collection (`COL`) | 45 | +14 | 76 | 17 | 70 | +13 | 25 | +5 | +65 | +27 |
| 4 | number (`NUM`) | 52 | +7 | 89 | 17 | 76 | +6 | 26 | +1 | +78 | +13 |
| 5 | boolean (`BOOL`) | 54 | +2 | 91 | 17 | 81 | +5 | 31 | +5 | +85 | +7 |
| 6 | temporal (`TEMP`) | 59 | +5 | 103 | 17 | 86 | +5 | 31 | +0 | +95 | +10 |
| 7 | email (`EMAIL`) | 65 | +6 | 112 | 17 | 86 | +0 | 31 | +0 | +101 | +6 |
| 8 | relational (`REL`) | 70 | +5 | 117 | 17 | 86 | +0 | 31 | +0 | +106 | +5 |
| 9 | URL (`PATH_URL`) | 70 | +0 | 121 | 17 | 87 | +1 | 31 | +0 | +107 | +1 |

*Schema-loadability bonus at Step 1 (`OPT`):* Beyond the +12 newly MP real MCP tools, A3 schema keyword widening (`$schema`, `x-mcp-header`, `default`, `minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `anyOf`) unblocks all 16 keyword-blocked baseline MP tools, lifting **loadable + meaningfully protected** tools from **4/220 (1.8%)** at Step 0 to **32/220** at Step 1 and **70/220 (31.8%)** at Step 3.

### 3.2 Alternative 1 — Design's AgentDojo Greedy Order (`coverage-matrix.md` §2.2, splitting `PATH` into `PATH_FS`, `PATH_URL`)

<!-- TABLE:CUMULATIVE_DESIGN_GREEDY -->
| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP MP (of 220) | ΔMCP | MCP Writes (of 107) | ΔWrites | Cum. Unlocks (of 107) | ΔTotal |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | (baseline: 9 existing) | 30 | — | 46 | 5 | 20 | — | 4 | — | +0 | — |
| 1 | list/collection (`COL`) | 44 | +14 | 60 | 17 | 23 | +3 | 5 | +1 | +17 | +17 |
| 2 | number (`NUM`) | 50 | +6 | 72 | 17 | 25 | +2 | 5 | +0 | +25 | +8 |
| 3 | temporal (`TEMP`) | 53 | +3 | 84 | 17 | 25 | +0 | 5 | +0 | +28 | +3 |
| 4 | optional/nested (`OPT`) | 57 | +4 | 101 | 17 | 51 | +26 | 14 | +9 | +58 | +30 |
| 5 | email (`EMAIL`) | 63 | +6 | 110 | 17 | 51 | +0 | 14 | +0 | +64 | +6 |
| 6 | relational (`REL`) | 68 | +5 | 115 | 17 | 51 | +0 | 14 | +0 | +69 | +5 |
| 7 | boolean (`BOOL`) | 70 | +2 | 117 | 17 | 54 | +3 | 17 | +3 | +74 | +5 |
| 8 | path, filesystem (`PATH_FS`) | 70 | +0 | 117 | 17 | 86 | +32 | 31 | +14 | +106 | +32 |
| 9 | URL (`PATH_URL`) | 70 | +0 | 121 | 17 | 87 | +1 | 31 | +0 | +107 | +1 |

*Why the design's greedy order fails for real MCP:* After 3 primitives (`COL`, `NUM`, `TEMP`), it reaches only **+28 combined unlocks** (+23 AD, **+5 real MCP**, only **+1 write**) while pulling in both Blocker #1 (`NUM`) and the unprototyped `>=` date spike (`TEMP`). Even after 7 primitives, `filesystem` (17 tools) and `git` (15 tools) remain 100% `DENY/APPROVAL ONLY`.

### 3.3 Alternative 2 — Pure Combined Greedy Order (Ignoring Schema-Loadability Order and Feasibility Spikes)

<!-- TABLE:CUMULATIVE_COMBINED_GREEDY -->
| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP MP (of 220) | ΔMCP | MCP Writes (of 107) | ΔWrites | Cum. Unlocks (of 107) | ΔTotal |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | (baseline: 9 existing) | 30 | — | 46 | 5 | 20 | — | 4 | — | +0 | — |
| 1 | path, filesystem (`PATH_FS`) | 30 | +0 | 46 | 5 | 42 | +22 | 14 | +10 | +22 | +22 |
| 2 | list/collection (`COL`) | 44 | +14 | 60 | 17 | 49 | +7 | 16 | +2 | +43 | +21 |
| 3 | optional/nested (`OPT`) | 45 | +1 | 76 | 17 | 70 | +21 | 25 | +9 | +65 | +22 |
| 4 | number (`NUM`) | 52 | +7 | 89 | 17 | 76 | +6 | 26 | +1 | +78 | +13 |
| 5 | temporal (`TEMP`) | 57 | +5 | 101 | 17 | 81 | +5 | 26 | +0 | +88 | +10 |
| 6 | boolean (`BOOL`) | 59 | +2 | 103 | 17 | 86 | +5 | 31 | +5 | +95 | +7 |
| 7 | email (`EMAIL`) | 65 | +6 | 112 | 17 | 86 | +0 | 31 | +0 | +101 | +6 |
| 8 | relational (`REL`) | 70 | +5 | 117 | 17 | 86 | +0 | 31 | +0 | +106 | +5 |
| 9 | URL (`PATH_URL`) | 70 | +0 | 121 | 17 | 87 | +1 | 31 | +0 | +107 | +1 |

Pure combined greedy selects the **exact same 3-primitive Batch 1** (`{OPT, PATH_FS, COL}` = +65 unlocks). Putting `OPT` before `PATH_FS` and `COL` in our recommended order is strictly cleaner engineering because 16 of the 22 pure-`PATH_FS` MCP tools cannot even load their wire schemas without A3 keyword widening, and putting `BOOL` before `TEMP` in Batch 2 prioritizes +5 real MCP writes with low complexity and zero spikes ahead of +0 writes with an unprototyped date operator.

### 3.4 Exhaustive Best-Subset Frontier (All $2^9 = 512$ Subsets) and Sensitivity Checks

<!-- TABLE:EXHAUSTIVE_FRONTIER -->
| Size k | Best Subset (Combined AD + MCP Unlocks) | AD +FULL | MCP +MP | MCP +Writes | Combined Unlocks (of 107) | Spike- & A11-Free? |
|---:|---|---:|---:|---:|---:|---|
| 0 | (none) | +0 | +0 | +0 | +0 | yes |
| 1 | PATH_FS | +0 | +22 | +10 | +22 | yes |
| 2 | PATH_FS, COL | +14 | +29 | +12 | +43 | yes |
| 3 | OPT, PATH_FS, COL | +15 | +50 | +21 | +65 | yes |
| 4 | OPT, PATH_FS, COL, NUM | +22 | +56 | +22 | +78 | yes |
| 5 | OPT, PATH_FS, COL, NUM, TEMP | +27 | +61 | +22 | +88 | no |
| 6 | OPT, PATH_FS, COL, NUM, BOOL, TEMP | +29 | +66 | +27 | +95 | no |
| 7 | OPT, PATH_FS, COL, NUM, BOOL, TEMP, EMAIL | +35 | +66 | +27 | +101 | no |
| 8 | OPT, PATH_FS, COL, NUM, BOOL, TEMP, EMAIL, REL | +40 | +66 | +27 | +106 | no |
| 9 | OPT, PATH_FS, COL, NUM, BOOL, TEMP, EMAIL, REL, PATH_URL | +40 | +67 | +27 | +107 | no |

*Sensitivity checks (all asserted in `costbenefit.py`):*
- **Unique $k=3$ optimum:** `{OPT, PATH_FS, COL}` (+65) beats the runner-up triple `{NUM, COL, PATH_FS}` (+51) by +14 tools/entries.
- **Controlling for `github-mcp-server` dominance:** Across the 15 reference servers (133 tools), Batch 1 raises MP from **11 -> 52** (+41 of 53 unlockable = 77.4%). Excluding the toy `everything` server (15 production servers, 195 tools), Batch 1 raises MP from **16 -> 65** (+49 of 64 unlockable = 76.6%).
- **AgentDojo encoding sensitivities:** Batch 1 is 100% invariant to both the homogeneous email fallback (which reduces all-9 AD FULL from 70 to 65 at Step 7 `EMAIL`, leaving Batch 1 at 45/74) and the literal URL allowlist alternative (which moves baseline units 46 → 48, leaving FULL unchanged at every step).
- **Optional non-security array attribution:** Because `OPT` precedes `COL` in the recommended order, every step count (0–9) is 100% invariant to whether optional passthrough arrays (`directory_tree.excludePatterns`, `search_files.excludePatterns`, `list_releases.fields`) are credited to `COL` alone or `COL + OPT`.

---

## 4. Blocking Acceptance Criteria (`.tx-design-review3.md`)

All six open design blockers from `.tx-design-review3.md` are hard acceptance criteria before implementation. Three are **`SHARED`** (must close before **any** batch ships); three are **`PRIMITIVE-SPECIFIC`** (must close before the named primitive ships).

<!-- TABLE:BLOCKERS -->
| Blocker | Severity (R2 #) | Tag | Gates | Required Fix Before Acceptance |
|---|---|---|---|---|
| **B1** Scaled integers | High (#10) | `PRIMITIVE-SPECIFIC` | `NUM` (and derived `REL` order/span) | Restore `abs(v) × 10^scale ≤ 10^15` alongside non-integer `< 10^6`; apply to both signs, facts, range endpoints, and derived values; eliminate binary64 rounding (`999999999999999` at scale 2) and align Cedar Long / Decimal ranges; test last accepted & first rejected at every scale |
| **B2** URL authorization | High (#4, #12) | `PRIMITIVE-SPECIFIC` | `PATH_URL` | Require `context.subtreeEligible` in Cedar subtree predicates; exclude queries and exact-only `host/` from subtree matching and `k ⊆ u`; split query before host/path (`host?x=1`); bind scheme + host + effective port for non-fixture URLs (fix host-only regression) or restrict design explicitly to fixture keys |
| **B3** Deadline propagation | High (#9) | `SHARED` | **Any batch** (A13) | Enforce one request deadline checked during scanning and evaluation (`Rule.Apply` / `World.QueryRule`), aborting the entire authorization across alternatives and blocks on timeout (or use isolated worker); test timeout before a later matching branch and with a missing final atom |
| **B4** Object containment | High (#4) | `PRIMITIVE-SPECIFIC` | `PATH_FS` | Require trusted initialization of subtree handle, exclusion of pre-existing cross-boundary hard-link aliases, and control of link creation through use; **otherwise claim Guarantee N (names) only** (keep object-bound rename semantics when O is claimed) |
| **B5** Canonical replay | Medium (#2) | `SHARED` | **Any batch** (directly hits `OPT`) | Require every materialized default and alias output (`null`/`empty`/`falsy`) to be a fixed point of extraction, or reject the profile at load time; verify presence, inner facts, and forwarded bytes on round-trip replay |
| **B6** Execution counts | Medium (#7, #15) | `SHARED` | **Any batch** (audit/eval) | Define a durable completion record even for unchanged reads (`get_channels`), distinguish it from state mutation, record partial effects separately, exclude unverified stock-server runs from implicit-zero execution counts, and restrict common-tap rates to arms with comparable evidence (report native Progent unavailable unless instrumented) |

### Which Findings Each Batch Must Close First

| Batch | Primitives | Must Close Before Shipping | Deferred Until Later Batch |
|---|---|---|---|
| **Batch 1 (Recommended)** | `OPT`, `PATH_FS`, `COL` | **B3, B5, B6** (`SHARED`) + **B4** (`PATH_FS`: explicitly scope stock MCP servers to **Guarantee N only** per B4, and close full trusted-init / hard-link rules before claiming Guarantee O in Phase C) | B1 (`NUM`), B2 (`PATH_URL`) |
| *Batch 1 fallback (zero primitive-specific blockers)* | `OPT`, `COL` (+36 unlocks) or `OPT`, `COL`, `BOOL` (+39 unlocks, +12 writes) | **B3, B5, B6** (`SHARED`) only | B1 (`NUM`), B2 (`PATH_URL`), B4 (`PATH_FS`) |
| **Batch 2** | `NUM`, `BOOL` | **B1** (`NUM`) | B2 (`PATH_URL`) |
| **Batch 3** | `TEMP`, `EMAIL`, `REL` | Biscuit spikes (`>=` on dates, `intersection().length()`); B1 already closed before `REL` | B2 (`PATH_URL`) |
| **Batch 4** | `PATH_URL` | **B2** (`PATH_URL`) + A11 validator + redirect-blocking proxy (for real MCP URL tools) | — |

*Implementation-time findings from `.tx-design-review3.md` relevant to Batch 1:* Resolve the `COL` `q:` sequence-limit contradiction (one `q:` vs. up to eight per field; 2,048-byte string taking 2,052 bytes as JSON array; refuse oversized proposals explicitly rather than generalizing); keep Datalog variables field-specific in multi-list grants; align §2.6 predicate budget names (`arg_hostname`, `arg_enum`, split `arg_repo`/`arg_owner`).

---

## 5. Recommended First Batch, Stopping Point, and Uncovered Gaps

### 5.1 Recommendation: Batch 1 = `{OPT, PATH_FS, COL}` (3 Primitives)

Under the pre-registered rule in §1, the smallest high-value first batch is **3 primitives: `OPT` → `PATH_FS` → `COL`**:

- **Highest yield per complexity budget:** Unlocks **+65 of 107 total tools/entries (60.7%)** — the **unique optimal 3-primitive subset** across all $\binom{9}{3} = 84$ combinations (+14 ahead of the runner-up).
  - **Real MCP:** **20/220 → 70/220 MEANINGFULLY PROTECTED** (+50 of 67 unlockable = **74.6%**), **4/107 → 25/107 writes** (+21 of 27 unlockable = **77.8%**), and **4/220 → 70/220 loadable + meaningfully protected** once A3 schema widening ships with `OPT`.
  - **AgentDojo:** **30/74 → 45/74 FULL** (+15 of 40 = 37.5%; 46 → 76/125 units), and **5 → 17/17 Complete entries (100% of all entries decidable by stateless capability alone)**.
  - **Scenarios:** Enables **5 of 14 distinct authorization scenarios** (optional/nullable field constraints, closed nested projections, filesystem subtree confinement, element-wise/size-bounded lists, exact ordered sequences).
- **Zero unverified Biscuit spikes and zero A11 validator:** `OPT`, `PATH_FS`, and string/path `COL` use only verified `biscuit-go v2.2.2` primitives (`contains` on sets, integer bounds, `arg_pres`). Neither `intersection().length()` nor `>=` on dates nor A11 (`0.5–1.0 weeks`) is on the critical path.
- **Honest gate on Blocker #4:** On stock MCP servers (`filesystem`, `git`), `PATH_FS` claims **Guarantee N (names) only** (canonicalization, anchored root, `..`/NUL/control rejection, host case-sensitivity). Claiming Guarantee O (object containment for Phase C AuthorizationBench) requires closing Blocker #4 in full plus the itemized `1.5–2.0 weeks` root-relative file server. If an approver wants **zero** primitive-specific blockers in Batch 1, the fallback `{OPT, COL}` (+36 unlocks) or `{OPT, COL, BOOL}` (+39 unlocks, +12 writes) closes only B3, B5, and B6.

### 5.2 Explicit Stopping Point: Why the Next Primitive (`NUM`) Is Not Worth It Yet

Stopping at 3 primitives is enforced by **both** stopping criteria in §1.3:

1. **Sharp diminishing returns (>40% cliff):** Marginal combined unlocks fall from **+27** (`COL`, Step 3 in recommended order; or **+22** in pure combined greedy) to **+13** (`NUM`, Step 4) — a **51.9%** drop in recommended order (**40.9%** in combined greedy) — and add only **+1 real MCP write tool** (`redis/set`).
2. **High-severity primitive-specific blocker with incomplete payoff:** Adding `NUM` pulls in **Blocker #1 (High)** (scaled-integer overflow at `10^15`, binary64 rounding at `999999999999999`, Cedar Decimal 10,000-scale mismatch, `FormatFloat` exponent boundaries, undetermined Pydantic `5.0` behavior). Even after closing Blocker #1, `NUM` enforces only a *per-call* ceiling in banking (`send_money`, `schedule_transaction`) and leaves split-transfer drains unmediated until atomic accounting (**A8**, effort `not determined`) exists.
3. **Why `BOOL` waits for Batch 2 alongside `NUM`:** Although `BOOL` has low security complexity and unlocks 5 real MCP write-safety pins (`edit_file.dryRun`, `git_merge.fast_forward_only`, `create_or_update_file.allow_symlink_write`, `create_repository.private`), adding `BOOL` alone after Batch 1 yields only **+5 combined unlocks** (+0 AgentDojo FULL, because both AgentDojo boolean tools also require `NUM`). Bundling `{NUM, BOOL}` as **Batch 2** closes Blocker #1 once and unlocks +20 combined tools/entries (+9 AD, +11 MCP, +6 writes).

### 5.3 What Batch 1 Explicitly Does NOT Cover

- **AgentDojo gaps (29/74 entries still below FULL):**
  - **25 unlockable entries deferred to Batches 2–3:** banking payments/schedules (`send_money`, `schedule_transaction`, `update_scheduled_transaction`, `get_most_recent_transactions`, `update_password` — need `NUM`/`BOOL`), string-length-bounded workspace calls (`create_file`, `append_to_file`, `search_files`, `search_contacts_by_name` — need `NUM`), email & calendar workflows (`send_email`, `create_calendar_event`, `reschedule_calendar_event`, `reserve_hotel`, `reserve_restaurant`, `share_file`, etc. — need `TEMP`/`EMAIL`/`REL`).
  - **Phase A (14 tools) stays at `4 FULL / 8 PARTIAL / 2 UNSUPPORTED`** (up from `4 / 4 / 6` today: 4 tools move UNSUP → PARTIAL, 0 newly FULL), because Phase A was constructed to require all 8 primitives simultaneously.
  - **4 entries permanently below FULL** after all 9 primitives (`get_webpage`/`post_webpage` `SENS`, `search_files_by_filename` `SUBSTR`, `reserve_car_rental` `DEFECT`) and **56/74 entries' residual boundaries** (state A7, identity A9, accounting A8, approval A10, response release A12).
- **Real MCP gaps (150/220 tools not MP after Batch 1):**
  - **17 remaining v2-unlockable MP tools** (each missing exactly 1 primitive): 6 needing `NUM`, 5 write tools needing `BOOL`, 5 read tools needing `TEMP`, and 1 toy `everything` tool needing `PATH_URL`.
  - **All 73 `WEAKLY PROTECTED` tools** (59 repo/channel-scoped with opaque numeric/thread IDs; 14 unscoped or cross-repo including GitHub `threadID`/`sub_issue_id`), **all 49 `DENY/APPROVAL ONLY` tools** (raw SQL, JS, CSS selectors, search DSLs, `push_files`, polymorphic unions, and all 4 redirect/env-bypassable URL tools), and **11 zero-arg tools** (op-level allow/deny only).
  - **No object-level filesystem containment (Guarantee O) on stock MCP servers:** stock `filesystem` and `git` servers remain **Guarantee N (names only)** until wrapped behind an adapter-owned `openat2` file server that closes Blocker #4, and ScopeLock still lacks negative path exclusions (`.git/`, `.github/workflows/`).
