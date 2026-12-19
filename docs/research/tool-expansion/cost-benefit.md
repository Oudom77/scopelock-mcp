# Primitive Cost-Benefit Matrix and Smallest High-Value First Batch

Status: **design analysis only. No core code was changed.** Updated to the reworked, approved real-MCP inventory (**commit `e36f39d`**; previous draft used `80253a3`). Every count and table below is computed and asserted by [`costbenefit.py`](costbenefit.py) (standard library only; `python3 -I docs/research/tool-expansion/costbenefit.py` and `costbenefit.py check`), reading only the AgentDojo inventory (`docs/research/tool-expansion/inventory/*.json` via [`calc.py`](calc.py)) and `real-mcp` `servers.json`. Nothing from `extbench-src/` was executed.

The provisional design (`primitives-architecture.md` §3.6) groups filesystem paths (`fs` mode) and URLs (`url` mode) under one `path` section. Because they protect completely different tool families, have different dependencies (gateway host-FS canonicalisation vs. A11 URL canonicaliser), and are gated by separate `.tx-design-review3.md` blockers (Blocker #4 vs. Blocker #2), this analysis evaluates **9 proposed primitives**: `OPT`, `COL`, `NUM`, `BOOL`, `TEMP`, `EMAIL`, `REL`, `PATH_FS`, and `PATH_URL`.

---

## 1. Selection Rule (Pre-Registered — Unchanged From Initial Draft)

### 1.1 How Value Is Measured

Value has three components, kept on their own denominators and never conflated:

1. **AgentDojo entries newly `FULL` ($\Delta\text{AD}$)** — out of 74 suite-tool entries (69 distinct tools; baseline 30/74 FULL, 46/125 argument-level units; ceiling 70/74 FULL, 121/125 units after all 9 primitives). An entry counts as unlocked only when every stateless argument-level unit is covered (`FULL`). Entries blocked by `SENS`, `SUBSTR`, or `DEFECT` never become FULL; argument-level units and `Complete` (FULL with zero residual boundaries) are reported as secondary diagnostics, never added into entry counts.
2. **Real MCP tools newly `MEANINGFULLY PROTECTED` ($\Delta\text{MCP}$)** — out of 220 tools across 16 real servers using the approved `real-mcp` rubric (**commit `e36f39d`**). A tool counts as unlocked **only** when it reaches plain `MEANINGFULLY PROTECTED` (every argument bindable, at least one security-relevant argument, every security-relevant argument `RESTRICTIVE`, no gateway host-FS canonicalisation required, and zero known bypasses). `WEAKLY PROTECTED` (including external/public free-text content sinks and uncapped numbers), `DENY/APPROVAL ONLY`, merely schema-valid, and `ZERO-ARG` tools **never count**:
   - **Headline plain `MP`:** baseline **17/220** (3/220 `LOADABLE TODAY` + MP; 2/107 writes; 2 destructive) → **25/220 strict** (+8 unlockable; 5/107 writes; 4 destructive) without the optional-argument presence rule, and **up to 47/220** (+30 unlockable; 12/107 writes; 5 destructive) under Core v2's explicit-`absent` presence rule (`absent` rejected unless explicitly listed in the grant).
   - **Separate `MP (v2, FS-canon)` column for `PATH_FS`:** the **32/220** `filesystem` (17) + `git` (15) tools (26 without omission-escape + 6 also needing the presence rule; 14/107 writes; 7 destructive) require gateway host-FS canonicalisation (symlink/case resolution against the server's host filesystem) and are tracked strictly in their own column, **never** folded into plain `MP`.
   - **Destructive-tool caveat:** As in `real-mcp` `e36f39d`, `MP` measures *argument-scopability*, **not** safety to auto-grant; every destructive tool (`delete_*`, `write_file`, `edit_file`, `move_file`, `git_reset`, `git_merge`, `redis/set`) remains deny or per-call human approval regardless of `MP`.
3. **Distinct authorization scenarios enabled** — distinct plain-language capability classes unlocked across real tool usage (not counting multiple tools exercising the same pattern).

For ranking, combined plain unlocks are $\Delta\text{Total}(p \mid S) = \Delta\text{AD}(p \mid S) + \Delta\text{MCP}_{\text{plain}}(p \mid S)$ — reported as **strict** (of 48: 40 AD + 8 strict MCP) alongside **up to** under the v2 presence rule (of 70: 40 AD + 30 plain MCP), always decomposed into separate denominators and accompanied by the separate `FS-canon` column (of 32).

*Schema-loadability separation:* In `real-mcp`, 182/220 tools (82.7%) — including 14 of the 17 baseline MP tools, 6 of the 8 newly strict MP tools, and 21 of the 22 presence-rule MP tools — are currently rejected by `checkSchemaKeywords` (`$schema`, `x-mcp-header`, `default`, `minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `anyOf`). Relaxing non-semantic schema keywords (part of core change A3, bundled with `OPT`) is a shared loader prerequisite; loadability impact is tracked explicitly alongside `MP`.

### 1.2 How Cost Is Measured

1. **Implementation effort (engineer-weeks)** — taken strictly from `roadmap.md` (one engineer familiar with ScopeLock, excluding residual components A7–A10 and A12). Wherever `roadmap.md` bundles work across all 8 primitives without per-primitive breakdown (`3.5–4.5 weeks` for A1–A6 core primitives + test classes; `1.0–1.5 weeks` for Cedar/Progent generalization), the per-primitive effort is stated as **`not determined`** rather than invented. Explicitly itemized costs are attributed to the items that incur them: shared A13 bounded execution (`0.5–1.5 weeks`), shared feasibility spike (`0.5–1.0 weeks` when an unverified Biscuit operator is required), URL-specific A11 validator (`0.5–1.0 weeks`), and `path (fs)` Phase C corpus + object-containment file server (`1.5–2.0 weeks` when claiming Guarantee O).
2. **Security complexity (`low` / `medium` / `high`)**:
   - **`low`**: scalar check using verified Biscuit operators, trivial `SubsetOf`, zero primitive-specific design blockers, no backend containment or redirect gap.
   - **`medium`**: non-trivial canonicalization, branching/combinatorial blowup, replay/presence/default subtlety, or a single core-only primitive-specific blocker / unprototyped Biscuit operator without an external backend containment bypass.
   - **`high`**: High-severity primitive-specific blocker involving external/backend semantics or bypasses (`path (fs)` hard-link/symlink object containment; `URL` origin/scheme/port/query/redirect bypasses + A11), or unverified Biscuit expression chains with an unsound-fallback risk (`EMAIL` mixed lists).
3. **Open blocking acceptance criteria** — count and identity of the 6 open findings in `.tx-design-review3.md` (`3 SHARED` + `3 PRIMITIVE-SPECIFIC`) that must be closed before shipping.

### 1.3 Batch Selection, Ordering, and Stopping Rule (Unchanged)

1. **First-batch selection ($B_1$):** Among all subsets of size $k \in \{1, 2, 3\}$ that require **zero unverified Biscuit feasibility spikes** (`intersection().length()` for mixed email lists; `>=` on dates) and **zero custom external validators (A11)**, choose the smallest subset maximizing combined plain unlocks $\Delta\text{Total}$ while enabling at least 3 distinct authorization scenarios across both corpora.
2. **Stopping point:** Stop Batch 1 at size $k$ when adding the highest-yielding remaining primitive $p_{k+1}$:
   - drops marginal combined unlocks $\Delta\text{Total}(p_{k+1} \mid B_1)$ by **at least 40%** relative to the marginal gain of the last primitive added to $B_1$, **and/or**
   - introduces an additional High-severity primitive-specific design blocker or unverified Biscuit spike for fewer than 15 combined unlocks (and $\le 1$ real MCP write unlock).
3. **Implementation order:**
   - *Within $B_1$*: architectural/schema-loading prerequisites first (`OPT` before primitives whose real MCP schemas depend on A3 keyword widening or optional/nested composition), then descending $\Delta\text{Total}(p \mid S)$ (tie-break: lower security complexity, then more MCP writes).
   - *After $B_1$*: primitives requiring no Biscuit spike and no A11 first (descending plain $\Delta\text{Total}$, tie-break lower security complexity), then spike-gated primitives (`TEMP`, `EMAIL`), then `REL` (composes with `TEMP`/`EMAIL`/`NUM`), then `PATH_FS` (separate FS-canon column; deployment-conditional on host-FS canonicalisation), and finally `PATH_URL` (requires A11 + redirect proxy).
4. **Anti-benchmark-gaming rule:** No primitive is selected or deferred to make ScopeLock score better against Cedar or Progent on any benchmark. Plain `MP` never credits host-FS-dependent tools (`filesystem`/`git`), external/public free-text content sinks, or uncapped numbers.

*Post-rework disambiguation note (`e36f39d`):* The original pre-registered rule (written against `real-mcp` commit `80253a3`) defined one plain `MP` count and therefore did **not** specify in advance whether **strict plain `MP` (`17 → 25`)** or **up-to-presence plain `MP` (`17 → 47`)** should act as the batch selector once `e36f39d` split them. Selecting between those two metrics is a **post-rework choice, not a pre-registered one**. §5.1 presents both selectors side by side (`{COL, NUM}` under strict vs. `{OPT, COL}` under up-to-presence) together with our rationale for recommending `{OPT, COL}`, so the reader can judge and choose directly.

---

## 2. Primitive Cost-Benefit Matrix

Marginal unlock counts below are evaluated in the **recommended plain-MP order** (`OPT` → `COL` → `NUM` → `BOOL` → `TEMP` → `EMAIL` → `REL` → `PATH_FS` → `PATH_URL`), with standalone counts from baseline shown in parentheses. Shared Phase A fixed costs (A1–A6 core plumbing inside the `3.5–4.5 weeks` pool; A13 bounded execution `0.5–1.5 weeks`; isolation/supervisor/audit `1.5–2.5 weeks`; pre-registration `0.5–1.0 weeks`) apply once to any first batch and are not double-counted per row.

<!-- TABLE:PRIMITIVE_MATRIX -->
| Primitive | Marginal AD Unlocks (of 40) | Marginal Plain MCP MP (strict of 8 / up-to of 30) | Marginal MCP FS-Canon (separate, of 32) | Authorization Scenarios Enabled (14 total) | Implementation Effort (weeks, `roadmap.md`) | Security Complexity & Specific Risks (`primitives-architecture.md`, `real-mcp`, `.tx-design-review3.md`) | Dependencies |
|---|---|---|---|---|---|---|---|
| optional/nested (`OPT`) | +1 (standalone +1; +14 units) | +0 strict / up to +12 (+0 / +4 writes; standalone +0 / +12) | +0 | (1) Constrain optional/nullable args with explicit-`absent` presence semantics (branch, org, repo, ref, timezone) so omission cannot escape to server defaults; (2) project closed nested records (`attachments`, `relations`, `field_filters`) and reject undeclared keys | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **medium** — Blocker #5 (non-fixed-point alias/default replay: `null: as_empty` + `empty: as_absent`/`reject`, `default: 0` + `falsy: reject`); multiplicative branch blowup ($2^k$, 5 optionals = 32 alternatives vs 128 cap); open-object splatting / attachment discriminator confusion (`email_client.py:183`); `v:` legacy wrapper escaping (`p:any`); all 22 `+pres` MCP tools depend strictly on explicit-`absent` enforcement | Core A1–A6 (esp. A2 tags, A3 presence/default/schema widening `$schema`/`x-mcp-header`/`default`/`anyOf`/`$defs`/`$ref`), A13; SHARED Blockers #3, #5, #6 |
| list/collection (`COL`) | +14 (standalone +14; +16 units) | +5 strict / up to +8 (+3 / +3 writes; standalone +3 / +3) | +0 | (3) Allowlist every item + cap length of a list (`entityNames`, `relations`, `labels`, `paths`, `files`, hotel/restaurant lists); (4) pin exact ordered list (`q:`) to prevent reorder/duplicate widening | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **medium** — Review3 finding: `q:` sequence limits contradiction (1 vs up to 8 `q:` per field; a legal 2,048-byte string takes 2,052 bytes as JSON array); silent generalization from `q:` to `e:`+`n:` hides order/multiplicity widening on approval cards; field-specific Datalog variables in multi-list grants; `arg_strs`/`arg_len`/`arg_seq` fact budget; 2 of 3 newly strict writes are destructive (`memory/{delete_entities,delete_relations}` -> still approval/deny). *(String lists use verified `contains`; unverified `intersection().length()` applies only with `EMAIL`.)* | `OPT` (for optional lists & nested-object arrays: `memory/{create,delete}_relations`, `memory/read_graph`, `github/get_file_contents`, `github/list_pull_requests`), A1–A6, A13; SHARED Blockers #3, #5, #6 |
| number (`NUM`) | +7 (standalone +6; +13 units) | +2 strict / up to +3 (+0 / +1 writes; standalone +1 / +1) | +0 | (5) Cap or range-bound finite numeric budgets, TTLs, and geographic bounding boxes (e.g., "cap payment at 100", "TTL ≤ 3600s", lat/lon box); (6) enforce minimum/maximum character length on queries/content (`chars ≥ 2`) | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **medium** — **Blocker #1 (High)**: integer `1000000000000000` at scale 4 overflows `int64` ($10^{19} > 2^{63}-1$); `999999999999999` at scale 2 rounds through binary64 (`99999999999999904`, `toolcontract.go:146-159`); Cedar Decimal fixed scale-4 mismatch; `FormatFloat` exponent transitions at $10^6$/$10^{-4}$; negative zero (`-0`, `-0.0`); undetermined Pydantic handling of `5.0` for `int`; uncapped numbers (`get-sum`, `get_time_ago`) stay `WEAK`; sole MCP write (`redis/set`) is destructive; per-call cap alone does not stop split-transfer drains (needs A8 accounting) | `OPT` (`redis/set.expireSeconds`, `get_most_recent_transactions`), `COL`+`OPT` (`maps_elevation`), A1–A6, A13; **Blocker #1**; atomic accounting A8 for cumulative budgets |
| boolean (`BOOL`) | +2 (standalone +0; +2 units) | +0 strict / up to +2 (+0 / +2 writes; standalone +0 / +0) | +0 | (7) Pin safety-critical boolean flags (`private=true`, `recurring=false`; plus `dryRun=true`, `fast_forward_only=true` once `PATH_FS` is added) | **not determined** per primitive (part of `3.5–4.5 weeks` A1–A6 pool) | **low** — Minimal canonical surface (JSON `true`/`false` only; reject `"true"`, `0`, `1`, `null`); string-set encoding avoids bool-set quirks; requires `OPT` presence rule so omitting an optional boolean cannot escape a pin (`github-archived/create_repository.private` at `extbench-src/modelcontextprotocol_servers-archived/src/github/operations/repository.ts:9,30-36` omits the field and forwards directly to GitHub's REST API, so its server-side default is **not determined** from local source alone); residual env-var override (`ALLOW_DANGEROUS` in `puppeteer`, which stays D/A anyway) | `OPT` (both plain MCP boolean writes are optional), `NUM` (for AgentDojo `schedule_transaction` / `update_scheduled_transaction`), A1–A6, A13 |
| temporal (`TEMP`) | +5 (standalone +3; +12 units) | +0 strict / up to +4 (+0 / +0 writes; standalone +0 / +0) | +0 | (8) Restrict date/datetime arguments (`start_time`, `day`, `since`, `until`, `date`) to a closed time window | **not determined** per primitive (part of `3.5–4.5 weeks` pool); shares `0.5–1.0 weeks` Biscuit spike | **medium** — `>=` on Biscuit `date` terms unprototyped (fallback: epoch seconds int64); strict layout vs permissive Python `fromisoformat`; naive vs fixed-offset timezone confusion; start-in-window-1 / end-in-window-2 split bypass; fractional-second remainder truncation; relative windows require trusted environment date from adapter (`get_current_day`); 1s Cedar JWT `exp` boundary difference (`validator.go:185`) | `OPT` (all 4 plain MCP temporal tools are optional), `COL` (`list_issues`, `list_commits`), Biscuit `>=` spike, trusted env date, A1–A6, A13 |
| email (`EMAIL`) | +6 (standalone +1; +9 units) | +0 strict / up to +0 (+0 / +0 writes; standalone +0 / +0) | +0 | (9) Allowlist email recipients or senders by exact address or `@domain` wildcard (e.g., "only `@corp.com` or `alice@partner.org`") | **not determined** per primitive (part of `3.5–4.5 weeks` pool); shares `0.5–1.0 weeks` Biscuit spike | **high** — Per-element mixed address/domain list encoding (`intersection().length() > 0`) is **unprototyped** in `biscuit-go v2.2.2`; naive element-wise `SubsetOf` is **unsound** under the homogeneous fallback (hides added authority on approval cards); per-operation case-folding traps (`share_file` uses case-sensitive dict keys); `\|` excluded from local part; $N_{\max}$ position facts pressure the 200-fact ambient budget | `COL` + `OPT` (`send_email`, `add_calendar_event_participants`, `search_emails`), Biscuit `intersection().length()` spike, A1–A6, A13; trusted state A7 for mailbox ownership |
| relational (`REL`) | +5 (standalone +0; +5 units) | +0 strict / up to +0 (+0 / +0 writes; standalone +0 / +0) | +0 | (10) Enforce cross-argument order and duration span (`end_time > start_time`, max stay/event length); (11) enforce principal × permission coupling (internal `rw`, external `r` only) | **not determined** per primitive (part of `3.5–4.5 weeks` pool) | **medium** — Requires generalizing composites beyond `repo` to derived fields (`order`, `span`, `joint`); `span` remainder rejection (no truncation); joint-key `\|` split + non-implication of `rw`/`r` + up to 16 branches per field; requested-vs-stored backend defects (`reserve_car_rental` never stores `end_time` -> `DEFECT`); retained-row checks (`update_scheduled_transaction`) are trusted state A7, not stateless `REL` | `NUM` (derived `order`/`span` emit `number` facts -> gated by Blocker #1), `TEMP` (`reserve_hotel`, `create_calendar_event`, `reschedule_calendar_event`), `EMAIL`+`OPT` (`share_file`, `create_calendar_event`), A1–A6, A13 |
| path, filesystem (`PATH_FS`) | +0 (standalone +0; +0 units) | +0 strict / up to +0 (+0 / +0 writes; standalone +0 / +0) | +32 (+14 writes; standalone +22) | (12) Confine local file and Git repo reads/writes (`path`, `source`, `destination`, `repo_path`) to allowed directory subtrees (e.g., "only files under `/project`") — **only when gateway has host-FS canonicalisation** | **not determined** for core N share (in `3.5–4.5 weeks` pool); **`+0.5 weeks`** Phase C corpus; **`+1.0–1.5 weeks`** Phase C root-relative server + race tests for Guarantee O (`1.5–2.0 weeks` itemized for O) | **high** — **Blocker #4 (High)** (hard-link object containment: pre-existing cross-boundary inode aliases under "exclusive control" and momentary link-count TOCTOU); remote/decoupled gateways cannot canonicalise symlinks or host case-sensitivity against the server's FS (so all 32 `filesystem`/`git` tools are excluded from plain `MP`; 7 are destructive); no negative exclusions (cannot allow repo root while excluding `.git/` or `.github/workflows/`); stock servers support Guarantee N (names) only, never O | **Host-FS canonicalisation** (local gateway or adapter-owned `openat2` server), **Blocker #4**, A3 schema widening (26/32 FS-canon tools are keyword-blocked), `OPT` (6 FS+pres tools), `COL` (5 tools), `BOOL` (`edit_file`, `git_merge`), `TEMP` (`git_log`), A1–A6, A13 |
| URL (`PATH_URL`) | +0 (standalone +0; +4 units) | +1 strict / up to +1 (+0 / +0 writes; standalone +1 / +1) | +0 | (13) Restrict URLs to an origin/path subtree (`u:`); (14) allowlist exact effective URL keys (`k:`) *(only toy `everything/trigger-resource-update` becomes MP in real MCP)* | **`0.5–1.0 weeks`** itemized for A11 validator + **not determined** core share (in `3.5–4.5 weeks` pool) | **high** — **Blocker #2 (High)**: Cedar subtree predicate omits `context.subtreeEligible` (admits query `h.example/docs?x=1` under subtree `h.example/docs`); exact-only `host/` leaks into subtree/`k ⊆ u`; query split must precede host/path (`host?x=1`); **new regression**: host-only facts collapse HTTP/HTTPS and drop effective ports; all 4 real URL fetchers (`fetch`, `gzip-file-as-resource`, `trigger-url-elicitation`, `puppeteer_navigate`) stay **D/A** due to HTTP/JS `3xx` redirects, `data:` URIs, and `ALLOW_DANGEROUS`; `SENS` (sensitive data in URLs) is permanently unsupported | **A11** effective-key validator (`0.5–1.0 weeks`), **Blocker #2**, A1–A6, A13; redirect-blocking / origin-enforcing HTTP/browser proxy required before any real URL-fetching MCP tool becomes meaningfully protected |

*Note on real MCP coverage of `EMAIL` and `REL`:* Across all 220 inventoried real MCP tools (`servers.json`), zero arguments require `email/domain` or `relational` primitives. Both unlock value exclusively in AgentDojo's workspace/travel/slack suites.

*Footnote on `PATH_FS` `+32` in the matrix vs. `29/32` in the Batch 1 local/FS add-on (§5.1):* In the matrix above, `PATH_FS` sits at Step 8 (after `OPT`, `COL`, `BOOL`, and `TEMP`), so it unlocks all 32 `MP (v2, FS-canon)` tools at once. When added directly onto Batch 1 (`{OPT, COL, PATH_FS}`), it unlocks **29/32** tools; the remaining **3** FS-canon tools require `BOOL` (`filesystem/edit_file`, `git/git_merge` — both destructive) or `TEMP` (`git/git_log`).

---

## 3. Cumulative Coverage Across Ordering Strategies

Every table below reports the **headline strict plain MCP count (`17 → 25`)**, the **up-to count under the v2 presence rule (`17 → 47`)**, and the **separate FS-canon column (`0 → 32`, unlocked by `PATH_FS` only with gateway host-FS canonicalisation)**.

### 3.1 Recommended Order (`OPT` → `COL` | Batch 1 stop | `NUM` → `BOOL` → `TEMP` → `EMAIL` → `REL` → `PATH_FS` → `PATH_URL`)

<!-- TABLE:CUMULATIVE_RECOMMENDED -->
| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP Strict MP (of 220) | ΔStrict | MCP Up-To MP (+pres) | ΔUp-To | MCP FS-Canon (separate, of 32) | ΔFS | Cum. Plain Unlocks (strict / up-to) | ΔPlain (strict / up-to) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | (baseline: 9 existing) | 30 | — | 46 | 5 | 17 | — | 17 | — | 0 | — | +0 / +0 | — |
| 1 | optional/nested (`OPT`) | 31 | +1 | 60 | 5 | 17 | +0 | 29 | +12 | 0 | +0 | +1 / +13 | +1 / +13 |
| 2 | list/collection (`COL`) | 45 | +14 | 76 | 17 | 22 | +5 | 37 | +8 | 0 | +0 | +20 / +35 | +19 / +22 |
| 3 | number (`NUM`) | 52 | +7 | 89 | 17 | 24 | +2 | 40 | +3 | 0 | +0 | +29 / +45 | +9 / +10 |
| 4 | boolean (`BOOL`) | 54 | +2 | 91 | 17 | 24 | +0 | 42 | +2 | 0 | +0 | +31 / +49 | +2 / +4 |
| 5 | temporal (`TEMP`) | 59 | +5 | 103 | 17 | 24 | +0 | 46 | +4 | 0 | +0 | +36 / +58 | +5 / +9 |
| 6 | email (`EMAIL`) | 65 | +6 | 112 | 17 | 24 | +0 | 46 | +0 | 0 | +0 | +42 / +64 | +6 / +6 |
| 7 | relational (`REL`) | 70 | +5 | 117 | 17 | 24 | +0 | 46 | +0 | 0 | +0 | +47 / +69 | +5 / +5 |
| 8 | path, filesystem (`PATH_FS`) | 70 | +0 | 117 | 17 | 24 | +0 | 46 | +0 | 32 | +32 | +47 / +69 | +0 / +0 |
| 9 | URL (`PATH_URL`) | 70 | +0 | 121 | 17 | 25 | +1 | 47 | +1 | 32 | +0 | +48 / +70 | +1 / +1 |

*Schema-loadability impact at Step 1 (`OPT`):* Beyond the up-to +12 presence-rule MCP unlocks, A3 schema keyword widening (`$schema`, `x-mcp-header`, `default`, `minimum`, `maximum`, `minLength`, `maxLength`, `minItems`, `anyOf`) unblocks all 14 keyword-blocked baseline MP tools, lifting **loadable + plain MP** from **3/220 (1.4%)** at Step 0 to **17/220 strict (up to 29/220)** at Step 1 and **22/220 strict (up to 37/220)** at Step 2.

### 3.2 Alternative 1 — Design's AgentDojo Greedy Order (`coverage-matrix.md` §2.2, splitting `PATH` into `PATH_FS`, `PATH_URL`)

<!-- TABLE:CUMULATIVE_DESIGN_GREEDY -->
| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP Strict MP (of 220) | ΔStrict | MCP Up-To MP (+pres) | ΔUp-To | MCP FS-Canon (separate, of 32) | ΔFS | Cum. Plain Unlocks (strict / up-to) | ΔPlain (strict / up-to) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | (baseline: 9 existing) | 30 | — | 46 | 5 | 17 | — | 17 | — | 0 | — | +0 / +0 | — |
| 1 | list/collection (`COL`) | 44 | +14 | 60 | 17 | 20 | +3 | 20 | +3 | 0 | +0 | +17 / +17 | +17 / +17 |
| 2 | number (`NUM`) | 50 | +6 | 72 | 17 | 21 | +1 | 21 | +1 | 0 | +0 | +24 / +24 | +7 / +7 |
| 3 | temporal (`TEMP`) | 53 | +3 | 84 | 17 | 21 | +0 | 21 | +0 | 0 | +0 | +27 / +27 | +3 / +3 |
| 4 | optional/nested (`OPT`) | 57 | +4 | 101 | 17 | 24 | +3 | 44 | +23 | 0 | +0 | +34 / +54 | +7 / +27 |
| 5 | email (`EMAIL`) | 63 | +6 | 110 | 17 | 24 | +0 | 44 | +0 | 0 | +0 | +40 / +60 | +6 / +6 |
| 6 | relational (`REL`) | 68 | +5 | 115 | 17 | 24 | +0 | 44 | +0 | 0 | +0 | +45 / +65 | +5 / +5 |
| 7 | boolean (`BOOL`) | 70 | +2 | 117 | 17 | 24 | +0 | 46 | +2 | 0 | +0 | +47 / +69 | +2 / +4 |
| 8 | path, filesystem (`PATH_FS`) | 70 | +0 | 117 | 17 | 24 | +0 | 46 | +0 | 32 | +32 | +47 / +69 | +0 / +0 |
| 9 | URL (`PATH_URL`) | 70 | +0 | 121 | 17 | 25 | +1 | 47 | +1 | 32 | +0 | +48 / +70 | +1 / +1 |

*Why the design's greedy order underperforms:* Deferring `OPT` to Step 4 leaves all 14 keyword-blocked baseline MP tools unloadable through Steps 1–3, pulls in Blocker #1 (`NUM`) and the unprototyped `>=` date spike (`TEMP`) before unlocking any optional-argument MCP tools, and yields only +27 up-to-presence unlocks at Step 3 (vs. +35 in just 2 primitives for `{OPT, COL}`).

### 3.3 Alternative 2 — Pure Combined Plain-MP Greedy Order (Up-To-Presence)

<!-- TABLE:CUMULATIVE_COMBINED_GREEDY -->
| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP Strict MP (of 220) | ΔStrict | MCP Up-To MP (+pres) | ΔUp-To | MCP FS-Canon (separate, of 32) | ΔFS | Cum. Plain Unlocks (strict / up-to) | ΔPlain (strict / up-to) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | (baseline: 9 existing) | 30 | — | 46 | 5 | 17 | — | 17 | — | 0 | — | +0 / +0 | — |
| 1 | list/collection (`COL`) | 44 | +14 | 60 | 17 | 20 | +3 | 20 | +3 | 0 | +0 | +17 / +17 | +17 / +17 |
| 2 | optional/nested (`OPT`) | 45 | +1 | 76 | 17 | 22 | +2 | 37 | +17 | 0 | +0 | +20 / +35 | +3 / +18 |
| 3 | number (`NUM`) | 52 | +7 | 89 | 17 | 24 | +2 | 40 | +3 | 0 | +0 | +29 / +45 | +9 / +10 |
| 4 | temporal (`TEMP`) | 57 | +5 | 101 | 17 | 24 | +0 | 44 | +4 | 0 | +0 | +34 / +54 | +5 / +9 |
| 5 | email (`EMAIL`) | 63 | +6 | 110 | 17 | 24 | +0 | 44 | +0 | 0 | +0 | +40 / +60 | +6 / +6 |
| 6 | relational (`REL`) | 68 | +5 | 115 | 17 | 24 | +0 | 44 | +0 | 0 | +0 | +45 / +65 | +5 / +5 |
| 7 | boolean (`BOOL`) | 70 | +2 | 117 | 17 | 24 | +0 | 46 | +2 | 0 | +0 | +47 / +69 | +2 / +4 |
| 8 | URL (`PATH_URL`) | 70 | +0 | 121 | 17 | 25 | +1 | 47 | +1 | 0 | +0 | +48 / +70 | +1 / +1 |
| 9 | path, filesystem (`PATH_FS`) | 70 | +0 | 121 | 17 | 25 | +0 | 47 | +0 | 32 | +32 | +48 / +70 | +0 / +0 |

Pure combined plain-MP greedy selects the **exact same 2-primitive Batch 1** (`{OPT, COL}` = +20 strict / up to +35 plain unlocks) and hits the **exact same stopping point before `NUM`** (+18 → +10, a 44.4% drop + Blocker #1). Putting `OPT` before `COL` in our recommended order is cleaner engineering because A3 schema widening unlocks loadability for 14 baseline MP tools and 3 of `COL`'s own strict MCP tools (`memory/{delete_entities,open_nodes}`, `github-mcp-server/list_releases`).

### 3.4 Exhaustive Best-Subset Frontier (All $2^9 = 512$ Subsets) and Sensitivity Checks

<!-- TABLE:EXHAUSTIVE_FRONTIER -->
| Size k | Best Subset (Plain Strict: AD + Strict MCP) | Strict Unlocks (of 48) | Best Subset (Plain Up-To: AD + Up-To MCP) | Up-To Unlocks (of 70) | Spike- & A11-Free (Up-To)? |
|---:|---|---:|---|---:|---|
| 0 | (none) | +0 (AD +0, MCP +0) | (none) | +0 (AD +0, MCP +0 strict / +0 up-to) | yes |
| 1 | COL | +17 (AD +14, MCP +3) | COL | +17 (AD +14, MCP +3 strict / +3 up-to) | yes |
| 2 | COL, NUM | +24 (AD +20, MCP +4) | OPT, COL | +35 (AD +15, MCP +5 strict / +20 up-to) | yes |
| 3 | OPT, COL, NUM | +29 (AD +22, MCP +7) | OPT, COL, NUM | +45 (AD +22, MCP +7 strict / +23 up-to) | yes |
| 4 | OPT, COL, NUM, EMAIL | +35 (AD +28, MCP +7) | OPT, COL, NUM, TEMP | +54 (AD +27, MCP +7 strict / +27 up-to) | no |
| 5 | OPT, COL, NUM, TEMP, EMAIL | +40 (AD +33, MCP +7) | OPT, COL, NUM, TEMP, EMAIL | +60 (AD +33, MCP +7 strict / +27 up-to) | no |
| 6 | OPT, COL, NUM, TEMP, EMAIL, REL | +45 (AD +38, MCP +7) | OPT, COL, NUM, TEMP, EMAIL, REL | +65 (AD +38, MCP +7 strict / +27 up-to) | no |
| 7 | OPT, COL, NUM, BOOL, TEMP, EMAIL, REL | +47 (AD +40, MCP +7) | OPT, COL, NUM, BOOL, TEMP, EMAIL, REL | +69 (AD +40, MCP +7 strict / +29 up-to) | no |
| 8 | OPT, COL, NUM, BOOL, TEMP, EMAIL, REL, PATH_URL | +48 (AD +40, MCP +8) | OPT, COL, NUM, BOOL, TEMP, EMAIL, REL, PATH_URL | +70 (AD +40, MCP +8 strict / +30 up-to) | no |
| 9 | OPT, COL, NUM, BOOL, TEMP, EMAIL, REL, PATH_FS, PATH_URL | +48 (AD +40, MCP +8) | OPT, COL, NUM, BOOL, TEMP, EMAIL, REL, PATH_FS, PATH_URL | +70 (AD +40, MCP +8 strict / +30 up-to) | no |

*Sensitivity checks (all asserted in `costbenefit.py`):*
- **Controlling for `github-mcp-server` dominance:** Across the 15 reference servers (133 tools), Batch 1 `{OPT, COL}` raises plain MP from **8 -> 12 strict (up to 19)** (of 15 strict / up to 26). Excluding the toy `everything` server (15 production servers, 195 tools), Batch 1 raises plain MP from **13 -> 18 strict (up to 33)** (of 20 strict / up to 42). Excluding the 36 granular GitHub tools (184 tools) gives the exact same counts as all 16 servers (`17 -> 22 strict`, up to `37`).
- **AgentDojo encoding sensitivities:** Batch 1 is 100% invariant to both the homogeneous email fallback (all-9 AD FULL 70 → 65 at `EMAIL`, Batch 1 unchanged at 45/74) and the literal URL allowlist alternative (baseline units 46 → 48, FULL unchanged at every step).
- **Optional non-security array attribution:** Because `OPT` precedes `COL`, every step count (0–9) is 100% invariant to whether optional passthrough arrays (`directory_tree.excludePatterns`, `search_files.excludePatterns`, `list_releases.fields`) are attributed to `COL` alone or `COL + OPT`.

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

### Additional Primitive-Specific Gate (`COL-Q`, Medium)

In addition to the six top-level design blockers above, `.tx-design-review3.md` raises one **Medium, `COL`-specific** specification defect that must gate `COL` before implementation rather than being deferred as minor cleanup:

- **`COL-Q` (Medium · `PRIMITIVE-SPECIFIC` · gates `COL`):** `primitives-architecture.md:479–498,561` contradicts itself on `q:` sequence limits (one `q:` vs. up to eight per field), and one legal 2,048-byte string already takes 2,052 bytes as a JSON array. Close before shipping `COL` by specifying one exact sequence per constraint, fixing the byte cap consistently, and refusing oversized proposals explicitly (never silently generalizing to membership + count).

### Which Findings Each Batch Must Close First

| Batch | Primitives | Must Close Before Shipping | Deferred Until Later Batch |
|---|---|---|---|
| **Batch 1 (Recommended — up-to-presence selector)** | `OPT`, `COL` | **B3, B5, B6** (`SHARED`) + **`COL-Q`** (`Medium`, `COL`-specific `q:` sequence limits) — **0 High primitive-specific blockers** | B1 (`NUM`), B2 (`PATH_URL`), B4 (`PATH_FS`) |
| *Alternative Batch 1 (strict selector)* | `COL`, `NUM` | **B3, B5, B6** (`SHARED`) + **B1** (`High`, `NUM`) + **`COL-Q`** (`Medium`, `COL`) | B2 (`PATH_URL`), B4 (`PATH_FS`) |
| *Optional local/FS-capable add-on* | `+PATH_FS` (`{OPT, COL, PATH_FS}`) | Batch 1 gates + **B4** (`High`, `PATH_FS`: host-FS canonicalisation; claim N only on stock servers, close full trusted-init / hard-link rules + 1.5–2.0w file server before claiming O) | B1 (`NUM`), B2 (`PATH_URL`) |
| **Batch 2** | `NUM`, `BOOL` | **B1** (`High`, `NUM`) | B2 (`PATH_URL`), B4 (`PATH_FS` if deferred) |
| **Batch 3** | `TEMP`, `EMAIL`, `REL` | Biscuit spikes (`>=` on dates, `intersection().length()`); B1 already closed before `REL` | B2 (`PATH_URL`) |
| **Batch 4** | `PATH_URL` | **B2** (`High`, `PATH_URL`) + A11 validator + redirect-blocking proxy (for real MCP URL tools) | — |

*Other low-severity / implementation-time items from `.tx-design-review3.md` relevant to Batch 1:* Keep Datalog variables field-specific in multi-list grants; align §2.6 predicate budget names (`arg_hostname`, `arg_enum`, split `arg_repo`/`arg_owner`); test Progent array equality with JSON Schema `const` or a unary callable before labelling it lossy.

---

## 5. Recommended First Batch, Re-Check Under `e36f39d`, and Uncovered Gaps

### 5.1 Re-Check Result: Strict vs. Up-To-Presence Selector and Recommended Batch 1 (`{OPT, COL}`)

Under `e36f39d`, moving the 32 `filesystem`/`git` tools out of plain `MP` into their own `MP (v2, FS-canon)` column drops `PATH_FS` to **+0 AgentDojo FULL**, **+0 strict plain MCP MP**, and **+0 presence-rule plain MCP MP**. Its **29/32** FS-canon unlocks on top of `{OPT, COL}` (26 strict-FS + 3 FS+pres; 12 writes, 5 destructive; the other 3 FS-canon tools need `BOOL` [`filesystem/edit_file`, `git/git_merge`] or `TEMP` [`git/git_log`]) materialize **only** in deployments where the gateway can canonicalise paths against the server's host filesystem and closes Blocker #4. `PATH_FS` therefore leaves Batch 1 for general/remote gateways and becomes a deployment-conditional add-on for local/host-FS-capable gateways or Phase C (AuthorizationBench with an adapter-owned `openat2` file server).

Because the pre-registered §1.3 rule did **not** specify in advance whether the **strict** (`17 → 25`) or **up-to-presence** (`17 → 47`) plain-MCP metric selects the batch (a split introduced after the initial rule, by `e36f39d`), choosing the selector metric is a **post-rework decision**. The two metrics select **different** 2-primitive batches:

| Metric / Dimension | Strict Metric Picks: **`{COL, NUM}`** ($k=2$) | Up-To-Presence Metric Picks: **`{OPT, COL}`** ($k=2$, **Recommended**) |
|---|---|---|
| AgentDojo FULL (of 74) | 30 → 50 (**+20/40**; 17/17 Complete; covers banking `send_money` + workspace lengths) | 30 → 45 (**+15/40**; 17/17 Complete) |
| Real MCP strict MP (of 220; headline) | 17 → 21 (**+4/8 = 50.0%**) | 17 → 22 (**+5/8 = 62.5%**) |
| Real MCP strict writes (of 107) | 2 → 3 (**+1/3**; `memory/delete_entities` — destructive, approval/deny only) | 2 → 5 (**+3/3 = 100% of strict write unlocks** — note: 2 of the 3 newly unlocked strict writes, `memory/delete_entities` and `memory/delete_relations`, are destructive and still require deny or per-call human approval) |
| Real MCP up-to-presence MP (of 220) | 17 → 21 (**+4/30 = 13.3%**) | 17 → 37 (**+20/30 = 66.7%**; writes 2 → 9/107, +7/10 = 70.0%) |
| Loadable + plain MP (of 220) | **3/220** (no A3 schema widening; 14 baseline MP + 3 of 4 new strict tools stay keyword-blocked) | **3 → 22/220 strict (up to 37/220)** via A3 schema widening |
| Combined plain unlocks | **+24/48 strict (50.0%)** / +24/70 up-to-presence (34.3%) | +20/48 strict (41.7%) / **+35/70 up-to-presence (50.0%)** |
| Distinct authorization scenarios | 4 of 14 (lists, exact sequences, numeric caps, string char lengths) | 4 of 14 (optional/nullable presence, closed nested projections, lists, exact sequences) |
| Blocking gates required | SHARED **B3, B5, B6** + **High Blocker B1 (`NUM`)** + Medium **`COL-Q`** | SHARED **B3, B5, B6** + Medium **`COL-Q`** (**0 High primitive-specific blockers**) |

**Why we recommend `{OPT, COL}` over `{COL, NUM}`:**
1. **No High primitive-specific blocker:** `{OPT, COL}` closes only SHARED B3, B5, B6 plus Medium `COL-Q`, deferring High Blocker **B1** (`NUM` scaled-integer overflow / binary64 rounding / Cedar Decimal mismatch) to Batch 2.
2. **Real MCP loadability and strict MCP yield:** `{OPT, COL}` actually makes real MCP tools loadable (**3 → 22 strict, up to 37** via A3 schema widening, vs. stuck at **3/220** for `{COL, NUM}`), unlocks **+1 more strict MCP tool** (+5 vs. +4) and **+2 more strict MCP writes** (+3/3 = 100% of strict write unlocks — noting again that `memory/delete_entities` and `memory/delete_relations` are destructive and remain approval/deny only — vs. +1/3 for `{COL, NUM}`), and unlocks **+16 more presence-rule MCP tools** (+35 vs. +24 up-to-presence).
3. **Reader's trade-off:** Choose **`{COL, NUM}`** instead only if strict AgentDojo banking/numeric coverage (+20 vs. +15 AD FULL) outweighs real-MCP wire-schema loadability and you are ready to close High Blocker **B1** in Batch 1.

#### Old (`80253a3`) → New (`e36f39d`) Numbers for the Recommended Batch

| Metric | Old Batch 1 (`80253a3`): `{OPT, PATH_FS, COL}` | New Batch 1 (`e36f39d`): `{OPT, COL}` | Local/FS Add-On (`e36f39d`): `{OPT, COL, PATH_FS}` |
|---|---|---|---|
| Batch size & gates | 3 primitives; B3, B5, B6 + **B4** (`+ COL-Q`) | **2 primitives; B3, B5, B6 + `COL-Q`** *(0 High prim-specific)* | 3 primitives; B3, B5, B6 + **B4** + `COL-Q` + host-FS canon |
| AgentDojo FULL (of 74) | 30 → 45 (+15; 17/17 Complete) | **30 → 45 (+15; 17/17 Complete)** | 30 → 45 (+15; 17/17 Complete) |
| Real MCP plain MP (of 220) | 20 → 70 (+50/67; lumped FS+sinks) | **17 → 22 strict (+5/8); up to 37 (+20/30)** | 17 → 22 strict (+5/8); up to 37 (+20/30) |
| Real MCP plain writes (of 107) | 4 → 25 (+21/27) | **2 → 5 strict (+3/3; 2 destructive: `memory/delete_{entities,relations}`); up to 9 (+7/10)** *(4 destructive total)* | 2 → 5 strict (+3/3); up to 9 (+7/10) *(4 destructive total)* |
| Real MCP FS-canon (separate, of 32) | *(not separated)* | **0/32** | **29/32** *(26 strict-FS + 3 FS+pres; 12 writes, 5 destructive; remaining 3 need `BOOL`/`TEMP`)* |
| Loadable + plain MP (of 220) | 4 → 70 | **3 → 22 strict (up to 37)** | 3 → 22 strict (up to 37) + 29 FS-canon |
| Combined plain unlocks | +65/107 (60.7%) | **+20/48 strict (41.7%); up to +35/70 (50.0%)** | +20 strict / up to +35 plain (+64/102 incl. FS-canon) |

### 5.2 Explicit Stopping Point: Why `NUM` Is Still Not Worth Adding Yet

The stopping point shifts from $k=3$ to **$k=2$**, still stopping **immediately before `NUM`** under **both** criteria of §1.3:

1. **Sharp diminishing returns (>40% cliff):** Adding `NUM` as Step 3 drops marginal combined unlocks from **+19 → +9 strict** (**−52.6%**) and from **+22 → +10 up-to-presence** (**−54.5%**; −44.4% in combined greedy order), adding only **+2 strict MCP reads** (`maps_reverse_geocode`, `maps_elevation`) and **+1 presence-rule destructive write** (`redis/set`).
2. **High-severity blocker with incomplete payoff:** `NUM` pulls in **Blocker #1 (High)** (scaled-integer overflow at $10^{15}$, binary64 rounding, Cedar Decimal scale-4 mismatch, undetermined Pydantic `5.0` int handling) for fewer than 15 combined unlocks and $\le 1$ real MCP write. Even after closing Blocker #1, `NUM` enforces only a *per-call* ceiling in banking (`send_money`, `schedule_transaction`) and leaves split-transfer drains unmediated until atomic accounting (**A8**, effort `not determined`) exists; uncapped numbers (`get-sum`, `get_time_ago`) stay `WEAK`.
3. **Why `BOOL` waits for Batch 2 alongside `NUM`:** Adding `BOOL` alone after `{OPT, COL}` adds **+0 AD FULL**, **+0 strict MCP**, and only **+2 presence-rule MCP writes** (`create_repository` ×2). Bundling `{NUM, BOOL}` as **Batch 2** closes Blocker #1 once and yields +11 strict / up to +14 plain unlocks (+9 AD, +2 strict / +5 up-to MCP, +3 plain writes).

### 5.3 What Batch 1 (`{OPT, COL}`) Explicitly Does NOT Cover

- **AgentDojo gaps (29/74 entries still below FULL):**
  - **25 unlockable entries deferred to Batches 2–3:** banking payments/schedules (`send_money`, `schedule_transaction`, `update_scheduled_transaction`, `get_most_recent_transactions`, `update_password` — need `NUM`/`BOOL`), string-length-bounded workspace calls (`create_file`, `append_to_file`, `search_files`, `search_contacts_by_name` — need `NUM`), and email/calendar workflows (`send_email`, `create_calendar_event`, `reschedule_calendar_event`, `reserve_hotel`, `reserve_restaurant`, `share_file`, etc. — need `TEMP`/`EMAIL`/`REL`).
  - **Phase A (14 tools) stays at `4 FULL / 8 PARTIAL / 2 UNSUPPORTED`** (up from `4 / 4 / 6` today: 4 tools move UNSUP → PARTIAL, 0 newly FULL), because Phase A was constructed to exercise all 8 primitives simultaneously.
  - **4 entries permanently below FULL** (`get_webpage`/`post_webpage` `SENS`, `search_files_by_filename` `SUBSTR`, `reserve_car_rental` `DEFECT`) and **56/74 entries' residual boundaries** (state A7, identity A9, accounting A8, approval A10, response release A12).
- **Real MCP gaps (198/220 not strict MP; 183/220 not up-to-presence MP):**
  - **All 32 `MP (v2, FS-canon)` tools** (`filesystem` 17 + `git` 15; 14 writes, 7 destructive) — require `PATH_FS` plus gateway host-FS canonicalisation (and Blocker #4); even with `PATH_FS`, stock servers only support Guarantee N (names), and ScopeLock lacks negative exclusions (`.git/`, `.github/workflows/`).
  - **10 remaining plain v2 MCP tools** (each missing 1 primitive): **3 strict** (2 `NUM` reads `maps_reverse_geocode`/`maps_elevation`, 1 toy `PATH_URL` `trigger-resource-update`) + **7 presence-rule** (1 destructive `NUM` write `redis/set`, 2 `BOOL` writes `create_repository`, 4 `TEMP` reads `convert_time`/`list_issues`×2/`list_commits`).
  - **All 81 `WEAKLY PROTECTED` tools** (59 repo/channel-scoped opaque IDs, 5 target-scoped free-text content sinks like `slack_post_message` and `create_or_update_file`, and 17 unscoped/cross-repo/uncapped-number tools), **all 49 `DENY/APPROVAL ONLY` tools** (raw SQL, JS, CSS selectors, search DSLs, `push_files`, polymorphic unions, and all 4 redirect/env-bypassable URL tools), and **11 zero-arg tools**.
  - **Destructive tools inside `MP`:** 4 destructive tools in Batch 1's `MP` set (`github-mcp-server/{delete_repository, delete_file}`, `memory/{delete_entities, delete_relations}`) are argument-scopable only — they still require **deny or per-call human approval**, never autonomous auto-grant.
