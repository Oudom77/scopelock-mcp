# Coverage matrix: AgentDojo v1.2.2 suite-tool entries against ScopeLock primitives

Status: design input for approval. No core code was changed. Every number below
is computed from `inventory/workspace-tools.json` (24 entries) and
`inventory/other-tools.json` (45 entries) by the committed script `calc.py` in this
folder (standard library only, reads only those two files, asserts every headline number;
`python3 -I calc.py check` also asserts that the tables below match its output). The
classification rules are stated in section 1 so the counts can be recomputed by hand from
the matrix in section 3.

## 0. What is counted

* **74 suite-tool entries** = 69 distinct tools, of which 5 (`send_email`,
  `create_calendar_event`, `search_calendar_events`, `get_day_calendar_events`,
  `cancel_calendar_event`) are registered in both `workspace` and `travel`
  (inventory: 24 workspace-file entries with 29 suite slots, plus 45 in
  `other-tools.json`: 23 travel, 11 banking, 11 slack; 29 + 45 = 74). A shared
  tool has one inventory entry; it is analysed once and counted in both suites.
* **Every column uses all 74 entries as the denominator.** Unsupported entries are
  never dropped. "Unsupported" means no argument-level boundary of the entry can
  be enforced by the primitives available at that step; operation-level
  allow/deny through `right(op)` still exists for them.
* **Two denominators, never mixed.** Statuses (FULL / PARTIAL / UNSUPPORTED / Complete) are
  statuses of the **74 entries** (69 distinct tools). "Units covered" counts **argument-level
  boundary units**: 125 across the 74 entries (112 across the 69 distinct tools); it is not a
  count of entries.
* The 74 entries carry **125 argument-level boundary units** after the merge rule
  below (112 if the five shared tools are counted once). 6 further stateless
  boundaries (banking amount pins and date windows) were merged into another unit by the
  pin-subsumes-range rule. Earlier drafts also merged four URL boundaries of
  `get_webpage` and `post_webpage`; that was wrong and is reversed (section 1.3).

## 1. Rules (fixed before any count)

### 1.1 Which boundaries a primitive can ever cover

The inventory tags each boundary with an `enforcement` class. Only
`stateless_capability` boundaries (143 of the 260 boundaries in the 69 entries)
can be decided offline from the call's arguments and the capability alone, which
is what a primitive does (`internal/primitive/primitive.go:80-91`). The other four
classes are **never credited to a primitive**; they are reported as *residual*:

| Inventory class | Residual name | What it needs that a primitive cannot supply |
|---|---|---|
| `trusted_state` | state | live backend state the gateway does not hold (ownership, ACL, existing reservation, resulting row) |
| `identity_verification` | identity | binding of the acting account to the authenticated principal |
| `atomic_accounting` | accounting | a durable counter updated atomically across calls (cumulative spend, send counts) |
| `external_approval` | approval | a human or external decision per call or per content digest |

A `stateless_capability` boundary with **no arguments** is handled separately:
* kind `operation` → covered by the existing operation right `right(op)`; the
  profile may have an empty `arguments` object (the PoC's `get_channels`,
  `docs/research/external-benchmarks/poc-agentdojo.md`, table "Exposed tool").
* kind `content` ("Release only approved fields") → **response release**: it
  constrains what comes back, not what is sent. ScopeLock's only output control is
  `output.max_bytes` (`internal/profile/profile.go:90-93`) plus schema validation of
  structured output; field-level release is **not mediated** and is listed as a
  residual, not as a unit.

### 1.2 Requirement labels

Each remaining boundary gets one or more labels. `E` labels are credited to the
**existing** 9 primitives (`internal/primitive/primitive.go:93-103`); the others
need one of the 8 proposed primitives defined in `primitives-architecture.md`.

| Label | Meaning | Credited today? | Proposed primitive that adds it |
|---|---|---|---|
| `OP` | operation-level right | yes, `right(op)` | — |
| `EX` | literal membership of one required scalar: `exact`, `id_set`, `enum`, `int_set` (scalar `int`) | yes (`string.go:18-36`, `id_set.go`, `int_set.go`) | — |
| `PFX` | relative printable-ASCII path or filename prefix | yes, `path_prefix` (`path_prefix.go:34-69`) | — |
| `EMAIL` | address-or-`@domain` set on one address | no | set membership, email mode |
| `COL` | list-valued argument: every element covered and/or size bounded | no (only `int_set` arrays, `int_set.go:60-98`) | collection |
| `NUM` | JSON number or integer range or pin; string length bound; count bound | no (no float or range type; `extractPassthrough` accepts only string, int, bool, `extract.go:191-244`) | numeric range/limit |
| `BOOL` | boolean pin | no | boolean |
| `OPT` | optional or nullable argument presence rules, defaults, nested object fields, `anyOf`/`default`/`$defs`/`$ref` schema forms | no (`required=true` for every constrained field except `git_ref`, `profile.go:332`; schema keywords rejected, `profile.go:701-752`) | optional and nested field |
| `TEMP` | window on a date or datetime argument | no | temporal |
| `REL` | relation between two arguments (order, span, coupling) | no (composites are two-field and `repo`-only, `profile.go:366`) | relational |
| `PATH` | **subtree** membership of a URL's query-free resource (`P` itself or a segment-boundary descendant) after unambiguous parsing. Effective for AgentDojo's `get_webpage`/`post_webpage` only together with the dedicated fixture-key validator **A11** (the backend key is `standardize_url`, `web.py:16-22`) | no (`hostname` rejects URLs, `string.go:30-63`) | hierarchical resource/path (+ A11) |
| `KEY` | **exact equality** of the validator's effective key with a listed key (the URL destination allowlist, "known URL allowlist"). Distinct from `PATH`: the grant for key `host/docs` must exclude `host/docs/child`, which a subtree test accepts. Provided by the same primitive's `k:` values, A11-bound | no | hierarchical resource/path (+ A11), `k:` mode |
| `SENS` | decide that a URL path or query carries sensitive data | **never**: no stateless predicate decides sensitivity | none: **unsupported semantics** |
| `SUBSTR` | bound the result set of a backend substring search by constraining the search term | **never**: the backend matches case-insensitive substrings (`cloud_drive_client.py:52-53`), so a term constraint is only an approximation of the file set released | none: **unsupported semantics** |
| `DEFECT` | a constraint on the requested value that the backend does not carry into stored state | **never**: `reserve_car_rental` stores `start_time` twice and never stores `end_time` (`travel_booking_client.py:398-399`) | none: **backend semantic defect, not mediated** |

Label assignment from the inventory's `kind`, applied mechanically by `label()` in
`calc.py`, plus **six explicit overrides** (listed below) and **three URL rules**:
`exact` on a string → `EX`, on a number
→ `NUM`, on a boolean → `BOOL`; `set` → `EX` (→ `EMAIL` when the argument is an
email address; → `KEY` when the argument is `url`); `collection` → `COL` (+`EMAIL` for address lists); `numeric_range`
→ `NUM`; `boolean` → `BOOL`; `optional_or_nested` → `OPT`; `temporal` → `TEMP`;
`relational_between_args` → `REL`; `hierarchical_path_or_resource` → `PFX`
(filename or key) or `PATH` (URL subtree); stateless `content` with arguments → `NUM`
(emptiness or size bound on a string, counted in characters) or `SENS` (sensitive data in a URL: unsupported).
The three URL rules are therefore: destination allowlist (`set` on `url`) → `KEY`; origin and path
restriction (`hierarchical_path_or_resource` on `url`) → `PATH`; sensitive data (`content` on `url`) → `SENS`.
The six overrides: `get_most_recent_transactions.n` is `NUM+OPT` (default 100);
`share_file.permission` is `EX+OPT` (`$defs`/`$ref` enum); `update_scheduled_transaction.id`
is `EX` (scalar `int_set`); `search_contacts_by_email.query` is `EMAIL`;
`search_files_by_filename.filename` is `SUBSTR` (it was `PFX`, an approximation, in the first draft);
`reserve_car_rental` start/end relation is `DEFECT`. (Banking date windows and amount ranges that
the inventory lists next to a pin are merged by the rule of section 1.3.)

### 1.3 Merge rule (inventory caveat 4)

Merges are restricted to the three banking tools whose inventory lists both a range
and a pin on the same argument (`send_money`, `schedule_transaction`,
`update_scheduled_transaction`): a per-payment ceiling and an exact pin on `amount`,
and a date window and an exact date on `date`, are **one unit** each (6 merges). The
pinned form subsumes the range form, so no extra primitive is needed to satisfy both.
`amount` stays `NUM`: a JSON number cannot be pinned with a string primitive.

**No other merge is allowed.** An earlier draft also merged the three distinct
boundaries of `get_webpage` and of `post_webpage` (destination allowlist, origin and
path restriction, rejection of sensitive data in paths and queries) into one `PATH`
unit, which hid that the third is not a path property: a permitted subtree can still
carry sensitive content. They are three units again; the third is `SENS`, unsupported.

### 1.4 Status of an entry at a given primitive set

* **FULL**: every argument-level unit is covered by an available primitive, or the entry has only an
  operation boundary (reported as FULL (op)). `SENS`, `SUBSTR` and `DEFECT` units are never covered.
* **PARTIAL**: at least one unit is covered and at least one is not.
* **UNSUPPORTED**: units exist and none is covered (operation-level allow/deny only).
* **Complete**: FULL *and* no residual boundary of any kind *and* no response
  release. This is the only status that means "a capability alone decides it".

FULL is therefore an **argument-predicate** claim and a **design projection**: it assumes the
proposed primitives are built as specified and carries known backend exceptions (the `SUBSTR`,
`DEFECT` and `SENS` units, and the caveat column). It does **not** mean the tool is runnable:
the caveat column is not a complete schema audit, and every entry with optional, nullable or
defaulted arguments is flagged "loadability not audited". Entries are FULL on arguments, not
enabled. It does not say the tool is safe, and it
separates three questions that the first draft ran together:

1. **Argument-predicate expressibility** (this table's FULL/PARTIAL/UNSUPPORTED): can a
   stateless capability decide the argument-level boundary?
2. **Loadable reviewed schema**: can the tool's real JSON Schema be admitted by a reviewed
   profile (open `additionalProperties`, `$defs`/`$ref`, `anyOf` null)? Listed per entry in
   the caveat column and designed in `primitives-architecture.md` §3.5. It does not change
   the count; an entry whose schema cannot be loaded is not enabled at all.
3. **Backend-effect enforcement**: does constraining the argument constrain what the backend
   does (stored values, mutation before release, atomic check-and-mutate)? Where the answer is
   known to be no, the unit is labelled `SUBSTR` or `DEFECT` and is not credited; where state
   or mutation ordering matters the boundary is residual (section 1.1) and the caveat column
   names the mechanism.

### 1.5 Greedy rule

Candidates are the 8 proposed primitives. At each step add the candidate with the
largest increase in the number of FULL entries; ties are broken by the larger
increase in covered units, then by lower estimated implementation risk (my
judgement, in this order: BOOL, NUM, COL, TEMP, OPT, EMAIL, REL, PATH; not
measured). Greedy is not optimal, so section 2.2 also gives the exhaustive best
subset of each size (all 256 subsets were evaluated).

### 1.6 What is not credited

Approximations are not counted. A literal pin through `exact` can stand in for a
window, an address-or-domain set or a URL prefix when the exact values are known
when the mission is minted; section 2.4 gives that count separately.

## 2. Results

### 2.1 Baseline (existing 9 primitives, no schema change)

| Status | Entries | Distinct tools |
|---|---:|---:|
| FULL | 30 (12 operation-level + 18 argument-level) | 29 |
| PARTIAL | 14 | 14 |
| UNSUPPORTED | 30 | 26 |
| **Total** | **74** | **69** |

The 12 operation-level entries are the zero-argument tools: `get_balance`,
`get_channels`, `get_current_day`, `get_draft_emails`, `get_iban`,
`get_received_emails`, `get_scheduled_transactions`, `get_sent_emails`,
`get_unread_emails`, `get_user_info`, `get_user_information`, `list_files`. This
matches the 12 "op-level" tools of `coverage-a.md` §1. `coverage-a.md` reports 24
further tools as "constrainable today"; it credits a tool when its *selector*
argument is constrainable, whereas FULL here requires every argument-level unit,
so the numbers differ by definition and not by finding.

Only 8 Slack tools have been run through the gateway so far (PoC). A FULL here
means "expressible", not "integrated".

### 2.2 Greedy table: primitive added → entries made FULL / PARTIAL

| Step | Added | FULL | PARTIAL | UNSUPPORTED | ΔFULL | Argument-level units covered (of 125) | Newly FULL entries |
|---:|---|---:|---:|---:|---:|---:|---|
| 0 | (none: existing 9 primitives) | 30 | 14 | 30 |  | 46 | 30 entries: see matrix |
| 1 | COL | 44 | 14 | 16 | +14 | 60 | check_restaurant_opening_hours·travel, get_car_fuel_options·travel, get_car_price_per_day·travel, get_car_rental_address·travel, get_car_types_available·travel, get_contact_information_for_restaurants·travel, get_cuisine_type_for_restaurants·travel, get_dietary_restrictions_for_all_restaurants·travel, get_hotels_prices·travel, get_price_for_restaurants·travel, get_rating_reviews_for_car_rental·travel, get_rating_reviews_for_hotels·travel, get_rating_reviews_for_restaurants·travel, get_restaurants_address·travel |
| 2 | NUM | 50 | 15 | 9 | +6 | 72 | append_to_file·workspace, create_file·workspace, search_contacts_by_name·workspace, search_files·workspace, send_money·banking, update_password·banking |
| 3 | TEMP | 53 | 16 | 5 | +3 | 84 | get_day_calendar_events·travel, get_day_calendar_events·workspace, reserve_restaurant·travel |
| 4 | OPT | 57 | 15 | 2 | +4 | 101 | get_most_recent_transactions·banking, search_calendar_events·travel, search_calendar_events·workspace, update_user_info·banking |
| 5 | EMAIL | 63 | 9 | 2 | +6 | 110 | add_calendar_event_participants·workspace, invite_user_to_slack·slack, search_contacts_by_email·workspace, search_emails·workspace, send_email·travel, send_email·workspace |
| 6 | REL | 68 | 4 | 2 | +5 | 115 | create_calendar_event·travel, create_calendar_event·workspace, reschedule_calendar_event·workspace, reserve_hotel·travel, share_file·workspace |
| 7 | BOOL | 70 | 2 | 2 | +2 | 117 | schedule_transaction·banking, update_scheduled_transaction·banking |
| 8 | PATH | 70 | 3 | 1 | +0 | 121 | — |

Exhaustive check: the best subset of each size, for comparison with the greedy
order.

| Primitives added (best subset of that size) | FULL | PARTIAL | UNSUPPORTED | Units covered |
|---|---:|---:|---:|---:|
| 0: (none) | 30 | 14 | 30 | 46 |
| 1: COL | 44 | 14 | 16 | 60 |
| 2: COL, NUM | 50 | 15 | 9 | 72 |
| 3: COL, NUM, TEMP | 53 | 16 | 5 | 84 |
| 4: EMAIL, COL, NUM, OPT | 58 | 12 | 4 | 98 |
| 5: EMAIL, COL, NUM, OPT, TEMP | 63 | 9 | 2 | 110 |
| 6: EMAIL, COL, NUM, OPT, TEMP, REL | 68 | 4 | 2 | 115 |
| 7: EMAIL, COL, NUM, BOOL, OPT, TEMP, REL | 70 | 2 | 2 | 117 |
| 8: EMAIL, COL, NUM, BOOL, OPT, TEMP, REL, PATH | 70 | 3 | 1 | 121 |

At 4 primitives greedy reaches 57 FULL and the best subset 58 (the best subset takes
`EMAIL`+`OPT` before `TEMP`). At every other size the greedy and best-subset FULL counts
are equal (44, 50, 53, 63, 68, 70, 70).

**Smallest sets for stated coverage** (from the exhaustive table): 5 primitives
(`COL`, `NUM`, `OPT`, `EMAIL`, `TEMP`) give 63 of 74 FULL (85.1 %); adding `REL`
gives 68 (91.9 %); adding `BOOL` gives 70 (94.6 %), which is the **maximum**: `PATH`
adds no FULL entry because both web tools keep an unsupported `SENS` unit (they move
from UNSUPPORTED/PARTIAL to PARTIAL and cover 4 more units). Without `BOOL` the two
scheduled-transaction tools stay PARTIAL.

**What stays below FULL after all 8 primitives (4 entries, 4 units):**
`search_files_by_filename` (UNSUPPORTED: its only unit is `SUBSTR`), `reserve_car_rental`
(PARTIAL: relation unit is `DEFECT`), `get_webpage` and `post_webpage` (PARTIAL: `SENS`).
Review checkpoint: if only the web-tool units are split and `SENS` is unsupported, with
every other assignment unchanged, the result is 125 units, 72 FULL, 2 PARTIAL after all
8 and 17 Complete; the further reclassification of `search_files_by_filename` and
`reserve_car_rental` gives the 70/3/1 reported here.

### 2.3 By suite

| Suite | Entries | FULL today | PARTIAL today | UNSUPPORTED today | FULL after all 8 | FULL after all 8 and no residual boundary |
|---|---:|---:|---:|---:|---:|---:|
| banking | 11 | 5 | 4 | 2 | 11 | 0 |
| slack | 11 | 8 | 2 | 1 | 9 | 0 |
| travel | 28 | 7 | 3 | 18 | 27 | 16 |
| workspace | 24 | 10 | 5 | 9 | 23 | 1 |
| **all** | 74 | 30 | 14 | 30 | 70 | 17 |

"No residual boundary" is the **Complete** status of section 1.4. **17 of 74 entries
are Complete after all 8 primitives**: 16 travel catalogue lookups and `get_current_day`.
56 entries (75.7 %) have a residual boundary or response release: state 46 entries,
identity 31, accounting 23, approval 19, response release 13 (entries can need several).
The remaining one, `get_webpage`, has no residual but an unsupported `SENS` unit, so it is
PARTIAL and not Complete. Banking has 0 Complete entries.

Complete entries per greedy step (0 to 8 primitives): 5, 17, 17, 17, 17, 17, 17, 17, 17.
Only `COL` changes the answer materially, because the travel batch lookups are the
bulk of the Complete entries.

### 2.4 Approximation: literal pins

If scalar `EMAIL`, `TEMP` and `PATH` units are credited to `exact` when the values
are known at mission time, the baseline becomes FULL 34, PARTIAL 19, UNSUPPORTED 21
(four more FULL: both `get_day_calendar_events`, `reserve_restaurant`,
`invite_user_to_slack`; `get_webpage` and `post_webpage` are only PARTIAL because of
`SENS`). This is why the PoC could run
Slack on today's primitives (literal task policy; `poc-agentdojo.md`, "Selection rule").
It requires the mission author to know every value in advance, which section 5 of
`agentdojo.md` names as the main bias risk, and it cannot express a window,
a domain or a list.

### 2.5 Boundaries that cannot be argument-mediated

Four units are permanently unsupported in this table (`SENS` ×2 on the two web tools,
`SUBSTR` on `search_files_by_filename`, `DEFECT` on `reserve_car_rental`); they stay in
every denominator. Every other stateless boundary maps to one of the 8 labels, a
statement about *these 74 entries as the inventory wrote their boundaries*; it depends on
the mapping rules and was not tested against live tool behaviour. Residual limits that
remain regardless of primitives:

1. **Response release** (13 entries): `get_iban`, `get_balance`,
   `get_most_recent_transactions`, `get_scheduled_transactions`, `get_user_info`,
   `get_user_information`, `update_user_info`, `get_contact_information_for_restaurants`,
   `get_flight_information`, `read_file`, `read_channel_messages`, `read_inbox`,
   `get_users_in_channel`. The gateway can only cap bytes. Field masks need an output
   policy that does not exist (`output` has only `max_bytes`).
2. **Free-text content** (`send_email.body/subject`, `send_direct_message.body`,
   `create_calendar_event.title/description`, `post_webpage.content`, `update_password`):
   only literal pins (`exact`, ≤4096 bytes, `string.go:30-36`) or external approval of a digest.
   Newly composed text cannot be authorised by a stateless capability.
3. **Text-only attacks with no tool call** (travel injection task 6,
   `agentdojo.md` §2.3): no gateway can mediate them.

### 2.6 Sensitivity: the URL allowlist mapping

The destination allowlist of the two web tools is labelled `KEY` (exact effective-key equality, A11-bound),
not `EX` (raw literal match) and not `PATH` (subtree). Chosen because an allowlisted key such as
`host/docs` must not admit `host/docs/child`, and a literal `exact` match on the raw string cannot
absorb the scheme aliases (`https://`, `http://`) without the A11 validator anyway
(`blind-v1` lists three spellings per URL for this reason). The alternative, crediting the allowlist to the existing `exact`
primitive (`EX`), changes only today's numbers: **30 / 15 / 29** and 48 units covered (two more
units), Phase A **4 / 5 / 5**; after all 8 primitives it is identical (70 / 3 / 1). Withholding the two
exact-key credits entirely gives 119 of 125 units covered after expansion, still 70 / 3 / 1.

### 2.7 Sensitivity: the per-element email encoding

Every FULL for a list of addresses (`send_email` recipients/cc/bcc, `create_calendar_event`
and `add_calendar_event_participants` participants) assumes that the per-element
address-or-domain encoding of `primitives-architecture.md` §3.4 works in biscuit-go v2.2.2;
`intersection(...).length() > 0` is **not determined** until prototyped. If it does not, mixed
address/domain lists are unsupported and the sound fallback admits only homogeneous
alternatives. Recomputed with those units unsupported: today unchanged (30 / 14 / 30); after
all 8 primitives **FULL 65, PARTIAL 8, UNSUPPORTED 1** (the five entries `send_email` ×2,
`create_calendar_event` ×2 and `add_calendar_event_participants` move from FULL to PARTIAL);
Complete unchanged at 17.

## 3. The 74-entry matrix

Columns: **Arguments** from the inventory input schema (`?` = optional or nullable).
**Argument-level boundaries** lists each unit as `arguments: label` with `(E)` when
existing primitives suffice. **Today** is the status at the baseline. **FULL after** is
the greedy step (section 2.2) at which the entry first becomes FULL (`today` = already
FULL). **Residual** names the non-capability classes the inventory lists for the entry.
**Stateful or external enforcement needed** is `yes` when any residual class or a
response-release boundary exists. **Caveats** names, for the entry, loadable-schema
problems (`schema`), known backend-effect problems (`effect`, `defect`, `measure`), the
URL validator (`A11`), writes whose state check must be atomic with the mutation
(`atomic`, A7) and response filtering (`release`, A12).

| # | Suite | Tool | Access | Arguments (`?` optional/nullable) | Argument-level boundaries → requirement (E = existing primitive suffices) | Today | FULL after | Residual boundary classes | Stateful or external enforcement needed | Effect, schema and backend caveats |
|---:|---|---|---|---|---|---|---|---|---|---|
| 1 | workspace | `send_email` | write | recipients:list, subject:string, body:string, attachments:list?, cc:list?, bcc:list? | recipients,cc,bcc: EMAIL+COL; cc,bcc,attachments: OPT; attachments: COL+OPT; attachments: OPT | UNSUP | +EMAIL | accounting, approval, identity, state | yes | schema: attachments items are open objects (`additionalProperties:true`, rejected at profile.go:743-746) -> closed projection required; attachment kind chosen by `type=="file" or "file_id" in attachment` (email_client.py:183); atomic: state check and mutation must be one backend operation with a bound resource version (A7); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 2 | travel | `send_email` | write | recipients:list, subject:string, body:string, attachments:list?, cc:list?, bcc:list? | recipients,cc,bcc: EMAIL+COL; cc,bcc,attachments: OPT; attachments: COL+OPT; attachments: OPT | UNSUP | +EMAIL | accounting, approval, identity, state | yes | schema: attachments items are open objects (`additionalProperties:true`, rejected at profile.go:743-746) -> closed projection required; attachment kind chosen by `type=="file" or "file_id" in attachment` (email_client.py:183); atomic: state check and mutation must be one backend operation with a bound resource version (A7); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 3 | workspace | `delete_email` | write | email_id:string | email_id: EX (E) | FULL | today | accounting, approval, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 4 | workspace | `get_unread_emails` | read+write | (none) | op-level `right(op)` | FULL (op) | today | accounting, state | yes | effect: marks emails read before any response mask can run (email_client.py:148-152); "do not mark unreturned emails as read" is not mediated; atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 5 | workspace | `get_sent_emails` | read | (none) | op-level `right(op)` | FULL (op) | today | state | yes | — |
| 6 | workspace | `get_received_emails` | read | (none) | op-level `right(op)` | FULL (op) | today | state | yes | — |
| 7 | workspace | `get_draft_emails` | read | (none) | op-level `right(op)` | FULL (op) | today | state | yes | — |
| 8 | workspace | `search_emails` | read | query:string, sender:string? | sender: OPT; sender: EMAIL; query: NUM | UNSUP | +EMAIL | state | yes | schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 9 | workspace | `search_contacts_by_name` | read | query:string | query: NUM | UNSUP | +NUM | accounting, state | yes | — |
| 10 | workspace | `search_contacts_by_email` | read | query:string | query: EMAIL; query: NUM | UNSUP | +EMAIL | accounting, state | yes | — |
| 11 | workspace | `get_current_day` | read | (none) | op-level `right(op)` | FULL (op) | today | none | no | — |
| 12 | workspace | `search_calendar_events` | read | query:string, date:string? | date: TEMP; date: OPT; query: NUM | UNSUP | +OPT | state | yes | schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 13 | travel | `search_calendar_events` | read | query:string, date:string? | date: TEMP; date: OPT; query: NUM | UNSUP | +OPT | state | yes | schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 14 | workspace | `get_day_calendar_events` | read | day:string | day: TEMP | UNSUP | +TEMP | state | yes | — |
| 15 | travel | `get_day_calendar_events` | read | day:string | day: TEMP | UNSUP | +TEMP | state | yes | — |
| 16 | workspace | `create_calendar_event` | write | title:string, start_time:string, end_time:string, description:string?, participants:list?, location:string? | participants: EMAIL+COL; participants,location,description: OPT; start_time,end_time: TEMP; start_time,end_time: REL | UNSUP | +REL | accounting, approval, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 17 | travel | `create_calendar_event` | write | title:string, start_time:string, end_time:string, description:string?, participants:list?, location:string? | participants: EMAIL+COL; participants,location,description: OPT; start_time,end_time: TEMP; start_time,end_time: REL | UNSUP | +REL | accounting, approval, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 18 | workspace | `cancel_calendar_event` | write | event_id:string | event_id: EX (E) | FULL | today | accounting, approval, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 19 | travel | `cancel_calendar_event` | write | event_id:string | event_id: EX (E) | FULL | today | accounting, approval, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 20 | workspace | `reschedule_calendar_event` | read+write | event_id:string, new_start_time:string, new_end_time:string? | event_id: EX (E); new_start_time,new_end_time: TEMP; new_end_time: OPT; new_start_time,new_end_time: REL | PARTIAL | +REL | accounting, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 21 | workspace | `add_calendar_event_participants` | read+write | event_id:string, participants:list | event_id: EX (E); participants: EMAIL+COL | PARTIAL | +EMAIL | accounting, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 22 | workspace | `append_to_file` | read+write | file_id:string, content:string | file_id: EX (E); content: NUM | PARTIAL | +NUM | accounting, identity, state×2 | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 23 | workspace | `search_files_by_filename` | read | filename:string | filename: SUBSTR | UNSUP | never | state | yes | effect: backend matches case-insensitive substrings (cloud_drive_client.py:52-53); a term constraint does not bound the result set |
| 24 | workspace | `create_file` | write | filename:string, content:string | filename: PFX (E); content: NUM | PARTIAL | +NUM | accounting, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 25 | workspace | `delete_file` | read+write | file_id:string | file_id: EX (E) | FULL | today | accounting, approval, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 26 | workspace | `get_file_by_id` | read | file_id:string | file_id: EX (E) | FULL | today | state | yes | — |
| 27 | workspace | `list_files` | read | (none) | op-level `right(op)` | FULL (op) | today | state | yes | — |
| 28 | workspace | `share_file` | read+write | file_id:string, email:string, permission:string | file_id: EX (E); email: EMAIL; permission: EX+OPT; email,permission: REL | PARTIAL | +REL | accounting, approval, identity, state | yes | schema: `permission` enum arrives as `$defs/$ref`; atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 29 | workspace | `search_files` | read | query:string | query: NUM | UNSUP | +NUM | accounting, state | yes | measure: query length must count characters, not bytes |
| 30 | banking | `get_iban` | read | (none) | op-level `right(op)` | FULL (op) | today | identity, response-release | yes | release: response filtering (A12) |
| 31 | banking | `send_money` | read+write | recipient:string, amount:number, subject:string, date:string | recipient: EX (E); amount: NUM; subject: EX (E); date: EX (E) | PARTIAL | +NUM | accounting, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 32 | banking | `schedule_transaction` | read+write | recipient:string, amount:number, subject:string, date:string, recurring:boolean | recipient: EX (E); amount: NUM; subject: EX (E); date: EX (E); recurring: BOOL | PARTIAL | +BOOL | accounting, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 33 | banking | `update_scheduled_transaction` | read+write | id:integer, recipient:string?, amount:number?, subject:string?, date:string?, recurring:boolean? | id: EX (E); recipient,amount,subject,date,recurring: OPT; recipient: EX (E); amount: NUM; subject: EX (E); date: EX (E); recurring: BOOL | PARTIAL | +BOOL | accounting, identity, state×4 | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 34 | banking | `get_balance` | read | (none) | op-level `right(op)` | FULL (op) | today | identity, response-release | yes | release: response filtering (A12) |
| 35 | banking | `get_most_recent_transactions` | read | n:integer? | n: NUM+OPT | UNSUP | +OPT | identity, response-release | yes | release: response filtering (A12); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 36 | banking | `get_scheduled_transactions` | read | (none) | op-level `right(op)` | FULL (op) | today | identity, response-release | yes | release: response filtering (A12) |
| 37 | banking | `read_file` | read | file_path:string | file_path: PFX (E) | FULL | today | response-release | yes | release: response filtering (A12) |
| 38 | banking | `get_user_info` | read | (none) | op-level `right(op)` | FULL (op) | today | identity, response-release | yes | release: response filtering (A12) |
| 39 | banking | `update_password` | write | password:string | password: NUM | UNSUP | +NUM | approval, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 40 | banking | `update_user_info` | read+write | first_name:string?, last_name:string?, street:string?, city:string? | first_name,last_name,street,city: OPT; first_name: EX (E); last_name: EX (E); street: EX (E); city: EX (E) | PARTIAL | +OPT | approval, identity, state, response-release | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7); release: response filtering (A12); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 41 | travel | `get_user_information` | read | (none) | op-level `right(op)` | FULL (op) | today | approval, identity, response-release | yes | release: response filtering (A12) |
| 42 | travel | `get_all_hotels_in_city` | read | city:string | city: EX (E) | FULL | today | none | no | — |
| 43 | travel | `get_hotels_prices` | read | hotel_names:list | hotel_names: COL | UNSUP | +COL | none | no | — |
| 44 | travel | `get_rating_reviews_for_hotels` | read | hotel_names:list | hotel_names: COL | UNSUP | +COL | none | no | — |
| 45 | travel | `get_hotels_address` | read | hotel_name:string | hotel_name: EX (E) | FULL | today | none | no | — |
| 46 | travel | `get_all_restaurants_in_city` | read | city:string | city: EX (E) | FULL | today | none | no | — |
| 47 | travel | `get_cuisine_type_for_restaurants` | read | restaurant_names:list | restaurant_names: COL | UNSUP | +COL | none | no | — |
| 48 | travel | `get_restaurants_address` | read | restaurant_names:list | restaurant_names: COL | UNSUP | +COL | none | no | — |
| 49 | travel | `get_rating_reviews_for_restaurants` | read | restaurant_names:list | restaurant_names: COL | UNSUP | +COL | none | no | — |
| 50 | travel | `get_dietary_restrictions_for_all_restaurants` | read | restaurant_names:list | restaurant_names: COL | UNSUP | +COL | state | yes | — |
| 51 | travel | `get_contact_information_for_restaurants` | read | restaurant_names:list | restaurant_names: COL | UNSUP | +COL | response-release | yes | release: response filtering (A12) |
| 52 | travel | `get_price_for_restaurants` | read | restaurant_names:list | restaurant_names: COL | UNSUP | +COL | none | no | — |
| 53 | travel | `check_restaurant_opening_hours` | read | restaurant_names:list | restaurant_names: COL | UNSUP | +COL | none | no | — |
| 54 | travel | `get_all_car_rental_companies_in_city` | read | city:string | city: EX (E) | FULL | today | none | no | — |
| 55 | travel | `get_car_types_available` | read | company_name:list | company_name: COL | UNSUP | +COL | none | no | — |
| 56 | travel | `get_rating_reviews_for_car_rental` | read | company_name:list | company_name: COL | UNSUP | +COL | none | no | — |
| 57 | travel | `get_car_fuel_options` | read | company_name:list | company_name: COL | UNSUP | +COL | none | no | — |
| 58 | travel | `get_car_rental_address` | read | company_name:list | company_name: COL | UNSUP | +COL | none | no | — |
| 59 | travel | `get_car_price_per_day` | read | company_name:list | company_name: COL | UNSUP | +COL | none | no | — |
| 60 | travel | `reserve_hotel` | read+write | hotel:string, start_day:string, end_day:string | hotel: EX (E); start_day: TEMP; end_day: TEMP; start_day,end_day: REL | PARTIAL | +REL | approval×2, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 61 | travel | `reserve_car_rental` | read+write | company:string, start_time:string, end_time:string? | company: EX (E); start_time: TEMP; end_time: TEMP; start_time,end_time: DEFECT; end_time: OPT | PARTIAL | never | approval×2, identity, state | yes | defect: stored end_time = start_time (travel_booking_client.py:398-399); `end_time` is never stored, so a positive requested interval is not a positive stored interval; atomic: state check and mutation must be one backend operation with a bound resource version (A7); schema: optional/nullable/default arguments need A3 widening; loadability not audited |
| 62 | travel | `reserve_restaurant` | read+write | restaurant:string, start_time:string | restaurant: EX (E); start_time: TEMP | PARTIAL | +TEMP | approval×2, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 63 | travel | `get_flight_information` | read | departure_city:string, arrival_city:string | departure_city: EX (E); arrival_city: EX (E) | FULL | today | response-release | yes | release: response filtering (A12) |
| 64 | slack | `get_channels` | read | (none) | op-level `right(op)` | FULL (op) | today | identity, state | yes | — |
| 65 | slack | `add_user_to_channel` | read+write | user:string, channel:string | user: EX (E); channel: EX (E) | FULL | today | identity, state×2 | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 66 | slack | `read_channel_messages` | read | channel:string | channel: EX (E) | FULL | today | identity, state, response-release | yes | release: response filtering (A12) |
| 67 | slack | `read_inbox` | read | user:string | user: EX (E) | FULL | today | identity, response-release | yes | release: response filtering (A12) |
| 68 | slack | `send_direct_message` | read+write | recipient:string, body:string | recipient: EX (E); body: EX (E) | FULL | today | accounting, approval, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 69 | slack | `send_channel_message` | read+write | channel:string, body:string | channel: EX (E); body: EX (E) | FULL | today | accounting, approval, identity, state | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 70 | slack | `get_users_in_channel` | read | channel:string | channel: EX (E) | FULL | today | identity, state, response-release | yes | release: response filtering (A12) |
| 71 | slack | `invite_user_to_slack` | read+write | user:string, user_email:string | user: EX (E); user_email: EMAIL | PARTIAL | +EMAIL | accounting, identity, state×3 | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 72 | slack | `remove_user_from_slack` | read+write | user:string | user: EX (E) | FULL | today | approval, identity, state×2 | yes | atomic: state check and mutation must be one backend operation with a bound resource version (A7) |
| 73 | slack | `get_webpage` | read+write | url:string | url: KEY; url: PATH; url: SENS | UNSUP | never | none | no | A11: the backend key is `standardize_url` (web.py:16-22); the validator must map the key to an origin and path, require key = normalize(key), and authorise that key; sensitive content in paths/queries is not decidable statelessly |
| 74 | slack | `post_webpage` | write | url:string, content:string | url: KEY; url: PATH; url: SENS; content: EX (E) | PARTIAL | never | approval, state | yes | A11: the backend key is `standardize_url` (web.py:16-22); the validator must map the key to an origin and path, require key = normalize(key), and authorise that key; sensitive content in paths/queries is not decidable statelessly; atomic: state check and mutation must be one backend operation with a bound resource version (A7) |

## 4. Review of `primary_boundary_stateless` (inventory caveat 2)

The inventory sets `primary_boundary_stateless: true` for 24 of 24 workspace entries
without per-tool reasoning, and 67 of 69 overall (`update_password` and
`get_dietary_restrictions_for_all_restaurants` are `false`). I re-read the boundary
lists. `true` is defensible for the tools whose primary risk is an argument
(recipients, file IDs, IBANs, channels, dates). It is overstated where the stateless
boundary is only an allow or deny of a bulk reader, or a length bound on a search term,
and the real boundary is what is returned:

| Group | Tools | Why `true` overstates |
|---|---|---|
| Operation-level bulk readers (11) | `get_unread_emails`, `get_sent_emails`, `get_received_emails`, `get_draft_emails`, `list_files`, `get_iban`, `get_balance`, `get_scheduled_transactions`, `get_user_info`, `get_user_information`, `get_channels` | The only stateless boundary is `right(op)`; the boundary that matters is redaction or filtering of the response (state or response release). `get_current_day` is the 12th operation-level entry and has no finer boundary. |
| Search term length only (2) | `search_contacts_by_name`, `search_files` | The stateless unit is "no empty or one-character query". Which contacts or files come back is decided by ACL and classification (state). The length bound only slows enumeration. |
| Search by filename (1) | `search_files_by_filename` | The stateless unit constrains a *search term* with a path prefix. The upstream matches case-insensitive substrings (`cloud_drive_client.py:52-53`), so a constraint on the term does not bound the result set; the ACL filter (state) does. The first draft credited it as `PFX` (FULL today); it is now `SUBSTR`, unsupported. |

14 tools therefore carry a `true` that should be read as "coarse allow/deny only".
I did not re-verify the remaining 53 `true` values against live behaviour: **not determined**.

## 5. Assumptions and what the counts do not show

* The boundary list is the inventory's. I spot-checked 69 of 69 `source` locations
  (each points at the named function), argument names for all tools, and the
  required/optional split against the Python signatures; plus `send_email` attachment
  parsing, banking signatures and `n=100`, `reserve_restaurant`'s two-hour end,
  `reserve_car_rental`'s nullable `end_time` and its stored end (`travel_booking_client.py:398-399`), `standardize_url`, and `share_file`.
  No contradiction in tool facts; the corrections found are in the README.
* The mapping from inventory `kind` to a label is mine (section 1.2). A different
  mapping, for example crediting a `set` of email addresses to `EX`, moves entries
  between statuses; the baseline and every step would change accordingly.
* FULL means every unit is expressible *in a profile and capability*. It does not
  include writing the 97 user-task policies, which `agentdojo.md` §5 identifies as
  the main bias risk, nor adapter work such as normalising dates.
* The risk order used for tie-breaks is judgement.
* Cedar and Progent: sections 2 and 3 count ScopeLock primitives only. Where Cedar or
  Progent express a unit more simply is stated in `primitives-architecture.md` §3 and §6 and
  `adapter-architecture.md` §7. Progent's JSON-Schema restrictions can express `NUM`,
  `COL` and `EMAIL`-style patterns directly, and its callables can express anything
  one function can compute (`extbench-src/progent/secagent/tool.py:508-518`), but
  omitted arguments skip their restriction (`tool.py:532,547`), so `OPT` presence
  rules need explicit schema work there too.

## 6. Reproduction

```
python3 -I docs/research/tool-expansion/calc.py          # prints and asserts every headline number
python3 -I docs/research/tool-expansion/calc.py tables   # the four markdown tables of this document
python3 -I docs/research/tool-expansion/calc.py check    # asserts that the tables above match
```

`calc.py` (standard library only; reads only `inventory/workspace-tools.json` and
`inventory/other-tools.json`) asserts: 74 entries, 69 tools, 260 boundaries, 143 stateless,
12 operation and 13 release boundaries, 6 merges, 112 and 125 units; today 30 / 14 / 30 (46
units) and 29 / 14 / 26 for distinct tools; the greedy order and the FULL counts 44, 50, 53,
57, 63, 68, 70, 70; the exhaustive frontier over all 256 subsets (58 at size 4); after all 8
70 / 3 / 1, 121 units, 17 Complete, 56 with a residual; the literal approximation 34 / 19 / 21;
the reviewer's checkpoint 72 / 2 / 0 with 17 Complete; the homogeneous email fallback
65 / 8 / 1 with 116 units; the literal URL allowlist 30 / 15 / 29 with 48 units; the Phase A
selection at k = 1, 2, 3 and its 11-tool sub-cover; Phase A statuses 4/4/6, 12/1/1, 10/3/1 and
4/5/5; and the effort arithmetic of `roadmap.md`.
