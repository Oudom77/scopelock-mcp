# Tool expansion: from three lab tools to a general gateway

Design only. No core code was changed. All counts are computed from the AgentDojo
inventory JSON (`python3 -I`, scripts in `/tmp/tx-design/`; commands in
`coverage-matrix.md` "Reproduction"). Data is synthetic; nothing was executed from
`extbench-src/`.

## Documents

| File | Content |
|---|---|
| `coverage-matrix.md` | 74 suite-tool entries, arguments, covering primitive per boundary, greedy table |
| `phase-a-selection.md` | selection rule, the 14 Phase A tools, what ScopeLock cannot express yet |
| `primitives-architecture.md` | eight proposed primitives, monotonic attenuation, Datalog and Cedar encodings, tests, impact, approval items A1–A12 |
| `adapter-architecture.md` | one test environment: isolation, independent execution audit, eight modes, same policy for ScopeLock, Cedar, Progent |
| `roadmap.md` | Phases A–D, delegation track, estimates, approval gates, measurements |
| `README.md` | this index |

Inventory files were not edited.

## Key numbers

* 74 suite-tool entries = 69 distinct tools (5 shared between workspace and travel). 260 boundaries, 143 stateless_capability. 97 user tasks, 35 injection tasks, 949 pairs.
* Today (9 primitives): FULL 31 / PARTIAL 14 / UNSUPPORTED 29 of 74 (distinct tools 30/14/25).
* Greedy order of added primitives and entries FULL: collection 45, numeric 51, temporal 54, optional/nested 58, email-or-domain 64, relational 70, boolean 72, path 74. The best 4-primitive set reaches 59, not 58.
* After all 8, 18 entries are **Complete** (no residual); 56 of 74 still need state, identity, accounting, approval or response release.
* Phase A: 14 tools (13 by rule, k=2, plus `send_money`). Today 5 FULL / 4 PARTIAL / 5 UNSUPPORTED; 14/14 FULL after the 8 primitives. 9 of the 14 cannot be expressed yet.
* Estimates (one engineer): Phase A 7–9 weeks, B 7–11, C 1.5–2.5, D 2–3, delegation track 2–3; total 19.5–28.5 weeks without residual components or live models.

## Phase A tools

create_calendar_event, send_email, search_calendar_events, get_webpage, search_emails, get_unread_emails, get_channels, search_files_by_filename, update_scheduled_transaction, delete_file, reserve_hotel, delete_email, schedule_transaction, send_money (the last is the only deviation from the rule).

## Decisions needed from you

1. **Gate 1**: approve core items A1–A6 (`primitives-architecture.md` §9). Decide separately whether A7–A12 (trusted state, accounting, identity, per-call approval, validators, response release) are in scope; they are excluded from all estimates.
2. Keep the deviation `send_money`, or use the 13 mechanical tools only.
3. Keep the coverage target k=2 (k=1 gives 6 tools, k=3 gives 18).
4. **Gate 2**: paid live-model runs; which benchmarks and models.
5. **Gate 3**: external credentials or hosted services (default: none).
6. Isolation method on this host: containers or separate Unix users (neither verified here).

## Inventory corrections

Given caveats, all accounted for in the matrix:

1. `workspace-tools.json`: the Cedar sketches for `send_email`, `create_calendar_event`, `add_calendar_event_participants` (and `share_file`) check exact addresses with `containsAll` plus a domain flag; the boundary is "address OR @domain". Treated as one adapter-computed union check (EMAIL primitive). `invite_user_to_slack` in `other-tools.json` models the union correctly.
2. `workspace-tools.json`: `primary_boundary_stateless` is true for 24 of 24 entries without justification. My review found 14 tools overstated: the 11 operation-level readers, `search_contacts_by_name`, and `search_files` / `search_files_by_filename` (approximate). Only `update_password` and `get_dietary_restrictions_for_all_restaurants` are false in the whole inventory (67 of 69 true). The remaining 53 true values were not re-verified.
3. `other-tools.json`: `update_scheduled_transaction` "resulting schedule vs grant incl. retained values" is relational_between_args / trusted_state; `reserve_*` "approval to replace an occupied slot" is an approval/operation boundary, not exact.
4. `other-tools.json`: the payment Cedar checks both the set/range and the pinned exact value; the pinned form subsumes the set/range form.

Found while checking:

5. 14 workspace tools (16 entries) have `stateful_enforcement.required: false` but list non-stateless boundaries: add_calendar_event_participants, create_file, get_day_calendar_events, get_draft_emails, get_file_by_id, get_received_emails, get_sent_emails, list_files, search_calendar_events, search_contacts_by_email, search_contacts_by_name, search_emails, search_files, search_files_by_filename.
6. All 69 `source` path:line values point at the tool's `def`; argument names and required/optional split match the sources. No tool facts contradicted.
7. `external-benchmarks/coverage-a.md` reports a 12/24/33 baseline using a different definition; it is not comparable with FULL/PARTIAL/UNSUPPORTED here.

## Not determined

Biscuit expression behaviour for set intersection with `length()` and `>=` on dates (to be prototyped); worst-case authorizer time and token size; Pydantic handling of `5.0` for an integer argument; the identity-binding mechanism; redirect and DNS behaviour for real URL tools; container or user-namespace support on the host; effort for A7–A12; live-model costs for AgentDojo.
