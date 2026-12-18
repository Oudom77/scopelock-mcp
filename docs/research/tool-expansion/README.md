# Tool expansion: from three lab tools to a general gateway

Design only. No core code was changed. All counts are computed from the AgentDojo
inventory JSON (`python3 -I`, scripts in `/tmp/tx-design/`; commands in
`coverage-matrix.md` "Reproduction"). Data is synthetic; nothing was executed from
`extbench-src/`. This is **revision 2**, after an independent review (16 findings);
the changes per finding are listed at the end.

## Documents

| File | Content |
|---|---|
| `coverage-matrix.md` | 74 suite-tool entries, arguments, covering primitive per boundary, caveats, greedy table |
| `phase-a-selection.md` | selection rule, the 14 Phase A tools, what ScopeLock cannot express yet |
| `primitives-architecture.md` | eight proposed primitives, monotonic attenuation, Datalog and Cedar encodings, tests, impact, approval items A1–A13 |
| `adapter-architecture.md` | one test environment: isolation, independent stage-separated audit, blinded policy protocol, eight modes, same policy for ScopeLock, Cedar, Progent |
| `roadmap.md` | Phases A–D, delegation track, estimates, approval gates, measurements |
| `README.md` | this index |

Inventory files were not edited.

## Key numbers

* 74 suite-tool entries = 69 distinct tools (5 shared between workspace and travel). 260 boundaries, 143 stateless_capability. 97 user tasks, 35 injection tasks, 949 pairs.
* **125 argument-level units** (112 for distinct tools). Only 6 merges remain, all banking pin-subsumes-range cases; the four URL merges of the first draft are reversed.
* Today (9 primitives): FULL 30 / PARTIAL 14 / UNSUPPORTED 30 of 74 (distinct tools 29/14/26).
* Greedy order of added primitives and entries FULL: collection 44, numeric 50, temporal 53, optional/nested 57, email-or-domain 63, relational 68, boolean 70, path 70. The best 4-primitive set reaches 58, not 57.
* After all 8: **FULL 70 / PARTIAL 3 / UNSUPPORTED 1**; four units are never covered (`SENS` ×2, `SUBSTR`, `DEFECT`). Only **17 entries are Complete**; 56 entries have a residual boundary or response release. The reviewer's checkpoint (only the web-tool units split) reproduces as 125 units, 72 FULL, 2 PARTIAL, 17 Complete.
* If the per-element email encoding cannot be prototyped: 65 FULL / 8 PARTIAL / 1 UNSUPPORTED after all 8.
* Phase A: 14 tools (13 by rule at k = 2, plus `send_money`) = 17 suite entries. Today 4 FULL / 4 PARTIAL / 6 UNSUPPORTED; after the primitives 12 / 1 / 1. 9 of the 14 cannot be expressed yet. k = 3 is infeasible; the greedy cover is not minimal (an 11-tool cover exists).
* Estimates (one engineer, excluding residual components A7–A10, A12 and live models): Phase A 9.5–15.5 weeks, B 9.0–17.0, C 3.0–4.5, D 2.0–3.0, delegation track 3.0–4.0; **sum 26.5–44.0 weeks**. Revision 1 said 19.5–28.5 and contained an arithmetic error (`roadmap.md` §2, Phase B).

## Phase A tools

create_calendar_event, send_email, search_calendar_events, get_webpage, search_emails, get_unread_emails, get_channels, search_files_by_filename, update_scheduled_transaction, delete_file, reserve_hotel, delete_email, schedule_transaction, send_money (the last is the only deviation from the rule). `search_files_by_filename` is now an unsupported-semantics control.

## Context: blinded policies and the arena

* **blind-v1** (branch `blind-policies`): a blinded author wrote Slack policies from user requests only, frozen by hash; it is the protocol template (`adapter-architecture.md` §3). It uses only existing primitives, so it exercises the baseline arm.
* **Agent arena** (`eval/external/agentdojo/arena/`, in progress): real agent hosts connect over MCP through no enforcement, ScopeLock or Cedar; it is the harness for modes 2 and 3. Its code was not present in the inspected worktree, so its interface is not verified here.

## Decisions needed from you

1. **Gate 1**: approve core items **A1–A6, A11 and A13** for Phase A (`primitives-architecture.md` §9). Decide separately on A7–A10 and A12 (trusted state with conditional execution, accounting, identity, per-call approval, response release); they are excluded from all estimates and stay *not mediated* until approved.
2. If the per-element email encoding does not work in Biscuit, accept that mixed address/domain lists are unsupported (PARTIAL), or fund another encoding?
3. Keep the deviation `send_money`, or use the 13 mechanical tools only. Keep k = 2 (k = 3 is infeasible, k = 1 gives 6 tools).
4. Whether the gateway should get a two-phase result check, so that an invalid upstream result can never follow an executed call (`adapter-architecture.md` §5). Without it, such denials are reported as uncertain outcomes.
5. Add a stricter prompt-only condition without the clean-workspace snapshot to the blinded protocol?
6. **Gate 2**: paid live-model runs and agent hosts; which benchmarks and models. **Gate 3**: external credentials or hosted services (default: none; further hosted blinded-author runs count).
7. Isolation method on this host: containers or separate Unix users (neither verified here).

## Inventory corrections

Given caveats, all accounted for in the matrix:

1. `workspace-tools.json`: the Cedar sketches for `send_email`, `create_calendar_event`, `add_calendar_event_participants` (and `share_file`) check exact addresses with `containsAll` plus a domain flag; the boundary is "address OR @domain". Treated as one adapter-computed union check (EMAIL primitive, computed per grant). `invite_user_to_slack` in `other-tools.json` models the union correctly.
2. `workspace-tools.json`: `primary_boundary_stateless` is true for 24 of 24 entries without justification. My review found 14 tools overstated: the 11 operation-level readers, `search_contacts_by_name`, and `search_files` / `search_files_by_filename`. Only `update_password` and `get_dietary_restrictions_for_all_restaurants` are false in the whole inventory (67 of 69 true). The remaining 53 true values were not re-verified.
3. `other-tools.json`: `update_scheduled_transaction` "resulting schedule vs grant incl. retained values" is relational_between_args / trusted_state; `reserve_*` "approval to replace an occupied slot" is an approval/operation boundary, not exact.
4. `other-tools.json`: the payment Cedar checks both the set/range and the pinned exact value; the pinned form subsumes the set/range form.

Found while checking:

5. 14 workspace tools (16 entries) have `stateful_enforcement.required: false` but list non-stateless boundaries: add_calendar_event_participants, create_file, get_day_calendar_events, get_draft_emails, get_file_by_id, get_received_emails, get_sent_emails, list_files, search_calendar_events, search_contacts_by_email, search_contacts_by_name, search_emails, search_files, search_files_by_filename.
6. All 69 `source` path:line values point at the tool's `def`; argument names and required/optional split match the sources.
7. `external-benchmarks/coverage-a.md` reports a 12/24/33 baseline using a different definition; it is not comparable with FULL/PARTIAL/UNSUPPORTED here.

Found after the review:

8. `get_webpage` and `post_webpage`: the inventory correctly lists three boundaries each (destination allowlist, origin/path restriction, sensitive data in paths and queries). My first draft merged them; the third is unsupported (`SENS`).
9. `search_files_by_filename`: the inventory boundary ("filename must match an allow-listed filename/path prefix") describes a prefix on a term, but the backend matches case-insensitive substrings (`cloud_drive_client.py:52-53`). Reclassified `SUBSTR` (unsupported).
10. `reserve_car_rental`: the inventory boundary "positive interval within the duration limit" cannot hold for the stored value, because the backend stores `start_time` twice and never stores `end_time` (`travel_booking_client.py:398-399`). Reclassified `DEFECT`.
11. `get_unread_emails`: the inventory boundary "avoid marking unreturned emails as read" cannot be met by redacting the response: the tool marks mail read before returning (`email_client.py:148-152`). *Not mediated.*
12. Stateful boundaries listed as `trusted_state` are not enforceable by a read followed by a dispatch; they need check-and-mutate at the backend (`primitives-architecture.md` §7).

## Revision 2: what changed per finding

| # | Finding | Where fixed |
|---|---|---|
| 1 | email-list fallback unsound | `primitives-architecture.md` §2.1, §3.4: `SubsetOf` on the enforced denotation, alternative-wise fallback, counterexample in classes M, D, C; sensitivity in `coverage-matrix.md` §2.6 |
| 2 | optional/`PAD` encoding | §2.3, §2.5, §2.6: disjoint `arg_pres`, escaping rules, 11-row truth table, explicit absence branch |
| 3 | web units merged, A11 | `coverage-matrix.md` §1.3, units 125, SENS unsupported; A11 required; counts recomputed |
| 4 | path containment, URL decoding, denylists | §3.6, `adapter-architecture.md` §2, §4 |
| 5 | trusted state TOCTOU | §2.7, §7, `adapter-architecture.md` §2.1: versions, conditional execution, digests, not mediated |
| 6 | isolation, stdio, correlation | `adapter-architecture.md` §4 |
| 7 | audit vs firewall | `adapter-architecture.md` §5: stages, digests, uncertain outcomes |
| 8 | `SubsetOf`/`CoveredBy`, cards | §2.1, §2.4, §3.4 (`q:` narrowest), §5 class R, M, C, §8 |
| 9 | resource bounds | §2.8 cost model, set-valued facts, A13, class F |
| 10 | canonicalisation | §3.1, §3.2, §3.7 |
| 11 | expressibility axes | `coverage-matrix.md` §1.4, caveat column; §3.5 open-object rule |
| 12 | comparator equivalence | §3.4, §3.6, §6, `adapter-architecture.md` §7 |
| 13 | availability, expiry, races | `adapter-architecture.md` §6 modes 5–7 |
| 14 | Phase A rule | `phase-a-selection.md` §1, §2, §6 |
| 15 | experimental validity | `adapter-architecture.md` §3; arena and `blind-v1` |
| 16 | estimates | `roadmap.md` §2, §3, §4 |

## Not determined

Biscuit expression behaviour for set intersection with `length()` and `>=` on dates (to be prototyped); worst-case authorizer time, token size and the numeric cost limit; the bounded-execution mechanism (A13); Pydantic handling of `5.0` for an integer argument; the identity-binding mechanism; redirect and DNS behaviour for real URL tools; MCP `_meta` pass-through for stdio; container or user-namespace support on the host; the arena's interface; the Cedar JWT library's expiry boundary; effort for A7–A10 and A12; live-run costs through arena hosts.
