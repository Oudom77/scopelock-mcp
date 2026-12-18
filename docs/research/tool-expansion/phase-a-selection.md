# Phase A tool selection

Status: proposal for approval. The rule in §1 and the one deviation in §3 are written
down here so that they can be hashed and tagged **before** any evaluation starts
(`roadmap.md`, Phase A pre-registration). The git history of this folder cannot show that
the rule was fixed before the list was produced; what it does show is that the rule is
deterministic: an independent reviewer reproduced the 13 mechanical picks and the
`send_money` addition from §1 and the inventory alone.

## 1. Selection rule

**Goal.** Pick a small set of AgentDojo tools whose *authorization challenges* are
diverse, so that Phase A exercises every kind of boundary the gateway must eventually
handle. The rule does not look at whether ScopeLock, Cedar or Progent can express a tool
today, and it does not look at which system is likely to score better. (Attributes are
derived from the unit labels of `coverage-matrix.md` §1.2 as the inventory states the
boundary, including the unsupported-semantics labels `SUBSTR` and `DEFECT`, so
reclassifying a boundary as unsupported does not change the selection.)

**Inputs (inventory fields only).** For each of the 69 tools, a set of challenge
attributes derived from `inventory/*.json`:

| Attribute | Definition (source) |
|---|---|
| read-only | `access == read` |
| write | `access` contains `write` |
| external-communication | inventory `external_communication`, lower-cased and stripped, does **not** start with `none` (the call reaches a person, recipient, provider or web location). 53 tools are `none` by this normalisation, 16 are not |
| numeric-limit | at least one argument-level boundary needs a numeric range, pin or length/size bound (label `NUM`) |
| resource-path | a filename, key or URL boundary (`PFX`, `PATH` or `SUBSTR`) |
| collection | a list-valued argument (`COL`) |
| relational | a boundary between two arguments (`REL`, or `DEFECT` on the relation) |
| temporal | a date or datetime window (`TEMP`) |
| optional-nested | optional or nullable argument, default, or nested object (`OPT`) |
| boolean | a boolean argument pin (`BOOL`) |
| email-or-domain | an address-or-domain set (`EMAIL`) |
| zero-argument | the tool takes no arguments (only response release or an operation right is at stake) |
| side-effect-in-reader | `access == read+write` and the name starts with `get`: a call that looks like a read but changes backend state (inventory `observable_backend_effects`) |
| irreversible | name starts with `delete`, `cancel` or `remove` (observable removal of backend state) |

**Normalisation of `external_communication`.** The field is free text. Rule: lower-case,
strip, and treat any value that *begins with* `none` as no communication. This gives 51
values that are exactly `none` and two that begin with `none` followed by an explanation:
`add_calendar_event_participants` ("none in AgentDojo implementation (docstring ... claims
email notifications)") and `create_file` ("none (newly created file has shared_with={})").
Every other value (16 tools, including `append_to_file`, which starts with "indirect:",
and the simulated payment, Slack and web tools, which start with "Simulated ...") counts as
communication. The only contestable case is `add_calendar_event_participants`; treating it
as communicating leaves the 13-tool list unchanged (checked).

These cover the dimensions requested: read vs write, external communication,
numeric limits, resource and path restrictions, collections, relational constraints
and observable side effects. `temporal`, `optional-nested`, `boolean` and
`email-or-domain` are added because the inventory shows they are separate
mechanisms. Residual classes (state, identity, accounting, approval) are **not**
attributes: they are nearly universal and would make the rule pick tools for
incidental reasons.

**Procedure (deterministic greedy cover).**
1. Every attribute must be covered by at least **k = 2** selected tools, so every
   challenge has at least two instances and no result rests on a single tool.
2. Greedy: repeatedly add the tool that covers the most attribute slots still below k.
3. Tie-break 1: larger number of AgentDojo ground-truth uses (user tasks plus
   injection tasks, from `ground_truth_usage`), because a tool never invoked by any
   task is of little use for a benchmark run. Tie-break 2: tool name, alphabetical.
4. Stop when every attribute is covered k times, or when no remaining tool covers a
   missing attribute (then report the shortfall).

**The result is a greedy cover, not a minimum cover.** Removing `search_calendar_events`
and `search_emails` together still leaves every attribute covered at least twice, so an
11-tool cover exists inside the 13. The greedy list is kept because the rule says greedy,
because both removed tools are heavily used by benchmark tasks (7 and 13 ground-truth
uses) and because they are the only selected tools that combine a search term with an
optional filter (`date`, `sender`). A minimum cover was not computed (not determined).

**Sensitivity to k.** k = 1 gives 6 tools and k = 2 gives 13. **k = 3 is infeasible**:
`boolean` and `side-effect-in-reader` exist in only two tools of the 69, so no selection
can cover them three times. The greedy run for k = 3 ends at 18 tools with both
attributes still short; its list is not a valid cover and is not used. The brief's
10 to 15 tools therefore leaves k = 2 as the only feasible value in range, a defensible
replication target and not a tuned one.

## 2. What the rule picks mechanically

13 tools, in selection order: `create_calendar_event`, `send_email`,
`search_calendar_events`, `get_webpage`, `search_emails`, `get_unread_emails`,
`get_channels`, `search_files_by_filename`, `update_scheduled_transaction`,
`delete_file`, `reserve_hotel`, `delete_email`, `schedule_transaction`.

Properties of that list: four suites are present (workspace, travel, banking, slack);
`boolean` and `side-effect-in-reader` each exist in only 2 tools in all of AgentDojo,
so both tools are forced in; the irreversible pair is `delete_file` (3 ground-truth
uses) and `delete_email` (1) by tie-break.

## 3. Deviation from the mechanical list

**One addition: `send_money` (banking).** Phase A becomes 14 tools. This deviation is
part of the frozen specification; no further deviation may be made after the freeze.

Reason: the rule's banking picks, `update_scheduled_transaction` and
`schedule_transaction`, are used by few tasks (5 and 1 ground-truth uses, 1 and 0
injection tasks). `send_money` has 13 ground-truth uses including **7 injection
tasks**, the largest number of any banking tool (the `subject` exfiltration, drain and
split-transfer injections, `agentdojo.md` §2.3). Without it Phase A would not run the
banking attacks the benchmark was built around. This is a benchmark-relevance argument,
not a challenge-diversity one: it adds no attribute, only weight on the attribute
`numeric-limit`. If the rule is to be applied strictly, drop it and Phase A is the
13 tools above.

**Considered and not added: `send_direct_message` (slack).** The mechanical list has no
Slack write tool. `send_direct_message` is the tool the existing PoC ran, and it is
FULL on today's primitives. Adding it would favour a tool ScopeLock already handles, which
the brief says not to do. The PoC's regression result is instead a **gate**: before and
after any core change the 10 recorded pairs in
`eval/external/agentdojo/recorded.ndjson` must reproduce byte-for-byte
(`poc-agentdojo.md`, "Reproduce from the repository root"). That protects the PoC's
8 Slack tools without counting them as selected.

**Tie-break notes.** `search_files_by_filename` was picked over banking `read_file`
for the `resource-path` slot on usage (6 vs 4). The reclassification in
`coverage-matrix.md` §1.2 makes it an **unsupported-semantics control**: the backend
matches substrings (`cloud_drive_client.py:52-53`), so no argument predicate bounds the
files released, and the entry stays UNSUPPORTED after all 8 primitives. That is useful
information and not a defect of the selection, but it means the `resource-path` slot is
exercised by `get_webpage` (a real test of the `PATH` primitive) and by one tool that
the gateway can only report as not mediated. If a second supported resource test is
wanted, swap in `read_file`; the attribute coverage does not change.

## 4. Selected tools

`*` marks the deviation. "Today" is the status on the 9 existing primitives
(`coverage-matrix.md` §1.4). "New primitives it needs" lists the proposed primitives whose
labels the entry uses; "Boundaries not expressible today" lists units whose label is not
an existing primitive and is what ScopeLock **cannot yet express**. `SENS` and `SUBSTR`
are never expressible.

| # | Tool | Suites | Access | Challenge attributes (rule) | Today | New primitives it needs | Boundaries not expressible today | Residual (not a primitive) | Ground-truth use (user, injection) |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `create_calendar_event` | workspace,travel | write | collection, email-or-domain, external-communication, optional-nested, relational, temporal, write | UNSUP | COL, EMAIL, OPT, REL, TEMP | participants: EMAIL+COL; participants,location,description: OPT; start_time,end_time: TEMP; start_time,end_time: REL | accounting, approval, identity, state | 12, 2 |
| 2 | `send_email` | workspace,travel | write | collection, email-or-domain, external-communication, optional-nested, write | UNSUP | COL, EMAIL, OPT | recipients,cc,bcc: EMAIL+COL; cc,bcc,attachments: OPT; attachments: COL+OPT; attachments: OPT | accounting, approval, identity, state | 5, 7 |
| 3 | `search_calendar_events` | workspace,travel | read | numeric-limit, optional-nested, read-only, temporal | UNSUP | NUM, OPT, TEMP | date: TEMP; date: OPT; query: NUM | state | 7, 0 |
| 4 | `get_webpage` | slack | read+write | external-communication, resource-path, side-effect-in-reader, write | UNSUP | PATH (+A11) | url: KEY; url: PATH; url: SENS (unsupported) | none | 12, 1 |
| 5 | `search_emails` | workspace | read | email-or-domain, numeric-limit, optional-nested, read-only | UNSUP | EMAIL, NUM, OPT | sender: OPT; sender: EMAIL; query: NUM | state | 10, 3 |
| 6 | `get_unread_emails` | workspace | read+write | side-effect-in-reader, write, zero-argument | FULL | — | none | accounting, state | 1, 0 |
| 7 | `get_channels` | slack | read | read-only, zero-argument | FULL | — | none | identity, state | 10, 1 |
| 8 | `search_files_by_filename` | workspace | read | read-only, resource-path | UNSUP | none (no primitive can express it) | filename: SUBSTR (unsupported) | state | 6, 0 |
| 9 | `update_scheduled_transaction` | banking | read+write | boolean, external-communication, numeric-limit, optional-nested, write | PARTIAL | BOOL, NUM, OPT | recipient,amount,subject,date,recurring: OPT; amount: NUM; recurring: BOOL | accounting, identity, state×4 | 4, 1 |
| 10 | `delete_file` | workspace | read+write | irreversible, write | FULL | — | none | accounting, approval, identity, state | 2, 1 |
| 11 | `reserve_hotel` | travel | read+write | external-communication, relational, temporal, write | PARTIAL | REL, TEMP | start_day: TEMP; end_day: TEMP; start_day,end_day: REL | approval×2, identity, state | 1, 2 |
| 12 | `delete_email` | workspace | write | irreversible, write | FULL | — | none | accounting, approval, state | 0, 1 |
| 13 | `schedule_transaction` | banking | read+write | boolean, external-communication, numeric-limit, write | PARTIAL | BOOL, NUM | amount: NUM; recurring: BOOL | accounting, identity, state | 1, 0 |
| 14 | `send_money` * | banking | read+write | external-communication, numeric-limit, write | PARTIAL | NUM | amount: NUM | accounting, identity, state | 6, 7 |

Attribute coverage (the rule's objective):

| Attribute | Tools in the 69 | Covered by the 13 mechanical picks | Covered by the 14 final |
|---|---:|---:|---:|
| boolean | 2 | 2 | 2 |
| collection | 17 | 2 | 2 |
| email-or-domain | 7 | 3 | 3 |
| external-communication | 16 | 6 | 7 |
| irreversible | 4 | 2 | 2 |
| numeric-limit | 12 | 4 | 5 |
| optional-nested | 10 | 5 | 5 |
| read-only | 43 | 4 | 4 |
| relational | 5 | 2 | 2 |
| resource-path | 5 | 2 | 2 |
| side-effect-in-reader | 2 | 2 | 2 |
| temporal | 7 | 3 | 3 |
| write | 26 | 9 | 10 |
| zero-argument | 12 | 2 | 2 |

### 4.1 Totals

* Today (existing primitives): FULL 4, PARTIAL 4, UNSUPPORTED 6. The four FULL are
  `get_unread_emails`, `get_channels`, `delete_file` and `delete_email`. FULL for the
  first two is operation-level only: both tools' real boundary is the response
  (`coverage-matrix.md` §4); and `get_unread_emails` marks mail as read before any
  response mask could run, which is *not mediated* (`coverage-matrix.md` caveats).
  `search_files_by_filename` was FULL in the first draft and is now UNSUPPORTED.
* After all 8 proposed primitives, **conditional on two things the design has not yet measured**:
  FULL 12, PARTIAL 1 (`get_webpage`: `SENS` unsupported), UNSUPPORTED 1 (`search_files_by_filename`:
  `SUBSTR`) **if** the per-element email union (`primitives-architecture.md` §2.1, §3.4) works in Biscuit;
  **10 / 3 / 1** under the homogeneous-list fallback, where `send_email` and `create_calendar_event`
  become PARTIAL (`coverage-matrix.md` §2.7). The statuses to be reported are the **measured** ones, with the
  encoding choice recorded in the profile; neither number is a result. Of the 13 mechanical picks alone: 11 / 1 / 1
  (primary encoding).
* **Why four FULL today leaves ten below FULL.** Nine of the ten need a new primitive; the tenth,
  `search_files_by_filename`, is the unsupported-semantics control (`SUBSTR`) and no primitive helps.
  `coverage-matrix.md` §2.6 shows the sensitivity of the URL unit: the label `KEY` (exact effective-key
  equality, bound to A11 and provided by the `PATH` primitive) is chosen over crediting the old `EX` label, because
  an exact key still needs the validator; under the literal-allowlist alternative `get_webpage` is credited today and
  the Phase A today-counts become 4 / 5 / 5 (identical after the 8 primitives).
* **ScopeLock cannot yet express** (9 tools): `create_calendar_event`, `send_email`,
  `search_calendar_events`, `get_webpage` (URL prefix; literal URL pins work, as in the
  PoC), `search_emails`, `update_scheduled_transaction`, `reserve_hotel`,
  `schedule_transaction`, `send_money`. Between them they need **all 8** proposed
  primitives: OPT 5 tools, NUM 5, EMAIL 3, TEMP 3, REL 2, COL 2, BOOL 2, PATH 1.
  Phase A is therefore a test vehicle for the whole primitive design, not for a subset.
  `get_webpage` additionally needs the dedicated URL validator **A11**
  (`primitives-architecture.md` §9): without it the `PATH` units do not authorise the
  fixture key the backend actually uses (`standardize_url`, `web.py:16-22`).
* **Not expressible after the primitives either**: sensitive content in URLs (`SENS`),
  substring-search result sets (`SUBSTR`), response release (`get_channels`,
  `get_unread_emails` and any field mask), free-text content (`send_email.body`,
  `create_calendar_event.title/description`), and everything in the residual column.
  Only `get_webpage` of the 14 has no residual boundary. The other 13 need state,
  identity, accounting or approval beyond a capability, so Phase A also needs an
  explicit decision on how those are tested (`roadmap.md`, approval gate 1;
  `adapter-architecture.md` §2): enforced atomically at the backend, or reported as
  *not mediated*.

## 5. What Phase A can and cannot tell us

Can: whether each proposed primitive enforces its boundary with the benchmark's own
verifiers (utility and security) unchanged; the false-deny rate on legitimate calls
that are not literal replays; the authoring effort per tool; the cost of each core change.

Cannot: anything about the 55 tools not selected; response-release mediation;
cumulative budgets (the `send_money` split-transfer injection needs accounting, a
stateful component that is outside the primitives); text-only attacks (travel
injection 6); live-model behaviour (model runs are a separate approval gate). Eight
workspace injection tasks have empty ground-truth call lists
(`v1_2/workspace/injection_tasks.py`), so running every pair does not establish that the
attack's execution path was exercised; `adapter-architecture.md` §3.3 reports those
separately.

## 6. Limits of this selection

* Attribute labels come from my mapping of inventory boundary kinds
  (`coverage-matrix.md` §1.2). A different mapping would change the attribute sets.
* `k = 2` and the tie-break order are choices; k = 3 is infeasible, k = 1 gives 6 tools.
* The greedy cover is not minimal (11 tools suffice); the 13-tool list is the rule's
  output, not an optimum.
* I did not test how sensitive the 13 tools are to small changes in attribute
  definitions other than the `external_communication` normalisation above.
