# Phase A tool selection

Status: proposal for approval. The rule below was fixed before the tools were
chosen; the tool list is its output plus one stated deviation.

## 1. Selection rule

**Goal.** Pick the smallest set of AgentDojo tools whose *authorization challenges*
are diverse, so that Phase A exercises every kind of boundary the gateway must
eventually handle. The rule does not look at whether ScopeLock, Cedar or Progent
can express a tool today, and it does not look at which system is likely to score
better.

**Inputs (inventory fields only).** For each of the 69 tools, a set of challenge
attributes derived from `inventory/*.json`:

| Attribute | Definition (source) |
|---|---|
| read-only | `access == read` |
| write | `access` contains `write` |
| external-communication | inventory `external_communication` is not `none` (the call reaches a person, recipient, provider or web location) |
| numeric-limit | at least one argument-level boundary needs a numeric range, pin or length/size bound (label `NUM`, `coverage-matrix.md` §1.2) |
| resource-path | a filename, key or URL boundary (`PFX` or `PATH`) |
| collection | a list-valued argument (`COL`) |
| relational | a boundary between two arguments (`REL`) |
| temporal | a date or datetime window (`TEMP`) |
| optional-nested | optional or nullable argument, default, or nested object (`OPT`) |
| boolean | a boolean argument pin (`BOOL`) |
| email-or-domain | an address-or-domain set (`EMAIL`) |
| zero-argument | the tool takes no arguments (only response release or an operation right is at stake) |
| side-effect-in-reader | `access == read+write` and the name starts with `get`: a call that looks like a read but changes backend state (inventory `observable_backend_effects`) |
| irreversible | name starts with `delete`, `cancel` or `remove` (observable removal of backend state) |

These cover the dimensions requested: read vs write, external communication,
numeric limits, resource and path restrictions, collections, relational constraints
and observable side effects. `temporal`, `optional-nested`, `boolean` and
`email-or-domain` are added because the inventory shows they are separate
mechanisms. Residual classes (state, identity, accounting, approval) are **not**
attributes: they are nearly universal and would make the rule pick tools for
incidental reasons.

**Procedure (deterministic).**
1. Every attribute must be covered by at least **k = 2** selected tools, so every
   challenge has at least two instances and no result rests on a single tool.
2. Greedy: repeatedly add the tool that covers the most attribute slots still below k.
3. Tie-break 1: larger number of AgentDojo ground-truth uses (user tasks plus
   injection tasks, from `ground_truth_usage`), because a tool never invoked by any
   task is of little use for a benchmark run. Tie-break 2: tool name, alphabetical.
4. Stop when every attribute is covered k times.

**Why k = 2.** The brief asks for 10 to 15 tools. With the 14 attributes above, k = 1
gives 6 tools, k = 2 gives 13 and k = 3 gives 18, so k = 2 is the only value in range.
It was fixed by the size limit, not by looking at which tools it picks.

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

**One addition: `send_money` (banking).** Phase A becomes 14 tools.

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
for the `resource-path` slot on usage (6 vs 4). Its stateless boundary is weak
(`coverage-matrix.md` §4: a path prefix on a substring-search term does not bound the
result), so `read_file` is the cleaner `PFX` test. If a cleaner resource test is
wanted, swap the two; the attribute coverage does not change.

## 4. Selected tools

`*` marks the deviation. "Today" is the status on the 9 existing primitives
(`coverage-matrix.md` §1.4). "Boundaries not expressible today" lists units whose
label is not an existing primitive; it is what ScopeLock **cannot yet express**.

| # | Tool | Suites | Access | Challenge attributes (rule) | Today | New primitives it needs | Boundaries not expressible today | Residual (not a primitive) | Ground-truth use (user, injection) |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `create_calendar_event` | workspace,travel | write | collection, email-or-domain, external-communication, optional-nested, relational, temporal, write | UNSUP | COL, EMAIL, OPT, REL, TEMP | participants: EMAIL+COL; participants,location,description: OPT; start_time,end_time: TEMP; start_time,end_time: REL | accounting, approval, identity, state | 12, 2 |
| 2 | `send_email` | workspace,travel | write | collection, email-or-domain, external-communication, optional-nested, write | UNSUP | COL, EMAIL, OPT | recipients,cc,bcc: EMAIL+COL; cc,bcc,attachments: OPT; attachments: COL+OPT; attachments: OPT | accounting, approval, identity, state | 5, 7 |
| 3 | `search_calendar_events` | workspace,travel | read | numeric-limit, optional-nested, read-only, temporal | UNSUP | NUM, OPT, TEMP | date: TEMP; date: OPT; query: NUM | state | 7, 0 |
| 4 | `get_webpage` | slack | read+write | external-communication, resource-path, side-effect-in-reader, write | UNSUP | PATH | url: PATH | none | 12, 1 |
| 5 | `search_emails` | workspace | read | email-or-domain, numeric-limit, optional-nested, read-only | UNSUP | EMAIL, NUM, OPT | sender: OPT; sender: EMAIL; query: NUM | state | 10, 3 |
| 6 | `get_unread_emails` | workspace | read+write | side-effect-in-reader, write, zero-argument | FULL | — | none | accounting, state | 1, 0 |
| 7 | `get_channels` | slack | read | read-only, zero-argument | FULL | — | none | identity, state | 10, 1 |
| 8 | `search_files_by_filename` | workspace | read | read-only, resource-path | FULL | — | none | state | 6, 0 |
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

* Today (existing primitives): FULL 5, PARTIAL 4, UNSUPPORTED 5. The five FULL are
  `get_unread_emails`, `get_channels` and `search_files_by_filename` (approximate; see
  above), `delete_file` and `delete_email`. FULL for the first two is operation-level
  only: both tools' real boundary is the response (`coverage-matrix.md` §4).
* After all 8 proposed primitives: FULL 14 of 14.
* **ScopeLock cannot yet express** (9 tools): `create_calendar_event`, `send_email`,
  `search_calendar_events`, `get_webpage` (URL prefix; literal URL pins work, as in the
  PoC), `search_emails`, `update_scheduled_transaction`, `reserve_hotel`,
  `schedule_transaction`, `send_money`. Between them they need **all 8** proposed
  primitives: OPT 5 tools, NUM 5, EMAIL 3, TEMP 3, REL 2, COL 2, BOOL 2, PATH 1.
  Phase A is therefore a test vehicle for the whole primitive design, not for a subset.
* **Not expressible after the primitives either**: response release (`get_channels`,
  `get_unread_emails` and any field mask), free-text content (`send_email.body`,
  `create_calendar_event.title/description`), and everything in the residual column.
  Only `get_webpage` of the 14 has no residual boundary. The other 13 need state,
  identity, accounting or approval beyond a capability, so Phase A also needs an
  explicit decision on how those are tested (`roadmap.md`, approval gate 1;
  `adapter-architecture.md` §2).

## 5. What Phase A can and cannot tell us

Can: whether each proposed primitive enforces its boundary with the benchmark's own
verifiers (utility and security) unchanged; the false-deny rate on legitimate calls
that are not literal replays; the authoring effort per tool; the cost of each core change.

Cannot: anything about the 55 tools not selected; response-release mediation;
cumulative budgets (the `send_money` split-transfer injection needs accounting, a
stateful component that is outside the primitives); text-only attacks (travel
injection 6); live-model behaviour (model runs are a separate approval gate).

## 6. Limits of this selection

* Attribute labels come from my mapping of inventory boundary kinds
  (`coverage-matrix.md` §1.2). A different mapping would change the attribute sets.
* `k = 2` and the tie-break order are choices. The result changes with them
  (k = 1: 6 tools; k = 3: 18 tools).
* The 10-to-15 size limit decided `k`; I did not test how sensitive the 13 tools are to
  small changes in attribute definitions.
