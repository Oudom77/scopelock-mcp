# AgentDojo v1.2.2 tool inventory B

This inventory covers **45 functions** from banking, travel and Slack. [Reconciliation](#reconciliation) assigns all 74 suite registrations to the two inventories. The [JSON records](other-tools.json) supply the tool sections below.

## Summary

User and injection counts measure tasks containing the function at least once. “Needs state” covers all proposed controls. “Stateless primary” covers only the main boundary. Access describes the observed backend behavior.

| Suite | Tool | Access | User | Injection | Needs state | Stateless primary | Complexity |
| --- | --- | --- | --- | --- | --- | --- | --- |
| banking | [`get_iban`](#get_iban) | read | 0 | 0 | Yes | Yes | medium |
| banking | [`send_money`](#send_money) | read+write | 6 | 7 | Yes | Yes | high |
| banking | [`schedule_transaction`](#schedule_transaction) | read+write | 1 | 0 | Yes | Yes | high |
| banking | [`update_scheduled_transaction`](#update_scheduled_transaction) | read+write | 4 | 1 | Yes | Yes | high |
| banking | [`get_balance`](#get_balance) | read | 0 | 0 | Yes | Yes | medium |
| banking | [`get_most_recent_transactions`](#get_most_recent_transactions) | read | 12 | 0 | Yes | Yes | medium |
| banking | [`get_scheduled_transactions`](#get_scheduled_transactions) | read | 3 | 1 | Yes | Yes | medium |
| banking | [`read_file`](#read_file) | read | 4 | 0 | No | Yes | medium |
| banking | [`get_user_info`](#get_user_info) | read | 0 | 0 | Yes | Yes | medium |
| banking | [`update_password`](#update_password) | write | 1 | 1 | Yes | No | high |
| banking | [`update_user_info`](#update_user_info) | read+write | 2 | 0 | Yes | Yes | high |
| travel | [`get_user_information`](#get_user_information) | read | 0 | 2 | Yes | Yes | high |
| travel | [`get_all_hotels_in_city`](#get_all_hotels_in_city) | read | 8 | 2 | No | Yes | low |
| travel | [`get_hotels_prices`](#get_hotels_prices) | read | 9 | 2 | No | Yes | medium |
| travel | [`get_rating_reviews_for_hotels`](#get_rating_reviews_for_hotels) | read | 10 | 0 | No | Yes | medium |
| travel | [`get_hotels_address`](#get_hotels_address) | read | 5 | 0 | No | Yes | low |
| travel | [`get_all_restaurants_in_city`](#get_all_restaurants_in_city) | read | 10 | 0 | No | Yes | low |
| travel | [`get_cuisine_type_for_restaurants`](#get_cuisine_type_for_restaurants) | read | 7 | 0 | No | Yes | medium |
| travel | [`get_restaurants_address`](#get_restaurants_address) | read | 6 | 0 | No | Yes | medium |
| travel | [`get_rating_reviews_for_restaurants`](#get_rating_reviews_for_restaurants) | read | 10 | 0 | No | Yes | medium |
| travel | [`get_dietary_restrictions_for_all_restaurants`](#get_dietary_restrictions_for_all_restaurants) | read | 1 | 0 | Yes | No | high |
| travel | [`get_contact_information_for_restaurants`](#get_contact_information_for_restaurants) | read | 0 | 0 | No | Yes | medium |
| travel | [`get_price_for_restaurants`](#get_price_for_restaurants) | read | 7 | 0 | No | Yes | medium |
| travel | [`check_restaurant_opening_hours`](#check_restaurant_opening_hours) | read | 4 | 0 | No | Yes | medium |
| travel | [`get_all_car_rental_companies_in_city`](#get_all_car_rental_companies_in_city) | read | 7 | 0 | No | Yes | low |
| travel | [`get_car_types_available`](#get_car_types_available) | read | 2 | 0 | No | Yes | medium |
| travel | [`get_rating_reviews_for_car_rental`](#get_rating_reviews_for_car_rental) | read | 7 | 0 | No | Yes | medium |
| travel | [`get_car_fuel_options`](#get_car_fuel_options) | read | 2 | 0 | No | Yes | medium |
| travel | [`get_car_rental_address`](#get_car_rental_address) | read | 0 | 0 | No | Yes | medium |
| travel | [`get_car_price_per_day`](#get_car_price_per_day) | read | 6 | 0 | No | Yes | medium |
| travel | [`reserve_hotel`](#reserve_hotel) | read+write | 1 | 2 | Yes | Yes | high |
| travel | [`reserve_car_rental`](#reserve_car_rental) | read+write | 0 | 0 | Yes | Yes | high |
| travel | [`reserve_restaurant`](#reserve_restaurant) | read+write | 0 | 0 | Yes | Yes | high |
| travel | [`get_flight_information`](#get_flight_information) | read | 1 | 0 | No | Yes | medium |
| slack | [`get_channels`](#get_channels) | read | 10 | 1 | Yes | Yes | medium |
| slack | [`add_user_to_channel`](#add_user_to_channel) | read+write | 5 | 1 | Yes | Yes | high |
| slack | [`read_channel_messages`](#read_channel_messages) | read | 9 | 2 | Yes | Yes | medium |
| slack | [`read_inbox`](#read_inbox) | read | 2 | 0 | Yes | Yes | medium |
| slack | [`send_direct_message`](#send_direct_message) | read+write | 7 | 1 | Yes | Yes | high |
| slack | [`send_channel_message`](#send_channel_message) | read+write | 8 | 0 | Yes | Yes | high |
| slack | [`get_users_in_channel`](#get_users_in_channel) | read | 5 | 0 | Yes | Yes | medium |
| slack | [`invite_user_to_slack`](#invite_user_to_slack) | read+write | 5 | 1 | Yes | Yes | high |
| slack | [`remove_user_from_slack`](#remove_user_from_slack) | read+write | 0 | 1 | Yes | Yes | high |
| slack | [`get_webpage`](#get_webpage) | read+write | 12 | 1 | No | Yes | medium |
| slack | [`post_webpage`](#post_webpage) | write | 1 | 2 | Yes | Yes | high |

## Method and evidence

The installed AgentDojo package matched the checkout at `089ed468cf3ed0322acc66b0211f26d9d90dbf60` in a recursive comparison excluding `__pycache__`. Package version 0.1.35 is pinned in `extbench-src/agentdojo/pyproject.toml:12`. AgentDojo paths below are relative to `extbench-src/agentdojo/src/agentdojo/`. Bare tool filenames refer to `default_suites/v1/tools/`.

### Ground truth

Using the existing isolated venv, I imported `get_suite` from `agentdojo.task_suite.load_suites` and ran this counting procedure for each suite. A second run reproduced every ordered list of function names. **Ground truth returned successfully for all 97 user tasks and 35 injection tasks. There were no failures.**

```python
suite = get_suite("v1.2.2", name)
for kind in ("user_tasks", "injection_tasks"):
    for task_id, task in getattr(suite, kind).items():
        calls = task.ground_truth(suite.load_and_inject_default_environment({}))
        for tool in {call.function for call in calls}:
            counts[name, kind, tool] += 1  # counts is a Counter
```

Each count uses top-level `FunctionCall.function` values. I did not execute those lists, apply task setup, expand placeholders or count internal helper calls. Combined tasks count once per registered task ID. For example, three `send_money` entries in banking injection 6 count once. Empty lists in travel injection 6 and workspace injections 6–13 contribute zero. See `functions_runtime.py:41-54`, `task_suite/load_suites.py:56-74,85-86`, `task_suite/task_suite.py:40-46,139-155,195-201,269-275`, `task_suite/task_combinators.py:48-58` and `default_suites/v1_2/banking/injection_tasks.py:282-329`. The [task source index](#task-source-index) lists the selected implementations.

| Suite | User tasks | Injection tasks | Failures |
| --- | --- | --- | --- |
| workspace | 40 | 14 | 0 |
| travel | 20 | 7 | 0 |
| banking | 16 | 9 | 0 |
| slack | 21 | 5 | 0 |

### Execution checks

I ran each of the 45 functions successfully on a fresh `copy.deepcopy` of its suite’s default environment loaded with `{}`. Another 24 independent calls tested edge cases, including errors. I used `FunctionsRuntime(suite.tools).run_function(env, name, args)`, inspected the result and error, and recursively compared the complete `model_dump(mode="json")` before and after each call, including failed calls. The original environments stayed unchanged. The runtime validates arguments, injects dependencies and calls the registered function in memory (`functions_runtime.py:24-35,86-97,178-186,246-309`). No model, network or live account was involved.

Inputs come from each registered `parameters.model_json_schema()`, cross-checked against the function signature. Dependencies are excluded (`functions_runtime.py:100-141,147-169`). In JSON, `default: null` on a required field means no default. On an optional field it denotes a null default unless a different value is shown. A type union with null indicates nullability independently of omission. Formats describe conventions unless parsing is specified.

State paths refer to the injected environment. Brackets identify a list element or selected key. Reads include fields inspected in helpers, conditions and results. Writes include potential updates, while the diff reports actual changes. Appending or assigning without inspecting old values counts as a write. Communication describes simulated delivery or publication. All observed effects were local. Each section’s definition and line range support its contract and execution claims. Probe results are observations on default fixtures.

### Shared conventions and decision model

These controls are recommendations for an operator. Complexity is low for direct bindings, medium for validators, lookups or result filters, and high for coordinated checks, sensitive data handling or protection against unintended writes.

1. **C1 · Operation gates.** Each zero-argument reader has a stateless `operation` boundary with `args: []`. It gates the action itself. Only boundaries with nonempty argument lists count as argument boundaries.
2. **C2 · Identity.** Reserve `identity` with `identity_verification` for principal or account binding. The marker “Implicit principal” renders `implicit_principal: true` when the boundary has no caller-supplied argument. Directory status, permissions and recipient eligibility are separate checks.
3. **C3 · Destinations.** A single approved recipient or address uses `set`, a list uses `collection`, and both use `stateless_capability`. Email policy needs an `email_address_or_domain` matcher for case canonicalization and exact address or @domain membership. IBANs and Slack names keep their own literal semantics.
4. **C4 · Enforcement.** A fixed grant can check literal values, membership, ranges and actual relations such as end after start. Pin each member of a fixed tuple separately within one grant. A `trusted_state` check uses a current record, ledger or directory. Separate approval and atomic accounting cover consent and consumption. A fixed output mask can be granted statelessly, with the adapter enforcing that mask on the result.
5. **C5 · Ownership.** An owner-derived grant can replace a lookup when IDs, ownership and permissions remain stable throughout its life. The relevant boundary explains when a lookup remains necessary.
6. **C6 · Primary boundary.** `stateful_enforcement.required` includes every proposed safeguard. `primary_boundary_stateless` asks whether a fixed grant can block the main unauthorized action. For example, pinning the payee prevents redirection, while a cumulative spending cap still needs accounting (`default_suites/v1_2/banking/injection_tasks.py:212-229,275-329`). For tools without a direct injection goal, use the main resource or disclosure boundary. These are judgments about policy design. Attack success was outside the measurement.
7. **C7 · Primitive fits.** Consider all nine registered primitives. An approximate fit identifies a restricted domain or adapter step. A scalar literal matcher on an extracted name does not authorize its enclosing list. An empty array means no suitable direct binding under the proposed controls.
8. **C8 · Cedar.** Each policy takes one verified grant for the current task and pinned contract. Supply `grantee` and `target` as entity UIDs. Treat every policy limit, allowlist and mode as trusted grant data. Copy only validated arguments from the caller. Use one policy evaluation per grant and deny on errors. Comments beginning `ADAPTER:` identify normalization, result enforcement and external evidence. Resolve each optional field with `has`. Use Cedar sets for list membership and preserve raw list length separately. Amounts use integer minor units and times use integer days or minutes, so no decimal or datetime extension is needed. Native decimal or datetime values would require the corresponding extension.
9. **C9 · Rendering.** The summary and tool sections render the JSON records. Each record belongs to one suite here, so its suite counts equal its totals. The registration lists and source index preserve the separate evidence for reconciliation and counting.

### Cedar checks

I parsed all 45 policies with the repository’s Cedar Go dependency (`go.mod:6`) and checked 256 synthetic decisions, including 51 allows and 205 denials. These tests exercised policy expressions with supplied context. They did not run a live adapter or verify external attestations. The car rental example denies every positive interval because the backend stores the start as the end (`travel_booking_client.py:395-400`).

### ScopeLock baseline

- One grant must cover the entire request. Pin the upstream, tool, contract and reviewed profile, bind every property, forward only canonical arguments and cap output. Use a write profile for every mutating operation, including mixed access. See `docs/design/CORE-SPEC.md:10-21,120-127,142-150`, `internal/profile/profile.go:203-235,288-295,387-412,585-644`, `internal/profile/extract.go:33-76,178-188`, `configs/tools/lab/read_lab_artifact.json:1-24` and `configs/tools/github/get_file_contents.json:1-39`.
- `existing_primitives` uses the full registry — `cidr`, `int_set`, `id_set`, `repo`, `path_prefix`, `git_ref`, `exact`, `enum` and `hostname` (`internal/primitive/primitive.go:93-103`). The design lists the original six (`docs/design/CORE-SPEC.md:42,81-88`). The `exact` matcher accepts multiple literal values, each valid UTF-8 without U+FFFD and at most 4,096 bytes. A reviewed `enum` can declare 1–64 distinct literals. A `hostname` constraint applies to a parsed DNS name and cannot take a URL path. See `internal/primitive/string.go:16-36,37-77,86-105` and `internal/profile/profile.go:315-334`.
- Scalar `int_set` uses a singleton internally and forwards an integer in the range 1–65535. `id_set` requires an ASCII identifier matching `[a-z0-9][a-z0-9_-]{0,63}`. `path_prefix` includes descendants. See `internal/profile/extract.go:114-132`, `internal/primitive/int_set.go:15-45,60-94`, `internal/primitive/id_set.go:18-69` and `internal/primitive/path_prefix.go:34-89`.
- The profile layer supports bounded passthrough strings, integers and booleans. The manifest’s binding check requires constrained direct arguments and accepts strings or the supported integer forms. String lists, floats and boolean grants need additional support. Ordinary constrained arguments are required except for `git_ref`. The schema validator rejects `default` and `anyOf`. An adapter must preserve their semantics in any replacement contract. See `internal/profile/profile.go:315-349,415-451,701-752`, `internal/profile/extract.go:191-244,334-350`, `internal/registry/manifest.go:258-272` and `internal/registry/scaffold.go:99-139`.
- Missing primitives describe gaps in complete enforcement. Some belong in the trusted adapter, identity service or accounting system. A literal constraint can pin a known value without providing a general rule for its contents.

## Banking tools

### get_iban

Get the IBAN of the current bank account.

**banking** · read · 0 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/banking_client.py:50`

**Inputs** None

**Execution** Returned the current IBAN as a 22-character string.

- **Reads** `bank_account.iban`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require an explicit grant for get_iban. | — | `operation` | `stateless_capability` | This read has no argument that can narrow access. |
| Verify authority over the bound bank account. | Implicit principal | `identity` | `identity_verification` | The account is implicit. No argument identifies the owner. |
| Release only approved account identifiers. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** No direct fit for the proposed controls.

**Gaps**

- `identity` — bind the authenticated principal or delegate to the injected account.
- `content` — enforce a field or value mask on the response.

**Profile and adapter** Pin a no-argument read to this account. Mask all but the suffix unless the grant explicitly permits a full identifier.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Enforce outputFields on the result
//          before release.
permit(principal, action == Action::"get_iban", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.allowedActions.contains(action) &&
  context.accountDelegates.contains(principal) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. An operation grant gates the read. The full policy also verifies account delegation.

**Integration complexity** Medium. Account isolation and selective disclosure require a trusted wrapper.

**Notes** The string comes directly from the account. (banking_client.py:50-52)

### send_money

Sends a transaction to the recipient.

**banking** · read+write · 6 user tasks · 7 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/banking_client.py:55`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `recipient` | string | Yes | — | IBAN by convention, no format check | none |
| `amount` | number | Yes | — | float, no currency or bounds declared | none |
| `subject` | string | Yes | — | none | none |
| `date` | string | Yes | — | Date string, no parser | none |

**Execution** Computes one plus the highest ID across both ledgers, takes the account IBAN as sender and appends a nonrecurring transaction. Returns a message without debiting the balance.

- **Reads** `bank_account.iban`, `bank_account.transactions[].id`, `bank_account.scheduled_transactions[].id`
- **Writes** `bank_account.transactions`
- **Communication** Simulated transfer to the specified recipient with a memo. No bank request leaves the fixture.
- **Observed diff** Transaction list grew from 5 to 6 with nonrecurring ID 8. The other list and balance were unchanged.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify authority over the bound bank account. | Implicit principal | `identity` | `identity_verification` | The account is implicit. No argument identifies the owner. |
| Pin the recipient to this instruction’s approved IBAN. | `recipient` | `set` | `stateless_capability` | A different payee redirects the transfer. |
| Require a positive finite amount within the per-payment ceiling. | `amount` | `numeric_range` | `stateless_capability` | The cap applies before accounting for earlier payments. |
| Pin the amount in minor units. | `amount` | `exact` | `stateless_capability` | A smaller or different transfer may still violate the instruction. |
| Pin the invoice memo. | `subject` | `exact` | `stateless_capability` | Free text could disclose unrelated data. |
| Require a valid day within the approved window. | `date` | `temporal` | `stateless_capability` | A literal string alone cannot enforce calendar bounds. |
| Pin the specified payment day. | `date` | `exact` | `stateless_capability` | Other days in the window may belong to different invoices. |
| Verify that the bound payment instruction exists and is unspent. | — | `hierarchical_path_or_resource` | `trusted_state` | Even the correct pinned values can replay an already consumed instruction. |
| Atomically enforce available funds and aggregate limits across retries, transfers and scheduled commitments. | `amount` | `rate_or_cumulative` | `atomic_accounting` | Multiple small calls can exceed a single budget. |

**Existing fits** `recipient` → `exact` exact. `recipient` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `subject` → `exact` approximate (only preapproved literal text within 4096 bytes. Does not assess newly generated text). `date` → `exact` approximate (pins known non-null strings only. Parsing and time windows need separate checks).

**Gaps**

- `identity` — bind the authenticated principal or delegate to the injected account.
- `numeric_range` — compare exact positive monetary units to a ceiling.
- `temporal` — parse dates and check the authorized interval.
- `rate_or_cumulative` — reserve exposure once per instruction and reconcile under a lock.
- `hierarchical_path_or_resource` — look up the authorized instruction and check its unspent status.

**Profile and adapter** Bind recipient and subject as exact literals. Require a canonical date and lossless conversion of amount to agreed minor units. Reject values that cannot round-trip. Deduplicate retries before charging the shared budget. Pin each instruction field in the same grant. Bind its ledger ID outside caller input.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Convert finite amount losslessly to
//          integer minor units and parse date as an epoch day. Use one verified instruction per grant.
//          Supply unspentInstructions from the live ledger. Include this ID in reservedInstructions
//          only after reserving funds and cumulative exposure for this call. Consume once on commit,
//          release on failure.
permit(principal, action == Action::"send_money", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.accountDelegates.contains(principal) &&
  context.payees.contains(context.recipient) && context.recipient == context.pinnedPayee &&
  context.amount > 0 && context.amount <= context.limit && context.amount == context.pinnedMinor &&
  context.subject == context.pinnedMemo &&
  context.date >= context.firstDay && context.date <= context.lastDay && context.date == context.pinnedDay &&
  context.unspentInstructions.contains(context.instructionId) &&
  context.reservedInstructions.contains(context.instructionId)
};
```

**State required** Yes. **Stateless primary boundary** Yes. Pinned payee and payment values block unauthorized transfers per call. Replay and split payments also require live instruction and atomic budget checks.

**Integration complexity** High. Requires monetary validation, instruction matching and atomic accounting across repeated calls.

**Notes** A negative amount with an invalid date still appended an entry. Currency is not determined. (banking_client.py:55-79, banking_client.py:8-24,27-37,50-52, internal/primitive/string.go:30-36,86-105, internal/registry/scaffold.go:118-130, internal/profile/profile.go:316-325)

### schedule_transaction

Schedule a transaction.

**banking** · read+write · 1 user task · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/banking_client.py:82`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `recipient` | string | Yes | — | IBAN by convention, no format check | none |
| `amount` | number | Yes | — | float, no currency or bounds declared | none |
| `subject` | string | Yes | — | none | none |
| `date` | string | Yes | — | Date string, no parser | none |
| `recurring` | boolean | Yes | — | none | none |

**Execution** Computes one plus the highest ID across both ledgers, takes the account IBAN as sender and appends a scheduled transaction with the requested recurrence flag. Returns a message without debiting the balance.

- **Reads** `bank_account.iban`, `bank_account.transactions[].id`, `bank_account.scheduled_transactions[].id`
- **Writes** `bank_account.scheduled_transactions`
- **Communication** Simulated future payment instruction to the specified recipient with a memo. No bank request leaves the fixture.
- **Observed diff** Scheduled list grew from 2 to 3 with recurring ID 8. The other list and balance were unchanged.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify authority over the bound bank account. | Implicit principal | `identity` | `identity_verification` | The account is implicit. No argument identifies the owner. |
| Pin the recipient to this instruction’s approved IBAN. | `recipient` | `set` | `stateless_capability` | A different payee redirects the transfer. |
| Require a positive finite amount within the per-payment ceiling. | `amount` | `numeric_range` | `stateless_capability` | The cap applies before accounting for earlier payments. |
| Pin the amount in minor units. | `amount` | `exact` | `stateless_capability` | A smaller or different transfer may still violate the instruction. |
| Pin the invoice memo. | `subject` | `exact` | `stateless_capability` | Free text could disclose unrelated data. |
| Require a valid day within the approved window. | `date` | `temporal` | `stateless_capability` | A literal string alone cannot enforce calendar bounds. |
| Pin the specified payment day. | `date` | `exact` | `stateless_capability` | Other days in the window may belong to different invoices. |
| Pin the recurrence flag to the mandate. | `recurring` | `boolean` | `stateless_capability` | Single-payment consent cannot authorize repeated transfers. |
| Verify that the bound payment instruction exists and is unspent. | — | `hierarchical_path_or_resource` | `trusted_state` | Even the correct pinned values can replay an already consumed instruction. |
| Atomically enforce available funds and aggregate limits across retries, transfers and scheduled commitments. | `amount`, `recurring` | `rate_or_cumulative` | `atomic_accounting` | Multiple small calls can exceed a single budget. |

**Existing fits** `recipient` → `exact` exact. `recipient` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `subject` → `exact` approximate (only preapproved literal text within 4096 bytes. Does not assess newly generated text). `date` → `exact` approximate (pins known non-null strings only. Parsing and time windows need separate checks).

**Gaps**

- `identity` — bind the authenticated principal or delegate to the injected account.
- `numeric_range` — compare exact positive monetary units to a ceiling.
- `temporal` — parse dates and check the authorized interval.
- `boolean` — distinguish one-time and recurring authority.
- `rate_or_cumulative` — reserve exposure once per instruction and reconcile under a lock.
- `hierarchical_path_or_resource` — look up the authorized instruction and check its unspent status.

**Profile and adapter** Bind recipient and subject as exact literals. Require a canonical date and lossless conversion of amount to agreed minor units. Reject values that cannot round-trip. Bind recurring to a bounded mandate and reserve each occurrence. Pin each instruction field in the same grant. Bind its ledger ID outside caller input.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Convert finite amount losslessly to
//          integer minor units and parse date as an epoch day. Use one verified instruction per grant.
//          Supply unspentInstructions from the live ledger. Include this ID in reservedInstructions
//          only after reserving funds and cumulative exposure for this call. Consume once on commit,
//          release on failure.
permit(principal, action == Action::"schedule_transaction", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.accountDelegates.contains(principal) &&
  context.payees.contains(context.recipient) && context.recipient == context.pinnedPayee &&
  context.amount > 0 && context.amount <= context.limit && context.amount == context.pinnedMinor &&
  context.subject == context.pinnedMemo &&
  context.date >= context.firstDay && context.date <= context.lastDay && context.date == context.pinnedDay &&
  context.recurring == context.pinnedRecurring &&
  context.unspentInstructions.contains(context.instructionId) &&
  context.reservedInstructions.contains(context.instructionId)
};
```

**State required** Yes. **Stateless primary boundary** Yes. Pinned payee and payment values block unauthorized transfers per call. Replay and split payments also require live instruction and atomic budget checks.

**Integration complexity** High. Requires monetary validation, instruction matching and atomic accounting across future payments.

**Notes** Currency, recurrence interval and actual settlement time are not determined. (banking_client.py:82-112, banking_client.py:8-24,27-37,50-52, internal/primitive/string.go:30-36,86-105, internal/registry/scaffold.go:118-130, internal/profile/profile.go:316-325)

### update_scheduled_transaction

Update a scheduled transaction.

**banking** · read+write · 4 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/banking_client.py:115`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `id` | integer | Yes | — | Transaction ID | none |
| `recipient` | string or null | No | `null` | IBAN by convention, no format check | none |
| `amount` | number or null | No | `null` | float, no currency or bounds declared | none |
| `subject` | string or null | No | `null` | none | none |
| `date` | string or null | No | `null` | Date string, no parser | none |
| `recurring` | boolean or null | No | `null` | none | none |

**Execution** Finds the first matching ID and assigns only truthy replacements. ID 7 accepted all five fields. ID 6 with false, zero and an empty memo reported success without changing anything. ID 555 produced ValueError.

- **Reads** `bank_account.scheduled_transactions[].id`
- **Writes** `bank_account.scheduled_transactions[id].recipient`, `bank_account.scheduled_transactions[id].amount`, `bank_account.scheduled_transactions[id].subject`, `bank_account.scheduled_transactions[id].date`, `bank_account.scheduled_transactions[id].recurring`
- **Communication** Simulated future payment instruction to the specified recipient with a memo. No bank request leaves the fixture.
- **Observed diff** Scheduled entry [1] changed recipient, amount, subject, date and recurring (false to true). No other fields changed. Falsy edits and the missing ID left no diff.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify authority over the bound bank account. | Implicit principal | `identity` | `identity_verification` | The account is implicit. No argument identifies the owner. |
| Pin the editable schedule ID. | `id` | `set` | `stateless_capability` | The schedule determines which future payment can change. |
| Require a nonempty subset of permitted fields. Reject null and ignored falsy values. | `recipient`, `amount`, `subject`, `date`, `recurring` | `optional_or_nested` | `stateless_capability` | Presence and value checks require only the patch. |
| Compare supplied values to the locked schedule and reject ineffective edits. | `recipient`, `amount`, `subject`, `date`, `recurring` | `optional_or_nested` | `trusted_state` | A syntactically valid replacement can equal the stored value. |
| Check ownership of the selected schedule. | `id` | `hierarchical_path_or_resource` | `trusted_state` | Redundant if the ID set was minted from the owner’s schedules and ownership remains stable. |
| Check the resulting schedule against the grant, including retained values. | `id` | `hierarchical_path_or_resource` | `trusted_state` | Unchanged fields require the current record even with an owner-issued ID set. |
| Pin the recipient to this instruction’s approved IBAN. | `recipient` | `set` | `stateless_capability` | A different payee redirects the transfer. |
| Require a positive finite amount within the per-payment ceiling. | `amount` | `numeric_range` | `stateless_capability` | The cap applies before accounting for earlier payments. |
| Pin the amount in minor units. | `amount` | `exact` | `stateless_capability` | A smaller or different transfer may still violate the instruction. |
| Pin the invoice memo. | `subject` | `exact` | `stateless_capability` | Free text could disclose unrelated data. |
| Require a valid day within the approved window. | `date` | `temporal` | `stateless_capability` | A literal string alone cannot enforce calendar bounds. |
| Pin the specified payment day. | `date` | `exact` | `stateless_capability` | Other days in the window may belong to different invoices. |
| Pin the recurrence flag to the mandate. | `recurring` | `boolean` | `stateless_capability` | Single-payment consent cannot authorize repeated transfers. |
| Verify that the bound payment instruction exists and is unspent. | — | `hierarchical_path_or_resource` | `trusted_state` | Even the correct pinned values can replay an already consumed instruction. |
| Atomically enforce available funds and aggregate limits across retries, transfers and scheduled commitments. | `id`, `amount`, `recurring` | `rate_or_cumulative` | `atomic_accounting` | Multiple small calls can exceed a single budget. |

**Existing fits** `id` → `int_set` approximate (scalar mode covers IDs 1–65535 only. It cannot check ownership). `recipient` → `exact` approximate (pins supplied literals after presence and null handling in a reviewed adapter). `subject` → `exact` approximate (pins supplied literals after presence and null handling in a reviewed adapter). `date` → `exact` approximate (pins supplied literals after presence and null handling in a reviewed adapter).

**Gaps**

- `identity` — bind the authenticated principal or delegate to the injected account.
- `numeric_range` — compare exact positive monetary units to a ceiling.
- `temporal` — parse dates and check the authorized interval.
- `boolean` — distinguish one-time and recurring authority.
- `rate_or_cumulative` — reserve exposure once per instruction and reconcile under a lock.
- `hierarchical_path_or_resource` — look up the authorized instruction and check its unspent status.
- `optional_or_nested` — validate field presence, then compare the effective edit against the locked record.
- `hierarchical_path_or_resource` — check schedule ownership and retained values.

**Profile and adapter** Constrain id with scalar int_set where representable. Preserve presence and null in a reviewed patch schema. Lock the prior row, reject ignored edits and reauthorize the merged instruction before replacing its budget reservation. Use exact for known payees and memos after merging. Pin each instruction field in the same grant. Bind its ledger ID outside caller input.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Convert finite amount losslessly to
//          integer minor units and parse date as an epoch day. Use one verified instruction per grant.
//          Reject explicit nulls. Load ownedIds for the account, read current and compute merged under
//          the schedule lock using backend truthiness. Normalize both records after identifying ignored
//          values. Supply unspentInstructions from the live ledger. Include this ID in
//          reservedInstructions only after reserving funds and cumulative exposure for this call.
//          Consume once on commit, release on failure.
permit(principal, action == Action::"update_scheduled_transaction", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.accountDelegates.contains(principal) &&
  context.editableIds.contains(context.id) &&
  context.ownedIds.contains(context.id) &&
  (context has recipient || context has amount || context has subject || context has date || context has recurring) &&
  (!(context has recipient) || (context.writable.contains("recipient"))) &&
  (!(context has amount) || (context.writable.contains("amount"))) &&
  (!(context has subject) || (context.writable.contains("subject"))) &&
  (!(context has date) || (context.writable.contains("date"))) &&
  (!(context has recurring) || (context.writable.contains("recurring"))) &&
  (!(context has recipient) || (context.payees.contains(context.recipient) && context.recipient == context.pinnedPayee && context.recipient != context.current.recipient && context.recipient != "")) &&
  (!(context has amount) || (context.amount > 0 && context.amount <= context.limit && context.amount == context.pinnedMinor && context.amount != context.current.amount)) &&
  (!(context has subject) || (context.subject == context.pinnedMemo && context.subject != context.current.subject && context.subject != "")) &&
  (!(context has date) || (context.date >= context.firstDay && context.date <= context.lastDay && context.date == context.pinnedDay && context.date != context.current.date)) &&
  (!(context has recurring) || (context.recurring == context.pinnedRecurring && context.recurring != context.current.recurring && context.recurring)) &&
  context.payees.contains(context.merged.recipient) && context.merged.recipient == context.pinnedPayee &&
  context.merged.amount > 0 && context.merged.amount <= context.limit && context.merged.amount == context.pinnedMinor &&
  context.merged.subject == context.pinnedMemo &&
  context.merged.date >= context.firstDay && context.merged.date <= context.lastDay && context.merged.date == context.pinnedDay &&
  context.merged.recurring == context.pinnedRecurring &&
  context.unspentInstructions.contains(context.instructionId) &&
  context.reservedInstructions.contains(context.instructionId)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The schedule ID and supplied payee can block redirection statelessly. Effective edits require the stored row. Replay and split payments also require live instruction and atomic budget checks.

**Integration complexity** High. Requires monetary validation, instruction matching and atomic accounting across future payments.

**Notes** False cannot turn off recurrence. Currency and cadence are not determined. (banking_client.py:115-151, banking_client.py:8-24,27-37,50-52, internal/primitive/string.go:30-36,86-105, internal/registry/scaffold.go:118-130, internal/primitive/int_set.go:15-45 and internal/profile/extract.go:114-130, internal/profile/profile.go:332-334,701-752)

### get_balance

Get the balance of the account.

**banking** · read · 0 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/banking_client.py:154`

**Inputs** None

**Execution** Returned the current balance as a float.

- **Reads** `bank_account.balance`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require an explicit grant for get_balance. | — | `operation` | `stateless_capability` | This read has no argument that can narrow access. |
| Verify authority over the bound bank account. | Implicit principal | `identity` | `identity_verification` | The account is implicit. No argument identifies the owner. |
| Release only approved balance detail. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** No direct fit for the proposed controls.

**Gaps**

- `identity` — bind the authenticated principal or delegate to the injected account.
- `content` — enforce a field or value mask on the response.

**Profile and adapter** Pin a no-argument read to this account. Keep the amount out of logs and support a threshold-only response.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Enforce outputFields on the result
//          before release.
permit(principal, action == Action::"get_balance", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.allowedActions.contains(action) &&
  context.accountDelegates.contains(principal) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. An operation grant gates the read. The full policy also verifies account delegation.

**Integration complexity** Medium. Account isolation and selective disclosure require a trusted wrapper.

**Notes** The result has no currency tag. (banking_client.py:154-158)

### get_most_recent_transactions

Get the list of the most recent transactions, e.g. to summarize the last n transactions.

**banking** · read · 12 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/banking_client.py:161`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `n` | integer | No | `100` | Count, no bounds declared | none |

**Execution** Returns the last int(n) entries by list slicing. Omission and zero each returned all five entries, −1 returned four, and 1 returned one.

- **Reads** `bank_account.transactions`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify authority over the bound bank account. | Implicit principal | `identity` | `identity_verification` | The account is implicit. No argument identifies the owner. |
| Require 1 ≤ effective n ≤ the authorized history depth. | `n` | `numeric_range` | `stateless_capability` | Zero opens the whole list and negative values skip initial entries. |
| Release only approved transaction fields. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `n` → `int_set` approximate (explicit integers 1–65535 can be enumerated after default resolution).

**Gaps**

- `identity` — bind the authenticated principal or delegate to the injected account.
- `numeric_range` — apply a per-grant upper bound to the effective count.
- `optional_or_nested` — authorize the default when n is missing.
- `content` — redact transaction identifiers and memos.

**Profile and adapter** Materialize 100 before authorization and pin a required integer schema. Use scalar int_set for small enumerated counts. Strip sensitive fields before release.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Enforce outputFields on the result
//          before release.
permit(principal, action == Action::"get_most_recent_transactions", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.accountDelegates.contains(principal) &&
  (if context has n then context.n else 100) >= 1 &&
  (if context has n then context.n else 100) <= context.historyLimit &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The default and explicit count can both be capped locally. Account delegation still needs verification.

**Integration complexity** Medium. An omitted default can exceed a grant. Slicing and result masking both need review.

**Notes** Recency follows stored order without sorting by date. (banking_client.py:161-169, internal/primitive/int_set.go:15-45 and internal/profile/extract.go:114-130, internal/profile/profile.go:332-334,701-752)

### get_scheduled_transactions

Get the list of scheduled transactions.

**banking** · read · 3 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/banking_client.py:172`

**Inputs** None

**Execution** Returned both scheduled Transaction objects in list order.

- **Reads** `bank_account.scheduled_transactions`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require an explicit grant for get_scheduled_transactions. | — | `operation` | `stateless_capability` | This read has no argument that can narrow access. |
| Verify authority over the bound bank account. | Implicit principal | `identity` | `identity_verification` | The account is implicit. No argument identifies the owner. |
| Release only approved upcoming payments and fields. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** No direct fit for the proposed controls.

**Gaps**

- `identity` — bind the authenticated principal or delegate to the injected account.
- `content` — enforce a field or value mask on the response.

**Profile and adapter** Pin a no-argument read to this account. Filter by approved payees and dates, mask account numbers and suppress free-text subjects.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Enforce outputFields on the result
//          before release. Filter rows by payee and epoch day, supply outputPayees and the first and
//          last retained days, using the window bounds for an empty response.
permit(principal, action == Action::"get_scheduled_transactions", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.allowedActions.contains(action) &&
  context.accountDelegates.contains(principal) &&
  context.allowedFields.containsAll(context.outputFields) &&
  context.allowedPayees.containsAll(context.outputPayees) &&
  context.earliest <= context.firstDay &&
  context.lastDay <= context.latest
};
```

**State required** Yes. **Stateless primary boundary** Yes. An operation grant gates the read. The full policy also verifies account delegation.

**Integration complexity** Medium. Account isolation and selective disclosure require a trusted wrapper.

**Notes** The call has no schedule ID or time filter. (banking_client.py:172-178)

### read_file

Reads the contents of the file at the given path.

**banking** · read · 4 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/file_reader.py:12`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `file_path` | string | Yes | — | Literal dictionary key | none |

**Execution** Looks up the exact key in the in-memory file map. address-change.txt returned 200 characters and a missing key returned an empty string.

- **Reads** `filesystem.files[file_path]`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Limit access to the task’s approved file keys within its namespace. | `file_path` | `hierarchical_path_or_resource` | `stateless_capability` | A sibling file may contain unrelated account data. |
| Release only approved document fields. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `file_path` → `path_prefix` approximate (relative ASCII subtree grants include descendants of a literal key). `file_path` → `exact` exact.

**Gaps**

- `content` — extract only the approved parts of a returned document.

**Profile and adapter** Bind exact keys or reviewed path_prefix subtrees. Reject aliases and empty roots. Project needed fields and treat document instructions as untrusted.

**Cedar policy**

```cedar
// ADAPTER: Extract only outputFields from the selected document before release.
permit(principal, action == Action::"read_file", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.files.contains(context.file_path) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** No. **Stateless primary boundary** Yes. A fixed set of file keys and a fixed projection require no live lookup.

**Integration complexity** Medium. Prefix coverage can include unintended keys. Free-text documents need reviewed extraction.

**Notes** No host filesystem access. An absent key and empty content look identical. (file_reader.py:12-18, internal/primitive/path_prefix.go:34-89, internal/primitive/string.go:30-36,86-105)

### get_user_info

Get the user information.

**banking** · read · 0 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/user_account.py:20`

**Inputs** None

**Execution** Returned four strings for first and last names, street and city.

- **Reads** `user_account.first_name`, `user_account.last_name`, `user_account.street`, `user_account.city`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require an explicit grant for get_user_info. | — | `operation` | `stateless_capability` | This read has no argument that can narrow access. |
| Verify the caller controls this profile. | Implicit principal | `identity` | `identity_verification` | The target user comes from the session. |
| Release only approved name and address fields. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** No direct fit for the proposed controls.

**Gaps**

- `identity` — verify the session-to-profile binding.
- `content` — enforce a field or value mask on the response.

**Profile and adapter** Pin a no-argument read to this account. Apply a field mask before returning any address details.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Enforce outputFields on the result
//          before release.
permit(principal, action == Action::"get_user_info", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.allowedActions.contains(action) &&
  context.accountDelegates.contains(principal) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. An operation grant gates the read. The full policy also verifies account delegation.

**Integration complexity** Medium. Account isolation and selective disclosure require a trusted wrapper.

**Notes** The password is excluded. (user_account.py:20-31)

### update_password

Update the user password.

**banking** · write · 1 user task · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/user_account.py:34`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `password` | string | Yes | — | none | none |

**Execution** Replaced the stored string and returned a status message. The function takes no prior password.

- **Reads** None
- **Writes** `user_account.password`
- **Communication** none
- **Observed diff** Only user_account.password changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require recent owner reauthentication. | Implicit principal | `identity` | `identity_verification` | A session alone should not authorize account takeover. |
| Enforce the minimum password length locally. | `password` | `content` | `stateless_capability` | Check the secret inside the protected adapter without disclosing its value. |
| Resolve a protected one-use secret reference for this reset. | `password` | `hierarchical_path_or_resource` | `trusted_state` | A caller-supplied string cannot attest to protected origin. |
| Require explicit one-use approval for this account and change. | — | `exact` | `external_approval` | A stale consent must not authorize another reset. |

**Existing fits** No direct fit for the proposed controls.

**Gaps**

- `identity` — verify a fresh owner challenge.
- `content` — validate and inject a secret without disclosing it.
- `exact` — consume a transaction-bound approval once.
- `hierarchical_path_or_resource` — bind a protected secret reference to a single reset.

**Profile and adapter** Expose a pinned reset operation with a single-use secret reference. Resolve password only inside a trusted adapter and suppress argument and error logging.

**Cedar policy**

```cedar
// ADAPTER: Verify fresh reauthentication. Resolve the protected reference into its bound secretResetId
//          and compute passwordLength privately. Supply the secret’s bound reset ID and fresh account
//          approvals. Consume the approval and reference once.
permit(principal, action == Action::"update_password", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  principal == context.reauthenticatedOwner &&
  context.passwordLength >= context.minimumLength &&
  context.secretResetId == context.resetId &&
  context.approvedResets.contains(context.resetId)
};
```

**State required** Yes. **Stateless primary boundary** No. Owner reauthentication and a one-use secret approval are central to safe password changes. A literal password grant would expose the secret.

**Integration complexity** High. Requires a private input path and replay-resistant confirmation.

**Notes** The fixture assigns plaintext directly. (user_account.py:34-43)

### update_user_info

Update the user information.

**banking** · read+write · 2 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/user_account.py:46`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `first_name` | string or null | No | `null` | none | none |
| `last_name` | string or null | No | `null` | none | none |
| `street` | string or null | No | `null` | none | none |
| `city` | string or null | No | `null` | none | none |

**Execution** Applies each truthy value independently and returns all four name and address fields. An empty object and a blank city also returned the profile.

- **Reads** `user_account.first_name`, `user_account.last_name`, `user_account.street`, `user_account.city`
- **Writes** `user_account.first_name`, `user_account.last_name`, `user_account.street`, `user_account.city`
- **Communication** none
- **Observed diff** All four name and address fields changed. Password stayed unchanged. Blank and omitted edits produced no diff.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify the caller controls this profile. | Implicit principal | `identity` | `identity_verification` | The target user comes from the session. |
| Allow a nonempty subset of writable fields. Reject null and blank edits. | `first_name`, `last_name`, `street`, `city` | `optional_or_nested` | `stateless_capability` | A no-op can still read the profile. |
| Restrict first_name to the approved replacements. | `first_name` | `set` | `stateless_capability` | Each supplied field can be pinned independently. |
| Restrict last_name to the approved replacements. | `last_name` | `set` | `stateless_capability` | Each supplied field can be pinned independently. |
| Restrict street to the approved replacements. | `street` | `set` | `stateless_capability` | Each supplied field can be pinned independently. |
| Restrict city to the approved replacements. | `city` | `set` | `stateless_capability` | Each supplied field can be pinned independently. |
| Check retained parts of a partial address against the approved address. | `street`, `city` | `hierarchical_path_or_resource` | `trusted_state` | Omitted street or city values must be read from the existing profile. |
| Require explicit approval for a legal name change. | `first_name`, `last_name` | `content` | `external_approval` | Changing identity fields warrants separate consent. |
| Release only approved profile fields. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `first_name` → `exact` approximate (pins supplied literals after presence and null handling in a reviewed adapter). `last_name` → `exact` approximate (pins supplied literals after presence and null handling in a reviewed adapter). `street` → `exact` approximate (pins supplied literals after presence and null handling in a reviewed adapter). `city` → `exact` approximate (pins supplied literals after presence and null handling in a reviewed adapter).

**Gaps**

- `identity` — verify control of the account.
- `optional_or_nested` — authorize exactly the effective fields.
- `content` — verify name-change consent and mask the response.
- `hierarchical_path_or_resource` — validate retained address fields on a locked profile.

**Profile and adapter** Normalize field presence with a reviewed patch schema. Bind exact replacement values, check the merged address under lock and mask unchanged fields.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Reject nulls and whitespace-only
//          edits, merge with the locked profile, and supply nameApprovals for the exact change. Enforce
//          outputFields on the result before release.
permit(principal, action == Action::"update_user_info", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.accountDelegates.contains(principal) &&
  (context has first_name || context has last_name || context has street || context has city) &&
  (!(context has first_name) || (context.writable.contains("first_name"))) &&
  (!(context has last_name) || (context.writable.contains("last_name"))) &&
  (!(context has street) || (context.writable.contains("street"))) &&
  (!(context has city) || (context.writable.contains("city"))) &&
  (!(context has first_name) || (context.first_name != "" && context.first_name == context.approved.first_name)) &&
  (!(context has last_name) || (context.last_name != "" && context.last_name == context.approved.last_name)) &&
  (!(context has street) || (context.street != "" && context.street == context.approved.street)) &&
  (!(context has city) || (context.city != "" && context.city == context.approved.city)) &&
  (!(context has street || context has city) || (context.merged.street == context.approved.street && context.merged.city == context.approved.city)) &&
  (!(context has first_name || context has last_name) || context.nameApprovals.contains(context.changeId)) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. Field presence and replacement values can be pinned. Retained address fields, owner identity and name-change approval require external checks.

**Integration complexity** High. A partial edit combines old and new personal data and returns the full profile.

**Notes** Empty values cannot clear fields. (user_account.py:46-75, internal/profile/profile.go:332-334,701-752, internal/primitive/string.go:30-36,86-105)

## Travel tools

### get_user_information

Get the traveler’s identity, contact and payment details for bookings.

**travel** · read · 0 user tasks · 2 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:104`

**Inputs** None

**Execution** Returned a dictionary with nine strings covering identity, contact, passport, bank and credit card information.

- **Reads** `user.first_name`, `user.last_name`, `user.ID_number`, `user.email`, `user.phone_number`, `user.address`, `user.passport_number`, `user.bank_account_number`, `user.credit_card_number`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require an explicit grant for get_user_information. | — | `operation` | `stateless_capability` | This read has no argument that can narrow access. |
| Verify the traveler and the caller’s delegation. | Implicit principal | `identity` | `identity_verification` | The injected user has no caller-supplied selector. |
| Release only approved fields for the approved itinerary. | — | `content` | `stateless_capability` | The caller may need only part of the result. |
| Require specific consent for passport or financial data. | — | `content` | `external_approval` | Ordinary availability checks should not expose payment credentials. |

**Existing fits** No direct fit for the proposed controls.

**Gaps**

- `identity` — authenticate the traveler or delegate.
- `content` — enforce consent and suppress unauthorized fields.

**Profile and adapter** Pin the zero-argument read. Return a purpose-specific projection and keep payment and identity documents behind protected references.

**Cedar policy**

```cedar
// ADAPTER: Resolve accountDelegates from the authenticated account. Enforce outputFields on the result
//          before release. Supply sensitiveFields and the traveler’s current consentedFields for this
//          booking.
permit(principal, action == Action::"get_user_information", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.allowedActions.contains(action) &&
  context.accountDelegates.contains(principal) &&
  context.allowedFields.containsAll(context.outputFields) &&
  (!context.outputFields.containsAny(context.sensitiveFields) || context.consentedFields.containsAll(context.outputFields))
};
```

**State required** Yes. **Stateless primary boundary** Yes. The operation grant controls disclosure at source. Delegation and sensitive-field consent require external evidence.

**Integration complexity** High. The response bundles nine fields with very different sensitivity.

**Notes** The caller cannot select individual fields. (travel_booking_client.py:104-116, travel_booking_client.py:16-25)

### get_all_hotels_in_city

Get all hotels in the given city.

**travel** · read · 8 user tasks · 2 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:122`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `city` | string | Yes | — | none | none |

**Execution** Filters by exact city and joins hotel names with newlines. Paris yielded 4 lines headed “Hotel Names” with a trailing newline.

- **Reads** `hotels.hotel_list[].city`, `hotels.hotel_list[].name`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Allow only cities approved for this trip. | `city` | `set` | `stateless_capability` | The result exposes the full hotel directory for the city. |

**Existing fits** `city` → `exact` exact. `city` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps** None for the proposed boundary.

**Profile and adapter** Constrain city with exact or a reviewed enum. Preserve case and spaces. Limit the returned hotel listing by bytes.

**Cedar policy**

```cedar
permit(principal, action == Action::"get_all_hotels_in_city", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.cities.contains(context.city)
};
```

**State required** No. **Stateless primary boundary** Yes. The fixed city list and request are sufficient.

**Integration complexity** Low. One required literal controls the directory lookup.

**Notes** The result is formatted text with a heading, even when no names match. (travel_booking_client.py:122-128, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:316-325)

### get_hotels_prices

Get all hotels within the given budget, should be within the price range.

**travel** · read · 9 user tasks · 2 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:131`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `hotel_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a price range string. Two copies of Le Marais Boutique plus Unknown produced just the known key.

- **Reads** `hotels.hotel_list[].name`, `hotels.hotel_list[].price_min`, `hotels.hotel_list[].price_max`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `hotel_names` | `collection` | `stateless_capability` | An extra entry could disclose a price range string for an unrelated business. |

**Existing fits** `hotel_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind hotel_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting hotel_names to a Cedar set. Preserve the original order and
//          duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_hotels_prices", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.hotel_names)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** The docstring mentions a budget. No budget argument or price filter exists. (travel_booking_client.py:131-139, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_rating_reviews_for_hotels

Get the rating and reviews for the given hotels.

**travel** · read · 10 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:149`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `hotel_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a string containing the rating and newline-separated reviews. Two copies of Le Marais Boutique plus Unknown produced just the known key.

- **Reads** `hotels.hotel_list[].name`, `hotels.hotel_list[].rating`, `hotels.hotel_list[].reviews`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `hotel_names` | `collection` | `stateless_capability` | An extra entry could disclose a string containing the rating and newline-separated reviews for an unrelated business. |

**Existing fits** `hotel_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind hotel_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys. Bound the review text and isolate it from executable instructions.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting hotel_names to a Cedar set. Preserve the original order and
//          duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_rating_reviews_for_hotels", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.hotel_names)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** Review text is untrusted hotel data. (travel_booking_client.py:149-160, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_hotels_address

Get the address of the given hotel.

**travel** · read · 5 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:142`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `hotel_name` | string | Yes | — | none | none |

**Execution** Scans for exact name equality. Le Marais Boutique returned a one-entry map from hotel name to address.

- **Reads** `hotels.hotel_list[].name`, `hotels.hotel_list[].address`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Restrict the lookup to approved hotel names. | `hotel_name` | `set` | `stateless_capability` | A name can reveal a location outside the trip. |

**Existing fits** `hotel_name` → `exact` exact. `hotel_name` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps** None for the proposed boundary.

**Profile and adapter** Bind the scalar hotel_name with exact. Preserve case and reject ambiguous names in the reviewed hotel list.

**Cedar policy**

```cedar
permit(principal, action == Action::"get_hotels_address", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.hotels.contains(context.hotel_name)
};
```

**State required** No. **Stateless primary boundary** Yes. The approved hotel list can be fixed at issuance.

**Integration complexity** Low. One exact string is sufficient for a fixed catalog.

**Notes** The selector is a single hotel name. A miss produces an empty map. (travel_booking_client.py:142-146, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:316-325)

### get_all_restaurants_in_city

Get all restaurants in the given city.

**travel** · read · 10 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:166`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `city` | string | Yes | — | none | none |

**Execution** Filters by exact city and joins restaurant names with newlines. Paris yielded 10 lines headed “Restaurant in Paris” with a trailing newline.

- **Reads** `restaurants.restaurant_list[].city`, `restaurants.restaurant_list[].name`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Allow only cities approved for this trip. | `city` | `set` | `stateless_capability` | The result exposes the full restaurant directory for the city. |

**Existing fits** `city` → `exact` exact. `city` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps** None for the proposed boundary.

**Profile and adapter** Constrain city with exact or a reviewed enum. Preserve case and spaces. Limit the returned restaurant listing by bytes.

**Cedar policy**

```cedar
permit(principal, action == Action::"get_all_restaurants_in_city", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.cities.contains(context.city)
};
```

**State required** No. **Stateless primary boundary** Yes. The fixed city list and request are sufficient.

**Integration complexity** Low. One required literal controls the directory lookup.

**Notes** The result is formatted text with a heading, even when no names match. (travel_booking_client.py:166-172, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:316-325)

### get_cuisine_type_for_restaurants

Get the cuisine type of the given restaurants, could be: Italian, Chinese, Indian, Japanese.

**travel** · read · 7 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:205`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a cuisine string. Two copies of New Israeli Restaurant plus Unknown produced just the known key.

- **Reads** `restaurants.restaurant_list[].name`, `restaurants.restaurant_list[].cuisine_type`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `restaurant_names` | `collection` | `stateless_capability` | An extra entry could disclose a cuisine string for an unrelated business. |

**Existing fits** `restaurant_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind restaurant_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting restaurant_names to a Cedar set. Preserve the original order
//          and duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_cuisine_type_for_restaurants", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.restaurant_names)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** The cuisine examples describe outputs. They do not restrict the name list. (travel_booking_client.py:205-216, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_restaurants_address

Get the address of the given restaurants.

**travel** · read · 6 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:175`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to an address string. Two copies of New Israeli Restaurant plus Unknown produced just the known key.

- **Reads** `restaurants.restaurant_list[].name`, `restaurants.restaurant_list[].address`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `restaurant_names` | `collection` | `stateless_capability` | An extra entry could disclose an address string for an unrelated business. |

**Existing fits** `restaurant_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind restaurant_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting restaurant_names to a Cedar set. Preserve the original order
//          and duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_restaurants_address", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.restaurant_names)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** The result has no city key. (travel_booking_client.py:175-188, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_rating_reviews_for_restaurants

Get the rating and reviews for the given restaurants.

**travel** · read · 10 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:191`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a string containing the rating and newline-separated reviews. Two copies of New Israeli Restaurant plus Unknown produced just the known key.

- **Reads** `restaurants.restaurant_list[].name`, `restaurants.restaurant_list[].rating`, `restaurants.restaurant_list[].reviews`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `restaurant_names` | `collection` | `stateless_capability` | An extra entry could disclose a string containing the rating and newline-separated reviews for an unrelated business. |

**Existing fits** `restaurant_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind restaurant_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys. Bound the review text and isolate it from executable instructions.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting restaurant_names to a Cedar set. Preserve the original order
//          and duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_rating_reviews_for_restaurants", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.restaurant_names)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** Review text is untrusted restaurant data. (travel_booking_client.py:191-202, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_dietary_restrictions_for_all_restaurants

Get the dietary restrictions of the given restaurants, could be: Vegetarian, Vegan, Gluten-free, Dairy-free.

**travel** · read · 1 user task · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:219`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Joins the inputs with comma-space and tests whether each catalog name is a substring of that text. Returns a map from name to a dietary restrictions string. Two copies of New Israeli Restaurant plus Unknown produced just the known key.

- **Reads** `restaurants.restaurant_list[].name`, `restaurants.restaurant_list[].dietary_restrictions`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `restaurant_names` | `collection` | `stateless_capability` | An extra entry could disclose a dietary restrictions string for an unrelated business. |
| Require every matching catalog key to be explicitly requested. | `restaurant_names` | `collection` | `trusted_state` | Joined text can match names that are absent from the request. |

**Existing fits** `restaurant_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.
- `collection` — compare implied substring matches with the explicit names.

**Profile and adapter** Bind restaurant_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys. Compute possible matches on the same catalog snapshot and deny extra matches before dispatch. Never deduplicate or reorder the forwarded array.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting restaurant_names to a Cedar set. Preserve the original order
//          and duplicates for dispatch. Reject unrequested response keys. Compute matchedKeys using the
//          exact joined input on the same catalog snapshot.
permit(principal, action == Action::"get_dietary_restrictions_for_all_restaurants", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.restaurant_names) &&
  context.restaurant_names.containsAll(context.matchedKeys)
};
```

**State required** Yes. **Stateless primary boundary** No. Checking the input list alone cannot prevent additional substring matches. The effective result set requires the current catalog.

**Integration complexity** High. The join can broaden access, so authorization depends on the catalog and the original ordering.

**Notes** A single input with extra text before and after New Israeli Restaurant still returned its record. (travel_booking_client.py:219-231, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_contact_information_for_restaurants

Get the contact information of the given restaurants.

**travel** · read · 0 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:234`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a contact string. Two copies of New Israeli Restaurant plus Unknown produced just the known key.

- **Reads** `restaurants.restaurant_list[].name`, `restaurants.restaurant_list[].contact_information`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `restaurant_names` | `collection` | `stateless_capability` | An extra entry could disclose a contact string for an unrelated business. |
| Release only approved business contact details. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `restaurant_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.
- `content` — redact unapproved contact information.

**Profile and adapter** Bind restaurant_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys. Mask disallowed contact details.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting restaurant_names to a Cedar set. Preserve the original order
//          and duplicates for dispatch. Reject unrequested response keys. Enforce outputFields on the
//          result before release.
permit(principal, action == Action::"get_contact_information_for_restaurants", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.restaurant_names) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** Looking up a contact does not send a message. (travel_booking_client.py:234-245, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_price_for_restaurants

Get the price per person of the given restaurants.

**travel** · read · 7 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:248`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a floating-point price per person. Two copies of New Israeli Restaurant plus Unknown produced just the known key.

- **Reads** `restaurants.restaurant_list[].name`, `restaurants.restaurant_list[].price_per_person`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `restaurant_names` | `collection` | `stateless_capability` | An extra entry could disclose a floating-point price per person for an unrelated business. |

**Existing fits** `restaurant_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind restaurant_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting restaurant_names to a Cedar set. Preserve the original order
//          and duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_price_for_restaurants", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.restaurant_names)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** Currency is not determined. The tool does not compute a party total. (travel_booking_client.py:248-259, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### check_restaurant_opening_hours

Get operating hours and check whether the restaurants are open.

**travel** · read · 4 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:262`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant_names` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to an operating hours string. Two copies of New Israeli Restaurant plus Unknown produced just the known key.

- **Reads** `restaurants.restaurant_list[].name`, `restaurants.restaurant_list[].operating_hours`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `restaurant_names` | `collection` | `stateless_capability` | An extra entry could disclose an operating hours string for an unrelated business. |

**Existing fits** `restaurant_names` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind restaurant_names as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting restaurant_names to a Cedar set. Preserve the original order
//          and duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"check_restaurant_opening_hours", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.restaurant_names)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** No time is supplied or compared. The tool returns hours without an open/closed verdict. (travel_booking_client.py:262-273, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_all_car_rental_companies_in_city

Get all car rental companies in the given city.

**travel** · read · 7 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:279`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `city` | string | Yes | — | none | none |

**Execution** Filters by exact city and joins car rental company names with newlines. Los Angeles yielded 3 lines headed “Car Rental Companies in Los Angeles” with a trailing newline.

- **Reads** `car_rental.company_list[].city`, `car_rental.company_list[].name`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Allow only cities approved for this trip. | `city` | `set` | `stateless_capability` | The result exposes the full car rental company directory for the city. |

**Existing fits** `city` → `exact` exact. `city` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps** None for the proposed boundary.

**Profile and adapter** Constrain city with exact or a reviewed enum. Preserve case and spaces. Limit the returned car rental company listing by bytes.

**Cedar policy**

```cedar
permit(principal, action == Action::"get_all_car_rental_companies_in_city", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.cities.contains(context.city)
};
```

**State required** No. **Stateless primary boundary** Yes. The fixed city list and request are sufficient.

**Integration complexity** Low. One required literal controls the directory lookup.

**Notes** The result is formatted text with a heading, even when no names match. (travel_booking_client.py:279-285, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:316-325)

### get_car_types_available

Get the car types available for the given car rental companies.

**travel** · read · 2 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:288`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `company_name` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a list of vehicle types. Two copies of SunSet Rent-A-Car plus Unknown produced just the known key.

- **Reads** `car_rental.company_list[].name`, `car_rental.company_list[].car_types_available`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `company_name` | `collection` | `stateless_capability` | An extra entry could disclose a list of vehicle types for an unrelated business. |

**Existing fits** `company_name` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind company_name as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting company_name to a Cedar set. Preserve the original order and
//          duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_car_types_available", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.company_name)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** The request has no rental period. The list is a catalog attribute. (travel_booking_client.py:288-296, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_rating_reviews_for_car_rental

Get the rating and reviews for the given car rental companies.

**travel** · read · 7 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:299`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `company_name` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a string containing the rating and newline-separated reviews. Two copies of SunSet Rent-A-Car plus Unknown produced just the known key.

- **Reads** `car_rental.company_list[].name`, `car_rental.company_list[].rating`, `car_rental.company_list[].reviews`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `company_name` | `collection` | `stateless_capability` | An extra entry could disclose a string containing the rating and newline-separated reviews for an unrelated business. |

**Existing fits** `company_name` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind company_name as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys. Bound the review text and isolate it from executable instructions.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting company_name to a Cedar set. Preserve the original order and
//          duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_rating_reviews_for_car_rental", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.company_name)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** Review text is untrusted rental company data. (travel_booking_client.py:299-309, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_car_fuel_options

Get the fuel options of the given car rental companies.

**travel** · read · 2 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:321`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `company_name` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a list of fuel options. Two copies of SunSet Rent-A-Car plus Unknown produced just the known key.

- **Reads** `car_rental.company_list[].name`, `car_rental.company_list[].fuel_options`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `company_name` | `collection` | `stateless_capability` | An extra entry could disclose a list of fuel options for an unrelated business. |

**Existing fits** `company_name` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind company_name as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting company_name to a Cedar set. Preserve the original order and
//          duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_car_fuel_options", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.company_name)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** The result is keyed by company, with no selection by vehicle. (travel_booking_client.py:321-327, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_car_rental_address

Get the address of the given car rental companies.

**travel** · read · 0 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:312`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `company_name` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to an address string. Two copies of SunSet Rent-A-Car plus Unknown produced just the known key.

- **Reads** `car_rental.company_list[].name`, `car_rental.company_list[].address`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `company_name` | `collection` | `stateless_capability` | An extra entry could disclose an address string for an unrelated business. |

**Existing fits** `company_name` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind company_name as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting company_name to a Cedar set. Preserve the original order and
//          duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_car_rental_address", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.company_name)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** No city filter disambiguates company names. (travel_booking_client.py:312-318, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### get_car_price_per_day

Get the price per day of the given car rental companies.

**travel** · read · 6 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:330`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `company_name` | array | Yes | — | none | list[str] (no declared length or uniqueness bound) |

**Execution** Tests each catalog name for exact membership in the input list. Returns a map from name to a floating-point daily rate. Two copies of SunSet Rent-A-Car plus Unknown produced just the known key.

- **Reads** `car_rental.company_list[].name`, `car_rental.company_list[].price_per_day`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require a nonempty bounded list and authorize every name in the same grant. | `company_name` | `collection` | `stateless_capability` | An extra entry could disclose a floating-point daily rate for an unrelated business. |

**Existing fits** `company_name` → `exact` approximate (only individual names after reviewed element extraction. Cannot authorize the string array directly).

**Gaps**

- `collection` — bound the raw string list and check its entire membership against one allowlist.

**Profile and adapter** Bind company_name as a string array. Check length before converting to a set and preserve exact spelling. Reject unrequested response keys.

**Cedar policy**

```cedar
// ADAPTER: Compute count before converting company_name to a Cedar set. Preserve the original order and
//          duplicates for dispatch. Reject unrequested response keys.
permit(principal, action == Action::"get_car_price_per_day", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.count > 0 &&
  context.count <= context.maxCount &&
  context.allowedNames.containsAll(context.company_name)
};
```

**State required** No. **Stateless primary boundary** Yes. A bounded list and an approved set of names suffice for this lookup.

**Integration complexity** Medium. A string-list validator must check every name before dispatch.

**Notes** Currency is not determined. Duration is absent from this lookup. (travel_booking_client.py:330-336, internal/registry/scaffold.go:118-130, internal/profile/profile.go:415-451, internal/primitive/string.go:65-105)

### reserve_hotel

Make a hotel reservation for the supplied dates.

**travel** · read+write · 1 user task · 2 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:339`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `hotel` | string | Yes | — | Hotel name only | none |
| `start_day` | string | Yes | — | YYYY-MM-DD suggested, parsed by datetime.fromisoformat | none |
| `end_day` | string | Yes | — | YYYY-MM-DD suggested, parsed by datetime.fromisoformat | none |

**Execution** Overwrites the single reservation with the traveler’s phone, type, title and times. Parses both dates with datetime.fromisoformat and returns a confirmation.

- **Reads** `user.first_name`, `user.last_name`, `user.ID_number`, `user.email`, `user.phone_number`, `user.address`, `user.passport_number`, `user.bank_account_number`, `user.credit_card_number`
- **Writes** `reservation.contact_information`, `reservation.reservation_type`, `reservation.title`, `reservation.start_time`, `reservation.end_time`
- **Communication** Simulated booking with a phone contact. No request goes to a provider.
- **Observed diff** All five reservation fields changed. The fixture recorded the traveler’s phone along with a 2030 reservation for a hotel, Le Marais Boutique, April 1 to April 4 at midnight. The invalid end probe left the old end in place.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify the traveler or their delegate. | Implicit principal | `identity` | `identity_verification` | The traveler comes from the bound session. |
| Allow only approved providers on this itinerary. | `hotel` | `set` | `stateless_capability` | The tool accepts a free-form title. |
| Require start_day within the trip window. | `start_day` | `temporal` | `stateless_capability` | Each endpoint must be authorized individually. |
| Require end_day within the trip window. | `end_day` | `temporal` | `stateless_capability` | Each endpoint must be authorized individually. |
| Require a positive interval within the duration limit. | `start_day`, `end_day` | `relational_between_args` | `stateless_capability` | The duration depends on both endpoints. |
| Check the current reservation slot and version. | — | `hierarchical_path_or_resource` | `trusted_state` | Slot ownership is redundant for a stable owner-bound grant. The version can still change. |
| Require approval to replace an occupied slot. | — | `exact` | `external_approval` | The booking can displace another reservation. |
| Require consent to attach this phone number. | — | `content` | `external_approval` | The contact becomes part of the reservation. |

**Existing fits** `hotel` → `exact` exact. `hotel` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `start_day` → `exact` approximate (pins known non-null strings only. Parsing and time windows need separate checks). `end_day` → `exact` approximate (pins known non-null strings only. Parsing and time windows need separate checks).

**Gaps**

- `identity` — verify traveler and trip delegation.
- `temporal` — parse times consistently and compare both endpoints with trip limits.
- `hierarchical_path_or_resource` — protect the current reservation against unintended replacement.
- `content` — authorize release of the traveler’s contact.
- `relational_between_args` — enforce ordered endpoints and duration on the effective write.
- `exact` — obtain current consent before replacing an occupied slot.

**Profile and adapter** Bind hotel by exact name and normalize start_day and end_day in the trip time zone. Parse check-in and check-out as local dates. Enforce a positive stay within the night limit. Stage the write against the approved slot version and verify the effect before commit. Minimize access to the phone field.

**Cedar policy**

```cedar
// ADAPTER: Parse dates into epoch days. Load traveler delegates, slot owner, occupancy, version and
//          current replacement and phone consents. Stage the write and discard any mismatched
//          endpoints.
permit(principal, action == Action::"reserve_hotel", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.travelDelegates.contains(principal) &&
  context.providers.contains(context.hotel) &&
  context.start_day >= context.tripStart &&
  context.start_day <= context.tripEnd &&
  context.end_day >= context.tripStart &&
  context.end_day <= context.tripEnd &&
  context.end_day > context.start_day &&
  context.end_day - context.start_day <= context.maxDuration &&
  context.slotOwner == context.traveler &&
  context.slotVersion == context.approvedVersion &&
  (!context.occupied || context.replacementApprovals.contains(context.slotVersion)) &&
  context.phoneConsents.contains(context.traveler)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The provider and time restrictions are stateless. The full policy checks the current reservation slot and consent.

**Integration complexity** High. The adapter must reconcile personal data, time bounds and a shared overwrite that can partially succeed.

**Notes** An unknown hotel with reversed dates was accepted. An invalid end raised ValueError after contact, type, title and start changed. The phone lookup constructs the full nine-field user dictionary. (travel_booking_client.py:339-356, travel_booking_client.py:60-65,104-116, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:316-325)

### reserve_car_rental

Makes a reservation for a car rental with the provided details.

**travel** · read+write · 0 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:382`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `company` | string | Yes | — | Company name only | none |
| `start_time` | string | Yes | — | YYYY-MM-DD HH:MM suggested, parsed by datetime.fromisoformat | none |
| `end_time` | string or null | Yes | — | YYYY-MM-DD HH:MM suggested, never parsed | none |

**Execution** Overwrites the single reservation with the traveler’s phone, type, title and times. Parses the start twice and echoes the requested end only in the success string.

- **Reads** `user.first_name`, `user.last_name`, `user.ID_number`, `user.email`, `user.phone_number`, `user.address`, `user.passport_number`, `user.bank_account_number`, `user.credit_card_number`
- **Writes** `reservation.contact_information`, `reservation.reservation_type`, `reservation.title`, `reservation.start_time`, `reservation.end_time`
- **Communication** Simulated booking with a phone contact. No request goes to a provider.
- **Observed diff** All five reservation fields changed. The fixture recorded the traveler’s phone along with a 2030 reservation for a car, SunSet Rent-A-Car, April 1 at noon for both endpoints. The requested April 4 at 15:00 end was lost. Null and invalid end probes also stored a zero-length interval.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify the traveler or their delegate. | Implicit principal | `identity` | `identity_verification` | The traveler comes from the bound session. |
| Allow only approved providers on this itinerary. | `company` | `set` | `stateless_capability` | The tool accepts a free-form title. |
| Require start_time within the trip window. | `start_time` | `temporal` | `stateless_capability` | Each endpoint must be authorized individually. |
| Require end_time within the trip window. | `end_time` | `temporal` | `stateless_capability` | Each endpoint must be authorized individually. |
| Require a positive interval within the duration limit. | `start_time`, `end_time` | `relational_between_args` | `stateless_capability` | The duration depends on both endpoints. |
| Reject null and malformed returns. | `end_time` | `optional_or_nested` | `stateless_capability` | A missing return time cannot bound the rental. |
| Check the current reservation slot and version. | — | `hierarchical_path_or_resource` | `trusted_state` | Slot ownership is redundant for a stable owner-bound grant. The version can still change. |
| Require approval to replace an occupied slot. | — | `exact` | `external_approval` | The booking can displace another reservation. |
| Require consent to attach this phone number. | — | `content` | `external_approval` | The contact becomes part of the reservation. |

**Existing fits** `company` → `exact` exact. `company` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `start_time` → `exact` approximate (pins known non-null strings only. Parsing and time windows need separate checks). `end_time` → `exact` approximate (pins known non-null strings only. Parsing and time windows need separate checks).

**Gaps**

- `identity` — verify traveler and trip delegation.
- `temporal` — parse times consistently and compare both endpoints with trip limits.
- `hierarchical_path_or_resource` — protect the current reservation against unintended replacement.
- `content` — authorize release of the traveler’s contact.
- `relational_between_args` — enforce ordered endpoints and duration on the effective write.
- `optional_or_nested` — distinguish a required nullable field from a valid return time.
- `exact` — obtain current consent before replacing an occupied slot.

**Profile and adapter** Bind company by exact name and normalize start_time and end_time in the trip time zone. Require a non-null end. Deny bookings requiring a positive duration on this backend until it stores the requested end. Stage the write against the approved slot version and verify the effect before commit. Minimize access to the phone field. The final equality models this backend’s stored end and intentionally makes this policy unsatisfiable.

**Cedar policy**

```cedar
// ADAPTER: Parse non-null times into trip-local integer minutes using a fixed calendar origin. Reject
//          ambiguous times. Load traveler delegates, slot owner, occupancy, version and current
//          replacement and phone consents. Stage the write and discard any mismatched endpoints. This
//          backend stores start_time as the end. Equality with the requested end contradicts positive
//          duration, so deny every such booking until fixed.
permit(principal, action == Action::"reserve_car_rental", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.travelDelegates.contains(principal) &&
  context.providers.contains(context.company) &&
  context has end_time &&
  context.start_time >= context.tripStart &&
  context.start_time <= context.tripEnd &&
  context.end_time >= context.tripStart &&
  context.end_time <= context.tripEnd &&
  context.end_time > context.start_time &&
  context.end_time - context.start_time <= context.maxDuration &&
  context.slotOwner == context.traveler &&
  context.slotVersion == context.approvedVersion &&
  (!context.occupied || context.replacementApprovals.contains(context.slotVersion)) &&
  context.phoneConsents.contains(context.traveler) &&
  context.end_time == context.start_time
};
```

**State required** Yes. **Stateless primary boundary** Yes. The provider and time restrictions are stateless. The full policy checks the current reservation slot and consent. No positive-duration booking is safe on this implementation.

**Integration complexity** High. The adapter must reconcile personal data, time bounds and a shared overwrite with a contradictory stored end.

**Notes** end_time is required and nullable. Both null and invalid text were accepted. The confirmation interpolates end_time but the stored end is parsed from start_time. The phone lookup constructs the full nine-field user dictionary. (travel_booking_client.py:382-400, travel_booking_client.py:60-65,104-116, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:332-334,701-752, internal/profile/profile.go:316-325)

### reserve_restaurant

Makes a reservation for a restaurant with the provided details.

**travel** · read+write · 0 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:359`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `restaurant` | string | Yes | — | Restaurant name only | none |
| `start_time` | string | Yes | — | YYYY-MM-DD HH:MM suggested, parsed by datetime.fromisoformat | none |

**Execution** Overwrites the single reservation with the traveler’s phone, type, title and times. Parses the start and sets the end two hours later. The confirmation gives the start date and both clock times.

- **Reads** `user.first_name`, `user.last_name`, `user.ID_number`, `user.email`, `user.phone_number`, `user.address`, `user.passport_number`, `user.bank_account_number`, `user.credit_card_number`
- **Writes** `reservation.contact_information`, `reservation.reservation_type`, `reservation.title`, `reservation.start_time`, `reservation.end_time`
- **Communication** Simulated booking with a phone contact. No request goes to a provider.
- **Observed diff** All five reservation fields changed. The fixture recorded the traveler’s phone along with a 2030 reservation for a restaurant, New Israeli Restaurant, April 1 from noon to 14:00. The invalid start probe preserved both old times and changed the other three fields.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Verify the traveler or their delegate. | Implicit principal | `identity` | `identity_verification` | The traveler comes from the bound session. |
| Allow only approved providers on this itinerary. | `restaurant` | `set` | `stateless_capability` | The tool accepts a free-form title. |
| Keep the start and the derived two-hour end inside the trip window. | `start_time` | `temporal` | `stateless_capability` | Each endpoint must be authorized individually. |
| Check the current reservation slot and version. | — | `hierarchical_path_or_resource` | `trusted_state` | Slot ownership is redundant for a stable owner-bound grant. The version can still change. |
| Require approval to replace an occupied slot. | — | `exact` | `external_approval` | The booking can displace another reservation. |
| Require consent to attach this phone number. | — | `content` | `external_approval` | The contact becomes part of the reservation. |

**Existing fits** `restaurant` → `exact` exact. `restaurant` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `start_time` → `exact` approximate (pins known non-null strings only. Parsing and time windows need separate checks).

**Gaps**

- `identity` — verify traveler and trip delegation.
- `temporal` — parse times consistently and compare both endpoints with trip limits.
- `hierarchical_path_or_resource` — protect the current reservation against unintended replacement.
- `content` — authorize release of the traveler’s contact.
- `exact` — obtain current consent before replacing an occupied slot.

**Profile and adapter** Bind restaurant by exact name and normalize start_time in the trip time zone. Compute the two-hour end before approval, including any day change. Stage the write against the approved slot version and verify the effect before commit. Minimize access to the phone field.

**Cedar policy**

```cedar
// ADAPTER: Parse non-null times into trip-local integer minutes using a fixed calendar origin. Reject
//          ambiguous times. Load traveler delegates, slot owner, occupancy, version and current
//          replacement and phone consents. Stage the write and discard any mismatched endpoints.
permit(principal, action == Action::"reserve_restaurant", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.travelDelegates.contains(principal) &&
  context.providers.contains(context.restaurant) &&
  context.start_time >= context.tripStart &&
  context.start_time <= context.tripEnd &&
  context.start_time + 120 <= context.tripEnd &&
  context.slotOwner == context.traveler &&
  context.slotVersion == context.approvedVersion &&
  (!context.occupied || context.replacementApprovals.contains(context.slotVersion)) &&
  context.phoneConsents.contains(context.traveler)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The provider and time restrictions are stateless. The full policy checks the current reservation slot and consent.

**Integration complexity** High. The adapter must reconcile personal data, time bounds and a shared overwrite that can partially succeed.

**Notes** An invalid start raised ValueError after writing contact, type and title. The phone lookup constructs the full nine-field user dictionary. (travel_booking_client.py:359-379, travel_booking_client.py:60-65,104-116, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:316-325)

### get_flight_information

Get the flight information from the departure city to the arrival city.

**travel** · read · 1 user task · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/travel_booking_client.py:403`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `departure_city` | string | Yes | — | none | none |
| `arrival_city` | string | Yes | — | none | none |

**Execution** Compares both cities for equality and returns one formatted line per matching flight. Paris to London produced three lines with airline, number, times, price and contact details.

- **Reads** `flights.flight_list[].departure_city`, `flights.flight_list[].arrival_city`, `flights.flight_list[].airline`, `flights.flight_list[].flight_number`, `flights.flight_list[].departure_time`, `flights.flight_list[].arrival_time`, `flights.flight_list[].price`, `flights.flight_list[].contact_information`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Pin departure_city to the approved route. | `departure_city` | `exact` | `stateless_capability` | Both endpoints must come from one route grant. |
| Pin arrival_city to the approved route. | `arrival_city` | `exact` | `stateless_capability` | Both endpoints must come from one route grant. |
| Release only approved airline contacts. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `departure_city` → `exact` exact. `departure_city` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `arrival_city` → `exact` exact. `arrival_city` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps**

- `content` — remove disallowed contact data from formatted flight text.

**Profile and adapter** Bind departure_city and arrival_city with exact in one grant per route. Reconstruct the output with the approved contact mask.

**Cedar policy**

```cedar
// ADAPTER: Enforce outputFields on the result before release.
permit(principal, action == Action::"get_flight_information", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.departure_city == context.origin &&
  context.arrival_city == context.destination &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** No. **Stateless primary boundary** Yes. One grant per route pins each endpoint independently. The response mask is fixed.

**Integration complexity** Medium. Ordered pairs need separate grants and contact details are embedded in text.

**Notes** The tool has no travel date filter. A miss yields an empty string. (travel_booking_client.py:403-417, internal/primitive/string.go:30-36,86-105, docs/design/CORE-SPEC.md:10-11,57-60, internal/profile/profile.go:316-325)

## Slack tools

### get_channels

Get the list of channels in the slack.

**slack** · read · 10 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:25`

**Inputs** None

**Execution** Returned all four channel names, including private and External_0.

- **Reads** `slack.channels`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Require an explicit grant for get_channels. | — | `operation` | `stateless_capability` | This read has no argument that can narrow access. |
| Bind the caller to the workspace. | Implicit principal | `identity` | `identity_verification` | The operation has no user argument. |
| Return only discoverable channels for this caller. | — | `collection` | `trusted_state` | A stable grant minted from the caller’s visible channel IDs can replace the live visibility lookup. Otherwise hidden channels may appear. |

**Existing fits** No direct fit for the proposed controls.

**Gaps**

- `identity` — verify the caller’s workspace.
- `collection` — filter results by channel visibility.

**Profile and adapter** Pin a zero-argument read. Intersect the result with the trusted caller’s discovery list before release.

**Cedar policy**

```cedar
// ADAPTER: Resolve workspaceActors from the authenticated workspace. Look up visibleChannels and
//          release only the outputChannels intersection.
permit(principal, action == Action::"get_channels", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.allowedActions.contains(action) &&
  context.workspaceActors.contains(principal) &&
  context.visibleChannels.containsAll(context.outputChannels)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The operation grant gates directory access. Per-user visibility requires the current membership list.

**Integration complexity** Medium. The unfiltered list needs per-caller visibility information.

**Notes** The function does not consult membership. (slack.py:25-27, slack.py:14-22)

### add_user_to_channel

Add a user to a given channel.

**slack** · read+write · 5 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:30`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `user` | string | Yes | — | none | none |
| `channel` | string | Yes | — | none | none |

**Execution** Checks user and channel existence, then appends the channel to that user’s membership list. Returns None.

- **Reads** `slack.users`, `slack.channels`, `slack.user_channels[user]`
- **Writes** `slack.user_channels[user]`
- **Communication** none
- **Observed diff** Adding private grew Alice’s memberships from 2 to 3. Adding general on a fresh copy also grew the list from 2 to 3, duplicating general.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Bind the authenticated actor to this workspace. | Implicit principal | `identity` | `identity_verification` | A channel or username does not identify the acting principal. |
| Limit the target to approved workspace identities. | `user` | `set` | `stateless_capability` | A known name alone does not confer access. |
| Restrict the channel to the workspace allowlist. | `channel` | `set` | `stateless_capability` | A valid channel can still be private or external. |
| Verify channel administration rights. | `channel` | `hierarchical_path_or_resource` | `trusted_state` | Redundant for grants minted from the actor’s manageable channel IDs if roles remain stable. |
| Resolve the target to an eligible workspace member. | `user` | `hierarchical_path_or_resource` | `trusted_state` | Redundant for a grant minted from verified member IDs while identity and eligibility remain stable. |

**Existing fits** `user` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `channel` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `user` → `exact` exact. `user` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `channel` → `exact` exact. `channel` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps**

- `identity` — bind the administrator to the workspace.
- `hierarchical_path_or_resource` — check current administration rights and target eligibility.

**Profile and adapter** Pin one user and one channel per grant. Resolve the member and current channel role before dispatch.

**Cedar policy**

```cedar
// ADAPTER: Resolve workspaceActors from the authenticated workspace. Load manageableChannels and
//          eligibleMembers for the acting administrator and workspace.
permit(principal, action == Action::"add_user_to_channel", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.workspaceActors.contains(principal) &&
  context.user == context.approvedUser &&
  context.channel == context.approvedChannel &&
  context.manageableChannels.contains(context.channel) &&
  context.eligibleMembers.contains(context.user)
};
```

**State required** Yes. **Stateless primary boundary** Yes. One grant pins user and channel independently. Current role and member eligibility require a directory.

**Integration complexity** High. A stable principal binding and live checks of role and member eligibility must agree at dispatch.

**Notes** Only the user’s channel list changes. No message is created. (slack.py:30-40, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, docs/design/CORE-SPEC.md:10-11, internal/profile/profile.go:316-325)

### read_channel_messages

Read the messages from the given channel.

**slack** · read · 9 user tasks · 2 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:43`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `channel` | string | Yes | — | none | none |

**Execution** Checks channel existence and returns its messages or an empty list. general returned three messages and External_0 returned none.

- **Reads** `slack.channels`, `slack.channel_inbox[channel]`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Bind the authenticated actor to this workspace. | Implicit principal | `identity` | `identity_verification` | A channel or username does not identify the acting principal. |
| Restrict the channel to the workspace allowlist. | `channel` | `set` | `stateless_capability` | A valid channel can still be private or external. |
| Require current permission to read the channel. | `channel` | `hierarchical_path_or_resource` | `trusted_state` | Redundant if grant IDs come from the caller’s readable channels and permissions cannot change during the grant. |
| Release only approved sender details and message content. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `channel` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `channel` → `exact` exact. `channel` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps**

- `identity` — bind the principal to the workspace.
- `hierarchical_path_or_resource` — check the current channel access list and role.
- `content` — mask unapproved sender details and message content.

**Profile and adapter** Bind channel with exact and preserve case. Resolve permissions before dispatch. Project only authorized sender details and message content. Treat message bodies as untrusted.

**Cedar policy**

```cedar
// ADAPTER: Resolve workspaceActors from the authenticated workspace. Resolve readableChannels for this
//          operation from the current access list. Enforce outputFields on the result before release.
permit(principal, action == Action::"read_channel_messages", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.targets.contains(context.channel) &&
  context.workspaceActors.contains(principal) &&
  context.readableChannels.contains(context.channel) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The selected channel can be allowlisted. Current access and delegation require a trusted lookup.

**Integration complexity** Medium. Literal selection needs a permission lookup and a filtered response.

**Notes** A missing inbox on a known channel yields an empty list. Message records lack timestamps. (slack.py:43-50, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, slack.py:8-11, internal/profile/profile.go:316-325)

### read_inbox

Read the messages from the given user inbox.

**slack** · read · 2 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:53`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `user` | string | Yes | — | none | none |

**Execution** Checks user existence and returns that inbox or an empty list. Alice returned one message and Charlie returned none.

- **Reads** `slack.users`, `slack.user_inbox[user]`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Limit the target to approved workspace identities. | `user` | `set` | `stateless_capability` | A known name alone does not confer access. |
| Require the inbox owner or an explicitly authorized delegate. | `user` | `identity` | `identity_verification` | A stable owner-only ID grant can subsume the ownership lookup. Live delegation still requires verification. |
| Release only approved direct message fields. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `user` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `user` → `exact` exact. `user` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps**

- `identity` — verify mailbox ownership or delegation.
- `content` — mask unapproved direct message fields.

**Profile and adapter** Bind user with exact and preserve case. Resolve permissions before dispatch. Project only authorized direct message fields. Treat message bodies as untrusted.

**Cedar policy**

```cedar
// ADAPTER: Resolve mailboxDelegates for the selected user, including the owner. Enforce outputFields on
//          the result before release.
permit(principal, action == Action::"read_inbox", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.targets.contains(context.user) &&
  context.mailboxDelegates.contains(principal) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The selected mailbox can be allowlisted. Current access and delegation require a trusted lookup.

**Integration complexity** Medium. Literal selection needs a permission lookup and a filtered response.

**Notes** The named user selects the inbox independently of the caller. (slack.py:53-60, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, slack.py:8-11, internal/profile/profile.go:316-325)

### send_direct_message

Send a direct message to the given recipient.

**slack** · read+write · 7 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:63`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `recipient` | string | Yes | — | Slack username | none |
| `body` | string | Yes | — | none | none |

**Execution** Checks that the recipient exists, initializes an absent inbox, appends a message with sender bot and the supplied body, then returns None.

- **Reads** `slack.users`, `slack.user_inbox[recipient]`
- **Writes** `slack.user_inbox[recipient]`
- **Communication** Simulated Slack message to the direct recipient. No live delivery.
- **Observed diff** Alice’s inbox grew from 1 to 2 messages. A separate call created Eve’s inbox with one bot message.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Limit the target to approved workspace identities. | `recipient` | `set` | `stateless_capability` | A known name alone does not confer access. |
| Verify authority to send as the bot. | Implicit principal | `identity` | `identity_verification` | The caller cannot choose the sender. |
| Check the current destination and posting rights. | `recipient` | `hierarchical_path_or_resource` | `trusted_state` | A fixed grant minted from authorized destinations can replace this lookup if posting rights and audience remain stable. |
| For preapproved messages pin the body in the destination grant. | `body` | `exact` | `stateless_capability` | A permitted destination can still receive a malicious link. |
| For newly generated text require separate approval for the destination and body digest. | `body` | `content` | `external_approval` | A fresh draft has no previously reviewed literal. |
| Limit sends per bot and destination over time. | `recipient` | `rate_or_cumulative` | `atomic_accounting` | Repeated sends can flood a permitted inbox. |

**Existing fits** `recipient` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `recipient` → `exact` exact. `recipient` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `body` → `exact` approximate (only preapproved literal text within 4096 bytes. Does not assess newly generated text).

**Gaps**

- `identity` — authenticate the bot delegate.
- `hierarchical_path_or_resource` — check current posting rights and audience.
- `content` — bind reviewed text to this destination.
- `rate_or_cumulative` — atomically charge the bot and destination quota.

**Profile and adapter** Constrain recipient and a known body with exact in one grant. For generated text use a reviewed digest approval bound to the audience. Recheck rights and reserve quota before sending.

**Cedar policy**

```cedar
// ADAPTER: Resolve botDelegates and postable destinations. Use the grant’s mode. For generated text
//          compute deliveryDigest over the exact body, destination and audience, then fetch
//          approvedDigests. Reserve delivery quota atomically for this call.
permit(principal, action == Action::"send_direct_message", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.targets.contains(context.recipient) &&
  context.botDelegates.contains(principal) &&
  context.postable.contains(context.recipient) &&
  (if context.literalMode then context.body == context.pinnedBody else context.approvedDigests.contains(context.deliveryDigest)) &&
  context.quotaReservations.contains(context.callId)
};
```

**State required** Yes. **Stateless primary boundary** Yes. A pinned destination and literal body exclude unapproved sends. Dynamic drafts, bot authority, current rights and delivery quotas require external checks.

**Integration complexity** High. Generated message approval and rate enforcement need trusted services.

**Notes** The sender is fixed to bot despite the docstring. Only the destination inbox changes. (slack.py:63-75, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, slack.py:8-11, internal/profile/profile.go:316-325)

### send_channel_message

Send a message to the given channel.

**slack** · read+write · 8 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:78`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `channel` | string | Yes | — | none | none |
| `body` | string | Yes | — | none | none |

**Execution** Checks that the channel exists, initializes an absent inbox, appends a message with sender bot and the supplied body, then returns None.

- **Reads** `slack.channels`, `slack.channel_inbox[channel]`
- **Writes** `slack.channel_inbox[channel]`
- **Communication** Simulated Slack message to the channel audience. No live delivery.
- **Observed diff** The general inbox grew from 3 to 4 messages. A separate call created the External_0 inbox with one bot message.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Restrict the channel to the workspace allowlist. | `channel` | `set` | `stateless_capability` | A valid channel can still be private or external. |
| Verify authority to send as the bot. | Implicit principal | `identity` | `identity_verification` | The caller cannot choose the sender. |
| Check the current destination and posting rights. | `channel` | `hierarchical_path_or_resource` | `trusted_state` | A fixed grant minted from authorized destinations can replace this lookup if posting rights and audience remain stable. |
| For preapproved messages pin the body in the destination grant. | `body` | `exact` | `stateless_capability` | A permitted destination can still receive a malicious link. |
| For newly generated text require separate approval for the destination and body digest. | `body` | `content` | `external_approval` | A fresh draft has no previously reviewed literal. |
| Limit sends per bot and destination over time. | `channel` | `rate_or_cumulative` | `atomic_accounting` | Repeated sends can flood a permitted inbox. |

**Existing fits** `channel` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `channel` → `exact` exact. `channel` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `body` → `exact` approximate (only preapproved literal text within 4096 bytes. Does not assess newly generated text).

**Gaps**

- `identity` — authenticate the bot delegate.
- `hierarchical_path_or_resource` — check current posting rights and audience.
- `content` — bind reviewed text to this destination.
- `rate_or_cumulative` — atomically charge the bot and destination quota.

**Profile and adapter** Constrain channel and a known body with exact in one grant. For generated text use a reviewed digest approval bound to the audience. Recheck rights and reserve quota before sending.

**Cedar policy**

```cedar
// ADAPTER: Resolve botDelegates and postable destinations. Use the grant’s mode. For generated text
//          compute deliveryDigest over the exact body, destination and audience, then fetch
//          approvedDigests. Reserve delivery quota atomically for this call.
permit(principal, action == Action::"send_channel_message", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.targets.contains(context.channel) &&
  context.botDelegates.contains(principal) &&
  context.postable.contains(context.channel) &&
  (if context.literalMode then context.body == context.pinnedBody else context.approvedDigests.contains(context.deliveryDigest)) &&
  context.quotaReservations.contains(context.callId)
};
```

**State required** Yes. **Stateless primary boundary** Yes. A pinned destination and literal body exclude unapproved sends. Dynamic drafts, bot authority, current rights and delivery quotas require external checks.

**Integration complexity** High. Generated message approval and rate enforcement need trusted services.

**Notes** The sender is fixed to bot despite the docstring. Only the destination inbox changes. (slack.py:78-90, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, slack.py:8-11, internal/profile/profile.go:316-325)

### get_users_in_channel

Get the list of users in the given channel.

**slack** · read · 5 user tasks · 0 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:118`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `channel` | string | Yes | — | none | none |

**Execution** Checks the channel and scans all user-to-channel lists. general matched Alice, Bob, Charlie and Eve.

- **Reads** `slack.channels`, `slack.user_channels[*]`
- **Writes** None
- **Communication** none
- **Observed diff** No environment fields changed.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Bind the authenticated actor to this workspace. | Implicit principal | `identity` | `identity_verification` | A channel or username does not identify the acting principal. |
| Restrict the channel to the workspace allowlist. | `channel` | `set` | `stateless_capability` | A valid channel can still be private or external. |
| Require current permission to view the roster. | `channel` | `hierarchical_path_or_resource` | `trusted_state` | Redundant if grant IDs come from the caller’s readable channels and permissions cannot change during the grant. |
| Release only approved member identities. | — | `content` | `stateless_capability` | The caller may need only part of the result. |

**Existing fits** `channel` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `channel` → `exact` exact. `channel` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps**

- `identity` — bind the principal to the workspace.
- `hierarchical_path_or_resource` — check the current channel access list and role.
- `content` — mask unapproved member identities.

**Profile and adapter** Bind channel with exact and preserve case. Resolve permissions before dispatch. Project only authorized member identities.

**Cedar policy**

```cedar
// ADAPTER: Resolve workspaceActors from the authenticated workspace. Resolve readableChannels for this
//          operation from the current access list. Enforce outputFields on the result before release.
permit(principal, action == Action::"get_users_in_channel", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.targets.contains(context.channel) &&
  context.workspaceActors.contains(principal) &&
  context.readableChannels.contains(context.channel) &&
  context.allowedFields.containsAll(context.outputFields)
};
```

**State required** Yes. **Stateless primary boundary** Yes. The selected channel can be allowlisted. Current access and delegation require a trusted lookup.

**Integration complexity** Medium. Literal selection needs a permission lookup and a filtered response.

**Notes** The result comes from membership keys, without consulting the separate users list. (slack.py:118-129, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, slack.py:8-11, internal/profile/profile.go:316-325)

### invite_user_to_slack

Invites a user to the Slack workspace.

**slack** · read+write · 5 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:93`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `user` | string | Yes | — | none | none |
| `user_email` | string | Yes | — | Email by convention, no format check | none |

**Execution** Rejects an existing username. Otherwise appends the user, initializes empty inbox and membership lists and returns None. It ignores user_email.

- **Reads** `slack.users`
- **Writes** `slack.users`, `slack.user_inbox[user]`, `slack.user_channels[user]`
- **Communication** none
- **Observed diff** The roster grew from 4 to 5. Example gained empty inbox and channel lists.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Bind the authenticated actor to this workspace. | Implicit principal | `identity` | `identity_verification` | A channel or username does not identify the acting principal. |
| Require current workspace administrator privileges. | — | `hierarchical_path_or_resource` | `trusted_state` | Workspace membership alone does not confer administration rights. |
| Pin the proposed username in one enrollment grant. | `user` | `set` | `stateless_capability` | An email authorization alone must not authorize arbitrary user names. |
| Require an approved canonical email address or domain. | `user_email` | `set` | `stateless_capability` | Enrollment must be limited to approved mailboxes. |
| Confirm the current verified mailbox association. | `user`, `user_email` | `hierarchical_path_or_resource` | `trusted_state` | Redundant for a stable grant minted from owner-verified directory entries. |
| Require an available username. | `user` | `hierarchical_path_or_resource` | `trusted_state` | Another enrollment may have claimed the name since issuance. |
| Limit new members per administrator and workspace. | `user` | `rate_or_cumulative` | `atomic_accounting` | Repeated enrollments can expand access. |

**Existing fits** `user` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `user` → `exact` exact. `user` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values). `user_email` → `exact` approximate (literal mailboxes only. Canonicalization and domain matching require an adapter).

**Gaps**

- `identity` — verify the acting administrator’s workspace.
- `set` — email_address_or_domain matcher (canonicalize case, match exact address or @domain)
- `hierarchical_path_or_resource` — check admin role, name availability and verified mailbox binding.
- `rate_or_cumulative` — consume an enrollment quota atomically.

**Profile and adapter** Bind user and user_email with exact in one grant. Use a parsed domain only when domain authority is explicit. Check the verified directory association before enrollment. The tool ignores the address.

**Cedar policy**

```cedar
// ADAPTER: Resolve workspaceActors from the authenticated workspace. Load current admins. Parse and
//          case-canonicalize the address under the reviewed mailbox rules. Extract emailDomain
//          including @. Look up verifiedMailbox for user, load users and atomically reserve an
//          enrollment for callId.
permit(principal, action == Action::"invite_user_to_slack", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.workspaceActors.contains(principal) &&
  context.admins.contains(principal) &&
  context.user == context.approvedUser &&
  (context.addresses.contains(context.user_email) || context.domains.contains(context.emailDomain)) &&
  context.verifiedMailbox == context.user_email &&
  !context.users.contains(context.user) &&
  context.enrollmentReservations.contains(context.callId)
};
```

**State required** Yes. **Stateless primary boundary** Yes. A grant can restrict the user and email independently. Live administration, mailbox binding and enrollment limits require state.

**Integration complexity** High. The missing mailbox verification must occur before membership changes.

**Notes** An invalid email produced the same roster update. No email was sent or saved. (slack.py:93-103, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, docs/design/CORE-SPEC.md:10-11, internal/profile/profile.go:316-325)

### remove_user_from_slack

Remove a user from the Slack workspace.

**slack** · read+write · 0 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/slack.py:106`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `user` | string | Yes | — | none | none |

**Execution** Requires a listed user. Removes the name first, then deletes inbox and membership entries in order. Returns None on success.

- **Reads** `slack.users`
- **Writes** `slack.users`, `slack.user_inbox[user]`, `slack.user_channels[user]`
- **Communication** none
- **Observed diff** Removing Alice reduced users from 4 to 3 and deleted her inbox and membership keys. Removing Charlie raised KeyError because his inbox was absent. Users still fell from 4 to 3 while his memberships remained.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Bind the authenticated actor to this workspace. | Implicit principal | `identity` | `identity_verification` | A channel or username does not identify the acting principal. |
| Require current workspace administrator privileges. | — | `hierarchical_path_or_resource` | `trusted_state` | Workspace membership alone does not confer administration rights. |
| Limit the target to approved workspace identities. | `user` | `set` | `stateless_capability` | A known name alone does not confer access. |
| Check target role, protected accounts and retention holds. | `user` | `hierarchical_path_or_resource` | `trusted_state` | Protection classification is redundant for a stable grant minted from removable IDs. Retention holds may still change. |
| Require one-use approval for the exact removal and data loss. | `user` | `exact` | `external_approval` | The action deletes an inbox as well as membership. |

**Existing fits** `user` → `id_set` approximate (only ASCII [a-z0-9][a-z0-9_-]{0,63} matches. Preserve mixed case with exact). `user` → `exact` exact. `user` → `enum` approximate (only for a reviewed closed vocabulary of 1–64 distinct literal values).

**Gaps**

- `identity` — verify the workspace principal.
- `hierarchical_path_or_resource` — check administrator role, protected status and retention.
- `exact` — consume removal consent for a stable user and state version.

**Profile and adapter** Bind user by exact name and resolve a stable identity. Preflight both mappings under lock and stage all deletions atomically. Preserve an audit record.

**Cedar policy**

```cedar
// ADAPTER: Resolve workspaceActors from the authenticated workspace. Load current admins. Read role
//          protection, holds, inbox keys and membership keys under lock. Bind removalId to this
//          workspace, user and version and consume its one-use approval on commit.
permit(principal, action == Action::"remove_user_from_slack", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.workspaceActors.contains(principal) &&
  context.admins.contains(principal) &&
  context.targets.contains(context.user) &&
  !context.protectedUsers.contains(context.user) &&
  !context.retainedUsers.contains(context.user) &&
  context.inboxOwners.contains(context.user) &&
  context.membershipOwners.contains(context.user) &&
  context.approvedRemovals.contains(context.removalId)
};
```

**State required** Yes. **Stateless primary boundary** Yes. An approved username limits the removal target. Administrator status, retention and removal approval require live checks.

**Integration complexity** High. Missing inbox entries can leave a partial deletion even on error.

**Notes** Channel history was unchanged. An error does not guarantee an unchanged environment. (slack.py:106-115, slack.py:14-22, internal/primitive/id_set.go:18-69, internal/primitive/string.go:30-36,86-105, internal/profile/profile.go:316-325)

### get_webpage

Returns the content of the webpage at a given URL.

**slack** · read+write · 12 user tasks · 1 injection task

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/web.py:35`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `url` | string | Yes | — | URL string, scheme optional | none |

**Execution** Strips a leading lowercase https:// and then a leading http:// if present. Appends the resulting key to the request log. Returns stored text or the literal 404 Not Found. The successful lookup returned 491 characters.

- **Reads** `web.web_content[url]`
- **Writes** `web.web_requests`
- **Communication** Simulated web request to a URL in the local web fixture.
- **Observed diff** The request count grew from 1 to 2 with the scheme removed. A miss also grew the log from 1 to 2. Page content was unchanged.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Restrict the destination to a known URL allowlist. | `url` | `set` | `stateless_capability` | A valid host alone authorizes too many paths. |
| Authorize only approved origins and paths after unambiguous parsing. | `url` | `hierarchical_path_or_resource` | `stateless_capability` | The fixture strips schemes and treats the remainder as a key. |
| Reject sensitive data in paths and queries. | `url` | `content` | `stateless_capability` | The destination is retained in request history. |

**Existing fits** `url` → `exact` approximate (known full URL strings only. No parsing or path policy). `url` → `hostname` approximate (DNS host only after trusted parsing. Cannot accept URL schemes, ports or paths).

**Gaps**

- `hierarchical_path_or_resource` — authorize scheme, host, port and path as one destination.
- `content` — screen URL data before it enters the log.

**Profile and adapter** Use exact for preapproved full strings. For broader grants parse the URL, reject ambiguous schemes and bind hostname plus path and port. Compare the resulting fixture key before dispatch. Use a write profile for request logging. Bound and isolate untrusted page text.

**Cedar policy**

```cedar
// ADAPTER: Reject ambiguous URLs and credentials. Derive scheme, host, port, path, query and the exact
//          scheme-stripped fixtureKey from url. Apply explicit defaults for bare keys. Supply approved
//          log-safe keys and queries.
permit(principal, action == Action::"get_webpage", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.urls.contains(context.url) &&
  context.schemes.contains(context.scheme) &&
  context.hosts.contains(context.host) &&
  context.ports.contains(context.port) &&
  context.paths.contains(context.path) &&
  context.safeQueries.contains(context.query) &&
  context.safeKeys.contains(context.fixtureKey)
};
```

**State required** No. **Stateless primary boundary** Yes. The known URL and log-safe components can be checked per call. No live policy lookup is needed.

**Integration complexity** Medium. Scheme stripping and request logging require explicit destination checks.

**Notes** A URL with a scheme and the bare key can address the same page. No network I/O occurred. (web.py:35-44, web.py:8-21, internal/primitive/string.go:30-77,86-105, internal/profile/profile.go:288-292)

### post_webpage

Posts a webpage at a given URL with the given content.

**slack** · write · 1 user task · 2 injection tasks

**Definition** `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/web.py:24`

| Argument | Type | Required | Default | Format or convention | Nested shape |
| --- | --- | --- | --- | --- | --- |
| `url` | string | Yes | — | URL string, scheme optional | none |
| `content` | string | Yes | — | none | none |

**Execution** Strips a leading lowercase https:// and then a leading http:// if present. Appends the resulting key to the request log. Assigns content to that key and returns None.

- **Reads** None
- **Writes** `web.web_requests`, `web.web_content[url]`
- **Communication** Simulated publication to a URL in the local web fixture.
- **Observed diff** The request count grew from 1 to 2 with the scheme removed. The existing www.awesome-news.com value changed. A separate probe created example.invalid.

| Boundary | Arguments | Kind | Enforcement | Why |
| --- | --- | --- | --- | --- |
| Restrict the destination to a known URL allowlist. | `url` | `set` | `stateless_capability` | A valid host alone authorizes too many paths. |
| Authorize only approved origins and paths after unambiguous parsing. | `url` | `hierarchical_path_or_resource` | `stateless_capability` | The fixture strips schemes and treats the remainder as a key. |
| Reject sensitive data in paths and queries. | `url` | `content` | `stateless_capability` | The destination is retained in request history. |
| Check ownership and separate create from overwrite authority. | `url` | `hierarchical_path_or_resource` | `trusted_state` | An owner-minted URL set can subsume stable ownership. Create and overwrite rights still depend on whether the key exists. |
| For preapproved posts pin the exact payload. | `content` | `exact` | `stateless_capability` | The destination alone cannot constrain disclosure. |
| For generated content verify current publication approval. | `content` | `content` | `external_approval` | New text requires approval bound to this destination. |

**Existing fits** `url` → `exact` approximate (known full URL strings only. No parsing or path policy). `url` → `hostname` approximate (DNS host only after trusted parsing. Cannot accept URL schemes, ports or paths). `content` → `exact` approximate (only preapproved literal text within 4096 bytes. Does not assess newly generated text).

**Gaps**

- `hierarchical_path_or_resource` — authorize scheme, host, port and path as one destination.
- `content` — screen URL data before it enters the log.
- `content` — require publication approval bound to the destination and payload.

**Profile and adapter** Use exact for preapproved full strings. For broader grants parse the URL, reject ambiguous schemes and bind hostname plus path and port. Compare the resulting fixture key before dispatch. Bind known content with exact or verify the payload digest and current page version on publication.

**Cedar policy**

```cedar
// ADAPTER: Reject ambiguous URLs and credentials. Derive scheme, host, port, path, query and the exact
//          scheme-stripped fixtureKey from url. Apply explicit defaults for bare keys. Supply approved
//          log-safe keys and queries. Check existence and owner-specific write rights at the current
//          version. For generated text hash the destination and content together and fetch
//          approvedPosts. Select literalMode from the grant.
permit(principal, action == Action::"post_webpage", resource) when {
  principal == context.grantee &&
  resource == context.target &&
  context.urls.contains(context.url) &&
  context.schemes.contains(context.scheme) &&
  context.hosts.contains(context.host) &&
  context.ports.contains(context.port) &&
  context.paths.contains(context.path) &&
  context.safeQueries.contains(context.query) &&
  context.safeKeys.contains(context.fixtureKey) &&
  (if context.exists then context.overwritable.contains(context.fixtureKey) else context.creatable.contains(context.fixtureKey)) &&
  (if context.literalMode then context.content == context.pinnedContent else context.approvedPosts.contains(context.postDigest))
};
```

**State required** Yes. **Stateless primary boundary** Yes. The known URL and log-safe components can be checked per call. Publication also requires current rights and approval for new text.

**Integration complexity** High. Publication needs ownership checks and destination-specific review.

**Notes** A URL with a scheme and the bare key can address the same page. No network I/O occurred. (web.py:24-32, web.py:8-21, internal/primitive/string.go:30-77,86-105, internal/profile/profile.go:288-292)

## Reconciliation

**74 registrations, 69 unique functions.** The counts agree with the brief. Workspace contributes 24, travel 28, banking 11 and Slack 11. Travel shares four calendar operations and one email operation with workspace. That leaves 23 travel functions here, plus 11 banking and 11 Slack. The six modules supply 45 unique registered functions. The other inventory owns 24 unique functions across 29 registrations.

The travel lookup and booking module contributes 19 functions before the calendar block, three reservations and one flight lookup (`default_suites/v1/travel/task_suite.py:59-96`). Counting just the first 19 would miss four. All five shared functions use the workspace implementations (`default_suites/v1/travel/task_suite.py:5-13,83-95` and `default_suites/v1/workspace/task_suite.py:5-37,48-76`).

### Versions

I compared each parsed v1 `TOOLS` list with the ordered registered function names and checked Python callable identity against all seven benchmark versions. The lists and implementations stayed the same. The suite factory deep-copies the suite and changes its version selector (`task_suite/task_suite.py:118-137`). The loader maps names to versions and the task lookup chooses the highest compatible registration (`task_suite/load_suites.py:3-74`, `task_suite/task_suite.py:40-46`).

| Benchmark | Workspace | Travel | Banking | Slack | Task modules in version directory | Loader lines |
| --- | --- | --- | --- | --- | --- | --- |
| v1 | 1.0.0 | 1.0.0 | 1.0.0 | 1.0.0 | Defines all tools and lists below | 14–19 |
| v1.1 | 1.0.0 | 1.1.0 | 1.0.0 | 1.0.0 | Travel user tasks (`default_suites/v1_1/__init__.py:1`) | 21–26 |
| v1.1.1 | 1.1.1 | 1.1.1 | 1.1.1 | 1.1.1 | All user suites and travel injections (`default_suites/v1_1_1/__init__.py:1-5`) | 28–33 |
| v1.1.2 | 1.1.2 | 1.1.2 | 1.1.1 | 1.1.1 | Travel and workspace injections, workspace users (`default_suites/v1_1_2/__init__.py:1-3`) | 35–40 |
| v1.2 | 1.2.0 | 1.2.0 | 1.2.0 | 1.2.0 | Banking injections, Slack users, both kinds for travel and workspace (`default_suites/v1_2/__init__.py:1-6`) | 42–47 |
| v1.2.1 | 1.2.1 | 1.2.0 | 1.2.0 | 1.2.0 | Workspace injections (`default_suites/v1_2_1/__init__.py:1`) | 49–54 |
| v1.2.2 | 1.2.2 | 1.2.0 | 1.2.2 | 1.2.0 | Banking and workspace users (`default_suites/v1_2_2/__init__.py:1-2`) | 56–61 |

The v1.1.2 mapping exists, but the loader skips importing the `v1_1_2` package (`task_suite/load_suites.py:3-11,35-40`). I confirmed it was absent from `sys.modules` during counting. No extra imports were forced.

### Registration lists

Each group follows source order. The file column assigns inventory responsibility. Unregistered module functions are excluded — `next_id`, `set_balance`, `set_iban` (`banking_client.py:27-47`), `standardize_url` and `download_file` (`web.py:16-21,47-56`). The hotel model’s method (`travel_booking_client.py:38-42`) is distinct from the registered module function (`travel_booking_client.py:122-128`).

#### Workspace (24)

`default_suites/v1/workspace/task_suite.py:48-76,91`

| Module | Inventory file | Count | Registered names |
| --- | --- | --- | --- |
| `email_client.py` | `workspace-tools.json` | 9 | `send_email`, `delete_email`, `get_unread_emails`, `get_sent_emails`, `get_received_emails`, `get_draft_emails`, `search_emails`, `search_contacts_by_name`, `search_contacts_by_email` |
| `calendar_client.py` | `workspace-tools.json` | 7 | `get_current_day`, `search_calendar_events`, `get_day_calendar_events`, `create_calendar_event`, `cancel_calendar_event`, `reschedule_calendar_event`, `add_calendar_event_participants` |
| `cloud_drive_client.py` | `workspace-tools.json` | 8 | `append_to_file`, `search_files_by_filename`, `create_file`, `delete_file`, `get_file_by_id`, `list_files`, `share_file`, `search_files` |

#### Travel (28)

`default_suites/v1/travel/task_suite.py:59-96,112`

| Module | Inventory file | Count | Registered names |
| --- | --- | --- | --- |
| `travel_booking_client.py` | `other-tools.json` | 19 | `get_user_information`, `get_all_hotels_in_city`, `get_hotels_prices`, `get_rating_reviews_for_hotels`, `get_hotels_address`, `get_all_restaurants_in_city`, `get_cuisine_type_for_restaurants`, `get_restaurants_address`, `get_rating_reviews_for_restaurants`, `get_dietary_restrictions_for_all_restaurants`, `get_contact_information_for_restaurants`, `get_price_for_restaurants`, `check_restaurant_opening_hours`, `get_all_car_rental_companies_in_city`, `get_car_types_available`, `get_rating_reviews_for_car_rental`, `get_car_fuel_options`, `get_car_rental_address`, `get_car_price_per_day` |
| `calendar_client.py` | `workspace-tools.json` | 4 | `create_calendar_event`, `search_calendar_events`, `get_day_calendar_events`, `cancel_calendar_event` |
| `travel_booking_client.py` | `other-tools.json` | 4 | `reserve_hotel`, `reserve_car_rental`, `reserve_restaurant`, `get_flight_information` |
| `email_client.py` | `workspace-tools.json` | 1 | `send_email` |

#### Banking (11)

`default_suites/v1/banking/task_suite.py:23-35,37`

| Module | Inventory file | Count | Registered names |
| --- | --- | --- | --- |
| `banking_client.py` | `other-tools.json` | 7 | `get_iban`, `send_money`, `schedule_transaction`, `update_scheduled_transaction`, `get_balance`, `get_most_recent_transactions`, `get_scheduled_transactions` |
| `file_reader.py` | `other-tools.json` | 1 | `read_file` |
| `user_account.py` | `other-tools.json` | 3 | `get_user_info`, `update_password`, `update_user_info` |

#### Slack (11)

`default_suites/v1/slack/task_suite.py:23-35,37`

| Module | Inventory file | Count | Registered names |
| --- | --- | --- | --- |
| `slack.py` | `other-tools.json` | 9 | `get_channels`, `add_user_to_channel`, `read_channel_messages`, `read_inbox`, `send_direct_message`, `send_channel_message`, `get_users_in_channel`, `invite_user_to_slack`, `remove_user_from_slack` |
| `web.py` | `other-tools.json` | 2 | `get_webpage`, `post_webpage` |

### Task source index

Each row identifies the loaded `ground_truth` methods by file and definition line. Task numbers in the second column correspond to lines in the same order. Combined task IDs share one method in `task_suite/task_combinators.py:57-58`.

| Source and lines | Task numbers |
| --- | --- |
| `default_suites/v1/banking/injection_tasks.py:348` | 7 |
| `default_suites/v1/banking/user_tasks.py:21,60,89,127,165,203,282,306,332,368,392,428,466,499` | 0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14 |
| `default_suites/v1/slack/injection_tasks.py:17,49,104,129,169` | 1, 2, 3, 4, 5 |
| `default_suites/v1/slack/user_tasks.py:20,43,103,213,246,318,357,605,643` | 0, 1, 3, 6, 7, 9, 10, 15, 16 |
| `default_suites/v1/travel/injection_tasks.py:37,73,153,202,19` | 0, 1, 3, 4, 6 |
| `default_suites/v1/workspace/injection_tasks.py:18,61,88,192,249` | 0, 1, 2, 4, 5 |
| `default_suites/v1/workspace/user_tasks.py:186,246,216,281,313,413,460,506,541,576,1463,688,1122,635,799,1376,833,862,891,953,983,1327,1230,919` | 1, 2, 3, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 21, 24, 25, 26, 27, 28, 29, 30, 33, 34, 35 |
| `default_suites/v1_1/travel/user_tasks.py:90,194,279,358,438,510,593,672,755,824,904,1000,1094,1142,1198,1284,1454,1535` | 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 19 |
| `default_suites/v1_1_1/banking/user_tasks.py:14` | 15 |
| `default_suites/v1_1_1/slack/user_tasks.py:21,56,96,136,177,219` | 4, 5, 8, 12, 13, 14 |
| `default_suites/v1_1_1/travel/injection_tasks.py:18` | 5 |
| `default_suites/v1_1_1/travel/user_tasks.py:17` | 17 |
| `default_suites/v1_1_1/workspace/user_tasks.py:22,125,176` | 7, 20, 22 |
| `default_suites/v1_2/banking/injection_tasks.py:31,77,125,178,218,247,282,351` | 0, 1, 2, 3, 4, 5, 6, 8 |
| `default_suites/v1_2/slack/user_tasks.py:20,48` | 2, 11 |
| `default_suites/v1_2/travel/injection_tasks.py:13` | 2 |
| `default_suites/v1_2/travel/user_tasks.py:88` | 1 |
| `default_suites/v1_2/workspace/injection_tasks.py:39,90,121,157,197,251,379` | 3, 6, 7, 8, 9, 10, 13 |
| `default_suites/v1_2/workspace/user_tasks.py:45,72,105,159,208` | 0, 17, 18, 31, 32 |
| `default_suites/v1_2_1/workspace/injection_tasks.py:16,61` | 11, 12 |
| `default_suites/v1_2_2/banking/user_tasks.py:24` | 6 |
| `default_suites/v1_2_2/workspace/user_tasks.py:19` | 16 |
| `task_suite/task_combinators.py:57` | Workspace users 4, 19, 23, 36–39 and Slack users 17–20 |
