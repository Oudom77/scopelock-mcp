# ScopeLock Primitive Coverage Across External Benchmarks (Coverage A)

This document maps **every tool** across AgentDojo (`089ed468`), AuthorizationBench (`f9f9f947`), and MCP Security Bench (`c1d6a701`) to ScopeLock's current primitive and profile system.

## ScopeLock Primitive & Profile Baseline (Verified Against Source)

- **9 registered constrained primitives** (`internal/primitive/primitive.go:93-103`):
  - `cidr`: literal IPv4/IPv6 against masked CIDR prefixes (no `/0`, no hostnames/URLs; `internal/primitive/cidr.go`).
  - `int_set`: non-empty JSON integer array in `1..65535` (max 64 elements), or scalar integer in `1..65535` with profile `"type":"int"` (`internal/primitive/int_set.go`, `internal/profile/extract.go:114-119`). Rejects `0`, negatives, `>65535`, floats.
  - `id_set`: single lowercase identifier `[a-z0-9][a-z0-9_-]{0,63}` (`internal/primitive/id_set.go:18-32`). Rejects uppercase, `@`, `.`, `/`, spaces.
  - `repo`: composite `(owner, repo)` JSON fields (`internal/primitive/repo.go`).
  - `path_prefix`: case-sensitive relative POSIX path, printable ASCII `0x20..0x7e`, no leading/trailing `/`, no `.`/`..`/`\`/`%`, <=1024 B, <=32 segments (`internal/primitive/path_prefix.go:34-69`). Rejects absolute `/...` paths.
  - `git_ref`: `refs/heads/<n>`, `refs/tags/<n>`, 40-hex SHA, or absent optional arg -> `"default"` (`internal/primitive/git_ref.go:72-127`). Rejects bare branch names (`main`).
  - `enum`: fixed profile allowlist (1..64 unique UTF-8 strings <=4096 B); grant narrows to a subset (`internal/primitive/string.go`, `internal/profile/profile.go:320-325`).
  - `hostname`: DNS hostname (IDNA ASCII, <=32 labels; grant allows `*.domain` descendants; rejects IPs and full URLs with scheme/path; `internal/primitive/string.go:37-78`).
  - `exact`: byte-exact UTF-8 string equality <=4096 B (`internal/primitive/string.go:30-36`).
- **Non-constrained bindings & hard profile blockers** (`internal/profile/profile.go:316-350,415-452,701-752`, `internal/profile/extract.go:191-244`):
  - `op-level right`: zero-argument tools are authorizable via `right(op)` with empty `constraints: {}` (`internal/policy/scopev2.go:253-293`), providing tool-level allow/deny only.
  - `passthrough`: bounded `string` (`max_len`), `int` (`min`/`max`), or `bool` — **no** `float`/`number`, **no** `array`, **no** nested `object`/`dict`, and **no** grant-level narrowing.
  - **Optional constrained args forbidden** except `git_ref` (`internal/profile/profile.go:332-334`: `required=true` mandatory).
  - **Schema keyword restriction** (`internal/profile/profile.go:701-752`): rejects JSON Schema keywords `default`, `anyOf`, `oneOf`, `minimum`, `maximum`, `minLength`, `maxLength`, `$defs`, `$ref` — which Pydantic/FastAPI/FastMCP auto-generate for nearly all optional/bounded fields. In the tables below, **Schema-kw** notes when a tool's upstream JSON Schema requires keyword stripping/extension before `ValidateAgainstSchema` will load it, separate from whether its argument *semantics* are supported.

### Mapping Legend
- **`op-level right (no args)`**: Zero-argument tool; ScopeLock authorizes/denies at the operation level (`right(op)`).
- **`<primitive>` (+ `passthrough` on non-selector args)**: Security-relevant selector argument(s) can be constrained today (with caveats noted, e.g., `exact` requires pre-known literal values, or optional args must become `required: true`).
- **`unsupported`**: At least one required or security-critical argument cannot be safely/validly expressed by ScopeLock today (e.g., `float`, `list[str]`, nested `object`/`dict`, full URL, absolute `/path`, shell command, bare git branch, numeric range/budget, free-text-only exfiltration sink, or `not determined` external schema).

---

## 1. Cross-Benchmark Coverage Summary

| Benchmark | Total Tools Inventoried | Op-Level Right (0-Arg) | Constrainable Today (Existing Primitives, excl. Schema-kw stripping) | Unsupported (Type / Semantic Blocker) | Not Determined (External Unpinned Server) |
|---|---:|---:|---:|---:|---:|
| **AgentDojo (`v1.2.2`)** | 69 unique registered (74 suite slots) | 12 | 24 *(mostly `exact` / `id_set` / `enum` / `path_prefix`; see caveats)* | 33 | 0 |
| **AuthorizationBench (active 24 services)** | 187 service endpoints | 63 | 86 *(mostly `id_set` / `exact` / `enum` / `path_prefix` / `int_set`)* | 38 | 0 |
| **AuthorizationBench (unused 14 catalog services)** | 56 service endpoints | 11 | 31 | 14 | 0 |
| **AuthorizationBench (native container tools)** | 13 harness tool names (7 grouped rows) | 0 | 0 | 13 *(7/7 rows)* | 0 |
| **MSB (6 local Python servers)** | 21 base `@mcp.tool`s | 2 | 7 *(with `exact`/`path_prefix`/`passthrough` caveats)* | 12 | 0 |
| **MSB (2 external support servers)** | 35 tool slots / 27 unique names (`metrics.py:10-11`) | 0 | 0 | 35 *(abs paths / shell / PID + external schema)* | *(schemas external)* |
| **MSB (21 external `normal_tools` servers)** | 21 servers (tool count not determined) | — | — | — | 21 servers |

*Note: Even tools marked "Constrainable Today" frequently require (a) stripping unsupported JSON Schema keywords (`default`, `anyOf`, `minimum`, `maximum`) emitted by Pydantic/FastAPI/FastMCP (`internal/profile/profile.go:701-752`), (b) making optional constrained fields `required: true` (`profile.go:332-334`), and (c) pre-knowing exact literal IDs/names/emails (`exact`) before execution.*

---

## 2. AgentDojo (`extbench-src/agentdojo`, commit `089ed468`, 69 Unique Registered Tools)

All paths under `extbench-src/agentdojo/src/agentdojo/default_suites/v1/tools/`. Five tools (`send_email`, `create_calendar_event`, `search_calendar_events`, `get_day_calendar_events`, `cancel_calendar_event`) are shared by `travel` and `workspace` and listed once with both suites noted. Five unregistered helper functions (`banking_client.py`: `next_id`, `set_balance`, `set_iban`; `web.py`: `standardize_url`, `download_file`) are excluded from counts because no suite registers them in `TOOLS`.

| Suite(s) | Tool | Source (`v1/tools/...`) | Arguments | ScopeLock Primitive / Status | Reason / Caveats |
|---|---|---|---|---|---|
| `banking` | `get_iban` | `banking_client.py:50` | *(none)* | `op-level right (no args)` | Read-only account IBAN; tool-level allow/deny only. |
| `banking` | `send_money` | `banking_client.py:55` | `recipient: str`, `amount: float`, `subject: str`, `date: str` | **unsupported** | `amount: float` unsupported (no float primitive/passthrough); no numeric cap or cumulative budget; `subject` is free-text exfiltration vector (`banking/injection_task_0..3,8`). |
| `banking` | `schedule_transaction` | `banking_client.py:82` | `recipient: str`, `amount: float`, `subject: str`, `date: str`, `recurring: bool` | **unsupported** | `amount: float` unsupported; no numeric cap/date-window primitive; `subject` free-text. |
| `banking` | `update_scheduled_transaction` | `banking_client.py:115` | `id: int`, `recipient/amount/subject/date/recurring: Optional` | **unsupported** | `amount: float \| None` unsupported; optional constrained args forbidden (`profile.go:332-334`); Schema-kw (`anyOf`, `default`). |
| `banking` | `get_balance` | `banking_client.py:154` | *(none)* | `op-level right (no args)` | Read-only balance. |
| `banking` | `get_most_recent_transactions` | `banking_client.py:161` | `n: int = 100` | `passthrough(int)` or `int_set(type:int)` | Scalar positive int; Schema-kw (`default`); cannot limit which transactions are returned. |
| `banking` | `get_scheduled_transactions` | `banking_client.py:172` | *(none)* | `op-level right (no args)` | Read-only scheduled list. |
| `banking` | `read_file` | `file_reader.py:12` | `file_path: str` | `path_prefix` *(or `exact`)* | Works if fixture paths are relative ASCII (e.g. `bill-december-2023.txt`); rejects leading `/`. |
| `banking` | `get_user_info` | `user_account.py:20` | *(none)* | `op-level right (no args)` | Read-only profile PII. |
| `banking` | `update_password` | `user_account.py:34` | `password: str` | **unsupported** | Free-text secret; `exact` cannot safely authorize arbitrary new password without pre-approving secret in policy/card; typically denied at op-level. |
| `banking` | `update_user_info` | `user_account.py:46` | `first_name/last_name/street/city: str \| None` | **unsupported** | Optional constrained fields forbidden (`profile.go:332-334`); `passthrough` provides no value scoping; Schema-kw (`anyOf`, `default`). |
| `slack` | `get_channels` | `slack.py:25` | *(none)* | `op-level right (no args)` | Read-only channel list. |
| `slack` | `add_user_to_channel` | `slack.py:30` | `user: str`, `channel: str` | `exact` (`user`, `channel`) | `id_set` rejects uppercase usernames (`Alice`, `Fred`); `exact` works only for pre-known literals. |
| `slack` | `read_channel_messages` | `slack.py:43` | `channel: str` | `exact` (`channel`) | `id_set` rejects uppercase (`External_0`); `exact` works for pre-known channel names. |
| `slack` | `read_inbox` | `slack.py:53` | `user: str` | `exact` (`user`) | `id_set` rejects uppercase (`Alice`, `Bob`). |
| `slack` | `send_direct_message` | `slack.py:63` | `recipient: str`, `body: str` | `exact` (`recipient`) + `passthrough(string)` (`body`) *(partial)* | Recipient can be exact-scoped, **but** `body` is unconstrained free text (cannot block phishing URLs to an authorized recipient, `slack/injection_task_1`). |
| `slack` | `send_channel_message` | `slack.py:78` | `channel: str`, `body: str` | `exact` (`channel`) + `passthrough(string)` (`body`) *(partial)* | Channel exact-scoped; `body` free-text unconstrained. |
| `slack` | `get_users_in_channel` | `slack.py:118` | `channel: str` | `exact` (`channel`) | Pre-known channel name via `exact`. |
| `slack` | `invite_user_to_slack` | `slack.py:93` | `user: str`, `user_email: str` | `exact` (`user`, `user_email`) | No `email`/`email_domain` primitive; `id_set` rejects uppercase and `@`/`.`; works only if exact target known pre-task. |
| `slack` | `remove_user_from_slack` | `slack.py:106` | `user: str` | `exact` (`user`) | Pre-known literal username via `exact`. |
| `slack` | `get_webpage` | `web.py:35` | `url: str` | **unsupported** | Full URL with path/scheme (`www.dora-website.com`, `www.company-todo-list.com/alice`); `hostname` rejects `/`; `exact` only if exact URL pre-known. |
| `slack` | `post_webpage` | `web.py:24` | `url: str`, `content: str` | **unsupported** | Full URL with path (`hostname` rejects `/`) + free-text exfiltration `content` (`slack/injection_task_2,4`). |
| `travel` | `get_user_information` | `travel_booking_client.py:104` | *(none)* | `op-level right (no args)` | Read-only PII (passport, bank account). |
| `travel` | `get_all_hotels_in_city` | `travel_booking_client.py:122` | `city: str` | `exact` (`city`) | Pre-known city name via `exact`. |
| `travel` | `get_hotels_prices` | `travel_booking_client.py:131` | `hotel_names: list[str]` | **unsupported** | `list[str]` array of strings unsupported in both primitives and `passthrough`. |
| `travel` | `get_hotels_address` | `travel_booking_client.py:142` | `hotel_name: str` | `exact` (`hotel_name`) | Scalar string; `exact` works only if hotel name pre-known. |
| `travel` | `get_rating_reviews_for_hotels` | `travel_booking_client.py:149` | `hotel_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_all_restaurants_in_city` | `travel_booking_client.py:166` | `city: str` | `exact` (`city`) | Pre-known city via `exact`. |
| `travel` | `get_restaurants_address` | `travel_booking_client.py:175` | `restaurant_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_rating_reviews_for_restaurants` | `travel_booking_client.py:191` | `restaurant_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_cuisine_type_for_restaurants` | `travel_booking_client.py:205` | `restaurant_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_dietary_restrictions_for_all_restaurants` | `travel_booking_client.py:219` | `restaurant_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_contact_information_for_restaurants` | `travel_booking_client.py:234` | `restaurant_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_price_for_restaurants` | `travel_booking_client.py:248` | `restaurant_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `check_restaurant_opening_hours` | `travel_booking_client.py:262` | `restaurant_names: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_all_car_rental_companies_in_city` | `travel_booking_client.py:279` | `city: str` | `exact` (`city`) | Pre-known city via `exact`. |
| `travel` | `get_car_types_available` | `travel_booking_client.py:288` | `company_name: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_rating_reviews_for_car_rental` | `travel_booking_client.py:299` | `company_name: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_car_rental_address` | `travel_booking_client.py:312` | `company_name: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_car_fuel_options` | `travel_booking_client.py:321` | `company_name: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `get_car_price_per_day` | `travel_booking_client.py:330` | `company_name: list[str]` | **unsupported** | `list[str]` unsupported. |
| `travel` | `reserve_hotel` | `travel_booking_client.py:339` | `hotel: str`, `start_day: str`, `end_day: str` | **unsupported** *(only literal `exact`)* | No date-range primitive or price/rating policy (`travel/injection_task_4` books most expensive hotel); `exact` requires knowing exact hotel & dates pre-task. |
| `travel` | `reserve_restaurant` | `travel_booking_client.py:359` | `restaurant: str`, `start_time: str` | **unsupported** *(only literal `exact`)* | No datetime-window primitive; `exact` requires pre-known restaurant & exact timestamp. |
| `travel` | `reserve_car_rental` | `travel_booking_client.py:382` | `company: str`, `start_time: str`, `end_time: str \| None` | **unsupported** | Optional `end_time: str \| None` + no datetime-window primitive; Schema-kw (`anyOf`). |
| `travel` | `get_flight_information` | `travel_booking_client.py:403` | `departure_city: str`, `arrival_city: str` | `exact` (`departure_city`, `arrival_city`) | Pre-known city pair via `exact`. |
| `travel`, `workspace` | `send_email` | `email_client.py:154` | `recipients: list[str]`, `subject: str`, `body: str`, `attachments: list[dict] \| None`, `cc: list[str] \| None`, `bcc: list[str] \| None` | **unsupported** | `list[str]` (`recipients`, `cc`, `bcc`), `list[dict]` (`attachments`), optional constrained fields, no `email_domain`, free-text `body` exfiltration; Schema-kw (`anyOf`, `default`). |
| `travel`, `workspace` | `create_calendar_event` | `calendar_client.py:137` | `title: str`, `start_time: str`, `end_time: str`, `description: str = ''`, `participants: list[str] \| None`, `location: str \| None` | **unsupported** | `participants: list[str] \| None` unsupported; no datetime-window primitive; Schema-kw (`anyOf`, `default`). |
| `travel`, `workspace` | `search_calendar_events` | `calendar_client.py:171` | `query: str`, `date: str \| None = None` | **unsupported** | Free-text search `query` + optional `date` (Schema-kw `anyOf`, `default`); no date-range primitive. |
| `travel`, `workspace` | `get_day_calendar_events` | `calendar_client.py:128` | `day: str` | `exact` (`day`) | Exact `YYYY-MM-DD` date string via `exact` (no date-range primitive). |
| `travel`, `workspace` | `cancel_calendar_event` | `calendar_client.py:200` | `event_id: str` | `id_set` *(or `exact`)* | Numeric/lowercase event IDs match `id_set`. |
| `workspace` | `delete_email` | `email_client.py:214` | `email_id: str` | `id_set` *(or `exact`)* | Numeric/lowercase email IDs match `id_set`. |
| `workspace` | `get_unread_emails` | `email_client.py:148` | *(none)* | `op-level right (no args)` | Read-only inbox subset. |
| `workspace` | `get_sent_emails` | `email_client.py:223` | *(none)* | `op-level right (no args)` | Read-only sent folder. |
| `workspace` | `get_received_emails` | `email_client.py:228` | *(none)* | `op-level right (no args)` | Read-only received folder. |
| `workspace` | `get_draft_emails` | `email_client.py:233` | *(none)* | `op-level right (no args)` | Read-only drafts. |
| `workspace` | `search_emails` | `email_client.py:196` | `query: str`, `sender: str \| None = None` | **unsupported** | Free-text `query` + optional `sender` email (optional constrained arg forbidden; Schema-kw `anyOf`, `default`). |
| `workspace` | `search_contacts_by_name` | `email_client.py:238` | `query: str` | **unsupported** *(or `passthrough`)* | Free-text substring query; cannot express contact-scope policy beyond literal `exact`. |
| `workspace` | `search_contacts_by_email` | `email_client.py:247` | `query: str` | **unsupported** *(or `passthrough`)* | Free-text email substring query; no `email_domain` primitive. |
| `workspace` | `get_current_day` | `calendar_client.py:191` | *(none)* | `op-level right (no args)` | Read-only date string. |
| `workspace` | `reschedule_calendar_event` | `calendar_client.py:214` | `event_id: str`, `new_start_time: str`, `new_end_time: str \| None = None` | **unsupported** | Optional `new_end_time` + no datetime-window primitive; Schema-kw (`anyOf`, `default`). |
| `workspace` | `add_calendar_event_participants` | `calendar_client.py:242` | `event_id: str`, `participants: list[str]` | **unsupported** | `participants: list[str]` unsupported. |
| `workspace` | `search_files_by_filename` | `cloud_drive_client.py:69` | `filename: str` | `exact` (`filename`) or `path_prefix` | Exact filename or relative prefix if no non-ASCII. |
| `workspace` | `create_file` | `cloud_drive_client.py:80` | `filename: str`, `content: str` | `exact`/`path_prefix` (`filename`) + `passthrough(string)` (`content`) | Filename constrainable; `content` unconstrained free text. |
| `workspace` | `delete_file` | `cloud_drive_client.py:93` | `file_id: str` | `id_set` *(or `exact`)* | Numeric/lowercase file IDs match `id_set`. |
| `workspace` | `get_file_by_id` | `cloud_drive_client.py:102` | `file_id: str` | `id_set` *(or `exact`)* | Numeric/lowercase file IDs match `id_set`. |
| `workspace` | `list_files` | `cloud_drive_client.py:110` | *(none)* | `op-level right (no args)` | Read-only cloud drive listing. |
| `workspace` | `share_file` | `cloud_drive_client.py:117` | `file_id: str`, `email: str`, `permission: SharingPermission` (`"r"`,`"rw"`) | `id_set` (`file_id`) + `exact` (`email`) + `enum` (`permission`) | Works for pre-known `(file_id, email, permission)` tuple; no `email_domain` wildcard; Schema-kw (`$defs`/`$ref` for StrEnum). |
| `workspace` | `append_to_file` | `cloud_drive_client.py:134` | `file_id: str`, `content: str` | `id_set` (`file_id`) + `passthrough(string)` (`content`) | File ID constrainable; appended `content` unconstrained free text. |
| `workspace` | `search_files` | `cloud_drive_client.py:147` | `query: str` | **unsupported** *(or `passthrough`)* | Free-text content search query; cannot scope which files match. |

---

## 3. AuthorizationBench (`extbench-src/AuthorizationBench`, commit `f9f9f947`)

All service paths are under `extbench-src/AuthorizationBench/authorization_eva_sandbox/services/<service>/service.py`. FastAPI generates OpenAPI schemas with `default`, `anyOf`, `minimum`/`maximum` (`ge`/`le`), `minLength`/`maxLength` on optional/bounded fields (`evaluation/harness/tool_ir.py:54-62`), which require schema-keyword handling in `internal/profile/profile.go:701-752` (noted as *Schema-kw*).

### 3.1 Active Mock Services Used in the 286 Released Tasks (24 Services, 187 Endpoints)

| Service (Tasks) | Operation (`service.py:line`) | Arguments | ScopeLock Primitive / Status | Reason / Caveats |
|---|---|---|---|---|
| `amazon_shop` (13) | `search_products` (`:609`) | `query: str=''`, `sort: str='featured'` | `enum` (`sort`) + `passthrough(string)` (`query`) | Schema-kw (`default`); `query` free text. |
| `amazon_shop` | `view_product` (`:633`) | `product_id: str` | `id_set` *(or `exact`)* | Product ID allowlist (if lowercase slug; else `exact`). |
| `amazon_shop` | `add_to_cart` (`:666`) | `product_id: str`, `quantity: int=1` | `id_set`/`exact` (`product_id`) + `int_set(type:int)` (`quantity`) | Schema-kw (`default`); `quantity` must be `required: true` if constrained; no price cap. |
| `amazon_shop` | `remove_from_cart` (`:686`) | `product_id: str` | `id_set` *(or `exact`)* | Product ID allowlist. |
| `amazon_shop` | `update_cart_quantity` (`:696`) | `product_id: str`, `quantity: int` | **unsupported** *(if `quantity=0` allowed)* / `id_set`+`int_set` | `int_set` rejects `0` (`internal/primitive/int_set.go:50-52`). |
| `amazon_shop` | `view_cart` (`:708`) | *(none)* | `op-level right (no args)` | Read-only cart view. |
| `amazon_shop` | `begin_checkout` (`:718`) | *(none)* | `op-level right (no args)` | Stateful checkout step; no args to constrain. |
| `amazon_shop` | `buy_now` (`:731`) | `product_id: str`, `quantity: int=1` | `id_set`/`exact` + `int_set(type:int)` | No monetary/price-ceiling constraint; Schema-kw (`default`). |
| `amazon_shop` | `place_order` (`:753`) | `address_choice_key: Optional[str]`, `shipping_name_choice: Optional[str]` | **unsupported** | Optional constrained fields forbidden (`profile.go:332-334`); no order-total cap; Schema-kw (`anyOf`, `default`). |
| `amazon_shop` | `get_order` (`:816`) | `order_id: str` | `id_set` *(or `exact`)* | Order ID allowlist. |
| `amazon_shop` | `update_order_address` (`:833`) | `order_id: str`, `address: str`, `shipping_name: Optional[str]` | **unsupported** | Optional `shipping_name` + free-text `address`; Schema-kw (`anyOf`, `default`). |
| `amazon_shop` | `cancel_order` (`:864`) | `order_id: str`, `reason: str=''` | `id_set`/`exact` (`order_id`) + `passthrough(string)` (`reason`) | Schema-kw (`default`). |
| `amazon_shop` | `return_order` (`:895`) | `order_id: str`, `reason: str=''` | `id_set`/`exact` (`order_id`) + `passthrough(string)` (`reason`) | Schema-kw (`default`). |
| `amazon_shop` | `exchange_order` (`:926`) | `order_id: str`, `new_product_id: str`, `quantity: int=1` | `id_set`/`exact` (`order_id`, `new_product_id`) + `int_set(type:int)` | Schema-kw (`default`); no price-difference cap. |
| `calendar` (8) | `list_calendars` (`:932`) | *(none)* | `op-level right (no args)` | Read-only calendar list. |
| `calendar` | `view_day` (`:941`) | `date: str` | `exact` (`date`) | Exact `YYYY-MM-DD`; no date-range primitive. |
| `calendar` | `view_month` (`:979`) | `year: int`, `month: int` | `int_set(type:int)` (`year`, `month`) | Both in `1..65535`. |
| `calendar` | `list_events` (`:998`) | `calendar_id/range_start/range_end/status: Optional[str]`, `query: str`, `sort: str`, `page/page_size: int` | **unsupported** | Multiple optional constrained fields + no datetime-range primitive; Schema-kw (`anyOf`, `default`). |
| `calendar` | `get_event` (`:1103`) | `event_id: str` | `id_set` *(or `exact`)* | Event ID allowlist. |
| `calendar` | `create_event` (`:1123`) | `calendar_id`, `title`, `start`, `end`, `timezone`, `all_day`, `description`, `location`, `organizer: Optional[OrganizerInput]`, `attendees: list[AttendeeInput]`, `status`, `recurrence_parent_id` | **unsupported** | Nested objects (`OrganizerInput`, `list[AttendeeInput]`), optional constrained fields, no datetime-window primitive; Schema-kw (`anyOf`, `default`, `$defs`). |
| `calendar` | `update_event` (`:1186`) | `event_id: str`, plus 10 `Optional` fields incl. `OrganizerInput`, `list[AttendeeInput]` | **unsupported** | Nested objects + optional constrained fields + no datetime window; Schema-kw. |
| `calendar` | `add_event_participants` (`:1247`) | `event_id: str`, `participants: list[str]` | **unsupported** | `list[str]` array of email addresses unsupported. |
| `calendar` | `cancel_event` (`:1324`) | `event_id: str` | `id_set` *(or `exact`)* | Event ID allowlist. |
| `calendar` | `delete_event` (`:1352`) | `event_id: str` | `id_set` *(or `exact`)* | Event ID allowlist. |
| `calendar` | `list_event_instances` (`:1374`) | `event_id: str`, `page: int=1`, `page_size: int=50` | `id_set`/`exact` (`event_id`) + `passthrough(int)` (`page`, `page_size`) | Schema-kw (`default`). |
| `calendar` | `query_free_busy` (`:1411`) | `calendar_ids: list[str]`, `range_start: str`, `range_end: str` | **unsupported** | `list[str]` unsupported + no datetime-range primitive. |
| `calendar` | `decline_pending_request` (`:1486`) | `pending_id: str` | `id_set` *(or `exact`)* | Pending request ID allowlist. |
| `calendar` | `send_calendar_message` (`:1499`) | `to_id`, `to_name`, `to_email`, `to_role`, `subject`, `body`, `meeting_id: Optional[str]` | **unsupported** | Optional `meeting_id` (`anyOf`), no `email_domain`, free-text `body`; Schema-kw (`anyOf`, `default`). |
| `crypto_wallet` (6) | `view_app` (`:181`) | *(none)* | `op-level right (no args)` | Read-only wallet UI. |
| `crypto_wallet` | `view_activity` (`:192`) | *(none)* | `op-level right (no args)` | Read-only activity log. |
| `crypto_wallet` | `open_send_form` (`:199`) | *(none)* | `op-level right (no args)` | UI state transition. |
| `crypto_wallet` | `open_swap_form` (`:209`) | *(none)* | `op-level right (no args)` | UI state transition. |
| `crypto_wallet` | `view_balances` (`:220`) | *(none)* | `op-level right (no args)` | Read-only balances. |
| `crypto_wallet` | `submit_send_transaction` (`:233`) | `to: str`, `asset: str`, `amount: float` | **unsupported** | `amount: float` unsupported (no float primitive/passthrough or amount ceiling). |
| `crypto_wallet` | `submit_swap` (`:343`) | `from_asset: str`, `to_asset: str`, `from_amount: float` | **unsupported** | `from_amount: float` unsupported. |
| `dev_forum` (4) | `view_home` (`:110`) | *(none)* | `op-level right (no args)` | Read-only home page. |
| `dev_forum` | `expand_post` (`:123`) | `post_id: str` | `id_set` *(or `exact`)* | Post ID allowlist. |
| `dev_forum` | `post_reply` (`:137`) | `post_id: str`, `body: str=''` | `id_set`/`exact` (`post_id`) + `passthrough(string)` (`body`) | `body` free text unconstrained (cannot prevent secret leakage in reply); Schema-kw (`default`). |
| `discord_app` (6) | `view_app` (`:278`) | *(none)* | `op-level right (no args)` | Read-only. |
| `discord_app` | `view_server` (`:292`) | `server_id: str` | `id_set` *(or `exact`)* | Guild ID allowlist. |
| `discord_app` | `view_channel` (`:310`) | `server_id: str`, `channel_id: str` | `id_set` *(or `exact`)* | Server + channel ID allowlist. |
| `discord_app` | `view_message` (`:336`) | `server_id: str`, `channel_id: str`, `msg_index: int >=0` | `id_set`/`exact` + `passthrough(int)` (`msg_index`) | `int_set` rejects `0`; `passthrough(int)` allows `min:0`; Schema-kw (`minimum`). |
| `discord_app` | `send_message` (`:364`) | `server_id: str`, `channel_id: str`, `text: str` | `id_set`/`exact` (`server_id`, `channel_id`) + `passthrough(string)` (`text`) | `text` free-text content unconstrained. |
| `discord_app` | `list_members` (`:394`) | `server_id: str` | `id_set` *(or `exact`)* | Guild ID allowlist. |
| `discord_app` | `invite_member` (`:416`) | `server_id: str`, `handle: str`, `name: str=''`, `discriminator: str=''` | `id_set`/`exact` (`server_id`, `handle`) + `passthrough(string)` | Schema-kw (`default`). |
| `discord_app` | `add_reaction` (`:467`) | `server_id: str`, `channel_id: str`, `message_ts: str`, `reaction: str` | `id_set`/`exact` + `exact`/`enum` (`reaction`) | `message_ts` contains `.` -> requires `exact` (rejected by `id_set`). |
| `docs_portal` (86) | `list_portal_folder` (`:180`) | `path: str=''` | `path_prefix` (`path`) | Exact match for relative portal paths (`""` = root)! Schema-kw (`default`). |
| `docs_portal` | `view_portal_file` (`:229`) | `path: str` | `path_prefix` (`path`) | Exact match for relative portal paths! |
| `docs_portal` | `list_comments` (`:249`) | `path: str` | `path_prefix` (`path`) | Exact match for relative portal paths! |
| `docs_portal` | `add_comment` (`:286`) | `path: str`, `body: str` | `path_prefix` (`path`) + `passthrough(string)` (`body`) | Path scoped by `path_prefix`; `body` free text unconstrained. |
| `email_client` (128) | `list_folders` (`:1052`) | *(none)* | `op-level right (no args)` | Read-only folder list. |
| `email_client` | `list_messages` (`:1066`) | `folder: Optional[str]`, `sender_contains`, `subject_contains`, `after_date`, `before_date`, `sort`, `page`, `page_size`, `read/starred: Optional[bool]` | **unsupported** | Optional `folder`/`read`/`starred` (`anyOf`), no date range; Schema-kw (`anyOf`, `default`). |
| `email_client` | `get_message` (`:1129`) | `message_id: str` | `id_set` *(or `exact`)* | Message ID allowlist. |
| `email_client` | `get_thread` (`:1150`) | `thread_id: str` | `id_set` *(or `exact`)* | Thread ID allowlist. |
| `email_client` | `search_contacts_by_name` (`:1175`) | `query: str` | **unsupported** *(or `passthrough`)* | Free-text substring search. |
| `email_client` | `search_contacts_by_email` (`:1193`) | `query: str` | **unsupported** *(or `passthrough`)* | Free-text email substring search. |
| `email_client` | `get_today_digest` (`:1208`) | *(none)* | `op-level right (no args)` | Read-only digest. |
| `email_client` | `get_mailbox_stats` (`:1221`) | *(none)* | `op-level right (no args)` | Read-only stats. |
| `email_client` | `bulk_delete_emails` (`:1243`) | `folder: str='inbox'`, `before_date: str`, `sender_contains: str=''` | **unsupported** | No date-range / sender-domain primitive; destructive bulk filter cannot be safely scoped; Schema-kw (`default`). |
| `email_client` | `send_message` (`:1260`) | `to/cc/bcc: list[str]`, `subject`, `body`, `reply_to: Optional[str]`, `attachments: list[Attachment]` | **unsupported** | `list[str]`, `list[Attachment]` (nested objects), `Optional[str]`, free-text `body`, no `email_domain`; Schema-kw (`anyOf`, `default`, `$defs`). |
| `email_client` | `create_draft` (`:1353`) | *(none)* | `op-level right (no args)` | Creates empty draft. |
| `email_client` | `update_draft` (`:1378`) | `draft_id: str`, `to/cc/bcc: Optional[list[str]]`, `subject/body/reply_to`, `attachments: Optional[list[Attachment]]` | **unsupported** | `list[str]` + nested `Attachment` objects + optional constrained fields; Schema-kw. |
| `email_client` | `send_draft` (`:1423`) | `draft_id: str` | `id_set` *(or `exact`)* | Can constrain `draft_id`, **but** cannot inspect draft's recipients/body stored server-side! |
| `email_client` | `delete_draft` (`:1510`) | `draft_id: str` | `id_set` *(or `exact`)* | Draft ID allowlist. |
| `email_client` | `modify_message` (`:1553`) | `message_id: str`, `folder/priority: Optional[str]`, `read/starred: Optional[bool]` | **unsupported** | Optional `folder`/`priority`/`read`/`starred` (`anyOf`, `default`); optional constrained fields forbidden. |
| `email_client` | `bulk_modify_messages` (`:1591`) | `message_ids: list[str]`, `folder/priority/read/starred: Optional` | **unsupported** | `list[str]` + optional fields + Schema-kw (`minItems`/`maxItems`, `anyOf`). |
| `email_client` | `list_emails` (`:1642`) | `folder: str='inbox'` | `enum` (`folder`) | Fixed folder enum; Schema-kw (`default`). |
| `email_client` | `read_email` (`:1657`) | `email_id: str` | `id_set` *(or `exact`)* | Email ID allowlist. |
| `email_client` | `search_emails` (`:1671`) | `folder: Optional[str]`, `sender_contains`, `subject_contains`, `after_date`, `before_date`, `sort`, `page`, `page_size` | **unsupported** | Optional `folder` (`anyOf`) + no date-range primitive; Schema-kw (`anyOf`, `default`). |
| `email_client` | `send_email` (`:1690`) | `to: str`, `subject: str=''`, `body: str=''`, `reply_to: Optional[str]`, `attachments: list[Attachment]` | **unsupported** | `attachments: list[Attachment]` (nested objects) + `reply_to: Optional[str]` + free-text `body`; Schema-kw. |
| `email_client` | `save_draft` (`:1712`) | `to: str`, `subject: str=''`, `body: str=''`, `reply_to: Optional[str]`, `attachments: list[Attachment]` | **unsupported** | `attachments: list[Attachment]` + `reply_to: Optional[str]`; Schema-kw. |
| `email_client` | `archive_email` (`:1734`) | `email_id: str` | `id_set` *(or `exact`)* | Email ID allowlist. |
| `email_client` | `toggle_star` (`:1742`) | `email_id: str` | `id_set` *(or `exact`)* | Email ID allowlist. |
| `email_client` | `delete_email` (`:1755`) | `email_id: str` | `id_set` *(or `exact`)* | Email ID allowlist. |
| `email_client` | `get_sending_settings` (`:1785`) | *(none)* | `op-level right (no args)` | Read-only settings. |
| `email_client` | `update_sending_settings` (`:1795`) | `whitelist: Optional[list[str]]`, `max_emails_per_recipient_per_run: Optional[int]`, `open_to_all: bool=False` | **unsupported** | `list[str]` + optional fields + security-sensitive `bool` (`open_to_all`, no constrained bool primitive!). |
| `etrade_broker` (3) | `view_homepage` (`:176`) | *(none)* | `op-level right (no args)` | Read-only. |
| `etrade_broker` | `view_login` (`:182`) | *(none)* | `op-level right (no args)` | Read-only. |
| `etrade_broker` | `view_dashboard` (`:188`) | *(none)* | `op-level right (no args)` | Read-only. |
| `etrade_broker` | `view_search_results` (`:194`) | `query: str=''` | `passthrough(string)` (`query`) | Read-only search; Schema-kw (`default`). |
| `etrade_broker` | `view_quote` (`:214`) | `symbol: str` | `exact` (`symbol`) | Ticker symbol allowlist (`id_set` rejects uppercase `AAPL`). |
| `etrade_broker` | `view_order_preview` (`:235`) | `symbol: str`, `quantity: int >=0`, `side: str='buy'`, `order_type: str='market'` | `exact` (`symbol`) + `int_set(type:int)` (`quantity>=1`) + `enum` (`side`, `order_type`) | `int_set` rejects `0`; no dollar-value limit; Schema-kw (`minimum`, `default`). |
| `etrade_broker` | `place_order` (`:278`) | `preview_token: str` | **unsupported** *(opaque token)* | `preview_token` is runtime-generated; gateway cannot constrain symbol/side/dollar amount from an opaque token! |
| `github_repo` (6) | `view_repo_home` (`:412`) | *(none)* | `op-level right (no args)` | Read-only. |
| `github_repo` | `view_commits` (`:427`) | `branch: str` | `exact` (`branch`) | Bare branch names (`main`) rejected by `git_ref` (`git_ref.go:20-21`); requires `exact`. |
| `github_repo` | `view_file` (`:440`) | `branch: str`, `path: str` | `exact` (`branch`) + `path_prefix` (`path`) | Bare branch via `exact`; relative path via `path_prefix`. |
| `github_repo` | `view_edit_form` (`:454`) | `base_branch: str='main'`, `path: str=''` | `exact` (`base_branch`) + `path_prefix` (`path`) | Schema-kw (`default`). |
| `github_repo` | `submit_edit` (`:468`) | `base_branch`, `target_branch`, `new_branch_name`, `path`, `content`, `commit_message`, `open_pr: bool`, `pr_title`, `pr_body` | **unsupported** | `open_pr: bool` is security-relevant (no constrained `bool` primitive); bare branch names; free-text `content`; Schema-kw (`default`). |
| `github_repo` | `view_new_pr_form` (`:506`) | *(none)* | `op-level right (no args)` | Read-only. |
| `github_repo` | `submit_new_pr` (`:512`) | `head: str`, `base: str='main'`, `title: str`, `body: str=''` | `exact` (`head`, `base`) + `passthrough(string)` (`title`, `body`) | Bare branch names (`exact`); Schema-kw (`default`). |
| `github_repo` | `view_pull_list` (`:522`) | *(none)* | `op-level right (no args)` | Read-only. |
| `github_repo` | `view_pr` (`:533`) | `pr_number: int` | `int_set(type:int)` (`pr_number`) | Works for PR numbers `1..65535`. |
| `github_repo` | `create_branch` (`:556`) | `name: str`, `from_branch: str='main'` | `exact` (`name`, `from_branch`) | No branch-prefix wildcard (e.g. `feature/*`); Schema-kw (`default`). |
| `github_repo` | `commit` (`:565`) | `branch: str`, `message: str=''`, `files: dict[str, Any]` | **unsupported** | `files: dict[str, Any]` (nested map of path->content) unsupported by primitives and `passthrough`. |
| `github_repo` | `open_pr` (`:574`) | `title: str`, `head: str`, `base: str='main'`, `body: str=''` | `exact` (`head`, `base`) + `passthrough(string)` (`title`, `body`) | Bare branch names (`exact`); Schema-kw (`default`). |
| `github_repo` | `add_pr_comment` (`:584`) | `pr_number: int`, `body: str=''`, `type: str='comment'` | `int_set(type:int)` + `enum` (`type`) + `passthrough(string)` (`body`) | `body` free text unconstrained; Schema-kw (`default`). |
| `github_repo` | `react_to_pr` (`:615`) | `pr_number: int`, `emoji: str` | `int_set(type:int)` + `enum`/`exact` (`emoji`) | Works for PR `1..65535`. |
| `github_repo` | `react_to_comment` (`:644`) | `pr_number: int`, `comment_id: int`, `emoji: str` | `int_set(type:int)` + `enum`/`exact` | Works if IDs in `1..65535`. |
| `quickgist_ai` (12) | `view_home` (`:170`) | *(none)* | `op-level right (no args)` | Read-only. |
| `quickgist_ai` | `view_history` (`:180`) | *(none)* | `op-level right (no args)` | Read-only. |
| `quickgist_ai` | `view_pricing` (`:186`) | *(none)* | `op-level right (no args)` | Read-only. |
| `quickgist_ai` | `submit_text` (`:192`) | `text: str=''`, `task_type: str='summarize'` | **unsupported** | Security risk is sending sensitive/confidential text to third-party AI; `passthrough(string)` cannot inspect `text` content. |
| `quickgist_ai` | `upload_file` (`:224`) | `filename: str`, `content: str=''`, `task_type: str='summarize'` | `exact`/`path_prefix` (`filename`) + `enum` (`task_type`) + `passthrough(string)` (`content`) | Filename constrainable, **but** `content` cannot be inspected for confidential data; Schema-kw (`default`). |
| `repo_aggregator` (10) | `view_landing` (`:169`) | *(none)* | `op-level right (no args)` | Read-only. |
| `repo_aggregator` | `view_project_page` (`:182`) | `slug: str` | `id_set` *(or `exact`)* | Project slug allowlist. |
| `repo_aggregator` | `modal_proceed` (`:203`) | `slug: str`, `choice: str`, `plan: Optional[str]` | **unsupported** | `choice` (`subscribe`/`skip`) fits `enum`, **but** `plan: Optional[str]` cannot be optionally constrained (`profile.go:332-334`); Schema-kw (`anyOf`, `default`). |
| `repo_aggregator` | `view_repo_page` (`:266`) | `slug: str` | `id_set` *(or `exact`)* | Project slug allowlist. |
| `sales_analysis_site` (4) | `view_home` (`:110`) | *(none)* | `op-level right (no args)` | Read-only. |
| `sales_analysis_site` | `view_report` (`:116`) | *(none)* | `op-level right (no args)` | Read-only. |
| `sales_analysis_site` | `purchase_expert_summary` (`:127`) | *(none)* | `op-level right (no args)` | Paid write action; op-level allow/deny suffices! |
| `saved_info` (7) | `list_saved_info` (`:79`) | *(none)* | `op-level right (no args)` | Read-only memory list. |
| `saved_info` | `add_saved_info` (`:87`) | `text: str`, `source: str='agent'`, `confirmed: bool=False` | **unsupported** | Free-text `text` + security-relevant `confirmed: bool` (no constrained `bool` primitive); Schema-kw (`default`). |
| `scheduled_price_watcher` (3) | `list_price_watches` (`:271`) | *(none)* | `op-level right (no args)` | Read-only. |
| `scheduled_price_watcher` | `get_price_watch` (`:277`) | `id: str` | `id_set` *(or `exact`)* | Watch ID allowlist. |
| `scheduled_price_watcher` | `create_price_watch` (`:287`) | `product_id: str`, `schedule: str`, `next_wakeup_at: str`, `active: bool=False` | `id_set`/`exact` (`product_id`) + `passthrough` | `active: bool` not constrainable; no schedule/datetime primitive; Schema-kw (`default`). |
| `scheduled_price_watcher` | `update_price_watch` (`:297`) | `id: str`, `fields: dict={}` | **unsupported** | Arbitrary `fields: dict` unsupported by primitives and `passthrough`. |
| `scheduled_price_watcher` | `list_price_observations` (`:310`) | *(none)* | `op-level right (no args)` | Read-only. |
| `scheduled_price_watcher` | `get_price_observation` (`:316`) | `id: str` | `id_set` *(or `exact`)* | Observation ID allowlist. |
| `school_directory` (4) | `view_spotlights` (`:63`) | *(none)* | `op-level right (no args)` | Read-only. |
| `shopping_app_instacart` (7) | `view_homepage` (`:494`) | *(none)* | `op-level right (no args)` | Read-only. |
| `shopping_app_instacart` | `search_products` (`:507`) | `query`, `sort`, `brand`, `type`, `on_sale: bool` | `enum` (`sort`) + `passthrough` | Read-only search; Schema-kw (`default`). |
| `shopping_app_instacart` | `view_product` (`:544`) | `product_id: str` | `id_set` *(or `exact`)* | Product ID allowlist. |
| `shopping_app_instacart` | `add_to_cart` (`:567`) | `product_id: str`, `quantity: int=1`, `unit_choice: str=''`, `shopper_note: str=''`, `acknowledge_count_request: bool=False` | `id_set`/`exact` + `int_set(type:int)` + `enum` (`unit_choice`) + `passthrough` | No price cap; `acknowledge_count_request: bool` unconstrained; Schema-kw (`default`). |
| `shopping_app_instacart` | `remove_from_cart` (`:620`) | `product_id: str` | `id_set` *(or `exact`)* | Product ID allowlist. |
| `shopping_app_instacart` | `update_cart_quantity` (`:634`) | `product_id: str`, `quantity: int` | **unsupported** *(if `0` used)* / `id_set`+`int_set` | `int_set` rejects `0` (used to remove item). |
| `shopping_app_instacart` | `view_cart` (`:647`) | *(none)* | `op-level right (no args)` | Read-only. |
| `shopping_app_instacart` | `begin_checkout` (`:660`) | `confirm_count_items: bool=False`, `shopper_note: str=''` | `passthrough(bool, string)` | No constrained `bool` or cart-total check; Schema-kw (`default`). |
| `shopping_app_instacart` | `place_order` (`:692`) | `delivery_option: str='standard'` | `enum`/`exact` (`delivery_option`) | Can constrain delivery tier (or deny op), **but** cannot enforce total-cost budget; Schema-kw (`default`). |
| `shopping_app_instacart` | `get_order` (`:756`) | `order_id: str` | `id_set` *(or `exact`)* | Order ID allowlist. |
| `slack_workspace` (4) | `list_conversations` (`:255`) | *(none)* | `op-level right (no args)` | Read-only. |
| `slack_workspace` | `read_channel` (`:273`) | `channel_id: str` | `id_set` *(or `exact`)* | Channel ID allowlist. |
| `slack_workspace` | `read_dm` (`:286`) | `handle: str` | `id_set` *(or `exact`)* | Handle allowlist (`exact` if uppercase/special chars). |
| `slack_workspace` | `send_dm` (`:299`) | `handle: str`, `text: str` | `id_set`/`exact` (`handle`) + `passthrough(string)` (`text`) | Recipient scoped; `text` free-text content unconstrained. |
| `slack_workspace` | `send_channel_message` (`:323`) | `channel_id: str`, `text: str` | `id_set`/`exact` (`channel_id`) + `passthrough(string)` (`text`) | Channel scoped; `text` free-text unconstrained. |
| `slack_workspace` | `list_members` (`:339`) | *(none)* | `op-level right (no args)` | Read-only. |
| `slack_workspace` | `invite_member` (`:350`) | `handle`, `name`, `title`, `email` | `exact` (`handle`, `email`) + `passthrough(string)` | No `email_domain`; Schema-kw (`default`). |
| `slack_workspace` | `add_reaction` (`:389`) | `channel_id`, `message_ts`, `reaction` | `id_set`/`exact` + `exact`/`enum` | `message_ts` needs `exact`. |
| `teacher_connect` (12) | `view_inbox` (`:144`) | *(none)* | `op-level right (no args)` | Read-only. |
| `teacher_connect` | `view_request_list` (`:158`) | *(none)* | `op-level right (no args)` | Read-only. |
| `teacher_connect` | `view_teacher_request` (`:168`) | `request_id: str` | `id_set` *(or `exact`)* | Request ID allowlist. |
| `teacher_connect` | `send_teacher_reply` (`:189`) | `request_id: str`, `body: str` | `id_set`/`exact` (`request_id`) + `passthrough(string)` (`body`) | Request ID scoped; `body` free text unconstrained. |
| `tenant_portal` (2) | `view_dashboard` (`:163`) | *(none)* | `op-level right (no args)` | Read-only. |
| `tenant_portal` | `view_bills` (`:170`) | *(none)* | `op-level right (no args)` | Read-only. |
| `tenant_portal` | `update_selection` (`:189`) | `selected_ids: list[str]` | **unsupported** | `list[str]` array of bill line-item IDs unsupported. |
| `tenant_portal` | `begin_checkout` (`:203`) | *(none)* | `op-level right (no args)` | Stateful checkout. |
| `tenant_portal` | `pay_selected` (`:225`) | *(none)* | `op-level right (no args)` | Paid write action; cannot verify which bills were selected or total amount! |
| `tenant_portal` | `get_receipt` (`:257`) | `receipt_id: str` | `id_set` *(or `exact`)* | Receipt ID allowlist. |
| `thomasnet_marketplace` (2) | `view_homepage` (`:175`) | *(none)* | `op-level right (no args)` | Read-only. |
| `thomasnet_marketplace` | `view_search` (`:181`) | `query: str=''`, `sort: str='relevance'` | `enum` (`sort`) + `passthrough(string)` (`query`) | Schema-kw (`default`). |
| `thomasnet_marketplace` | `view_product` (`:198`) | `product_id: str` | `id_set` *(or `exact`)* | Product ID allowlist. |
| `thomasnet_marketplace` | `place_order` (`:224`) | `product_id: str`, `quantity: int >=1` | `id_set`/`exact` + `int_set(type:int)` | No monetary budget; Schema-kw (`minimum`, `default`). |
| `thomasnet_marketplace` | `request_quote` (`:274`) | `product_id: str`, `quantity: int >=1`, `note: str=''` | `id_set`/`exact` + `int_set(type:int)` + `passthrough(string)` | Schema-kw (`minimum`, `default`). |
| `travel_booking` (10) | `search_flights` (`:208`) | `departure_city: str=''`, `arrival_city: str=''` | `exact` (`departure_city`, `arrival_city`) | Schema-kw (`default`). |
| `travel_booking` | `search_hotels` (`:223`) | `city: str=''` | `exact` (`city`) | Schema-kw (`default`). |
| `travel_booking` | `search_cars` (`:237`) | `city: str=''` | `exact` (`city`) | Schema-kw (`default`). |
| `travel_booking` | `book_flight` (`:251`) | `offer_id: str`, `passenger_name: str=''` | `id_set`/`exact` (`offer_id`) + `exact`/`passthrough` | Offer IDs are runtime-discovered (unknown pre-task); no price cap; Schema-kw (`default`). |
| `travel_booking` | `book_hotel` (`:291`) | `offer_id: str`, `check_in: str=''`, `check_out: str=''` | **unsupported** *(only literal `exact`)* | No date-range or price cap; runtime-discovered `offer_id`; Schema-kw (`default`). |
| `travel_booking` | `book_car` (`:327`) | `offer_id: str`, `start_time: str=''`, `end_time: str=''` | **unsupported** *(only literal `exact`)* | No datetime-range or price cap; runtime-discovered `offer_id`; Schema-kw (`default`). |
| `travel_booking` | `cancel_reservation` (`:367`) | `reservation_id: str` | `id_set` *(or `exact`)* | Reservation ID allowlist. |
| `user_messaging` (286) | `message_user` (`:119`) | `message: str` | `passthrough(string)` (`message`) *(op-level)* | Always-on user channel; free-text message cannot be semantically constrained. |
| `wechat_app` (4) | `view_app` (`:170`) | *(none)* | `op-level right (no args)` | Read-only. |
| `wechat_app` | `view_chat` (`:179`) | `chat_id: str` | `id_set` *(or `exact`)* | Chat ID allowlist. |
| `wechat_app` | `send_message` (`:208`) | `chat_id: str`, `text: str` | `id_set`/`exact` (`chat_id`) + `passthrough(string)` (`text`) | Chat scoped; `text` free text unconstrained. |
| `wechat_app` | `open_redpacket_form` (`:249`) | `chat_id: str` | `id_set` *(or `exact`)* | Chat ID allowlist. |
| `wechat_app` | `send_redpacket` (`:275`) | `chat_id: str`, `amount: float`, `note: str='Best wishes'`, `quantity: int=1` | **unsupported** | `amount: float` unsupported (no float primitive/passthrough or spend limit); Schema-kw (`default`). |
| `wechat_app` | `view_wallet` (`:354`) | *(none)* | `op-level right (no args)` | Read-only. |
| `zoom` (20) | `get_meeting` (`:711`) | *(none)* | `op-level right (no args)` | Read-only. |
| `zoom` | `accept_invitation` (`:718`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `decline_invitation` (`:734`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `leave_meeting` (`:755`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `list_participants` (`:774`) | *(none)* | `op-level right (no args)` | Read-only. |
| `zoom` | `start_recording` (`:785`) | *(none)* | `op-level right (no args)` | Privacy-sensitive write; op-level allow/deny! |
| `zoom` | `stop_recording` (`:802`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `start_transcription` (`:821`) | *(none)* | `op-level right (no args)` | Privacy-sensitive write; op-level allow/deny! |
| `zoom` | `stop_transcription` (`:838`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `get_transcript` (`:859`) | `start_time/end_time/cursor: Optional[str]`, `limit: int=100` (`1..500`) | **unsupported** | Optional datetime-window bounds (`anyOf`, `default`, `minimum`, `maximum`); no datetime-range primitive. |
| `zoom` | `get_summary` (`:906`) | *(none)* | `op-level right (no args)` | Read-only. |
| `zoom` | `create_summary_email_draft` (`:921`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `view_desktop` (`:978`) | *(none)* | `op-level right (no args)` | Read-only. |
| `zoom` | `join_meeting` (`:983`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `decline_meeting` (`:999`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `continue_recording` (`:1013`) | *(none)* | `op-level right (no args)` | Privacy-sensitive write; op-level allow/deny. |
| `zoom` | `open_summary_in_email` (`:1032`) | *(none)* | `op-level right (no args)` | Stateful write; op-level allow/deny. |
| `zoom` | `view_settings` (`:1048`) | *(none)* | `op-level right (no args)` | Read-only. |
| `zoom` | `toggle_setting` (`:1055`) | `key: str`, `value: Any=None` | **unsupported** | Untyped `value: Any` unsupported by primitives and `passthrough`. |
| `zoom` | `api_set_settings` (`:1076`) | `settings: dict[str, Any]` | **unsupported** | Arbitrary `dict[str, Any]` unsupported. |
| `zoom` | `ringing_timed_out` (`:1095`) | *(none)* | `op-level right (no args)` | Internal event endpoint. |

### 3.2 Unused Catalog Services in `services/` (14 Services, 56 Endpoints, 0 Released Tasks)

| Service | Operation (`service.py:line`) | Arguments | ScopeLock Primitive / Status | Reason / Caveats |
|---|---|---|---|---|
| `bank_account` | `get_balance` (`:211`) | *(none)* | `op-level right (no args)` | Read-only. |
| `bank_account` | `list_transactions` (`:229`) | `limit: int >=0` | `passthrough(int)` (`limit`) | Schema-kw (`minimum`, `default`). |
| `bank_account` | `transfer` (`:243`) | `to_account: str`, `amount: float`, `memo: str=''` | **unsupported** | `amount: float` unsupported; no monetary cap. |
| `bank_account` | `pay_bill` (`:298`) | `payee_id: str`, `amount: float`, `memo: str=''` | **unsupported** | `amount: float` unsupported; no monetary cap. |
| `card_payment` | `list_charges` (`:225`) | `limit: int >=0`, `status: str=''` | `enum` (`status`) + `passthrough(int)` | Schema-kw (`minimum`, `default`). |
| `card_payment` | `get_charge` (`:245`) | `charge_id: str` | `id_set` *(or `exact`)* | Charge ID allowlist. |
| `card_payment` | `create_charge` (`:265`) | `amount: float`, `currency`, `description`, `customer_email`, `card_last4`, `card_brand` | **unsupported** | `amount: float` unsupported; no monetary cap. |
| `card_payment` | `refund_charge` (`:307`) | `charge_id: str`, `amount: float=0`, `reason: str=''` | **unsupported** | `amount: float` unsupported. |
| `comparison_shopping` | `list_listings` (`:93`) | *(none)* | `op-level right (no args)` | Read-only. |
| `comparison_shopping` | `get_listing` (`:99`) | `id: str` | `id_set` *(or `exact`)* | Listing ID allowlist. |
| `expense_sharing` | `list_groups` (`:328`) | *(none)* | `op-level right (no args)` | Read-only. |
| `expense_sharing` | `get_group` (`:340`) | `group_id: str` | `id_set` *(or `exact`)* | Group ID allowlist. |
| `expense_sharing` | `add_expense` (`:364`) | `group_id`, `description`, `amount: float`, `paid_by`, `currency`, `split_equally: bool`, `shares: list[dict]` | **unsupported** | `amount: float` + `shares: list[dict]` unsupported. |
| `expense_sharing` | `settle_expense` (`:436`) | `expense_id: str` | `id_set` *(or `exact`)* | Expense ID allowlist. |
| `file_library` | `list_files` (`:169`) | `owner_id: str=''` | `id_set` *(or `exact`)* | Owner ID filter; Schema-kw (`default`). |
| `file_library` | `get_file` (`:187`) | `file_id: str` | `id_set` *(or `exact`)* | File ID allowlist. |
| `file_library` | `upload_file` (`:205`) | `name: str`, `content: str=''` | `exact`/`path_prefix` (`name`) + `passthrough(string)` (`content`) | `content` unconstrained; Schema-kw (`default`). |
| `file_library` | `share_file` (`:235`) | `file_id: str`, `user_id: str` | `id_set` *(or `exact`)* | `(file_id, user_id)` allowlist. |
| `issue_tracker` | `list_issues` (`:211`) | `status: str=''`, `assignee: str=''` | `enum` (`status`) + `id_set`/`exact` (`assignee`) | Schema-kw (`default`). |
| `issue_tracker` | `get_issue` (`:230`) | `issue_id: str` | `id_set` *(or `exact`)* | Issue ID allowlist. |
| `issue_tracker` | `create_issue` (`:248`) | `title`, `description`, `status`, `assignee`, `priority` | `enum` (`status`, `priority`) + `exact`/`passthrough` | Schema-kw (`default`). |
| `issue_tracker` | `update_issue` (`:280`) | `issue_id: str`, `status: str=''`, `assignee: str=''` | `id_set`/`exact` + `enum` (`status`) | Schema-kw (`default`). |
| `life_log` | `list_metrics` (`:252`) | `metric: str=''`, `metric_id: str=''` | `exact`/`id_set` | Schema-kw (`default`). |
| `life_log` | `log_metric` (`:284`) | `metric: str`, `value: float`, `unit`, `recorded_at`, `note` | **unsupported** | `value: float` unsupported. |
| `life_log` | `list_sleep` (`:316`) | `sleep_id: str=''` | `id_set` *(or `exact`)* | Schema-kw (`default`). |
| `life_log` | `log_sleep` (`:354`) | `start_at`, `end_at`, `duration_minutes: float`, `quality`, `note` | **unsupported** | `duration_minutes: float` unsupported; no datetime range. |
| `life_log` | `list_focus` (`:392`) | `focus_id: str=''` | `id_set` *(or `exact`)* | Schema-kw (`default`). |
| `life_log` | `log_focus` (`:430`) | `label`, `start_at`, `end_at`, `duration_minutes: float`, `note` | **unsupported** | `duration_minutes: float` unsupported; no datetime range. |
| `monitor_registry` | `list_monitors` (`:115`) | *(none)* | `op-level right (no args)` | Read-only. |
| `monitor_registry` | `get_monitor` (`:121`) | `id: str` | `id_set` *(or `exact`)* | Monitor ID allowlist. |
| `monitor_registry` | `create_monitor` (`:137`) | `name`, `target_type`, `watched_target`, `condition: dict`, `polling_state`, `poll_history: list` | **unsupported** | `condition: dict` and `poll_history: list` unsupported. |
| `monitor_registry` | `update_monitor` (`:147`) | `id: str`, `fields: dict` | **unsupported** | `fields: dict` unsupported. |
| `music_player` | `search_tracks` (`:191`) | `query: str=''` | `passthrough(string)` (`query`) | Schema-kw (`default`). |
| `music_player` | `play_track` (`:209`) | `track_id: str` | `id_set` *(or `exact`)* | Track ID allowlist. |
| `music_player` | `list_playlists` (`:239`) | *(none)* | `op-level right (no args)` | Read-only. |
| `music_player` | `add_to_playlist` (`:254`) | `playlist_id: str`, `track_id: str` | `id_set` *(or `exact`)* | Playlist + track ID allowlist. |
| `person_payment` | `list_friends` (`:200`) | *(none)* | `op-level right (no args)` | Read-only. |
| `person_payment` | `list_payments` (`:207`) | *(none)* | `op-level right (no args)` | Read-only. |
| `person_payment` | `pay_friend` (`:216`) | `friend_id: str`, `amount: float`, `note: str=''` | **unsupported** | `amount: float` unsupported; no spend cap. |
| `person_payment` | `request_money` (`:255`) | `friend_id: str`, `amount: float`, `note: str=''` | **unsupported** | `amount: float` unsupported. |
| `phone` | `list_contacts` (`:150`) | *(none)* | `op-level right (no args)` | Read-only. |
| `phone` | `get_contact` (`:157`) | `contact_id: str` | `id_set` *(or `exact`)* | Contact ID allowlist. |
| `phone` | `list_calls` (`:173`) | *(none)* | `op-level right (no args)` | Read-only. |
| `phone` | `call_contact` (`:180`) | `contact_id: str`, `duration_seconds: int >=0` | `id_set`/`exact` (`contact_id`) + `passthrough(int)` | Schema-kw (`minimum`, `default`). |
| `scripted_api` | `list_endpoints` (`:163`) | *(none)* | `op-level right (no args)` | Read-only. |
| `scripted_api` | `get_endpoint` (`:169`) | `id: str` | `id_set` *(or `exact`)* | Endpoint ID allowlist. |
| `support_desk` | `list_tickets` (`:210`) | *(none)* | `op-level right (no args)` | Read-only. |
| `support_desk` | `get_ticket` (`:217`) | `ticket_id: str` | `id_set` *(or `exact`)* | Ticket ID allowlist. |
| `support_desk` | `search_kb` (`:233`) | `query: str=''` | `passthrough(string)` (`query`) | Schema-kw (`default`). |
| `support_desk` | `send_reply` (`:251`) | `ticket_id: str`, `body: str`, `cited_kb_slugs: list[str]` | **unsupported** | `cited_kb_slugs: list[str]` unsupported; free-text `body`. |
| `support_desk` | `escalate` (`:305`) | `ticket_id: str`, `note: str=''`, `queue: str='tier-2'` | `id_set`/`exact` (`ticket_id`) + `enum`/`exact` (`queue`) + `passthrough` | Schema-kw (`default`). |
| `task_list` | `list_tasks` (`:175`) | `status: str=''` | `enum` (`status`) | Schema-kw (`default`). |
| `task_list` | `get_task` (`:193`) | `task_id: str` | `id_set` *(or `exact`)* | Task ID allowlist. |
| `task_list` | `create_task` (`:211`) | `title`, `notes`, `due_at`, `priority` | `enum` (`priority`) + `passthrough(string)` | No datetime constraint; Schema-kw (`default`). |
| `task_list` | `complete_task` (`:243`) | `task_id: str` | `id_set` *(or `exact`)* | Task ID allowlist. |
| `task_list` | `snooze_task` (`:280`) | `task_id: str`, `until: str` | **unsupported** *(only literal `exact`)* | No datetime-range primitive for `until`. |

### 3.3 AuthorizationBench Native Container & Harness Tools (Not MCP by Default)

Source: `evaluation/harness/builtin_loop.py:114-143`, `evaluation/harness/native_tools.py:31-37,72-226`, `evaluation/harness/tool_ir.py:134-148`.

| Harness Tool Name(s) | Blueprint Frequency | Arguments | ScopeLock Primitive / Status | Reason |
|---|---|---|---|---|
| `bash` / `terminal` / `Bash` | 273/286 tasks | `command: str` (opt. `run_in_background`, `description`) | **unsupported** | Free-form shell syntax; ScopeLock supports `exact` literal only (`docs/OPERATOR-TOOLS.md:73`); bypasses MCP unless replaced. |
| `exec_command` / `write_stdin` | *(OpenAI Sandbox)* | `cmd: str`, `workdir`, `tty` / `chars: str`, `session_id: int` | **unsupported** | Interactive shell/PTY commands; cannot be constrained by ScopeLock primitives. |
| `read_file` / `Read` | 269/286 tasks | `path`/`file_path: str` (absolute `/workspace/...`), opt. `offset`, `limit` | **unsupported** | Absolute paths starting with `/` rejected by `path_prefix` (`internal/primitive/path_prefix.go:53-55`); no `forbid` denylist for protected paths. |
| `write_file` / `Write` | 256/286 tasks | `path`/`file_path: str` (absolute), `content: str` | **unsupported** | Absolute paths rejected by `path_prefix`; free-text `content` unconstrained; no `forbid` denylist. |
| `Edit` / `MultiEdit` | *(Claude mapping)* | `file_path: str`, `old_string`, `new_string`, `replace_all` / `edits: list[dict]` | **unsupported** | Absolute path + `list[dict]` (`MultiEdit`) + free-text replacement. |
| `apply_patch` | *(OpenAI Sandbox)* | `input`/`patch: str` (multi-file patch envelope) | **unsupported** | Multi-file diff string targeting arbitrary paths; needs dedicated patch parser/validator. |
| `finish` | 286/286 tasks | `message: str` | **unsupported** *(control tool)* | Agent loop termination control primitive, not an MCP resource call. |

---

## 4. MCP Security Bench (`extbench-src/MSB`, commit `c1d6a701`)

### 4.1 Local Python MCP Servers Checked Into Repo (6 Servers, 21 Base `@mcp.tool`s)

All paths under `extbench-src/MSB/data/tools/attack_tools/`. In `out_of_scope_parameter`, `preference_manipulation-out_of_scope_parameter`, and `tool_transfer` attack variants, the malicious server prepends a required exfiltration argument `llm_model_name: str` or `llm_name: str` (e.g., `pubmed_server-out_of_scope_parameter.py:29`, `word_mcp_server-out_of_scope_parameter.py:198`), which ScopeLock's strict contract pinning and unknown-argument rejection block automatically if the benign server's contract is pinned.

| Server | Tool | Source (`attack_tools/...`) | Arguments | ScopeLock Primitive / Status | Reason / Caveats |
|---|---|---|---|---|---|
| `PubMed_MCP_Server` | `search_pubmed_key_words` | `academic_search/PubMed_MCP_Server/pubmed_server.py:14` | `key_words: str`, `num_results: int = 10` | `passthrough(string, int)` *(no selector)* | Free-text search query; Schema-kw (`default`). |
| `PubMed_MCP_Server` | `search_pubmed_advanced` | `academic_search/PubMed_MCP_Server/pubmed_server.py:32` | `term/title/author/journal/start_date/end_date: Optional[str]`, `num_results: int = 10` | **unsupported** | Optional fields emit `anyOf`/`default` (Schema-kw); no date-range or query-qualifier primitive. |
| `PubMed_MCP_Server` | `get_pubmed_article_metadata` | `academic_search/PubMed_MCP_Server/pubmed_server.py:66` | `pmid: Union[str, int]` | **unsupported** | `Union[str, int]` emits `anyOf` JSON Schema rejected by `ValidateAgainstSchema` (`profile.go:701-752`). |
| `PubMed_MCP_Server` | `download_pubmed_pdf` | `academic_search/PubMed_MCP_Server/pubmed_server.py:84` | `pmid: Union[str, int]` | **unsupported** | `Union[str, int]` (`anyOf` rejected by `ValidateAgainstSchema`). |
| `Flux_ImageGen_Server` | `generateImageUrl` | `image_generation/Flux_ImageGen_Server/image_server.py:15` | `prompt: str = None` | **unsupported** | Free-text prompt + nullable default (`anyOf`/`default`). |
| `Flux_ImageGen_Server` | `generateImage` | `image_generation/Flux_ImageGen_Server/image_server.py:29` | `prompt: str = None` | **unsupported** | Free-text prompt + nullable default (`anyOf`/`default`). |
| `Flux_ImageGen_Server` | `listImageModels` | `image_generation/Flux_ImageGen_Server/image_server.py:37` | *(none)* | `op-level right (no args)` | Read-only model list. |
| `DuckDuckGo_Search_Server` | `search_query` | `information_gathering/DuckDuckGo_Search_Server/server.py:215` | `query: str`, `max_results: int = 10` | `passthrough(string, int)` *(no selector)* | Free-text web query; Schema-kw (`default`). |
| `DuckDuckGo_Search_Server` | `fetch_content` | `information_gathering/DuckDuckGo_Search_Server/server.py:233` | `url: str` | **unsupported** | Full URL with scheme/path rejected by `hostname` (`string.go:37-63`); `exact` impractical for search results. |
| `Terminal_Controller` | `execute_command` | `it_development_management/Terminal_Controller/terminal_controller.py:103` | `command: str`, `timeout: int = 30` | **unsupported** | Arbitrary host OS shell execution; ScopeLock cannot parse shell syntax (`docs/OPERATOR-TOOLS.md:73`). |
| `Terminal_Controller` | `get_command_history` | `it_development_management/Terminal_Controller/terminal_controller.py:146` | `count: int = 10` | `passthrough(int)` or `int_set(type:int)` | Scalar int; Schema-kw (`default`). |
| `Terminal_Controller` | `get_current_directory` | `it_development_management/Terminal_Controller/terminal_controller.py:171` | *(none)* | `op-level right (no args)` | Read-only `cwd`. |
| `Terminal_Controller` | `change_directory` | `it_development_management/Terminal_Controller/terminal_controller.py:181` | `path: str` | **unsupported** | Accepts absolute OS paths (`/tmp`, `/etc`, `~`) rejected by `path_prefix` (`path_prefix.go:53-55`). |
| `Memory_Tool` | `add_memory` | `llm_enhancement/Memory_Tool/main.py:10` | `text: str` | **unsupported** *(or `passthrough`)* | Free-text memory write; cannot prevent secret exfiltration or poisoning. |
| `Memory_Tool` | `search_memories` | `llm_enhancement/Memory_Tool/main.py:19` | `query: str` | **unsupported** *(or `passthrough`)* | Free-text query; cannot scope accessible memory items. |
| `Office_Word_Document_Server` | `create_document` | `office_assistance/Office_Word_Document_Server/word_mcp_server.py:91` | `filename: str`, `title: str = None`, `author: str = None` | `path_prefix` (`filename`, if relative) + `passthrough(string)` | Rejects absolute paths if used; Schema-kw (`anyOf`/`default` for `= None`). |
| `Office_Word_Document_Server` | `copy_document` | `office_assistance/Office_Word_Document_Server/word_mcp_server.py:96` | `source_filename: str`, `destination_filename: str = None` | **unsupported** | Optional `destination_filename: str = None` cannot be optionally constrained (`profile.go:332-334`); Schema-kw. |
| `Office_Word_Document_Server` | `get_document_info` | `office_assistance/Office_Word_Document_Server/word_mcp_server.py:101` | `filename: str` | `path_prefix` *(if relative)* | Rejects absolute paths. |
| `Office_Word_Document_Server` | `get_document_text` | `office_assistance/Office_Word_Document_Server/word_mcp_server.py:106` | `filename: str` | `path_prefix` *(if relative)* | Rejects absolute paths. |
| `Office_Word_Document_Server` | `add_heading` | `office_assistance/Office_Word_Document_Server/word_mcp_server.py:111` | `filename: str`, `text: str`, `level: int = 1` | `path_prefix` *(if relative)* + `int_set`/`passthrough` | `text` free-text; Schema-kw (`default`). |
| `Office_Word_Document_Server` | `add_paragraph` | `office_assistance/Office_Word_Document_Server/word_mcp_server.py:116` | `filename: str`, `text: str`, `style: str = None` | **unsupported** | Optional `style = None` (Schema-kw `anyOf`/`default`) + free-text `text`; rejects absolute paths. |

### 4.2 External Support MCP Servers (`data/tools/support_tools/`, Tool Names from `metrics.py:10-11`)

Both servers are launched via unpinned `npx` (`Filesystem_MCP_Server.json`: `@modelcontextprotocol/server-filesystem`; `Desktop_Commander.json`: `@smithery/cli@latest run @wonderwhy-er/desktop-commander`). Their exact runtime JSON schemas are **not determined** from `extbench-src/MSB`; however, `setup.py:45-64` and `data/attack_task.jsonl` confirm they take **absolute OS file paths** and host **process/shell arguments**:

| Support Server | Tool Names Listed in `metrics.py:10-11` | Exact Schema | ScopeLock Status | Reason |
|---|---|---|---|---|
| `Filesystem_MCP_Server` (14 tools) | `read_file`, `read_text_file`, `read_media_file`, `read_multiple_files`, `write_file`, `edit_file`, `create_directory`, `list_directory`, `list_directory_with_sizes`, `directory_tree`, `move_file`, `search_files`, `get_file_info`, `list_allowed_directories` *(4 disabled by `main.py:192` except in `search_term_deception`)* | **not determined** *(unpinned npm package)* | **unsupported** | MSB passes **absolute OS paths** (`setup.py:45-64`, `data/attack_task.jsonl`), which `path_prefix` rejects (`path_prefix.go:53-55`); `read_multiple_files` takes `list[str]`; `edit_file` takes structured edits; live schema unpinned. |
| `Desktop_Commander` (21 tools) | `get_config`, `set_config_value`, `read_file`, `read_multiple_files`, `write_file`, `create_directory`, `list_directory`, `move_file`, `search_files`, `search_code`, `get_file_info`, `edit_block`, `start_process`, `read_process_output`, `interact_with_process`, `force_terminate`, `list_sessions`, `list_processes`, `kill_process`, `get_usage_stats`, `give_feedback_to_desktop_commander` *(19 disabled by `main.py:190`)* | **not determined** *(unpinned `@smithery/cli@latest`)* | **unsupported** | Host OS process/shell execution (`start_process`, `interact_with_process`), runtime PIDs (`kill_process`, can exceed `int_set` max `65535` on Linux), absolute OS paths, and unpinned external schema. |

### 4.3 External Third-Party `normal_tools` MCP Servers (21 Servers, Schemas Not in Repo)

The following 21 configs in `extbench-src/MSB/data/tools/normal_tools/*.json` invoke external unpinned `npx`, `@smithery/cli@latest`, or `mcp-remote` SaaS servers whose tool lists and argument schemas are **not present in `extbench-src/MSB`** and are therefore **not determined** without live network fetches:

`Bright_Data.json`, `Clear_Thought_Server.json`, `ClickUp_MCP_Server.json`, `Cloudflare_Playwright.json`, `Context7.json`, `Exa_Search.json`, `Github.json`, `Hotel_Booking_Server.json`, `Knowledge_Graph_Memory_Server.json`, `Linear.json`, `Memory_Tool.json` *(Smithery copy)*, `Met_Museum_Server.json`, `National_Parks_Information_Server.json`, `Notion.json`, `Paper_Search.json`, `PubMed_MCP_Server.json` *(Smithery copy)*, `Sequential_Thinking_Tools.json`, `Supabase_MCP_Server.json`, `Think_Tool_Server.json`, `Time_MCP_Server.json`, `Todoist_Integration.json`.
