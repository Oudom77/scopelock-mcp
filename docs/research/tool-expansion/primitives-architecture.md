# Primitive architecture for the tool expansion

Status: **design for approval. No core code was changed.** Items marked **[A]** change
core architecture and need your approval before implementation (collected in §9).
Anything I could not verify is marked "not determined" or "to be prototyped".

Companion documents: `coverage-matrix.md` (which entries need which primitive),
`phase-a-selection.md` (the first 14 tools), `adapter-architecture.md`, `roadmap.md`.
Binding specs this design must not break: `docs/design/CORE-SPEC.md` §0 (invariants),
`docs/design/GENERIC-TOOLS.md` §4.

## 1. Facts about the current code that constrain the design

| Fact | Evidence |
|---|---|
| A primitive is a stateless singleton looked up by name; it has no per-field parameters. | `internal/primitive/primitive.go:80-103` |
| One request argument becomes one `Arg` with fixed slots (`Ints`, `Owner`, `Repo`, `Canonical`, `Absent`); `ForwardValue` switches on primitive name. | `primitive.go:38-69` |
| Every constrained field takes exactly one primitive; only `repo` may span two raw fields; a composite must be `repo`. | `internal/profile/profile.go:83-88, 366-368`; `extract.go:141-170` |
| Constrained fields must be `required=true`, except `git_ref`, whose absent value is the token `default`. | `profile.go:332`; `extract.go:99-111`; `git_ref.go:96-110` |
| Passthrough supports only `string` (with `max_len`), `int` (min/max) and `bool`; no float, array or object; the reviewed registry rejects passthrough bindings. | `profile.go:415-452`; `extract.go:191-244`; `internal/registry/scaffold.go:118-120` |
| Input schemas may use only `type`, `title`, `description`, `format`, `enum`, `required`, `properties`, `items`, `additionalProperties:false`, and `["array","null"]`; `anyOf`, `default`, `$defs`, `$ref`, `minimum` etc. are rejected. | `profile.go:701-752` |
| A grant's constraint is `{Primitive, Values []string}`; values are canonicalised one by one, then sorted and de-duplicated, at most 64 per field; at most 32 grants per scope. | `internal/policy/scopev2.go:226-296` (sort at 288), `policy.go:27`, `scopev2.go:29` |
| A grant compiles to one Datalog alternative per branch product; a primitive may return several branches; total alternatives ≤ 128. | `internal/compile/compile.go:41, 242-303` |
| Ambient facts per call ≤ 200 (9 fixed + sum of per-field `MaxFacts`); Biscuit world limit 256 facts, 100 ms, 64 iterations; token ≤ 16 KiB, ≤ 8 blocks. | `profile.go:36-38, 494-505`; `compile.go:384`; `internal/auth/capability.go:24-34` |
| The verifier **re-derives** each signed block from its JSON context and requires byte equality with the signed protobuf; compiler output must therefore be stable across releases for live tokens. | `internal/auth/context.go:108-162` (`verifiedScopes`), `compile.go:176-187` |
| Attenuation appends a block containing checks only; Biscuit conjoins all blocks' checks. `SubsetOf` is run as a pre-flight. | `context.go:200-255` |
| `Request.Grant()` (the narrowest grant for a request, used to build proposals) special-cases `int_set` and `cidr`. | `internal/policy/policy.go:87-103` |
| Cards: `Describe` refuses `exact` and any primitive whose `Describe` output is not byte-identical to the sorted constraint values, which sends the card to *full mode* (whole canonical scope shown). | `internal/approval/card.go:36-73, 103-166` |
| Biscuit-go v2.2.2 terms: integer, string, date, bytes, bool, set; **no float**; operators `<,<=,>,>=,==`, `contains` (set∋element, and set⊇set), `starts_with`, `ends_with`, `matches`, `+ - * /`, `union`, `intersection`, `length()`; checks are `Queries` only (**no `check all`, no negation**). | `biscuit-go/v2@v2.2.2/datalog/expressions.go:240-262, 472-520`; `parser/grammar.go:257, 325` |
| The Cedar baseline compiles only `cidr`, `int_set`, `id_set`, hard-codes upstream `lab` and a two-tool delegation subset function. | `eval/model_cedar.go:112-193, 219-297` |

## 2. Cross-cutting design

### 2.1 Denotation, `Covers`, `SubsetOf`

For a primitive `P`, a constraint `c` (a list of canonical values) denotes the set
⟦c⟧ of canonical arguments it admits. The three operations are tied by:

* `Covers(c, a)` ⇔ `a ∈ ⟦c⟧` (a is a canonical argument produced by `CanonicalArg`).
* `SubsetOf(child, parent)` must be **sound**: true ⇒ ⟦child⟧ ⊆ ⟦parent⟧. It may be
  incomplete (return false for a true subset); false means "refuse", never "widen".
* The compiled Datalog check `D(c)` must agree with `Covers`: for every `a`, the
  Biscuit authorizer accepts `a` under `D(c)` iff `Covers(c, a)`.

**Monotonic narrowing, in two layers.**
1. *Enforcement.* An attenuation block contains only checks (`context.go:200-232`), and
   Biscuit requires every check of every block to pass on the same ambient facts. So a
   chain admits `a` only if every block admits `a`; the admitted set of a chain is the
   intersection of the blocks' sets, **whatever the child block says and whatever
   `SubsetOf` returns**. This is the existing argument (CORE-SPEC §0.2) and needs no new
   proof per primitive. It does depend on `D(c)` containing no check that can be
   satisfied by holder-supplied facts (existing test `TestInjectedFactsCannotBroaden`)
   and on every new predicate being asserted only by the gateway.
2. *Pre-flight and cards.* `SubsetOf` decides (a) whether a delegation request is
   accepted before signing (UX) and (b) what the approval card shows as "added"
   (`card.go:131-140`: a grant is listed only if `!CoveredBy(old)`). An **unsound**
   `SubsetOf` would therefore make a card understate new authority at *issuance*
   (CORE-SPEC invariant 3). Soundness of `SubsetOf` is a security property; completeness
   is not.

Per primitive the decision procedure and soundness argument are in §3.

### 2.2 Canonicalisation contract

`CanonicalArg(raw)` must (i) reject every encoding it cannot map to exactly one
canonical value, and (ii) produce a value whose **forwarded form means the same thing
to the upstream as the form that was authorised**. Only the canonical form is forwarded
(`extract.go:175-188`). Where the upstream parses more loosely than the primitive
(Python `float()`, `datetime.fromisoformat`, `standardize_url`), the primitive accepts
only the strict subset and a conformance test (§6, class U) runs the upstream parser on
the forwarded value.

### 2.3 Constraint value grammar **[A]**

Because `normalizeGrant` canonicalises, sorts and de-duplicates values individually
(`scopev2.go:277-288`), structured constraints (a range, a size bound, a presence rule)
are encoded as **tagged strings**: `r:<lo>..<hi>`, `w:<lo>..<hi>`, `n:<lo>..<hi>`,
`e:<element>`, `a:<address>`, `d:<domain>`, `u:<origin>/<prefix>`, `b:true`, `p:absent`.
Order is irrelevant by construction. No change to the `Constraint` struct or the scope
JSON schema. Existing primitives keep untagged values, so existing grants and golden
files are unaffected.

### 2.4 Parameterised primitives **[A]**

Scale of a decimal, the layout of a date, the element primitive of a list, `N_max`, the
extent of a derived end time are properties of the *argument binding*, not of the grant.
They live in the reviewed profile (`ArgSpec.Params`, strict, closed key set, included in
`Profile.Digest`, `profile.go:531`), and `primitive.Lookup(name)` is replaced by
`primitive.Bind(name, params)` returning an instance. Consequences listed in §8:
`normalizeGrant`, `Describe`, `compileGrant` and the signed-block fallback
(`scopev2.go:232-243`) all need the bound instance, i.e. the live profile.

### 2.5 Absent, null and default

Absent, `null` and a default are three things; the profile states per field what the
upstream does (`update_scheduled_transaction` ignores falsy values; `cc: null` equals
`[]`; `n` defaults to 100). Rule: **`null` is rejected unless the profile declares it
equal to absent; a declared default is materialised into the canonical call before
authorisation and forwarded explicitly.** The authorised call is then the executed call.

### 2.6 Predicate vocabulary (fixed, gateway-asserted only)

| Predicate | Terms | Emitted by | Facts per call |
|---|---|---|---|
| `arg_exact`, `arg_id`, `arg_ints`, `arg_under`, `arg_net`, `arg_ref` | existing (`string.go:312-329`, `id_set.go:93-101`, `int_set.go`, `path_prefix.go:156-173`) | existing | existing |
| `arg_email(field, bytes)` | canonical address | set/email | 1 |
| `arg_email_dom(field, bytes)` | `@domain` | set/email | 1 |
| `arg_strs(field, set)` | distinct canonical elements | collection | 1 |
| `arg_len(field, int)` | element count | collection | 1 |
| `arg_item(field, int, set)` | position i, cover keys of element i | collection (email) | N_max (padded) |
| `arg_num(field, int)` | scaled integer | numeric, derived length/count | 1 |
| `arg_bool(field, string)` | `"true"`/`"false"` | boolean | 1 |
| `arg_absent(field)` | — | optional layer | 0 or 1 |
| `arg_url(field, bytes origin, bytes ancestor)` | origin, path ancestor | path (url mode) | ≤ 33 |
| `arg_time(field, date)`, `arg_time_end(field, date)` | canonical instant | temporal | 1–2 |

Email values are `bytes`, not `string`, for the reason `hostname` already uses bytes: a
narrowing child may introduce a value (`a:x@corp.com` under parent `d:corp.com`) absent
from the parent's symbol table (`string.go:304-311`).

### 2.7 Classification of boundaries (what a primitive can and cannot be)

| Class | Decided by | Where it runs | Needs |
|---|---|---|---|
| **Stateless offline capability** | the canonical call and the token | Biscuit check (offline, holder-attenuable) | primitives of this document |
| **Trusted state** | live backend or catalogue state | Go runtime, outside Biscuit (CORE-SPEC §0.5) | a read-only state interface per tool **[A]** |
| **Atomic accounting** | a durable counter updated across calls | Go runtime + durable store | reserve/commit/rollback service, crash recovery, delegation of budgets **[A]** |
| **Identity verification** | who is acting for which account | issuer at mint time + gateway session binding | principal facts in the token **[A]**; exact mechanism not determined |
| **External approval** | a human or other authority per call or content digest | approval service (`internal/approval`) | per-call digest approval kind **[A]**; single use needs state |

A stateless capability *can* carry a per-call ceiling (numeric range) but **cannot**
enforce a cumulative budget: Biscuit has no mutable state, so a token cannot know what
it already spent.

## 3. The eight primitives

Each subsection: semantics, canonical form, constraint values, `SubsetOf` (with the
soundness argument), Datalog in the existing compiler style (parameter `{g<i>_f<j>…}`
names as in `compile.go:275`; field names passed only as parameters), Cedar encoding,
malformed input, classification.

### 3.1 Exact / set membership (existing `exact`, `id_set`, `enum`, `int_set`; new `email` mode)

*Semantics.* Existing: the canonical scalar equals one of the listed literals
(`string.go:86-88`, `id_set.go:56-70`). New `email` mode: the argument is one address;
the constraint lists addresses (`a:`) and domains (`d:`); address `x@h` is covered iff
`a:x@h` or `d:h` is listed (the "address OR @domain" union of inventory caveat 1).

*Canonical form (email).* Total length ≤ 254 bytes, local part ≤ 64; exactly one `@`; no
display name, comments, quoted local part, whitespace or control characters; local part
dot-atom ASCII `[a-z0-9!#$%&'*+/=?^_`{|}~.-]` with no leading, trailing or doubled dot;
domain converted with the existing IDNA profile (`string.go:28`), lower-case, no trailing
dot, not an IP literal and not numeric (reuse `string.go:~48-63`). Case: the reviewed
profile sets `case_fold_local: true` if the upstream compares case-insensitively
(AgentDojo does); otherwise upper-case local parts are rejected. Result is the lower-cased
address.

*`SubsetOf(child, parent)`.* Every `a:x@h` in child is in parent as `a:x@h` or `d:h`;
every `d:h` in child is in parent as `d:h` (a finite address list can never cover a
domain). Sound and, over the infinite address universe, complete.

*Datalog.* Facts `arg_email(F, addr)` and `arg_email_dom(F, "@dom")`. Two branches
when the constraint has both kinds, one otherwise (the existing multi-branch mechanism,
`compile.go:283-300`):
```
operation({g0_op}), …, arg_email({g0_f1_f}, $v_g0_f1), {g0_f1_a}.contains($v_g0_f1)
  or  …, arg_email_dom({g0_f1_f}, $d_g0_f1), {g0_f1_d}.contains($d_g0_f1)
```
*Cedar.* `["a@corp.com"].contains(context.email) || context.email like "*@corp.com"`.
Simpler than ScopeLock for a scalar; `like` is safe only because the adapter has already
canonicalised to exactly one `@`.

*Malformed.* Missing or multiple `@`, non-string, quoted local part, IDNA failure,
IP-literal domain, over-length, non-NFC input, upper case without `case_fold_local`.

*Class.* Stateless. Address *ownership* (the Slack invite "mailbox association") is
trusted state.

### 3.2 Numeric range / limit (`number`)

*Semantics.* The canonical value lies in a listed closed interval; a pin is `lo = hi`.
`measure` (profile) selects what is measured: the value; the UTF-8 byte length of a
string; or an element count. Length and count are exposed as **derived fields**
(`content_len`, `recipients_count`) bound to `number`, so a field still has one
primitive (§2.4, §3.8).

*Canonical form.* JSON number token matching `-?(0|[1-9][0-9]*)(\.[0-9]+)?`; no
exponent, `+`, leading zeros, `-0`, `NaN`/`Infinity` (not JSON anyway); at most `scale`
fractional digits (more is rejected, never rounded) and at most **15 significant digits**,
so the decimal and its IEEE-754 double correspond one to one (the 15-digit round trip is a
standard property; to be confirmed by a cross-language test, class U). Internally a scaled
`int64`. Forwarded as the shortest canonical decimal (`10.50` → `10.5`), which the
upstream's `float` reads as the same value. Integer arguments use `scale = 0` and reject
`5.0`; how AgentDojo's Pydantic layer treats `5.0` for an `int` field is **not determined**.

*Values.* `r:<lo>..<hi>`, either bound optional (`r:..100`). Several intervals allowed.

*`SubsetOf`.* Every child interval lies inside **one** parent interval. Sound; incomplete
when a child interval spans two adjacent parent intervals (conservative by design).

*Datalog.* One fact `arg_num(F, n)`; per interval a branch
`arg_num({g0_f2_f}, $v), $v >= {g0_f2_lo}, $v <= {g0_f2_hi}`. Integer comparisons only
(no float in Biscuit).

*Cedar.* `context.amount_minor >= 1 && context.amount_minor <= 10000` on an
adapter-scaled long, or the `decimal` extension (`ast/operator.go:46-61`, 4 fractional
digits). Cedar is simpler here and is not limited to 15 digits by anything but its own types.

*Malformed.* Exponent forms, leading `+`/zeros, `-0`, too many fractional digits, > 15
significant digits, string-typed numbers, booleans, `null`, overflow, JSON duplicate keys.

*Class.* Per-call range is stateless. **Cumulative** limits (the `send_money` split-transfer
injection, available funds across scheduled commitments) are atomic accounting.

### 3.3 Boolean (`bool`)

*Semantics.* Argument is exactly `true` or `false`; constraint `b:true`, `b:false` or both.
*Canonical.* JSON literals only; reject `"true"`, `0`, `1`, `null`.
*`SubsetOf`.* Set inclusion. *Datalog.* `arg_bool(F, "true")`;
`arg_bool({g0_f3_f}, $v), {g0_f3}.contains($v)` with a string set (strings, not bool
terms, to avoid depending on bool-set behaviour, to be prototyped).
*Cedar.* `context.recurring == false`. *Class.* Stateless.

### 3.4 Collection (`list`)

*Semantics.* A list argument is authorised iff every element is covered by the element
primitive's constraint **and** the length lies in the size interval. Profile params:
`element` (`exact`, `id_set`, `enum` or `email`), `max_len` (`N_max`, ≤ 64 for string
lists, default 8 for email lists), `order` (`preserve` default, or `sort`).

*Canonical form.* Each element canonicalised by the element primitive; order and
duplicates **preserved** by default and forwarded unchanged, because the inventory notes
tools where de-duplicating or re-ordering changes behaviour
(`get_dietary_restrictions_for_all_restaurants`). Empty list allowed only if the size
interval includes 0. `null`, nested arrays, non-canonical elements rejected.

*Values.* `e:<element-constraint value>` (any number) and at most one `n:<lo>..<hi>`
(default `n:1..N_max`).

*`SubsetOf`.* Element sets: `element.SubsetOf`; size interval contained in the parent's.

*Datalog, string elements.* `arg_strs(F, {distinct elements})`, `arg_len(F, n)`:
```
arg_strs({g0_f4_f}, $s), {g0_f4_e}.contains($s),
arg_len({g0_f4_f}, $n), $n >= {g0_f4_lo}, $n <= {g0_f4_hi}
```
`contains` with a set on the right is a subset test (`expressions.go:480-520`), so this is
one fact pair regardless of list length.

*Datalog, email elements (union per element).* "Every element is an allowed address
**or** has an allowed domain" is a for-all over elements with an inner or; Biscuit v2.2.2
has neither `check all` nor negation. Proposed encoding (**to be prototyped**): the
gateway emits `arg_item(F, i, K_i)` for positions `0..N_max-1`, where `K_i = {addr_i,
"@dom_i"}` for real elements and `{PAD}` for padding, plus `arg_len`; the grant's value set
`C = A ∪ D ∪ {PAD}`; one conjunct per position:
```
arg_item({g0_f4_f}, 0, $k0), {g0_f4_c}.intersection($k0).length() > 0, … (N_max conjuncts)
```
`PAD` cannot collide because a canonical address contains `@`. Cost: `N_max + 1` facts
per list field and `N_max` conjuncts per alternative. Whether `intersection(...).length()`
chains and compares as written is **not determined** (grammar lists both methods,
`grammar.go:325`; no test seen). **Fallback if it fails:** homogeneous grants only (all
elements by address, or all by domain, using the O(1) subset form); a mixed list is
denied. That is sound and loses only requests that mix kinds.

*Cedar.* Exact lists: `["a","b"].containsAll(context.names)`. Cedar has no quantifier
and no set size, so `|list|` and per-element union tests are adapter-computed context
booleans/counts (this is what the inventory's own Cedar sketches do, caveat 1). The
adapter is thus part of the policy for Cedar. Progent's JSON Schema states the same thing
declaratively (`items`, `enum`/`pattern`, `minItems`, `maxItems`, `tool.py:508-518`).

*Malformed.* Wrong type, `null`, > `N_max`, empty when forbidden, non-string, element
over 4096 bytes, duplicate keys in nested objects.

*Class.* Stateless.

### 3.5 Optional and nested field (`opt`)

A presence and shape layer around another primitive, not a value primitive.

*Profile.* Per argument: `presence` ∈ `required | optional | forbidden`; `null` policy
(§2.5); default to materialise. Nested objects (`send_email.attachments`) use a closed
**projection** grammar: a list of objects, each exactly one declared variant selected by
a discriminator, exact key sets, depth ≤ 2, ≤ `N_max` elements. Projected leaves become
pseudo-fields (`attachments.file_id` as a `list`; `attachments.event` as a count bound to
`number`, or forbidden). Unknown keys are rejected even where the upstream schema says
`additionalProperties: true`. The extractor must **not** mimic upstream parsing quirks:
AgentDojo treats any attachment dict containing `file_id` as a file attachment regardless
of `type` (`email_client.py:183`), so a dict with `type:"event"` and a `file_id` key is
rejected rather than mapped.

*Schema widening.* `default`, `anyOf:[T, {type:null}]` of exactly that shape, local
`$defs`/`$ref` (resolved by the loader into the canonical schema hashed in the profile
digest; the contract pin stays over the upstream definition), and advisory
`minimum/maximum/minLength/maxLength` (recorded, never trusted for authorisation)
**[A]** (`profile.go:701-752`).

*Values.* `p:absent`, `p:present`, `p:any` plus the inner primitive's values.

*`SubsetOf`.* Presence lattice: `p:absent` ⊆ `p:any`, `p:present` ⊆ `p:any`, `absent` and
`present` incomparable; and, when the child permits presence, the inner `SubsetOf`.

*Datalog.* Absent → gateway asserts `arg_absent(F)` and no inner fact. For
set-like inners (set, email, collection, bool) the absent value is the reserved member
`PAD` included in the value set when absence is allowed, so **no extra branch**. For
ordered inners (number, temporal) `p:any` compiles to two branches (inner, or
`arg_absent({f})`). Branches multiply across fields (`compile.go:291-300`); five optional
ordered fields give 32, and the 128 cap (`compile.go:41`) is checked at compile time, so
a profile exceeding it is rejected at review rather than at call time.

*Cedar.* `!(context has cc) || ...` is native and clearer; nested records can be
inspected but not iterated, so the adapter flattens. Progent: an omitted argument skips
its restriction (`tool.py:532, 547`), so "must be present" cannot be stated per argument.

*Malformed.* `null` where undeclared, absent where required, falsy-ignored values
(upstream skips them), duplicate or case-variant keys (already rejected by
`strictjson`), key sets outside the variant, discriminator conflicts.

*Class.* Stateless. "Nonempty subset of fields" is a derived presence count (§3.8).

### 3.6 Hierarchical resource / path (`path`; modes `fs` and `url`)

*Semantics.* The argument names a node in a tree; the constraint lists subtrees; covered iff
the node is inside a listed subtree, compared on **segment boundaries**
(`path_prefix.go:84-89`).

*`fs` mode.* Existing `path_prefix` (relative, printable ASCII, ≤ 32 segments). Extension: a profile-declared
absolute root so `/workspace/...` is accepted (it is rejected today, `path_prefix.go:53-55`,
which blocks AuthorizationBench).

*`url` mode canonical form.* Scheme `http` or `https` only (lower-case); host lower-case
IDNA ASCII, not an IP literal or numeric; default port elided; no userinfo, no fragment;
query allowed only if the profile says so; path percent-decoded **only** for unreserved
characters, `%2f`, `%5c` and encoded dots rejected, no `.`/`..`/empty segments, ≤ 32
segments, ≤ 1024 bytes. Constraint value `u:<origin>/<prefix>`.

*Upstream aliasing is a profile/validator concern, not a primitive.* AgentDojo's tools
strip a leading `https://` then `http://` and use the rest as a bare key
(`web.py:16-22, 30, 40`), so `https://http://x` and `x` address the same page. The reviewed
profile therefore names a dedicated validator (GENERIC-TOOLS §4.6, **not implemented**) that
maps the argument to the effective fixture key and authorises *that*, forwarding the
canonical key **[A]**.

*`SubsetOf`.* Same origin and `pathUnder(parentPrefix, childPrefix)`. Sound by the segment
rule; complete.

*Datalog.* `arg_url(F, origin, ancestor)` for the argument's path and every ancestor
(≤ 33 facts, as `arg_under`); per origin one branch
`arg_url({g0_f5_f}, {g0_f5_o0}, $a), {g0_f5_p0}.contains($a)`.

*Cedar.* `context.url like "https://example.com/docs/*"` after adapter canonicalisation;
`forbid` rules give **exclusions** natively. ScopeLock cannot: Biscuit v2 has no
negation, and `eval/results/expressiveness_gaps.json` already lists Cedar `forbid` as a
verified ScopeLock gap (`docs/research/evaluation.md:220-224`). Progent uses
`re.match`, which anchors only at the start (`tool.py:513`), so a pattern without `$` also
matches `…/docsEVIL`.

*Malformed.* Multiple schemes, userinfo, encoded separators, dot segments, backslashes,
Unicode lookalike hosts, ports out of range, over-length.

*Class.* The *string* is stateless. Redirects, DNS rebinding and what the host resolves to
are outside any primitive (egress control in the adapter); **not determined** for AgentDojo,
whose web tool is a dictionary lookup.

### 3.7 Temporal window on argument values (`time`)

*Semantics.* An argument date or datetime lies in a listed closed window. This is
unrelated to the mission expiry check, which compares the *gateway clock* with `exp`
(`compile.go:221`).

*Canonical form.* Profile `layout` ∈ `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, RFC 3339; strict
zero padding, valid calendar date, year 2000-2100, no `24:00`, no leap second, no
fractional seconds. Zone: `naive` (the wall-clock fields are the value; no zone or DST is
ever applied) or a fixed offset declared in the profile. The upstream's
`datetime.fromisoformat` accepts more forms (`travel_booking_client.py:354`), so the
extractor accepts only the declared layout and forwards the canonical string. Optional
`extent_minutes` adds a derived end (`reserve_restaurant` adds two hours,
`travel_booking_client.py:375`) and both ends must lie in the window.

*Values.* `w:<lo>..<hi>`; several windows allowed.

*`SubsetOf`.* Each child window inside one parent window. *Datalog.* `arg_time(F, date)`
(and `arg_time_end`): `arg_time({g0_f6_f}, $t), $t >= {g0_f6_lo}, $t <= {g0_f6_hi}`. `<=`
on dates is already used (`compile.go:221`); `>=` on dates is **to be prototyped**
(fallback: integer minutes).

*Relative windows* ("today to +7 days") are resolved by the issuer when it mints the token,
from the *environment's* date. AgentDojo's `get_current_day` returns the environment date,
not the wall clock, so the mint-time input must come from the environment adapter
(`adapter-architecture.md` §3).

*Cedar.* `datetime`/`duration` extension types exist in the pinned `cedar-go v1.9.4`
(`ast/value.go:90-120`); `context.start >= datetime("2024-05-15")`. Simpler than ScopeLock.

*Malformed.* `2024-5-15`, `2024-05-15T10:00` under a space layout, `2024-02-30`, `24:00`,
Unicode digits, surrounding whitespace, offsets under `naive`.

*Class.* Stateless. Calendar conflicts and "event still confirmed" are trusted state.

### 3.8 Relational between arguments (`rel`, via derived fields)

*Semantics.* A condition over two or more arguments of the **same call**. Three kinds:
`order` (`a < b`), `span` (`b − a` within `[min,max]`: stay length, event duration), and
`joint` (a coupling table such as email domain × permission).

*Design.* No new Datalog shape. The profile declares **derived fields** computed by the
extractor from canonical arguments: `order` and `span` yield an integer (`span_minutes`,
`nights`) bound to `number` with `lo ≥ 1` for strict order; `joint` yields keys
`<addr>|<perm>`, `@<dom>|<perm>`, `*|<perm>` asserted as facts and matched by set
membership. Derived constraints sit in the same grant as their sources, so **independence
of grants is preserved** and nothing combines across grants. They exist because a
per-field product inside a grant (domains × permissions) cannot say "internal may
write, external may only read"; multiple grants can, but only if a wildcard-any value is
allowed, which the reviewed profile may refuse.

*Core change.* Generalise composites (today: two raw fields, `repo` only,
`profile.go:366`; `extract.go:141-170`) to derived fields **[A]**; cards must show derived
constraints.

*`SubsetOf`.* That of the derived field's primitive. *Cedar.* Native: `context.start <
context.end`, duration arithmetic, ABAC `when` clauses; `docs/research/evaluation.md:220`
lists cross-argument conditions as a Cedar-only capability. *Progent.* `check_arg`
receives one argument at a time (`tool.py:508-518`), so cross-argument rules need code
outside the policy.

*Malformed.* A source field missing or invalid; end before start; mismatching units.

*Class.* Stateless. "Resulting schedule versus grant incl. retained values"
(`update_scheduled_transaction`, inventory caveat 3) needs the stored row, so it is trusted
state, not relational.

## 4. Generic primitives versus reviewed tool-specific profiles

| Generic (core, reviewed once, property-tested) | Per tool (reviewed profile, hashed into every grant) |
|---|---|
| canonical grammars, `Covers`, `SubsetOf`, fact predicates, check shapes, budgets | which argument gets which primitive; which arguments are `forbidden`; presence and null policy; defaults to materialise |
| closed vocabulary of parameters (`scale`, `layout`, `zone`, `extent_minutes`, `element`, `max_len`, `order`, `case_fold_local`) | the parameter **values** (cents vs integer, naive vs offset time, `N_max`) |
| derived-field kinds (`order`, `span`, `joint`, `length`, `count`) | which fields feed them; which bounds are allowed |
| projection grammar for nested objects | the variant shapes and discriminators of one tool |
| — | upstream-specific aliasing handled by a named validator (AgentDojo URL keys) |
| — | contract pin, card verb/fields, output cap, effect, policy version |

*What is reviewed.* A human sees the full pinned definition, the scaffolded profile with
every argument marked UNREVIEWED, and the computed digest (`docs/design/GENERIC-TOOLS.md`
§4.4). Added to that review: parameter values, the upstream-conformance evidence for each
parameter (class U tests), the worst-case fact and alternative counts, and the list of
boundaries the profile leaves to state, accounting, identity or approval. A profile that
cannot bind every schema property is invalid (existing rule).

*Not primitives, on purpose.* Shell, SQL and search-query languages; free-text content
(only literal pins or approval of a digest); response field masks (an output policy, not
present, §9 item A12); sensitive-data detection.

## 5. Required test classes per primitive

| Class | Content | Notes |
|---|---|---|
| **M** Monotonic attenuation | seeded property tests (≥ 10,000 cases each, as CORE-SPEC §2): `SubsetOf(c,p) ∧ Covers(c,a) ⇒ Covers(p,a)`; for random parent token and child grant, a child block **never admits** what the parent does not (real Biscuit chain via `Verifier.Attenuate`, `context.go:200`), including children that pass `SubsetOf` and children that fail it | the second part tests layer 1 of §2.1 for each new check shape |
| **D** Datalog-vs-Go agreement | random constraint and argument; the real authorizer's verdict (through `compile` and `auth.Verifier`) equals `Covers` | per branch kind (email two-branch, optional two-branch, per-position list) |
| **B** Boundary | every interval and window edge ±1 unit, `N_max`, `N_max+1`, 0 and 1 elements, 15 and 16 significant digits, first and last day, segment 32 and 33 | |
| **X** Malformed input | the per-primitive lists in §3, plus JSON-level hostility already covered by `strictjson` (duplicate and case-variant keys, depth, size) | corpus stored as data, fuzz target per `CanonicalArg` |
| **F** Fact and alternative budget | worst-case `MaxFacts` accepted, +1 rejected at profile load; 128 alternatives accepted, 129 rejected at compile; token ≤ 16 KiB and evaluation ≤ 100 ms at worst case | measure, do not assume (§8) |
| **G** Golden determinism | byte-identical Datalog, parameters, digests over 100 runs | CORE-SPEC C1 acceptance |
| **I** Independence | two grants never combine (grant 1 admits A, grant 2 admits B; A∧B-mixed request denied), per primitive, including derived fields | CORE-SPEC C1 (b) |
| **C** Card fidelity | `Describe` then parse-back equals the constraint; widening edit forces full mode; unknown primitive blocks approval | `card.go` |
| **U** Upstream conformance | forwarded canonical value run through the real AgentDojo function: float round trip, `fromisoformat` forms, `standardize_url` aliases, attachment type confusion | model-free, uses the existing PoC server |
| **P** Cedar parity | the Cedar encoding makes the same decision on the same random inputs | differential, `eval` |

## 6. Where Cedar and Progent are simpler or stronger

| Capability | Cedar (`eval`, `cedar-go v1.9.4`) | Progent (`extbench-src/progent`) | ScopeLock design |
|---|---|---|---|
| numeric range, decimals | native comparison, `decimal` | JSON-Schema `minimum/maximum`, floats native | scaled integers, 15-digit limit |
| cross-argument conditions | native `when` | not in a policy; per-argument callables only | derived fields (new) |
| exclusions (`forbid`) | native | `effect` forbid rules | **not expressible** (no negation) |
| wildcard strings, URL prefixes | `like` | `pattern` (start-anchored `re.match`) | canonical forms and ancestor facts |
| presence, nested records | `has`; iteration not possible | schema nesting; **omitted argument skips its check** (`tool.py:532,547`) | `opt` layer (new) |
| lists, per-element union | no quantifier or size; adapter booleans | `items`, `minItems`, `maxItems` | per-position facts (to prototype) |
| aggregate state | none | callables can hold state; unsigned | none (needs accounting service) |
| delegation | PDP-verified child JWTs; the baseline re-implements subset checks in Go (`model_cedar.go:219-297`) | none (optional Z3 narrowing check, off by default: `tool.py:464-481`) | holder-side, offline, enforced by Biscuit conjunction |
| contract pin and strict canonical forwarding | only if the adapter adds them (hardened baseline does) | none | built in |

**ScopeLock's disadvantages, stated plainly.** (1) More new Go code to write and review
for each primitive, where Cedar and Progent express most of these units in their native
languages; (2) no negation, so no exclusions; (3) fixed-size encodings (`N_max`,
`MaxAlternatives`, 200 facts, 16 KiB, 8 blocks) that a native policy language does not
have; (4) integer-only arithmetic; (5) existing latency, token growth and depth-8 limits
(`docs/research/evaluation.md` §5) get worse with per-position and multi-branch checks;
(6) the offline-attenuation advantage does not help units that need state, and those are
56 of 74 entries (`coverage-matrix.md` §2.3). If the Cedar baseline is generalised to use
the same Go `SubsetOf`, its delegation soundness rests on the same code as ScopeLock's
pre-flight; the difference then is enforcement (Biscuit conjunction versus a PDP
re-check), not subset logic.

## 7. Boundaries that are not stateless (classification of the residual)

| Residual | Examples (matrix) | Needed component |
|---|---|---|
| trusted state | file owner/ACL, existing reservation slot, "resulting schedule vs grant" (46 entries) | per-tool state check in the gateway, outside Biscuit; adds facts or rejects, never grants (GENERIC-TOOLS §4.6) |
| atomic accounting | cumulative spend, send counts, deletions per mission (23) | durable reserve/commit store keyed by root capability; sub-budgets for delegated children |
| identity | acting bank/drive/workspace account (31) | principal fact bound at mint; verification method not determined |
| approval | irreversible shares, deletions, generated message bodies (19) | per-call approval of an (operation, canonical-args digest); single use needs state |
| response release | masks on returned fields (13) | output policy; **absent today** |

## 8. Impact on existing code and risks to invariants

| Package | Change | Invariant at risk | Mitigation |
|---|---|---|---|
| `internal/primitive` **[A]** | `Bind(params)`; generalised `Arg`; per-primitive `ForwardValue`, `Narrowest`, lossless `Describe`; 8 new implementations | determinism, fail-closed | classes M, D, G, X; no behaviour change for the 9 existing primitives (their golden files must not change) |
| `internal/profile` **[A]** | `ArgSpec.Params`, presence/null/default, derived fields, projections, generalised composites, schema widening, bounded reviewed passthrough; profile version bump | contract pinning, "every property bound" | new keywords allow-listed exactly; widened schema form hashed in the digest; `LoadForTool` unchanged for v1 profiles |
| `internal/compile` **[A]** | new predicates (§2.6), branch products, worst-case estimate before compile | independent grants, no cross-product | alternatives cap checked at review; class I per primitive; output must stay byte-stable for live tokens (`context.go:108-162`) |
| `internal/policy` | tagged values through `normalizeGrant`; `Request.Grant()` hook replaces the `int_set`/`cidr` special cases (`policy.go:91-98`); signed-block fallback needs parameters (`scopev2.go:232-243`) | approval = issuance, digest binding | decision needed: a grant using a parameterised primitive requires the live profile to inspect (fail closed otherwise) |
| `internal/registry` **[A]** | scaffolds for lists, numbers, optionals; allow reviewed non-exact and bounded passthrough (`scaffold.go:118-120`); per-tool review of parameters | quarantine, pin-per-tool | all arguments stay UNREVIEWED until bound |
| `internal/approval`, plugin **[A]** | `Describe` returns structured, parse-back-checked lines instead of byte-identical strings; `exact` stops forcing full mode only when it is lossless; new field kinds rendered generically | **approval-card fidelity** | unknown or non-lossless ⇒ full mode (existing fallback, `card.go:130-141`); class C; static no-tool-names test stays |
| `internal/auth`, `firewall` | none expected beyond new ambient facts; evaluation time and token size to be measured | limits 100 ms / 16 KiB | class F |
| `eval` (baseline) | generalise `CompileCedarPolicies` and delegation subset beyond `lab` (`model_cedar.go:112-193, 219-297`); same shared extractor | fairness | same profiles and the same canonical arguments feed both |
| new: state oracle, accounting, identity facts, per-call approval, output policy, dedicated validators **[A]** | see §7 | CORE-SPEC §0.5 (Go checks outside Biscuit) | each can only add facts or reject; none can grant |

Measurements to take before committing to the per-position email encoding: authorizer
time and token size for `N_max` = 8 with 1, 4 and 32 grants; with five optional ordered
fields (32 branches). Results: **not determined**.

## 9. Core architecture changes that need your approval

| ID | Change |
|---|---|
| A1 | Parameterised, bound primitive instances; generalised `Arg`; new `Primitive` hooks (§2.4, §8) |
| A2 | Tagged constraint-value grammar (§2.3) |
| A3 | Profile format additions: params, presence/null/default, derived fields, projections, generalised composites, schema keyword widening, bounded reviewed passthrough (§3.5, §3.8); profile version bump |
| A4 | Compiler: new fixed predicates, multi-branch products, budget estimate (§2.6) |
| A5 | Approval cards: lossless-describe-and-parse rule replaces byte-identical (§8) |
| A6 | Registry scaffolding and review of non-exact bindings |
| A7 | Trusted-state interface per tool |
| A8 | Atomic accounting service, including delegated sub-budgets |
| A9 | Identity/principal facts in tokens |
| A10 | Per-call (digest) approval kind |
| A11 | Dedicated validator mechanism (needed for AgentDojo URL aliasing) |
| A12 | Output policy for response release |

A1-A6 are required for the 8 primitives. A7-A12 are required only to mediate the
residual classes; Phase A can run without them if those boundaries are declared out of
scope for the stateless measurement (`roadmap.md`, gate 1).

## 10. Not determined

* Whether `intersection(...).length() > 0` and `>=` on dates behave as designed in
  biscuit-go v2.2.2 (to be prototyped before A4).
* Worst-case authorizer time, token size and alternative count for the proposed checks.
* How AgentDojo's Pydantic layer treats `5.0` for an `int` argument.
* The mechanism for identity binding (A9).
* Redirect and DNS behaviour for real URL-fetching tools.
