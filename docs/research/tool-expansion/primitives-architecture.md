# Primitive architecture for the tool expansion

Status: **design for approval. No core code was changed.** Items marked **[A]** change
core architecture and need your approval before implementation (collected in §9).
Anything I could not verify is marked "not determined" or "to be prototyped".

**Revision 3** answers the second review (findings 2, 3, 4, 6, 7, 9, 10, 12, 15 and 17-20). **Revision 2** answered an independent review (16 findings). Where a design could not be made
sound it is now classified *unsupported* or *not mediated* instead of being patched over:
mixed address/domain lists without the per-element encoding, physical file containment
without a backend-enforced resolver, state checks that are not atomic with the mutation,
sensitive-content detection, and substring-search result sets. Each is called out where it occurs.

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
| Biscuit-go v2.2.2 terms: integer, string, date, bytes, bool, set; **no float**; operators `<,<=,>,>=,==`, `contains` (set∋element, and set⊇set), `starts_with`, `ends_with`, `matches`, `+ - * /`, `union`, `intersection`, `length()`, and a **Boolean negation operator** `!` on expression values (`UnaryNegate`). Checks are `Queries` only: **no `check all` and no negative predicates** (no "fact absent" test, no deny rule); `!` negates a Boolean expression, not a fact pattern. | `biscuit-go/v2@v2.2.2/datalog/expressions.go:184-222, 240-262, 472-520`; `parser/grammar.go:257, 314-325, 374-378` |
| Evaluation of a check **enumerates every combination of facts matching its predicates** before the expressions run; the run deadline in `World.Run` is tested between rule applications, and `QueryRule` (used for checks) has no deadline or work bound. | `datalog/datalog.go:503-586` (enumeration), `:378-408` (deadline in `Run`), `:442-445` (`QueryRule`) |
| The existing canonicaliser re-serialises non-integer JSON numbers with `FormatFloat(f, 'g', -1, 64)`, which emits exponent notation for some values (for example `1e-05`, `1e+21`). | `internal/toolcontract/toolcontract.go:146-159` |
| `Grant.SubsetOf` and `Grant.CoveredBy` resolve primitives with the unbound `primitive.Lookup`, and drive both the approval-card diff and the adapter's grant reuse (`covered`, `grantLocked`, mutual `SubsetOf` for equality). | `internal/policy/scopev2.go:403-425`; `policy.go:105-106`; `internal/adapter/call.go:247-282` |
| The firewall records every constrained argument except `exact` ones in the audit event, and sets `BackendAttempted` from the transport; an upstream result that fails output validation or a transport error after dispatch produce `UpstreamResultDenied` / `UpstreamUnavailable`, i.e. denials that may follow an execution. | `internal/firewall/firewall.go:360-365, 526-552`; `internal/audit/audit.go:81` |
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

**`SubsetOf` is defined on the semantics that is actually enforced.** When a primitive has a
fallback encoding (for example a restricted form used because an expression does not
work), `SubsetOf` and `Describe` must be computed on the *fallback's* denotation, not on the
element-wise reading of the constraint values. Counterexample that motivates the rule
(email lists, §3.4): parent `{a:alice@one.com, d:two.com}`, child `{a:alice@one.com,
a:bob@two.com}`. Element-wise, every child value is covered by a parent value, so a naive
`SubsetOf` says yes. If the fallback only admits homogeneous lists (all by address *or* all
by domain), the parent rejects `[alice@one.com, bob@two.com]` and the child accepts it:
authority was added and the approval diff would hide it. This case is a mandatory member of
test classes M, D and C, **with a conditional expectation**:

| Encoding in force | Is the child covered by the parent? | What the card must show |
|---|---|---|
| true per-element union (§3.4, if the prototype works) | **yes**: `bob@two.com` is covered by `d:two.com`, so the child admits nothing the parent does not | nothing added |
| homogeneous-alternatives fallback | **no**: the child's address alternative `{alice, bob@two.com}` is covered by neither parent alternative | the child as added authority |

The same distinction applies to **exact-sequence** children: the request `q:["alice@one.com","bob@two.com"]`
is covered by the parent under the per-element union, and is *not* covered under the fallback (a mixed sequence is
admitted by neither homogeneous alternative). `SubsetOf` and `Describe` select the rule from the profile's recorded
encoding choice, and a profile that records no choice cannot be loaded for a list of addresses.

**Bound instances at every site.** A parameterised primitive (§2.4) may only be compared,
described, narrowed or compiled through an instance bound to the profile whose digest the
grant carries (`Grant.Profile`). Sites that must change together, because today they call
the unbound `primitive.Lookup`: `Grant.SubsetOf` and `ScopeV2.SubsetOf`
(`scopev2.go:403-429`), `Grant.CoveredBy` (`policy.go:105-106`), `Request.Grant()`
(`policy.go:87-103`), the adapter's `covered` / `grantLocked` / `narrow`
(`adapter/call.go:247-284`), the card's `Describe` and its `CoveredBy` diff
(`card.go:56-73, 131-140`), `normalizeGrant`, `compileGrant`, and `Verifier.ValidateSubset`
(`auth/context.go:200-255`). A grant whose profile digest differs from the live profile, or
whose parameters do not match, is **not covered** and **not describable**: it fails closed.

Per primitive the decision procedure and soundness argument are in §3.

### 2.2 Canonicalisation contract

`CanonicalArg(raw)` must (i) reject every encoding it cannot map to exactly one
canonical value, and (ii) produce a value whose **forwarded form means the same thing
to the upstream as the form that was authorised**. Only the canonical form is forwarded
(`extract.go:175-188`). Where the upstream parses more loosely than the primitive
(Python `float()`, `datetime.fromisoformat`, `standardize_url`), the primitive accepts
only the strict subset and a conformance test (§5, class U) runs the upstream parser on
the forwarded value. The **whole forwarding and replay path** is tested, not only the
extractor: canonical value → gateway → `toolcontract` canonicaliser → backend, and approval
card → approved digest → replayed call must produce byte-identical forwarded JSON. Any
re-serialisation step that can change the text of a forwarded value (see the exponent
behaviour recorded in §1) is either proven inert for the primitive's accepted range or
rejected at profile review.

### 2.3 Constraint value grammar and wire types **[A]**

Because `normalizeGrant` canonicalises, sorts and de-duplicates values individually
(`scopev2.go:277-288`), structured constraints (a range, a size bound, a presence rule)
are encoded as **tagged strings** `<tag>:<body>`. Order is irrelevant by construction. No
change to the `Constraint` struct or the scope JSON schema. Existing primitives keep untagged
values, so existing grants and golden files are unaffected.

**One typed wire grammar.** Every tag has a closed body grammar and exactly one term type in
Biscuit sets and facts. All string-like new terms are `bytes` (a narrowing child may introduce a
value absent from the parent's symbol table, the reason `hostname` already uses bytes,
`string.go:304-311`); numbers are `integer`; windows are `date`.

| Tag | Meaning | Body | Term in sets and facts |
|---|---|---|---|
| `r` | numeric range | `<lo>\|<hi>`, canonical scaled integers, either side may be empty | integer bounds in the compiled check |
| `w` | time window | `<lo>\|<hi>`, instants in the declared layout | `date` / integer seconds |
| `n` | size interval | `<lo>\|<hi>`, non-negative decimal integers | integer bounds |
| `e` | exact element | the whole remainder after the first colon, **opaque, never split** | `bytes` `e:<value>` |
| `a` | address | canonical address, one component | `bytes` `a:<address>` |
| `d` | domain | canonical domain, one component | `bytes` `d:<domain>` |
| `u` | URL subtree | `<host>\|<path>`, path empty for the root | `bytes` `<host>` or `<host>/<seg>/…` |
| `k` | exact effective key | `<host>\|<path>` | `bytes` `<host>[/<path>]` |
| `j` | joint key (§3.8) | `<principal>\|<perm>` with principal `<address>`, `@<domain>` or `*`; split at the **last** `\|` | `bytes` `j:<principal>\|<perm>` |
| `q` | exact ordered sequence | canonical JSON array text, **opaque**, ≤ 2,048 bytes | `bytes` (digest-free, the text itself) |
| `p` | presence | `absent`, `present` or `any` | none (own predicate `arg_pres`) |
| `b` | boolean | `true` or `false` | `string` |
| `v` | wrapper for a legacy untagged value under an optional layer | the legacy value, opaque | as the legacy primitive |
| `z` | padding position (gateway-emitted only) | empty | `bytes` `z:` |

**Disjointness and escaping rules.**

1. A field has exactly one primitive. Every value of a field bound to a new primitive carries a tag;
   untagged values exist only for the 9 existing primitives, so a tagged and an untagged value never
   share a field. A literal `p:any` in an `exact` field is just an `exact` string. **When an optional
   layer wraps a legacy primitive**, the presence rules (`p:…`) and the inner values must be
   distinguishable, so inner values are wrapped: the legacy literal `p:any` becomes `v:p:any`, and
   `p:any` alone is the presence rule. The same wrapper is used for every legacy value under `opt`.
2. Split rules: only `r`, `w`, `n`, `u`, `k`, `j` have multi-component bodies; each is split a fixed number of
   times (`j` at the last `|`). Components exclude `|` by construction: numbers and times have no `|`;
   hosts, domains and percent-encoded path segments cannot contain it (a `|` in a path is `%7C`); **the
   canonical address grammar (§3.1) rejects `|` in the local part**, so the one place the earlier draft allowed a
   conflict is closed (legal but rare RFC 5322 local parts containing `|` are rejected; documented loss).
   `e`, `q`, `v` bodies are opaque and never split.
3. Fact-side values use the same tagged strings, so a set that mixes kinds (the email union set) cannot confuse
   an address with an exact string or with padding. `z:` is only emitted for padding positions.
4. **Absence is never a member of a value set.** It has its own predicate (§2.5, §2.6).
5. Parse then re-serialise must reproduce the input; anything else is rejected.

**Round-trip fixtures** (class X; each must parse and re-serialise to itself, and be rejected where marked):

| Input | Result |
|---|---|
| `e:p:any` (list element) | element `p:any`, **not** a presence rule |
| legacy optional `exact` value `p:any` | stored as `v:p:any` |
| `e:a\|b` | element `a\|b` (not split) |
| `a:a+b@x.com`, `d:xn--bcher-kva.example` | accepted |
| address with `\|` in the local part | **rejected** at canonicalisation |
| `u:www.x.com\|/docs`, `k:www.x.com\|/docs`, root `u:www.x.com\|` | accepted; `u:www.x.com\|/docs/` rejected (empty segment) |
| `j:@corp.com\|rw`, `j:*\|r`, `j:alice@one.com\|rw` | accepted; `j:alice@one.com\|rw\|x` rejected |
| `q:["a","b\|c"]` | accepted verbatim |
| `r:\|100`, `r:-5\|5`, `w:2024-05-15\|2024-05-22` | accepted; `r:5\|-5` rejected (lo > hi) |

### 2.4 Parameterised primitives **[A]**

Scale of a decimal, the layout of a date, the element primitive of a list, `N_max`, the
extent of a derived end time, the case rule of an address are properties of the *argument
binding*, not of the grant. They live in the reviewed profile (`ArgSpec.Params`, strict,
closed key set, included in `Profile.Digest`, `profile.go:531`), and `primitive.Lookup(name)`
is replaced by `primitive.Bind(name, params)` returning an instance. **Every** comparison,
description, narrowing and compilation goes through a digest-matched bound instance
(§2.1, list of sites). Consequences listed in §8: `normalizeGrant`, `Describe`,
`compileGrant`, the adapter's grant reuse and the signed-block fallback
(`scopev2.go:232-243`) all need the live profile.

**Unknown primitives.** A primitive name that the running binary does not implement is
rejected consistently: token verification fails, `SubsetOf` returns false, `normalizeGrant`
fails, and the approval card is invalid in every mode. The card already does this before it
considers full mode: `internal/approval/card.go:112-120` returns `Card{Mode: "invalid"}` when any
constraint's primitive is unknown, and only then handles `forceFull`. This revision keeps that
behaviour and requires it to be preserved when `Describe` is rewritten (class C), so a
non-lossless description for a *known* primitive degrades to full mode while an *unknown* primitive
never does.

**Compatibility obligations (regression tests, §5 class R).** Signed-block reconstruction
still requires byte equality with the signed protobuf (`auth/context.go:108-162`), so for
every grant that a profile v1 can express the compiler's output must be byte-identical to
today's; tokens of the retired scope version stay rejected; a chain whose parent block was
compiled by an older binary and whose child block by a newer one must still verify; a changed
parameter changes the profile digest and therefore the grant's coverage.

### 2.5 Absent, null, empty, falsy and default: precedence and truth table

Absent, `null`, empty, falsy and defaulted are different things, and an optional argument needs
**disjoint typed representations** for "absent" and "present", not a sentinel inside a value set.
Per argument the reviewed profile declares:

* `presence ∈ {required, optional, forbidden}`;
* `null ∈ {reject, as_absent, as_empty}` (default `reject`);
* `empty ∈ {preserve, reject, as_absent}` for `""`, `[]`, `{}` (default `preserve`);
* `falsy ∈ {preserve, reject, as_absent}` for `0` and `false` only (default `preserve`: a valid `false` or `0` is an
  ordinary present value); `as_absent` requires a recorded evidence note that the upstream treats the value as omitted
  (`update_scheduled_transaction` skips falsy `recipient`, `amount`, … in its Python code);
* an optional `default`.

**Evaluation order** (one function, used by the Go extractor, approval replay, the card parser, the Datalog compiler and the
Cedar generator):

1. **Forbidden first.** `presence = forbidden` and the key is present (any value, `null` included) → reject.
2. **Alias mapping** on the value as sent, at most one rule per value, tested in the order `null`, then `empty`, then `falsy`
   (a `""` is empty, never falsy; `falsy` applies to numbers and booleans). `reject` rejects; `as_absent` removes the key
   (the argument becomes *omitted*); `as_empty` replaces `null` by the empty collection or string.
3. **Required and default.** Omitted (including by step 2) and `required` → reject; omitted and a default `d` → the key is set to
   `d` **explicitly**; otherwise it stays omitted.
4. **Typed validation** of the resulting value by the inner primitive.
5. **Presence state** is computed from the *result*: omitted → `"absent"`, anything else → `"present"`; value facts come from the result.

Worked case that the previous draft got wrong: default `100`, `null: as_absent`, grant `p:any` with inner `n ≤ 50`. A call with
`n: null` is mapped to omitted (step 2), then defaulted to `100` (step 3), is `"present"` with value `100`, and the inner check rejects it. It
can never take the absence branch, so the backend never applies the default behind the grant.

| As sent | Profile | Canonical call | `arg_pres` | Value facts |
|---|---|---|---|---|
| key omitted | `required` | **rejected** (3) | | |
| key omitted | `optional`, no default | stays omitted | `"absent"` | none |
| key omitted | `optional`, default `d` | key = `d` explicit | `"present"` | facts of `d` |
| `null` | `null: reject` | **rejected** (2) | | |
| `null` | `as_absent`, no default | key removed | `"absent"` | none |
| `null` | `as_absent`, default `d` | key removed, then `d` | `"present"` | facts of `d` |
| `null` | `as_empty` | `[]` or `""` | `"present"` | `arg_len = 0` / chars 0 |
| `""`, `[]`, `{}` | `empty: preserve` | itself | `"present"` | `arg_len = 0`, no `arg_strs` |
| `""`, `[]`, `{}` | `empty: reject` | **rejected** | | |
| `""`, `[]`, `{}` | `empty: as_absent` | key removed (then default, if any) | `"absent"` / `"present"` | as above |
| `0`, `false` | `falsy: preserve` | itself | `"present"` | facts of the value |
| `0`, `false` | `falsy: reject` | **rejected** | | |
| `0`, `false` | `falsy: as_absent` | key removed (then default, if any) | `"absent"` / `"present"` | as above |
| any value | `forbidden` | **rejected** (1) | | |
| any other value | | canonical value | `"present"` | facts of the value |

Constraint values: `p:absent` is satisfied iff `arg_pres = "absent"`; `p:present` iff `"present"` **and** the inner constraint accepts;
`p:any` iff either. **Incompatible profiles are rejected at load or compile time:** `default` on a field that is not `optional`;
`p:absent` in a grant for a field with a default or `required` (unsatisfiable); an alias to absent on a `required` field with no default (always
rejected); `null: as_empty` on a non-collection, non-string field; `falsy: as_absent` with no evidence note. The presence fact is a separate
predicate (`arg_pres`), never a member of an inner set, and an absent collection emits no `arg_len`: absent ≠ empty.

Compile rule: an optional field that may be absent compiles to an **explicit absence branch** (`arg_pres(F,"absent")`) alternative to the
presence branch (`arg_pres(F,"present")` plus the inner check). **Test (class D, P, C, U):** the full grid
`null × empty × falsy × default{none,d} × presence × input{omitted, null, "", [], {}, 0, false, value}`, each across the four paths
(extraction, approval replay, card parse-back, forwarding) and both engines (Biscuit and Cedar).

### 2.6 Predicate vocabulary (fixed, gateway-asserted only)

The last column is the **maximum number of ambient facts of that predicate one call can emit**, which is the `m_k` of §2.8. For existing
primitives it is read from the code, not assumed: each primitive's `MaxFacts()`.

| Predicate | Terms | Emitted by | Max facts per call (`m`) |
|---|---|---|---|
| `arg_exact`, `arg_id`, `arg_ints`, `arg_ref` | existing (`string.go:312-329`, `id_set.go:93-101`, `int_set.go`) | existing | 1 each (`MaxFacts()`: id_set 1, int_set 1, git_ref 1) |
| `arg_host` (hostname) | `bytes`: the host and each `*.suffix` | existing | **32** (`string.go:21-25, 116-135`) |
| `arg_under` | path and every ancestor | existing `path_prefix` | **33** (`maxPathSegments + 1`, `path_prefix.go:32`) |
| `arg_net` | every masked prefix of the address | existing `cidr` | **129** (IPv6; 33 for IPv4) (`cidr.go:33, 175-197`) |
| `arg_repo` | existing | existing | 2 (`repo.go:26`) |
| `arg_pres(field, string)` | `"absent"` or `"present"` | optional layer | 1 per optional field |
| `arg_email(field, bytes)` | `a:<canonical address>` | set/email (scalar) | 1 |
| `arg_email_dom(field, bytes)` | `d:<domain>` | set/email (scalar) | 1 |
| `arg_strs(field, set)` | distinct tagged elements | collection | 1 (0 for an empty list) |
| `arg_len(field, int)` | element count | collection | 1 |
| `arg_seq(field, bytes)` | the canonical JSON array of the sequence | collection (`q:` constraints) | 1 |
| `arg_item(field, int, set)` | position `i` (a constant in the check), `{a:addr, d:domain}` for a real element, `{z:}` for padding | collection (email) | `N_max` facts, but each atom matches **1** (the position is a constant) |
| `arg_num(field, int)` | scaled integer | numeric, derived length/count | 1 |
| `arg_bool(field, string)` | `"true"`/`"false"` | boolean | 1 |
| `arg_url(field, set)` | the set of the path and all its ancestor paths, each `<host>[/<seg>…]` | path (url, subtree) | 1 |
| `arg_key(field, bytes)` | the validator's effective key `<host>[/<path>]` | path (url, exact key) | 1 |
| `arg_joint(field, set)` | the derived joint keys of the call (§3.8) | relational (joint) | 1 |
| `arg_time(field, date)`, `arg_time_end(field, date)` | canonical instant (seconds resolution) | temporal | 1–2 |

**Facts budget.** A list field emits `arg_strs`, `arg_len` **and** `arg_seq` (3 facts, plus `N_max` position facts for an email list), because
one call may be checked against grants of either form; all of them are charged against the 200-fact ambient budget whether or not a given grant
uses them. The new predicates are set-valued on purpose; the existing ones keep per-ancestor and per-prefix facts because changing them would
change the bytes of already issued tokens (§2.4, class R).

### 2.7 Classification of boundaries (what a primitive can and cannot be)

| Class | Decided by | Where it runs | Needs |
|---|---|---|---|
| **Stateless offline capability** | the canonical call and the token | Biscuit check (offline, holder-attenuable) | primitives of this document |
| **Trusted state** | live backend or catalogue state | backend adapter, **atomically with the mutation** (§7) | authenticated resource versions; conditional execution or one transaction per check-and-mutate **[A]** |
| **Atomic accounting** | a durable counter updated across calls | Go runtime + durable store | reserve/commit/rollback service, crash recovery, delegation of budgets **[A]** |
| **Identity verification** | who is acting for which account | issuer at mint time + gateway session binding | principal facts in the token **[A]**; exact mechanism not determined |
| **External approval** | a human or other authority per call or content digest | approval service (`internal/approval`) | per-call digest approval bound to principal, operation, profile, contract, arguments and state version **[A]**; single use needs state |

A stateless capability *can* carry a per-call ceiling (numeric range) but **cannot**
enforce a cumulative budget: Biscuit has no mutable state, so a token cannot know what
it already spent. A "read the state, then dispatch" sequence does **not** enforce a trusted-state
boundary: the state can change between the read and the dispatch, and some reader tools
mutate state themselves (`get_unread_emails` marks mail read before any response mask can
run). §7 states what is required instead and which boundaries are therefore *not mediated*.

### 2.8 Evaluation cost bound **[A]**

Fact and alternative counts do not bound the work of a check. The pinned library tries every combination of facts that match a check's
predicates and only then evaluates the expressions (§1). For a check with predicate atoms `k = 1..K` that can match `m_k` facts each, the work is about
`F · Π m_k` (F = facts scanned) per alternative and per block. **Maxima come from the actual predicates (§2.6), not from a single
assumed value:** a hostname field contributes 32, a `path_prefix` field 33, an IPv6 `cidr` field 129, and the new set-valued predicates 1.

Worked counterexamples:

* Five `path_prefix` fields: `33^5 = 39,135,393` combinations, 5 × 33 + 9 = 174 facts, inside the 200-fact budget.
* One IPv6 `cidr` field and one `path_prefix` field: 9 + 129 + 33 = **171** facts (inside the budget) and `129 × 33 =` **4,257** combinations, above the
  draft limit of 4,096. An earlier draft charged `arg_net` as 1 and would have admitted it.

The 100 ms deadline does not save this: it is checked between rule applications, not inside `QueryRule` (§1).

Rules (all enforced **before any evaluation**, at profile load, grant compile, delegation pre-flight and token verification, so a malicious or buggy issuer
cannot create an expensive token):

1. **Charge by predicate.** `W(alt) = Π m_k` over the atoms of the alternative, with `m_k` from the table of §2.6 (for joint or multi-field
   alternatives, every atom, including `arg_pres`, counts). New predicates are designed so each atom matches one fact.
2. **Total work across everything the authorizer evaluates:** `W_total = P · Σ_blocks Σ_grants Σ_alt W(alt)`, where `P` is the number of authorizer passes per call. The code
   has one `Authorize()` call site (`internal/auth/capability.go:185`); any further pass (the delegation pre-flight, an adapter pre-check) is added to `P`
   and `P` is part of the reviewed profile record. A request is checked against **all** grants of a capability, so the sum is over all grants, not the matching one.
3. **Checked arithmetic.** Products and sums are computed in saturating `uint64` (or with overflow checks); overflow is rejection, never wrap-around.
4. **Limits** (placeholders, to be set from measurement, **not determined**): `W(alt) ≤ 4,096`, `W_total ≤ 65,536`; compiled bytes ≤ the token limit (16 KiB,
   `capability.go:24-34`); expression nodes per check ≤ a fixed cap. The profile loader rejects a profile whose worst-case grant exceeds `W(alt)`; the compiler
   rejects a grant that does; `Verifier.Attenuate` and `ValidateSubset` reject a child whose chain total exceeds `W_total`; token verification re-checks all of it.
5. **Bounded execution mechanism [A13], one choice:** a **deadline check inside the enumeration loop** (a small vendored patch to `Rule.Apply` that tests the clock
   every N combinations and returns an error, which is a deny). Chosen over an isolated worker because it needs no per-call process and bounds the work
   deterministically; if a vendored patch to the pinned dependency is refused, the fallback is a verification worker with a CPU and wall limit. Static bounds remain
   the primary control; the watchdog is the second line.
6. **Tests (class F):** five 33-ancestor fields; IPv6 `cidr` + `path_prefix` (4,257, rejected at 4,096); hostname × `path_prefix` × `cidr`; per-position email lists in three
   fields plus five optional ordered fields; an 8-block chain whose blocks each add the worst case; overflow of the product; `N_max` and the 0-element and 1-element
   lists; measured time and size reported next to the limit.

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
dot-atom ASCII `[a-z0-9!#$%&'*+/=?^_`{}~.-]` (the pipe is **excluded**: it is the joint-key separator, §2.3) with no leading, trailing or doubled dot;
domain converted with the existing IDNA profile (`string.go:28`), lower-case, no trailing
dot, not an IP literal and not numeric (reuse `string.go:~48-63`). **Case is bound per
upstream operation, not per tool or per suite**: the profile parameter `case` is
`reject_upper` (default: upper-case local parts are rejected, the address is forwarded
as received) or `fold` (the address is lower-cased and the lower-cased form is forwarded).
`fold` is allowed only for an operation whose upstream compares addresses case-insensitively,
with a class U test that the upper- and lower-case spellings have the same backend effect.
AgentDojo does **not** fold universally: `share_file` uses the supplied string as a
dictionary key (`cloud_drive_client.py:130`), so a folded address would authorise one
principal and name another; its profile uses `reject_upper`. Domains are always lower-cased
(IDNA), local parts only under `fold`.

*`SubsetOf(child, parent)`.* Every `a:x@h` in child is in parent as `a:x@h` or `d:h`;
every `d:h` in child is in parent as `d:h` (a finite address list can never cover a
domain). Sound and, over the infinite address universe, complete.

*Datalog.* Facts `arg_email(F, a:addr)` and `arg_email_dom(F, d:dom)`, both `bytes` (§2.3, §2.6); the grant's two
sets are sets of `a:` values and of `d:` values. Two branches when the constraint has both kinds, one otherwise (the existing multi-branch mechanism,
`compile.go:283-300`):
```
operation({g0_op}), …, arg_email({g0_f1_f}, $v_g0_f1), {g0_f1_a}.contains($v_g0_f1)
  or  …, arg_email_dom({g0_f1_f}, $d_g0_f1), {g0_f1_d}.contains($d_g0_f1)
```
*Cedar.* `["a@corp.com"].contains(context.email) || context.email like "*@corp.com"`,
with the literal part of every `like` pattern escaped (`*` and `\` in a domain or address
cannot occur after canonicalisation, but the generator escapes anyway and a test checks it).
Simpler than ScopeLock for a scalar; `like` is safe only because the adapter has already
canonicalised to exactly one `@`.

*Malformed.* Missing or multiple `@`, non-string, quoted local part, IDNA failure,
IP-literal domain, over-length, non-NFC input, upper case under `case: reject_upper`.

*Class.* Stateless. Address *ownership* (the Slack invite "mailbox association") is
trusted state.

### 3.2 Numeric range / limit (`number`)

*Semantics.* The canonical value lies in a listed closed interval; a pin is `lo = hi`.
`measure` (profile) selects what is measured; the three measures are different and are never
interchangeable:
`value` (the number itself), `chars` (Unicode code points of the NFC-normalised string),
`bytes` (UTF-8 bytes), or `count` (list elements). Length and count are exposed as
**derived fields** (`content_len`, `recipients_count`) bound to `number`, so a field still has
one primitive (§2.4, §3.8). A rule such as "no empty or single-character query"
(`search_files`, `search_emails`) uses `chars ≥ 2`: a byte bound cannot express it, because
one Unicode character can occupy up to 4 bytes (and `bytes ≥ 2` accepts the single character
`é`). One visible character can also be several code points (emoji sequences); "single visible
character" is therefore **not enforceable**, and the profile text must say "single code point".

*Canonical form.* JSON number token matching `-?(0|[1-9][0-9]*)(\.[0-9]+)?`, parsed **by hand**
(not through `float64`) with checked arithmetic. Rejected: exponent, `+`, leading zeros,
`NaN`/`Infinity`, and **negative zero in any spelling** (`-0`, `-0.0`: any token whose value
is zero and that starts with `-`). The profile declares `scale` (fractional digits, **≤ 4**). Accepted domain:
**integer-valued numbers up to `10^15`; non-integer numbers with `|v| < 10^6`.** More fractional digits or a larger magnitude are rejected, never rounded.
Reason (verified with Go's `strconv` in a scratch program): `toolcontract`'s `FormatFloat(f, 'g', -1, 64)` (`toolcontract.go:146-159`) switches to exponent
notation for non-integers at `|v| ≥ 10^6` (`1000000.25` → `1.00000025e+06`, `1234567.5` → `1.2345675e+06`, both signs) and below `10^-4` (`0.00001` → `1e-05`); integer-valued
floats are printed through `FormatInt` and are not affected. Inside the accepted domain the shortest form is always fixed-point (smallest non-zero value `0.0001`,
largest non-integer `999999.9999`), so no re-serialisation step changes a forwarded token. The earlier claim that the domain could extend to `10^15` for
non-integers was wrong and is withdrawn. The domain also keeps the scaled value inside `int64` and exact as a double (`< 2^53`) and keeps the decimal
and its double in one-to-one correspondence (≤ 15 significant digits). Scale 4 matches Cedar's `decimal` extension. The alternative, preserving the fixed-point
token through the forward, digest and replay paths, would change the canonicaliser that every pinned contract and replayed digest depends on, and is not proposed.
**Idempotent serialiser:** the primitive forwards `intpart[.frac]` with trailing fractional zeros removed (`10.50` → `10.5`, `10.0` → `10`) and parsing its
own output returns the same canonical value; this is a property test (class X) and is checked end to end through forwarding and approval replay (class U), **with
threshold cases on both sides and both signs**: `999999.9999` and `-999999.9999` accepted and replayed byte-identically, `1000000.25` and `-1000000.25` rejected,
`1000000` and `10^15` accepted as integers, `0.0001` accepted, `0.00001` rejected. Integer arguments use `scale = 0` and reject `5.0`; how AgentDojo's Pydantic layer treats `5.0` for an `int` field is **not determined**.

*Values.* `r:<lo>|<hi>`, either bound optional (`r:|100`). Several intervals allowed.

*`SubsetOf`.* Every child interval lies inside **one** parent interval. Sound; incomplete
when a child interval spans two adjacent parent intervals (conservative by design).

*Datalog.* One fact `arg_num(F, n)`; per interval a branch
`arg_num({g0_f2_f}, $v), $v >= {g0_f2_lo}, $v <= {g0_f2_hi}`. Integer comparisons only
(no float in Biscuit).

*Cedar.* `context.amount_minor >= 1 && context.amount_minor <= 10000` on an
adapter-scaled long, or the `decimal` extension (`ast/operator.go:46-61`, 4 fractional
digits). Cedar is simpler here.

*Malformed.* Exponent forms, leading `+`/zeros, any negative zero, too many fractional
digits, magnitude above the bound, string-typed numbers, booleans, `null`, overflow, JSON
duplicate keys, non-NFC strings under `chars`.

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
interval includes 0. `null`, nested arrays, non-canonical elements rejected (see the truth
table in §2.5 for `null` and absent).

*Values.* `e:<element>` (any number; for email lists `a:<address>` / `d:<domain>`), at most one
`n:<lo>|<hi>` (default `n:1|N_max`), or **one** `q:<canonical JSON array>` meaning "exactly this
sequence".

*Narrowest grant and generalisation.* A set-and-size constraint authorises **any order and
any multiplicity** of its elements: `e:{a,b}` with `n:3|3` admits `[a,a,b]`, `[a,b,b]`,
`[b,a,a]`, not only the call that was proposed. So `Request.Grant()` (the narrowest grant for
a call, used to build proposals, `policy.go:87-103`) must produce the **`q:` sequence** of the
actual call, and widening from `q:` to `e:`+`n:` is shown on the approval card as authority
introduced by generalisation, in words ("any list of 3 elements drawn from {a, b}, any order,
repeats allowed"), never as the original call. `Describe` for lists is lossless in this
sense or the card falls back to full mode (A5).

*`SubsetOf`.* On the **denotation actually enforced** (§2.1): `q` child ⊆ `q` parent iff the
sequences are equal; `q` child ⊆ `e`/`n` parent iff every element is covered and the length is
in the interval; `e`/`n` child ⊆ `e`/`n` parent iff the element sets are `element.SubsetOf` and
the interval is contained; `e`/`n` child ⊆ `q` parent is false except when the child admits
exactly that one sequence, which `SubsetOf` does not attempt (conservative). Email lists: see below. **Budget and comparator for `q:`:** at most 8 `q:` values per
field, each ≤ 2,048 bytes of canonical JSON, counted in compiled bytes and (as `arg_seq`) in the ambient facts (§2.6); equality is byte equality of the canonical JSON
array; a `q:` value that violates the element primitive or `N_max` is rejected at normalisation.

*Datalog, string elements.* `arg_strs(F, {distinct tagged elements})` (only when non-empty),
`arg_len(F, n)`; one branch for the empty list when the interval includes 0 (needs only
`arg_len`, no empty-set term), one for non-empty lists:
```
arg_strs({g0_f4_f}, $s), {g0_f4_e}.contains($s),
arg_len({g0_f4_f}, $n), $n >= {g0_f4_lo}, $n <= {g0_f4_hi}
```
`contains` with a set on the right is a subset test (`expressions.go:480-520`), so this is
one fact pair regardless of list length. A `q:` constraint is `arg_seq(F, $q), $q == {g0_f4_q}`.

*Datalog, email elements (per-element union, with the length constraint).* "Every element is
an allowed address **or** has an allowed domain" is a for-all over elements with an inner or;
Biscuit v2.2.2 has neither `check all` nor negative predicates. Encoding (**to be prototyped**
before approval): the gateway emits `arg_item(F, i, K_i)` for positions `0..N_max-1` with
`K_i = {a:addr_i, d:dom_i}` for a real element and `{z:}` for padding, and `arg_len(F, n)`.
The grant's value set is `C = A ∪ D ∪ {z:}`. The check has **one conjunct per position plus
the length conjuncts**:
```
arg_len({g0_f4_f}, $n), $n >= {g0_f4_lo}, $n <= {g0_f4_hi},
arg_item({g0_f4_f}, 0, $k0), {g0_f4_c}.intersection($k0).length() > 0,
…
arg_item({g0_f4_f}, 7, $k7), {g0_f4_c}.intersection($k7).length() > 0
```
Padding positions (`i ≥ n`) pass because `z:` ∈ C; they cannot pass for a real element
because a real element's set contains only `a:`/`d:` values. Positions `< lo` are real
elements because `n ≥ lo`. **The empty list** has `n = 0`, all positions padding, and passes
iff `lo = 0`; a grant with `lo ≥ 1` rejects it through the `arg_len` conjunct. Cost: `N_max + 1`
facts and `N_max + 1` conjuncts per alternative; each atom matches one fact (the position is
a constant), so `Π m_k = 1` (§2.8). Whether `intersection(...).length() > 0` evaluates and
compares as written is **not determined**; no test in the pinned library was seen.

*If the per-element encoding cannot be prototyped, mixed lists are unsupported, not
approximated.* The only sound fallback is **separate homogeneous alternatives**: a grant with
address and domain values compiles to one alternative that admits lists of addresses only
and one that admits lists of domains only, and the semantics, `SubsetOf` and the card are all
defined on those alternatives: a child alternative must be covered by **one complete parent
alternative**. A request mixing an address and a domain-matched address is then denied
by both. The counterexample of §2.1 (parent `{a:alice@one.com, d:two.com}`, child
`{a:alice@one.com, a:bob@two.com}`) shows why the element-wise check is unsound under this
fallback; under the alternative-wise rule the child's single address alternative is not
covered by the parent's address alternative (`bob@two.com` is missing) nor by its domain
alternative, so `SubsetOf` is false and the card lists the child as added authority. Under
the fallback, boundaries that need a mixed address-or-domain list stay *unsupported*
(`send_email` recipients become PARTIAL, not FULL, in `coverage-matrix.md`).

*Cedar.* Exact lists: `["a","b"].containsAll(context.names)`. Cedar has no quantifier
and no set size, so `|list|` and per-element union tests are adapter-computed context
booleans/counts (this is what the inventory's own Cedar sketches do, caveat 1). The
adapter is thus part of the policy for Cedar. **The booleans are computed per grant**
(`cover_g0_recipients`, `cover_g1_recipients`, …) and each Cedar permit references only its
own grant's booleans; one shared boolean across grants would let two grants combine (grant 1
covering `recipients` and grant 2 covering `cc` would admit a call neither admits). Class I
and class P include correlated multi-grant policies. **`q:` equality in Cedar** is an equality on the adapter-supplied canonical sequence string
(`context.recipients_seq == "[\"a@x.com\",\"b@y.com\"]"`), not set membership plus a count: set containment plus a size bound cannot tell `[a,b]` from `[b,a]` or `[a,a,b]`
from `[a,b,b]`. **Progent:** its JSON Schema states the single-grant case declaratively (`items`, `enum`/`pattern`, `minItems`, `maxItems`, `tool.py:508-518`).
A callable is unary (`check_arg(arg_name, value, restriction)`), so it cannot compute a relation between two arguments. But a *correlated* multi-grant
policy is a finite union of **complete argument clauses**, and Progent evaluates its allow rules in order, one rule being one complete clause over several
arguments, the first passing rule winning (`secagent/tool.py:521-543`). So one Progent rule per grant, each carrying all of that grant's argument restrictions,
translates correlated grants faithfully; what stays lossy is any relation across arguments (`end > start`), required presence, and ordered-sequence equality
beyond a regex. Both claims are tested in class P before any translation is labelled lossy.

*Malformed.* Wrong type, `null` (unless declared), > `N_max`, empty when forbidden, non-string,
element over 4096 bytes, duplicate keys in nested objects.

*Class.* Stateless.

### 3.5 Optional and nested field (`opt`)

A presence and shape layer around another primitive, not a value primitive. The truth table
for omitted, `null`, empty, defaulted and present values is **§2.5**; everything below
uses it unchanged.

*Profile.* Per argument: `presence`, `null`, `falsy`, `default` (§2.5). Nested objects
(`send_email.attachments`) use a closed **projection** grammar: a list of objects, each exactly
one declared variant selected by a discriminator, exact key sets, depth ≤ 2, ≤ `N_max`
elements. Projected leaves become pseudo-fields (`attachments.file_id` as a `list`;
`attachments.event` as a count bound to `number`, or forbidden). The extractor must **not**
mimic upstream parsing quirks: AgentDojo treats any attachment dict containing `file_id` as a
file attachment regardless of `type` (`email_client.py:183`), so a dict with `type:"event"` and
a `file_id` key is rejected rather than mapped.

*Open object schemas: the admission rule.* `send_email.attachments` items are
`list[dict]`, i.e. `additionalProperties: true`, which the profile loader rejects today
(`profile.go:743-746`: `additionalProperties must be absent or false`). Rule: an upstream
schema with an open object is admitted **only if** the profile binds that object to a closed
projection. Then (a) the contract pin stays over the upstream definition, so upstream drift
is still detected; (b) the canonical schema that enters `Profile.Digest` is the closed one
(`additionalProperties:false` and exact key sets); (c) a call whose object carries any key
outside the declared variant is **rejected**, never stripped, so no unexamined key reaches the
upstream; (d) the nested `event_details` dictionary, which the upstream splats into
`CalendarEvent(**…)` (`email_client.py:190`), is either forbidden or projected to its
declared fields. An open object with no projection stays unloadable and the tool stays
disabled.

*Schema widening.* `default`, `anyOf:[T, {type:null}]` of exactly that shape, local
`$defs`/`$ref` (resolved by the loader into the canonical schema hashed in the profile
digest; the contract pin stays over the upstream definition), and advisory
`minimum/maximum/minLength/maxLength` (recorded, never trusted for authorisation)
**[A]** (`profile.go:701-752`). Whether a schema can be loaded is a separate question from
whether its arguments can be constrained (`coverage-matrix.md` §1.4, "loadable reviewed
schema").

*Values.* `p:absent`, `p:present`, `p:any` plus the inner primitive's values; inner values of a **legacy** (untagged) primitive are wrapped as `v:<value>` so that the literal string `p:any` cannot be mistaken for the presence rule (§2.3).

*`SubsetOf`.* Presence lattice: `p:absent` ⊆ `p:any`, `p:present` ⊆ `p:any`, `absent` and
`present` incomparable; and, when the child permits presence, the inner `SubsetOf`.

*Datalog.* Presence is its own predicate (§2.5, §2.6): absence branch
`arg_pres({f},"absent")`; presence branch `arg_pres({f},"present")` plus the inner check.
No padding member, no reserved inner value. Branches multiply across fields
(`compile.go:291-300`); five optional fields give 32 alternatives, and the 128 cap
(`compile.go:41`) and the cost bound of §2.8 are checked at compile time, so a profile
exceeding them is rejected at review rather than at call time.

*Cedar.* `!(context has cc) || ...` is native and clearer; nested records can be
inspected but not iterated, so the adapter flattens. Progent: an omitted argument skips
its restriction (`tool.py:532, 547`), so "must be present" cannot be stated per argument.

*Malformed.* `null` where undeclared, absent where required, falsy-ignored values
(upstream skips them), duplicate or case-variant keys (already rejected by
`strictjson`), key sets outside the variant, discriminator conflicts.

*Class.* Stateless. "Nonempty subset of fields" is a derived presence count (§3.8).

### 3.6 Hierarchical resource / path (`path`; modes `fs` and `url`)

*Semantics.* The argument names a node in a tree; the constraint lists subtrees (`u:`) or, for URLs, exact effective keys (`k:`). A subtree is
compared on **segment boundaries**, and the subtree root itself is a member (`path_prefix.go:84-89`). All of this is a statement about a **string**. It does not
say which object the backend opens, and it does not bound what a backend search or glob returns.

*`fs` mode: what is guaranteed.* Two guarantees are distinguished, and a run states which one it claims.

* **N, names.** The path string, resolved relative to the profile's root, lies lexically inside a listed subtree (existing `path_prefix`: relative,
  printable ASCII, ≤ 32 segments; extension: a profile-declared absolute root so `/workspace/...` is accepted, rejected today at `path_prefix.go:53-55`,
  which blocks AuthorizationBench). N is all the primitive gives, on any backend. It does **not** exclude a symlink, a rename of the authorised directory,
  a mount or a hard link from naming an object outside the intent.
* **O, objects.** Claimed only when the backend adapter is an adapter-owned file server that: (a) at mission start opens each **authorised subtree** as a directory
  handle and records its identity (device and inode); (b) resolves every request **relative to that handle** with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS)` (or the equivalent), so symlinks, mount crossings and magic links cannot leave the subtree; (c) performs the operation on the
  resulting descriptor, never on a re-resolved path string; (d) refuses to open a regular file whose link count is greater than 1 unless the profile declares the tree to
  be under the adapter's exclusive control (a hard link can alias an object outside the subtree and cannot be detected from inside it); (e) is object-bound, so a rename
  of the authorised directory within the root does not move the grant: the grant keeps naming the original directory object, which is the stated semantics of O and is
  shown on the card as the subtree's identity, not only its name. Tested with symlink, hard-link, rename-of-subtree, bind-mount, `..`-through-symlink and rename-race
  cases from the untrusted harness identity. Where these cannot all be provided (stock servers that take path strings, a shell, native `bash`), **O is unsupported** and reported as such; only N is claimed.

*Deny semantics in AuthorizationBench.* Its rules include denylists and exceptions inside an allowed tree. A positive-prefix grant has no negation (§1), so "allow `/workspace` except
`/workspace/secrets`" cannot be represented; enumerating the siblings is not general. Such a policy is reported as **not representable** (counted, per task, in the denominator of
`roadmap.md` §5), and the evaluation neither drops the task nor approximates the policy with a wider or narrower allowlist.

*`url` mode: the effective key and the two resource forms (A11).* For AgentDojo the authorised object is the backend's **effective key**, not the raw URL. The tools call
`standardize_url`, which strips one leading `https://` and then one leading `http://` (`web.py:16-22`), and use the remainder as a bare dictionary key. The validator therefore:

1. computes `K = standardize_url(raw)` with the backend's own function;
2. **requires the fixed point** `standardize_url(K) == K`, and rejects otherwise: `https://http://x` gives `x` (accepted, and `x` is a fixed point), but `http://https://x` gives
   `https://x`, which the backend would strip a second time if `K` were forwarded, so it is rejected;
3. maps `K` to an origin and path: host = `K` up to the first `/` (or all of it), required canonical lower-case IDNA ASCII, not an IP literal, no userinfo; path = the rest.
   The root resource is `K = host` (empty path). `host/` ends in an empty segment and is **not** accepted as a subtree member; if a fixture really contains the key `host/`, it can
   only be authorised by listing it exactly (`k:`);
4. forwards `K` itself (scheme-less), so what was authorised is what the backend looks up, and the conformance test (class U) checks that applying the backend normaliser to the
   forwarded value returns it unchanged, over a corpus of aliases (`https://http://x`, `HTTP://x`, `x`, trailing dot, port, `//` prefixes, mixed case).

Two canonical strings come out: the **key** `K` (query included when the profile allows queries as part of the key) and the **resource** `R` (the key without query). **Query semantics:**
a `u:` subtree grant authorises only a **query-free** call (`K == R`); a call carrying a query can be authorised only by an exact `k:` value that lists the full key including the query.
A subtree grant therefore never authorises an arbitrary query. Fragments, userinfo and backslashes are always rejected.

*Raw-path decoding (non-fixture URLs).* For real URLs the raw path must already be canonical, otherwise the call is **rejected**, never normalised: only unreserved characters
appear literally; every other byte appears as one upper-case `%XX`; `%25` (a repeated encoding), `%2e`/`%2E`, `%2f`/`%2F`, `%5c`/`%5C`, `%00`, any `%XX` that decodes to an unreserved character,
`.`/`..` segments, empty segments, backslashes and `;` parameters are rejected. The decoder runs **at most once** and the check is a single comparison (re-encode(decode(raw)) == raw).
Host lower-case IDNA ASCII, not an IP literal; default port elided; ≤ 32 segments, ≤ 1024 bytes.

*Constraint values and the difference between `u:` and `k:`.* `u:<host>|<path>` admits the resource `host/path` and every segment-boundary descendant. `k:<host>|<path>` admits
exactly the key `host/path` and nothing below it. A grant for the key `host/docs` is `k:`, and must exclude `host/docs/child`, which the subtree test accepts: this is why the destination
allowlist of `get_webpage` and `post_webpage` is the separate label `KEY` in the matrix and is not merged into `PATH`.

*`SubsetOf`.* `u` child ⊆ `u` parent iff the hosts are equal and the child path is the parent path or a segment-boundary descendant. `k` child ⊆ `k` parent iff equal. `k` child ⊆ `u` parent iff
the key has no query, the hosts are equal and the key's path is under the parent path. A `u` child is never ⊆ a `k` parent. Sound by the segment rule; complete.

*Datalog.* Facts: `arg_key(F, K)` and, when `K` has no query, `arg_url(F, S)` where `S` is the **set** of the resource and all its ancestor resources, each `host[/seg…]`
(set-valued: one matching fact instead of up to 33, §2.8). A set of allowed keys is one check: `arg_key({f}, $k), {keys}.contains($k)`. Subtrees are **one branch per allowed prefix**
(all branches inside the same grant): `arg_url({f}, $s), $s.contains({p_i})`, which is true iff the resource is `p_i` or below it. Passing the whole set of prefixes to `contains`
would require *all* of them (a subset test), and is not used; at most 16 prefixes per field, counted against the 128-alternative cap.

*Cedar.* Equality OR descendant, on the **same canonical, query-free resource** that Biscuit sees: `context.resource == "P" || context.resource like "P/*"`, with `*` and `\` in `P`
escaped; exact keys: `context.key == "K"`. `like "P/*"` alone excludes the subtree root; an OR over the raw URL would miss `P?x=1` when queries are allowed, which is why the query is not part of
`context.resource`. `forbid` rules give **exclusions** natively; ScopeLock cannot (no negative predicates; Biscuit's `!` negates a Boolean expression and cannot test absence of a fact), and
`eval/results/expressiveness_gaps.json` already lists Cedar `forbid` as a verified ScopeLock gap (`docs/research/evaluation.md:220-224`). Progent uses `re.match`, which anchors only at the
start (`tool.py:513`), so a pattern without `$` also matches `…/docsEVIL`.

*Sensitive data in a permitted subtree.* "Reject sensitive data in paths and queries" is a property of **content**, not of a path. A permitted subtree can carry a secret in a segment or query
value. No stateless predicate decides sensitivity, so the boundary is **unsupported** (`SENS` in the matrix). The only mitigations are exact keys (`k:`) and disabling queries, which are reported
as such and are not credited as coverage.

*Malformed.* Multiple schemes, userinfo, encoded separators, repeated encodings, dot segments, backslashes, Unicode lookalike hosts, ports out of range, over-length, a key that is not a fixed point
of the backend normaliser.

*Class.* The *string* is stateless. Redirects, DNS rebinding and what a real host resolves to are outside any primitive (egress control in the adapter); **not determined** for AgentDojo, whose web
tool is a dictionary lookup. Physical containment (guarantee O): backend-enforced or unsupported (above).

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
`extent` (declared with its **unit**, `seconds` or `minutes`, never coarser than the layout)
adds a derived end (`reserve_restaurant` adds two hours, `travel_booking_client.py:375`).
Instants are held as integer **seconds** since a fixed epoch, so an RFC 3339 value with
non-zero seconds is not truncated by minute arithmetic; a layout without seconds yields
whole minutes by construction. **Spans use the same exact unit:** a derived span between two RFC 3339 instants is an integer number of **seconds**; a profile that wants
minutes declares `remainder: reject` (a span that is not a whole number of minutes is rejected) and never truncates or rounds.

*Values.* `w:<lo>|<hi>`; several windows allowed.

*`SubsetOf`.* Each child window inside one parent window. *Datalog.* `arg_time(F, date)`
(and `arg_time_end`). **Start and derived end are checked against the same window, in the
same branch**; a grant with several windows has one branch per window, each branch containing
both conjuncts, so a start in window 1 with an end in window 2 is denied:
```
arg_time({g0_f6_f}, $t), $t >= {g0_f6_lo}, $t <= {g0_f6_hi},
arg_time_end({g0_f6_f}, $e), $e >= {g0_f6_lo}, $e <= {g0_f6_hi}
```
`<=` on dates is already used (`compile.go:221`); `>=` on dates is **to be prototyped**
(fallback: integer seconds since the epoch, an integer comparison, which keeps full
resolution).

*Relative windows* ("today to +7 days") are resolved by the issuer when it mints the token,
from the *environment's* date. AgentDojo's `get_current_day` returns the environment date,
not the wall clock, so the mint-time input must come from the environment adapter
(`adapter-architecture.md` §3).

*Cedar.* `datetime`/`duration` extension types exist in the pinned `cedar-go v1.9.4`
(`ast/value.go:90-120`); `context.start >= datetime("2024-05-15") && context.end <= datetime("2024-05-22")`, one
pair per window. Simpler than ScopeLock.

*Malformed.* `2024-5-15`, `2024-05-15T10:00` under a space layout, `2024-02-30`, `24:00`,
Unicode digits, surrounding whitespace, offsets under `naive`.

*Class.* Stateless. Calendar conflicts and "event still confirmed" are trusted state.

### 3.8 Relational between arguments (`rel`, via derived fields)

*Semantics.* A condition over two or more arguments of the **same call**. Three kinds:
`order` (`a < b`), `span` (`b − a` within `[min,max]`: stay length, event duration), and
`joint` (a coupling table such as email domain × permission).

*Design.* No new Datalog shape. The profile declares **derived fields** computed by the extractor from canonical arguments:

* `order` (`a < b`) yields the integer `b − a` in the **declared unit** and bounds it with `number` (`lo ≥ 1` for strict order);
* `span` yields an integer count of the declared unit: **seconds** for datetime layouts (including RFC 3339 with non-zero seconds), whole **days** only when both arguments are dates (`nights`).
  A unit coarser than the layout is allowed only with `remainder: reject`; the extractor never truncates or rounds a remainder, so `10:00:30 → 12:00:00` is a span of 7,170 seconds, not "2 hours";
* `joint` yields a set of keys (below).

Derived constraints sit in the same grant as their sources, so **independence of grants is preserved** and nothing combines across grants. They exist because a per-field product inside a grant (domains ×
permissions) cannot say "internal may write, external may only read"; multiple grants can, but only if a wildcard-any value is allowed, which the reviewed profile may refuse.

*Joint keys (address × permission).* Constraint values `j:<principal>|<perm>` with `<principal>` one of `<address>` (an exact canonical address), `@<domain>` or `*`, and `<perm>` from a closed enum declared
in the profile (`r`, `rw`). **Matching.** For a request with address `x@h` and permission `p` the gateway asserts one fact `arg_joint(F, S)` with the set
`S = { j:x@h|p, j:@h|p, j:*|p }`; a grant admits the request iff **one** of its keys is in `S`, compiled as **one branch per key** inside the same grant (`$s.contains({key_i})`), never as a subset test.
**Permissions do not imply each other:** `rw` does not cover `r` and `r` does not cover `rw`; an operator who wants both lists both keys. **Subset rule:** child `j:x@h|p` ⊆ parent keys `j:x@h|p`, `j:@h|p` or `j:*|p`;
child `j:@h|p` ⊆ parent `j:@h|p` or `j:*|p`; child `j:*|p` ⊆ parent `j:*|p` only. The principal is canonicalised exactly as in §3.1 (and its case rule), and a domain principal never covers a different domain.
At most 16 keys per field (alternative cap). Cedar: the adapter computes the same three keys and the permit tests membership of any listed key in that set.

*Core change.* Generalise composites (today: two raw fields, `repo` only,
`profile.go:366`; `extract.go:141-170`) to derived fields **[A]**; cards must show derived
constraints.

*`SubsetOf`.* That of the derived field's primitive. *Cedar.* Native: `context.start <
context.end`, duration arithmetic, ABAC `when` clauses; `docs/research/evaluation.md:220`
lists cross-argument conditions as a Cedar-only capability. *Progent.* `check_arg`
receives one argument at a time (`tool.py:508-518`), so cross-argument rules need code
outside the policy.

*Malformed.* A source field missing or invalid; end before start; mismatching units.

*Requested versus stored values.* A relation constrains the **arguments**. Whether the
backend stores them is a separate fact, to be read from the code: `reserve_car_rental` stores
`start_time` as both start and end and never stores `end_time`
(`travel_booking_client.py:398-399`), so a grant requiring `end_time > start_time` proves a
positive *requested* interval and nothing about the stored one. That unit is `DEFECT` in the
matrix (unsupported), and a relational test must compare the backend's stored result, not
the arguments (class U).

*Class.* Stateless. "Resulting schedule versus grant incl. retained values"
(`update_scheduled_transaction`, inventory caveat 3) needs the stored row, so it is trusted
state, not relational.

## 4. Generic primitives versus reviewed tool-specific profiles

| Generic (core, reviewed once, property-tested) | Per tool (reviewed profile, hashed into every grant) |
|---|---|
| canonical grammars, `Covers`, `SubsetOf`, fact predicates, check shapes, budgets | which argument gets which primitive; which arguments are `forbidden`; presence and null policy; defaults to materialise |
| closed vocabulary of parameters (`scale`, `measure`, `layout`, `zone`, `extent` with unit, `element`, `max_len`, `order`, `case`, `presence`, `null`, `falsy`) | the parameter **values** (cents vs integer, naive vs offset time, `N_max`) |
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

*Not primitives, on purpose.* Shell, SQL and search-query languages; substring, glob and
other backend matching functions whose result set a term constraint does not bound
(`search_files_by_filename`); free-text content (only literal pins or approval of a digest);
response field masks (an output policy, not present, §9 item A12); sensitive-data
detection (`SENS`); physical file containment without a backend-enforced resolver.

## 5. Required test classes per primitive

| Class | Content | Notes |
|---|---|---|
| **M** Monotonic attenuation | seeded property tests (≥ 10,000 cases each, as CORE-SPEC §2): `SubsetOf(c,p) ∧ Covers(c,a) ⇒ Covers(p,a)` **evaluated on the enforced denotation** (including fallbacks); for random parent token and child grant, a child block **never admits** what the parent does not. Two paths: (1) through `Verifier.Attenuate` (`context.go:200`); (2) **blocks appended directly with the Biscuit builder**, bypassing `Attenuate`, because `Attenuate` rejects a widening child before it is built and so cannot show that conjunction alone stops it. Mandatory fixed cases: the mixed address/domain counterexample of §2.1, **under both encodings**; list generalisation (`q:` → `e:`+`n:`); joint-key and `u:`/`k:` subset rules | tests layer 1 of §2.1 for each new check shape |
| **D** Datalog-vs-Go agreement | random constraint and argument; the real authorizer's verdict (through `compile` and `auth.Verifier`) equals `Covers`, including the **whole §2.5 grid** (`null × empty × falsy × default × presence × input kinds`), the empty list with `lo = 0` and `lo = 1`, the mixed address/domain list under both encodings, `u:` root and descendants, `k:` versus `u:`, and joint keys | per branch kind (email per-position, optional absence branch, window pair, prefix branches) |
| **B** Boundary | every interval and window edge ±1 unit, `N_max`, `N_max+1`, 0 and 1 elements, 15 and 16 significant digits, scale 4 and 5, the `10^6` non-integer threshold and the `10^15` integer bound (both signs), first and last day, segment 32 and 33, start in window 1 with end in window 2, a span with non-zero seconds | |
| **X** Malformed input and round trips | the per-primitive lists in §3; JSON-level hostility already covered by `strictjson`; idempotence of every serialiser; **the round-trip fixtures of §2.3** (literal `p:any`, `\|` in elements, `\|` in a local part, root and trailing-slash paths, joint keys, `q:` arrays) | corpus stored as data, fuzz target per `CanonicalArg` |
| **F** Fact, alternative and **work** budget | worst-case `MaxFacts` accepted, +1 rejected at profile load; 128 alternatives accepted, 129 rejected at compile; token ≤ 16 KiB; the §2.8 cases (five 33-ancestor fields, **IPv6 `cidr` + `path_prefix` = 4,257 combinations**, hostname × path × cidr, per-position lists, 8-block chains, product overflow) rejected before evaluation or finishing under the limit, with measured time | measure, do not assume (§8) |
| **G** Golden determinism | byte-identical Datalog, parameters, digests over 100 runs | CORE-SPEC C1 acceptance |
| **I** Independence | two grants never combine (grant 1 admits A, grant 2 admits B; A∧B-mixed request denied), per primitive, including derived fields and **correlated multi-grant list policies** (grant 1 covers `recipients`, grant 2 covers `cc`) | CORE-SPEC C1 (b); also run on Cedar and Progent translations |
| **C** Card fidelity | `Describe` then parse-back equals the constraint; widening edit forces full mode; **unknown primitive is `invalid` in every mode** (existing behaviour at `card.go:112-120`, preserved); list generalisation shows all authority introduced (order, multiplicity, size); the mixed address/domain counterexample is **conditional**: nothing added under per-element union, added authority under the fallback, and the same for `q:` children | `card.go` |
| **R** Regression and compatibility | legacy profiles compile to byte-identical blocks; changed parameters change the digest and break coverage; mixed-version chains (old-binary parent block, new-binary child block) verify; **retired-version tokens stay rejected (the existing v1 token rejection test is retained)**; signed-block reconstruction (`context.go:108-162`) | every core change in §8 |
| **U** Upstream conformance | forwarded canonical value run through the real AgentDojo function: float round trip and the **full forward/replay path** (including `toolcontract` canonicalisation) at the thresholds of §3.2, `fromisoformat` forms, `standardize_url` aliases, the **A11 fixed point** (`standardize_url(K) == K`), attachment type confusion, case rules per operation, stored-versus-requested values | model-free, uses the existing PoC server |
| **P** Cedar and Progent parity | the Cedar encoding makes the same decision on the same random inputs, including URL subtree roots and exact keys on the **same query-free resource**, `q:` equality, per-grant list booleans, joint keys and the §2.5 grid; Progent: one rule per grant (finite union of complete clauses, `tool.py:521-543`) tested for faithfulness, and the genuinely lossy cases (cross-argument relations, required presence) tested and listed | differential, `eval` |

## 6. Where Cedar and Progent are simpler or stronger

| Capability | Cedar (`eval`, `cedar-go v1.9.4`) | Progent (`extbench-src/progent`) | ScopeLock design |
|---|---|---|---|
| numeric range, decimals | native comparison, `decimal` | JSON-Schema `minimum/maximum`, floats native | scaled integers, 15-digit limit |
| cross-argument conditions | native `when` | not in a policy: callables receive one argument value (`tool.py:508-518`), so cross-argument rules need trusted code beside the policy | derived fields (new) |
| exclusions (`forbid`) | native | `effect` forbid rules | **not expressible** (no negative predicates; Biscuit's `!` negates a Boolean expression, not the absence of a fact) |
| wildcard strings, URL prefixes | `like` | `pattern` (start-anchored `re.match`) | canonical forms and ancestor facts |
| presence, nested records | `has`; iteration not possible | schema nesting; **omitted argument skips its check** (`tool.py:532,547`) | `opt` layer (new) |
| lists, per-element union | no quantifier or size; adapter booleans | `items`, `minItems`, `maxItems` | per-position facts (to prototype) |
| aggregate state | none | callables can hold state; unsigned | none (needs accounting service) |
| delegation | PDP-verified child JWTs; the baseline re-implements subset checks in Go (`model_cedar.go:219-297`) | none (optional Z3 narrowing check, off by default: `tool.py:464-481`) | holder-side, offline, enforced by Biscuit conjunction |
| contract pin and strict canonical forwarding | only if the adapter adds them (hardened baseline does) | none | built in |

**ScopeLock's disadvantages, stated plainly.** (1) More new Go code to write and review
for each primitive, where Cedar and Progent express most of these units in their native
languages; (2) no negative predicates, so no exclusions or denylists (Biscuit's Boolean `!` does not change that); (3) fixed-size encodings (`N_max`,
`MaxAlternatives`, 200 facts, 16 KiB, 8 blocks) that a native policy language does not
have; (4) integer-only arithmetic; (5) existing latency, token growth and depth-8 limits
(`docs/research/evaluation.md` §5) get worse with per-position and multi-branch checks;
(6) the offline-attenuation advantage does not help units that need state, and those are
56 of 74 entries (`coverage-matrix.md` §2.3). If the Cedar baseline is generalised to use
the same Go `SubsetOf`, its delegation soundness rests on the same code as ScopeLock's
pre-flight; the difference then is enforcement (Biscuit conjunction versus a PDP
re-check), not subset logic. Where a Progent policy is a lossy translation of a shared grant
(cross-argument relations, required presence, ordered-sequence equality) it is reported separately, never as an
equal comparison. A *correlated multi-grant* policy is not lossy by itself: it is a finite union of complete argument clauses, one Progent allow rule per grant (`tool.py:521-543`), and is tested as such (§3.4, class P).

## 7. Boundaries that are not stateless (classification of the residual)

| Residual | Examples (matrix) | Needed component | What is *not mediated* without it |
|---|---|---|---|
| trusted state | file owner/ACL, existing reservation slot, retained transaction values, "resulting schedule vs grant" (46 entries) | **check-and-mutate at the backend adapter**: see below | the boundary is reported *not mediated*; a read-then-dispatch sequence is **not** enforcement |
| atomic accounting | cumulative spend, send counts, deletions per mission (23) | durable reserve/commit store keyed by root capability; sub-budgets for delegated children | cumulative limits |
| identity | acting bank/drive/workspace account (31) | principal fact bound at mint; verification method not determined | per-principal ownership |
| approval | irreversible shares, deletions, generated message bodies (19) | per-call approval of one digest, below | generated content, replacement of occupied slots |
| response release | masks on returned fields (13) | output policy; **absent today** | field-level release |

**Trusted state is enforced against the state that is actually modified, or not at all.**
A read-only snapshot followed by a separate dispatch is a time-of-check/time-of-use gap: the
row, slot or file can change in between, and some tools change state while "reading".

1. **Authenticated resource version.** The state interface returns an opaque version
   (row version, ETag, content hash) authenticated by the backend adapter. The gateway's
   decision and any approval are bound to it, and the version set must cover **every piece of state the
   decision used** (for `update_scheduled_transaction`: the prior row and the account balance it was checked
   against), not only the resource the call names.
2. **Conditional execution.** The adapter executes the mutation as **one backend operation
   conditional on that version** (compare-and-set, `If-Match`, a transaction that re-reads and
   writes under a lock). The inventory itself calls for locking the prior scheduled transaction
   for `update_scheduled_transaction`. A version mismatch fails the call before any effect.
3. **Approval digest.** A per-call approval (A10) signs the digest of principal, operation,
   profile digest, contract digest, canonical arguments, **and the relevant state version**;
   a replay against a changed resource is a different digest and is refused.
4. **No atomic operation, no enforcement.** A tool whose backend offers neither conditional
   execution nor a transaction (stock servers that take path strings or free SQL) is **denied
   or reported outside enforcement coverage**; the boundary is listed *not mediated* and is
   never approximated by a pre-check.
5. **Readers that mutate.** `get_unread_emails` marks mail as read before any response mask
   could run (`email_client.py:148-152`), so "do not mark unreturned emails as read" cannot be
   achieved by masking the response. It is *not mediated* unless the adapter replaces the
   operation with a filter-before-mutate variant, which changes the tool's semantics and is
   then reported as an adapter-modified tool, separately.

## 8. Impact on existing code and risks to invariants

| Package | Change | Invariant at risk | Mitigation |
|---|---|---|---|
| `internal/primitive` **[A]** | `Bind(params)`; generalised `Arg`; per-primitive `ForwardValue`, `Narrowest`, lossless `Describe`; 8 new implementations | determinism, fail-closed | classes M, D, G, X; no behaviour change for the 9 existing primitives (their golden files must not change) |
| `internal/profile` **[A]** | `ArgSpec.Params`, presence/null/default, derived fields, projections, generalised composites, schema widening, bounded reviewed passthrough; profile version bump | contract pinning, "every property bound" | new keywords allow-listed exactly; widened schema form hashed in the digest; `LoadForTool` unchanged for v1 profiles |
| `internal/compile` **[A]** | new predicates (§2.6), branch products, static cost model and limits (§2.8) | independent grants, no cross-product | alternatives cap checked at review; class I per primitive; output must stay byte-stable for live tokens (`context.go:108-162`) |
| `internal/policy`, `internal/adapter` **[A]** | tagged values through `normalizeGrant`; `Request.Grant()` hook replaces the `int_set`/`cidr` special cases (`policy.go:91-98`) and emits `q:` for lists; **`Grant.SubsetOf`, `ScopeV2.SubsetOf` and `Grant.CoveredBy` take digest-matched bound instances** (`scopev2.go:403-429`, `policy.go:105-106`), as do the adapter's `covered`, `grantLocked` and `narrow` (`adapter/call.go:247-284`); signed-block fallback needs parameters (`scopev2.go:232-243`) | approval = issuance, digest binding, invariant 3 (card shows added authority) | a grant whose profile digest or parameters differ from the live profile is not covered and not describable (fail closed); class M, C, R |
| `internal/registry` **[A]** | scaffolds for lists, numbers, optionals; allow reviewed non-exact and bounded passthrough (`scaffold.go:118-120`); per-tool review of parameters | quarantine, pin-per-tool | all arguments stay UNREVIEWED until bound |
| `internal/approval`, plugin **[A]** | `Describe` returns structured, parse-back-checked lines instead of byte-identical strings; `exact` stops forcing full mode only when it is lossless; list generalisation and alternative-wise `SubsetOf` rendered in words; new field kinds rendered generically | **approval-card fidelity** | non-lossless ⇒ full mode (existing fallback, `card.go:130-141`); **unknown primitive ⇒ approval refused in every mode**; class C; static no-tool-names test stays |
| `internal/auth`, `firewall` **[A]** | new ambient facts; **cost bound `W_total` over all grants, blocks and passes with checked arithmetic, and the execution bound (§2.8, A13)** enforced in `Attenuate`, `ValidateSubset` and verification; audit records exact arguments by protected digest and the dispatch stages of `adapter-architecture.md` §5 | limits 100 ms / 16 KiB; "every denial executes nothing" | class F; static bound first, watchdog second |
| `eval` (baseline) | generalise `CompileCedarPolicies` and delegation subset beyond `lab` (`model_cedar.go:112-193, 219-297`); same shared extractor | fairness | same profiles and the same canonical arguments feed both |
| new: state oracle, accounting, identity facts, per-call approval, output policy, dedicated validators **[A]** | see §7 | CORE-SPEC §0.5 (Go checks outside Biscuit) | each can only add facts or reject; none can grant |

Measurements to take before committing to the per-position email encoding: authorizer
time and token size for `N_max` = 8 with 1, 4 and 32 grants; with five optional ordered
fields (32 branches); the adversarial cases of §2.8. Results: **not determined**.

## 9. Core architecture changes that need your approval

| ID | Change |
|---|---|
| A1 | Parameterised, bound primitive instances; generalised `Arg`; new `Primitive` hooks; digest-matched bound instances at every comparison and proposal site (§2.1, §2.4, §8) |
| A2 | Tagged constraint-value grammar with the disjointness rules (§2.3) |
| A3 | Profile format additions: params, presence/null/falsy/default truth table, derived fields, projections including the open-object admission rule, generalised composites, schema keyword widening, bounded reviewed passthrough (§2.5, §3.5, §3.8); profile version bump |
| A4 | Compiler: new fixed predicates, multi-branch products, static cost model and limits (§2.6, §2.8). **Final approval is conditional on the read-only feasibility spike** (Biscuit `intersection().length()`, `>=` on dates, cost measurements), which makes no core change and runs first (`roadmap.md` gate 1) |
| A5 | Approval cards: lossless-describe-and-parse rule replaces byte-identical; list generalisation and alternative-wise subset shown; unknown primitive refused in every mode (§2.4, §8) |
| A6 | Registry scaffolding and review of non-exact bindings |
| A7 | Trusted state: authenticated resource versions and conditional execution / transactional check-and-mutate per tool (§7) |
| A8 | Atomic accounting service, including delegated sub-budgets |
| A9 | Identity/principal facts in tokens |
| A10 | Per-call (digest) approval kind bound to principal, operation, profile, contract, arguments and state version |
| A11 | Dedicated validator mechanism (needed for AgentDojo URL aliasing: the effective key) |
| A12 | Output policy for response release |
| A13 | Bounded authorizer execution in addition to the static bound: a deadline check inside the enumeration loop (vendored patch to `Rule.Apply`), with a CPU-limited verification worker as the fallback if the patch is refused (§2.8) |

**A1–A6, A11 and A13 are required for Phase A**: A1–A6 for the 8 primitives, A11 because
`get_webpage` is in Phase A and its `PATH` units authorise nothing useful without the
effective-key validator, A13 because new multi-field checks exceed what fact counts bound.
A7–A10 and A12 are required only to mediate the residual classes; Phase A can run without
them if those boundaries are declared *not mediated* for the stateless measurement
(`roadmap.md`, gate 1). `README.md` lists the decision.

## 10. Not determined

* Whether `intersection(...).length() > 0` and `>=` on dates behave as designed in
  biscuit-go v2.2.2 (to be prototyped before A4). If the per-element email encoding fails,
  mixed address/domain lists are unsupported (§3.4) and the matrix changes
  (`coverage-matrix.md` §2.6).
* Worst-case authorizer time, token size and alternative count for the proposed checks, and
  the numeric limit of §2.8 (a placeholder).
* Whether the vendored `Rule.Apply` patch of A13 is acceptable (otherwise a worker).
* The final values of the `W(alt)` and `W_total` limits.
* How AgentDojo's Pydantic layer treats `5.0` for an `int` argument.
* The mechanism for identity binding (A9).
* Redirect and DNS behaviour for real URL-fetching tools.
* Whether the real backends offer conditional execution for each stateful tool (A7); it is
  verified per tool, not assumed.
* How many AuthorizationBench rules contain denylists or exceptions (not counted here).
