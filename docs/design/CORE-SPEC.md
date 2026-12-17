# Generic core: implementation specification

Status: **binding spec for the core rewrite** (milestones C1–C2 below). Companion to
[GENERIC-TOOLS.md](GENERIC-TOOLS.md). Where this document and the design disagree, this
document wins; anything it does not decide must be **rejected by default** and raised
with the lead, not invented.

## 0. Invariants (must hold after every milestone)

1. **Grants are independent.** A request is authorized only if **one single grant** covers
   **every** argument of the request. Constraints from different grants never combine.
2. **Monotonic attenuation.** Every attenuation block can only narrow. Biscuit enforces it
   at use time; the Go preflight (`SubsetOf`) is UX only and must be conservative
   (unknown → refuse).
3. **Approval = issuance.** The authority that gets signed is byte-identical (by digest)
   to the authority the human approved. Every increase in effective authority is shown.
4. **Fail closed.** Unknown tool, unknown field, unknown primitive, ambiguous value,
   budget overflow, semantics version mismatch → deny, never "best effort".
5. **Trusted runtime checks stay in Go**, outside Biscuit: session binding and ancestry,
   revocation incl. cascade, contract pin re-check, backend identity and execution
   evidence. Biscuit decides capability authorization only.
6. **Determinism.** Same normalized input → byte-identical Datalog, parameters, canonical
   JSON and digests, on every run and platform.

## 1. Data model (package `internal/policy`, new types; v1 types stay until C2 removes them)

```go
type ToolKey struct {        // identity of an authorizable operation
    Upstream string          // registry id of the upstream server, e.g. "lab"
    Tool     string          // exact MCP tool name
}
// Operation id used in Biscuit: "<upstream>/<tool>" (validated charset [a-z0-9_.-], '/', max 128).

type Grant struct {
    Tool        ToolKey
    Contract    string                // "sha256:<hex>" pin of the reviewed tool definition
    Profile     string                // "sha256:<hex>" digest of the reviewed profile (policy version)
    Constraints map[string]Constraint // field -> constraint; MUST cover every constrained field of the profile
}

type Constraint struct {
    Primitive string          // "cidr" | "int_set" | "id_set" | "repo" | "path_prefix" | "git_ref"
    Values    []string        // canonical string forms, sorted, de-duplicated
}

type ScopeV2 struct {
    Version            int        // == 2
    Audience           string     // gateway audience bound into Digest() and authority checks
    Grants             []Grant    // 1..32, canonical order (sorted by canonical JSON)
    NotAfter           time.Time
    ContextID          string
    AllowedRole        string
    MaxDelegationDepth *int
}
```

`ScopeV2.Normalize()` canonicalizes every constraint through its primitive, sorts grants,
**removes exact-duplicate grants only** (never merges different grants), enforces limits,
and rejects: zero grants, a grant missing a profile field, a field not in the profile,
an unknown primitive, an empty constraint, >32 grants.

`ScopeV2.Digest()` = SHA-256 over `"scopelock-grant-v2\n"` + canonical JSON of the
normalized scope (keys sorted, no insignificant whitespace, times as RFC 3339 UTC seconds).

## 2. Primitives (package `internal/primitive`)

```go
type Primitive interface {
    Name() string
    Canonical(raw string) (string, error)          // one constraint value
    CanonicalArg(arg json.RawMessage) (Arg, error) // one request argument (strict JSON type)
    Covers(c []string, a Arg) bool                 // constraint values cover the argument
    SubsetOf(child, parent []string) bool          // sound: true => every arg covered by child is covered by parent
    Facts(field string, a Arg) []Fact              // ambient facts; bounded count, see MaxFacts
    MaxFacts() int
    Check(field, param string) string              // Datalog fragment, fixed predicates only
    Describe(c []string) []string                  // human-readable, no truncation without "+N more"
}
```

| Primitive | Request arg | Constraint values | Ambient facts (fixed predicates) | Check fragment |
|---|---|---|---|---|
| `cidr` | one IP address (no prefix, no zone) | masked prefixes, not `/0` | `arg_net(field, p)` for every containing prefix (33 / 129) | `arg_net(F, $x), {P}.contains($x)` |
| `int_set` | JSON array of ints, 1..64, each 1..65535; duplicates are de-duplicated and the canonical (deduped, sorted) array is forwarded | ints | `arg_ints(field, set)` | `arg_ints(F, $s), {P}.contains($s)` (subset) |
| `id_set` | one ID (`[a-z0-9]` first, then `[a-z0-9_-]`, 1..64; matches v1 `ValidArtifactID`) | IDs | `arg_id(field, v)` | `arg_id(F, $v), {P}.contains($v)` |
| `repo` | composite of two string fields `owner`,`repo` → `owner/name` lower-cased; charset `[A-Za-z0-9._-]`, owner ≤39, name ≤100, reject `.`/`..`, names ending `.git` | `owner/name` or `owner/*` | `arg_repo(field, "o/n")`, `arg_owner(field, "o")` | `arg_repo(F,$r), {P}.contains($r) or …` — see note |
| `path_prefix` | relative path: ASCII printable only, no leading `/`, no `\`, no empty/`.`/`..` segments, no NUL/control, ≤1024 bytes, ≤32 segments, case-sensitive; `""` = repo root | normalized prefixes (`""` = everything) | `arg_under(field, a)` for every ancestor incl. itself and `""` | `arg_under(F,$a), {P}.contains($a)` |
| `git_ref` | `refs/heads/<n>`, `refs/tags/<n>`, or 40-hex SHA (lower-cased); bare names **rejected** (branch/tag ambiguity); absent only if constraint contains `"default"` | same forms, plus `"default"` | `arg_ref(field, v)` (`"default"` when absent) | `arg_ref(F,$v), {P}.contains($v)` |

Note (`repo` with both exact and `owner/*` values): emit two sets, `{P_exact}` and
`{P_owner}`; the grant's check uses `(arg_repo(F,$r), {P_exact}.contains($r))` or
`(arg_owner(F,$o), {P_owner}.contains($o))`. Because Datalog `or` is top-level only, a grant
whose constraints need an internal disjunction is **compiled into several alternatives that
differ only in that one field and are otherwise identical copies of the same grant**. That is
still one grant: no constraint from another grant enters.

Property tests (testing/quick or a seeded generator, ≥10k cases each): `Canonical`
idempotent; `CanonicalArg` rejects every non-canonical encoding it cannot map uniquely;
`SubsetOf(c,p) && Covers(c,a) ⇒ Covers(p,a)`; Datalog check agrees with `Covers` on random
inputs (run through a real Biscuit authorizer); `len(Facts) ≤ MaxFacts`.

## 3. Profiles (package `internal/profile`, JSON, no new dependencies)

```json
{
  "profile_version": 1,
  "tool": {"upstream": "lab", "name": "scan_tcp"},
  "contract": "sha256:…",
  "effect": "read",
  "arguments": {
    "target": {"bind": "constrained", "primitive": "cidr", "required": true},
    "ports":  {"bind": "constrained", "primitive": "int_set", "required": true}
  },
  "composites": {},
  "output": {"max_bytes": 65536},
  "card": {"verb": "Scan TCP ports", "fields": ["target", "ports"]}
}
```

* `bind`: `constrained` (primitive) | `passthrough` (`type` string/int/bool, `max_len`/`min`/`max`,
  optional `enum`) | `forbidden`. Composite bindings (`repo` from `owner`+`repo`) declared
  under `composites`.
* **Every property of the pinned `inputSchema` must be bound**, else the profile is invalid.
* Profile digest = SHA-256 over `"scopelock-profile-v1\n"` + canonical JSON of the profile.
* Extractor: strict JSON (existing `internal/strictjson` limits), reject unknown/duplicate
  keys and wrong types, produce **canonical args**; the gateway forwards **only** the canonical
  args (re-serialized), never the original bytes.
* The two lab tools get profiles under `configs/tools/lab/`. Their decisions must match the
  baseline corpus except where the corpus marks a defect.

## 4. Compilation (package `internal/compile`)

Authority block: `right("<op>")` per distinct op; then

```
check if time($t), $t <= {exp};
check if semantics("scopelock-v2");
check if <alt_1> or <alt_2> or … ;           // one or more alternatives per grant
[check if context({ctx});] [check if caller_role({role});] [check if delegation_depth($d), $d <= {max_depth};]
```

Each alternative: `operation({op_i}), tool_contract({op_i}, {c_i}), tool_profile({op_i}, {d_i}), <field checks of grant i>`.
Parameter names are deterministic and collision-proof (`g<i>_f<j>` by grant index and sorted field index), grants in canonical order. Attenuation
blocks use the same compiler on the child `ScopeV2` (no `right` facts). Policy stays
`allow if operation($op), right($op)`.

Gateway ambient facts per call: `operation(op)`, `semantics("scopelock-v2")`, `tool_contract(op, pin)`,
`tool_profile(op, digest)` (from the **live** registry entry, after re-checking the pin),
the profile's field facts, plus the existing `time`, `audience`, `context`, `caller_role`,
`delegation_depth`. Budget: compile-time estimate per profile (`Σ MaxFacts` + fixed facts)
must be ≤ 200 (limit 256); otherwise the profile is rejected at load.

Tokens without `semantics("scopelock-v2")` are rejected by the v2 gateway (missions are
≤ 30 min; no v1 compatibility path).

## 5. Approval integrity (adapter + approval service + plugin)

* **Expansion adds grants; it never edits existing grants.** New scope = old grants ∪ new
  grants (+ any change to expiry, depth, role, context, each shown as its own line).
* Effective-authority diff = new grants not covered (`SubsetOf`) by any single old grant,
  plus every scalar change. The card shows exactly that. If any element cannot be described
  by its primitive, the card switches to **full mode**: the complete proposed scope is
  shown and must be approved as a whole.
* **Binding.** The proposal carries `Digest()` of the exact normalized `ScopeV2` to be signed.
  The card displays it (short form). `Decide` must echo the digest; issuance re-normalizes
  and refuses on mismatch. Narrowing edits produce a new scope and a new digest, which must be
  re-displayed and re-approved.
* **Widening edits require full re-approval.** The narrowing-only rule was dropped because
  it would deny legitimate human-approved widening. The issuer compares the edited scope
  with the active base scope, or with the agent's original proposal on a first mission.
  Any increase within the ceiling requires a full card showing the complete resulting
  scope and a fresh approval of its new digest. The issuer rechecks the card and digest
  before signing. Unknown primitives block approval in either mode.
* Cards are rendered from typed data (`{op, verb, fields:[{field, primitive, display[]}]}`),
  not from tool-specific code. A static test asserts no lab tool names in
  `integrations/opencode/src` and `internal/approval` UI code.

## 6. Milestones

**C1 — primitives, profiles, compiler (new packages only, not wired).** Accept: all property
tests; golden Datalog files for the two lab profiles byte-stable across 100 runs; Biscuit
round-trip tests showing (a) one grant authorizes, (b) two grants never combine (e.g. grant1
`A:{80}`, grant2 `B:{443}` denies `A:443`, `B:80`, and `A:[80,443]`), (c) attenuation with a
narrower grant set denies everything outside it for every primitive, (d) budget rejection;
`go vet`, full test suite green; no change to existing packages' behaviour.

**C2 — wire-up and migration.** Gateway, firewall, broker, delegation, adapter, approval and
plugin switch to `ScopeV2`; the two lab tools run through profiles; v1 code removed. Accept:
baseline corpus: every `baseline` case unchanged, every `defect` case now yields the secure
outcome (TestKnownDefects inverted into regression tests); approval digest binding tests
(tamper between approval and issuance → refused); full-mode card test; scopelock-demo
(adapted only where the card wording changes) and `verify_real_gateway.py` pass on isolated
ports; static no-tool-names test.

Later milestones (separate tasks): R — registry lifecycle, quarantine, per-tool invalidation,
multi-upstream; G — GitHub `get_file_contents` by configuration only against a local stand-in.
