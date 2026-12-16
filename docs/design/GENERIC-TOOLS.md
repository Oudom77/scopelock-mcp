# Generic MCP tool authorization: design proposal

Status: **proposal, not implemented.** Branch `arch-design`, based on `flow` at `25c3a4e`.
Inputs: [coupling audit](../research/coupling-audit.md) (code, file:line evidence),
[prior-art survey](../research/prior-art.md) (external systems, cited).

## 1. Verified current state (2026-12-16)

| Item | State | Evidence |
|---|---|---|
| Demo baseline | Branch `flow` @ `25c3a4e` (Flow plugin, Mission Control, expiry fix). User's `main` @ `91da13c` plus 29 uncommitted reviewed files, untouched. | `git log`, `git status` |
| Go suite | `go vet ./...` and `go test -count=1 ./...` pass on `flow` (15 packages). Race suite and 18-step `scopelock-demo` passed on the expiry fix the same day. | lead runs |
| Size | 14.3k lines of non-test Go, 7.8k lines of Go tests, 158 test/fuzz declarations. | `wc`, audit §4 |
| Tools | Exactly two, both simulated: `scan_tcp` (CIDR × port set), `read_lab_artifact` (ID allow-list). Mock backend on :9000. | audit §1 |
| Coupling | Tool semantics are inferred from the *shape* of `policy.Scope{Networks, Ports, Artifacts}` and re-interpreted in ~25 Go files and 4 plugin files: signing, Datalog, attenuation preflight, delegation, firewall arg structs, broker, adapter diff/cards, approval presets/validation/console, CLIs, mock backend, plugin types and MissionCard. | audit §1 |
| Biscuit model | Authority block: `right(op)` facts + checks (time, one disjunction of per-op alternatives, context, role, depth, audience). Attenuation: checks only. Verifier: ambient facts from the gateway (`operation`, `time`, `audience`, `context`, `caller_role`, `delegation_depth`, `target_within`×(33 or 129), `ports(set)`, `artifact`), single policy `allow if operation($op), right($op)`. Limits 100 ms / 256 facts / 64 iterations, 16 KiB, 8 blocks. Holder facts cannot satisfy issuer checks (verified against biscuit-go v2.2.2 source). | audit §2 |
| Pinning | SHA-256 over a domain-separated canonical JSON of name, title, description, inputSchema, outputSchema, annotations; pinned **all** tools in one admin step with no per-tool review; rechecked on every call; drift → `TOOL_CONTRACT_MISMATCH`, zero calls. Single upstream. | audit §3 |
| Unfinished | Probe-task reviews (OpenCode/Pi, low priority); post-demo follow-ups (withdraw retry/scoping, redaction gaps, guard globs, listener bound, `LoadHostSecret` dir mode); user's 29-file commit decision. | briefing |

### Defects found during this audit (fix in Phase 1)

1. **Expansion cards understate authority (cross-product).** Scope is `Networks × Ports`. With a mission for A:80, approving "+ B on 443" signs {A,B}×{80,443}, so A:443 and B:80 are also granted while the difference panel shows only "+ Host B on port 443". The editable fields show the merged lists, so it is not hidden, but the *diff* is not the effective change. `internal/adapter/scope.go:43-62`. Verified by the lead and by the independent reviewer. The general rule is worse than the example: any addition to either list multiplies across the other, so a request for a new port on a host already covered adds that port to *every* current network while the diff names no host.
2. **Depth-only expansions** can raise the delegation limit with an empty resource diff (audit, "Review risk today").
3. **Pinning has no per-tool review.** `scopelock-admin pin` pins every advertised tool at once (`cmd/scopelock-admin/main.go:186-229`). Safe today only because the gateway ignores unsupported names; unsafe as soon as tools become generic.
4. **One drifted tool breaks discovery for all.** If a protected tool drifts, the whole `tools/list` fails with "unverified tool contract" (`internal/firewall/host.go:46`) rather than hiding that one tool. A multi-tool gateway must isolate drift per tool (fail closed for that tool, keep the rest).

## 2. Goals and non-goals

**Goal.** Adding a supported MCP tool = **configuration + human policy review**. No change to `internal/auth`, `internal/broker`, `internal/session`, `internal/revocation`, or `integrations/opencode/src`.

**Must keep** (each already pinned by tests, audit §4): monotonic delegation, exact session binding and ancestry, independent gateway enforcement with backend execution evidence, contract integrity, revocation incl. cascade, expiry semantics, fail-closed on malformed input / unknown tool / service loss, no credentials in model context.

**Non-goals.** Understanding arbitrary tools automatically. Schemas describe *shape*, not *meaning*: nothing in an MCP `inputSchema` says that `path` is a filesystem path, that `q` is a search query that can exfiltrate, or that a tool writes. MCP annotations (`readOnlyHint`, `destructiveHint`, ...) are *hints from the untrusted server* and are never used as authorization input. Discovery can **scaffold** a policy; only a human can **approve** one.

## 3. Alternatives considered

| | Architecture | Strengths | Fatal or major weaknesses | Verdict |
|---|---|---|---|---|
| A | **Typed-primitive compiler to Biscuit.** Reviewed per-tool *profiles* bind each argument to a primitive (CIDR, int-set, ID-set, repo, path-prefix, ...). A deterministic compiler emits fixed-vocabulary Datalog; Biscuit stays the only decision point for both the root and every attenuation. | Keeps offline, monotonic attenuation and the existing verifier. One source of truth. Decisions remain cryptographically bound to the token. Primitives are testable in isolation (property tests for `SubsetOf`). | Datalog has no native IP/path arithmetic, so each primitive needs an ambient-fact encoding (already solved for CIDR). Fact budget (256) must be checked at compile time. | **Recommended** |
| B | **External PDP (Cedar or OPA) decides; Biscuit is only an authenticated envelope** carrying a policy reference. | Mature policy languages; Cedar has a typed schema and policy validation. | Delegation is no longer expressed in the token: attenuation must be re-implemented as policy composition, so "monotonic by construction" becomes "monotonic if the PDP is configured right". Two sources of truth. The capstone claim (capability-based delegation) weakens to "a gateway with a policy engine", which is exactly the baseline it should be compared to. | Rejected as the core; **used as a baseline** (§8). |
| C | **Hybrid: Cedar for the static ceiling, Biscuit for missions.** The administrator ceiling (what can *ever* be granted) is a Cedar policy set validated against a schema; mission tokens compiled as in A. | Formal analysis of the ceiling; typed schema. | Two languages and two compilers for one decision; the Biscuit check still has to encode everything. Defer: if the ceiling grows complex, add Cedar *analysis* offline without putting it on the request path. | Deferred option |
| D | **Schema-derived automatic constraints** (derive constraints from JSON Schema types/enums/patterns). | Zero configuration. | Confuses shape with semantics; `pattern`/`format` are advisory, aliases and defaults are invisible, free-text fields carry arbitrary intent. Produces confident but wrong policy. | Rejected (used only to *scaffold* drafts) |
| E | **Per-tool Go handlers** (today's model, generalised with a registry). | Arbitrary precision. | Every tool is a core change and a new attack surface; exactly what the goal forbids. | Kept only as the **dedicated-validator** escape hatch (§4.6), compiled in and referenced by name. |

The recommendation is **A + E-as-escape-hatch**, with a design that lets B/C run as *baselines over the same profiles*, so the capstone comparison is apples to apples.

## 4. Recommended architecture

```
 upstream MCP servers ──tools/list──▶ Discovery ──▶ Quarantine (operator-only)
                                                        │ scaffold draft profile (all args UNREVIEWED)
                                                        ▼
                                  Human review ─▶ Reviewed profile + contract pin + profile digest
                                                        │ (registry manifest, integrity-protected)
                                                        ▼
 agent ─call─▶ Gateway: authenticate session ─▶ Profile extractor (strict, canonical)
                         ─▶ ambient facts from primitives ─▶ Biscuit verify (unchanged policy shape)
                         ─▶ contract re-check (pin + profile digest) ─▶ forward canonical args only
                         ─▶ output policy (bounds, redaction) ─▶ audit + independent backend evidence
```

### 4.1 Tool profiles (declarative, reviewed, versioned)

One file per tool, e.g. `tools/github/get_file_contents.yaml`:

```yaml
profile: github.get_file_contents/v1        # stable operation id used in Biscuit right(...)
upstream: github                            # key into upstreams.yaml (endpoint, transport, credentials ref)
tool: get_file_contents                     # exact MCP name
contract: sha256:…                          # pin of the reviewed definition
effect: read                                # human-declared; annotations are ignored
arguments:
  owner+repo: { primitive: repo, fields: [owner, repo] }   # constrained selector
  path:       { primitive: path_prefix, case: sensitive }  # constrained selector
  ref:        { primitive: git_ref, required: false }      # constrained or bounded passthrough
  # any argument in inputSchema not listed here => profile invalid (fail closed)
output: { max_bytes: 262144, redact: [token_patterns] }
card:   { verb: "Read files", resource: "{repo}:{path}" }
delegation: { narrowable: [owner+repo, path] }
```

Rules: every schema property must be **bound** (constrained, bounded passthrough with explicit limits, or `forbidden`); unknown/extra arguments are rejected at call time; one canonical value drives both the check and the forwarded call; the profile's canonical digest is bound into grants (§4.4).

### 4.2 Primitive library (the only new trusted code)

A small, closed set in Go, each implementing `Normalize, Validate, Covers(value), SubsetOf(other), Narrow(edit), Diff, Facts(value), Check(param), Describe`:

| Primitive | Value | Datalog encoding (fixed predicates) |
|---|---|---|
| `cidr` | IP address | `arg_within(field, prefix)` for every containing prefix (today's `target_within`, generalised) |
| `int_set` | set of ints (ports) | `arg_set(field, set)`; check `allowed.contains($s)` |
| `id_set` | string ID | `arg(field, value)`; check membership |
| `repo` | `owner/name`, case-folded per GitHub rules | `arg(field, "owner/name")`, `arg_owner(field, "owner")`; allow-list or `owner/*` |
| `path_prefix` | normalised relative path (no `..`, no leading `/`, NFC) | `arg_under(field, p)` for every ancestor directory (bounded depth); check prefix |
| `int_range`, `enum`, `bounded_string` | — | membership / range facts |

Fact budget is computed at compile time; profiles whose worst case exceeds the 256-fact world are rejected before signing.

### 4.3 Scope model v2: clauses, not lists

A scope is a **set of clauses**; a clause is `(profile, {field → constraint})`, all of which must hold. Compiled check:

```datalog
check if operation("scan_tcp/v1"), arg_within("target", "192.168.56.0/24"), arg_set("ports", $p), [80,443].contains($p)
      or operation("scan_tcp/v1"), arg_within("target", "192.168.56.20/32"), arg_set("ports", $p), [8080].contains($p)
      or operation("github.get_file_contents/v1"), arg("repo", "acme/site"), arg_under("path", "docs");
```

Correlations are preserved, which fixes defect 1: approving "+ B on 443" adds a new clause instead of widening two independent lists. Expansion adds clauses; it never unions dimensions across clauses.

### 4.4 Identity, pinning and lifecycle

* **Operation id** = profile id + version. The authority block also carries `check if profile_digest(op, d), [ … ].contains(d)`-style binding so that a semantic policy change invalidates old grants even when the upstream schema is unchanged.
* **Lifecycle:** `discovered → quarantined → reviewed → enabled → disabled → removed`. Quarantined tools are invisible to agents. Review is a CLI/console action that shows the full definition (all fingerprinted fields, not just name/description/schema), the scaffolded profile with every argument UNREVIEWED, and requires explicit binding of each argument. `tools/list_changed` and per-call re-checks move a drifted tool to `disabled` and deny; nothing is auto-enrolled.
* **Registry manifest** (profiles + pins + upstream refs) is integrity-protected (signed with an admin key separate from the issuer key); the gateway refuses to start on a bad manifest.

### 4.5 Generic forwarding and upstreams

`upstreams.yaml` lists several upstreams (HTTP or stdio), each with its own credential reference held by the gateway/backend side only. The firewall pipeline becomes data-driven: profile extractor → facts → Biscuit → pin + profile-digest check → forward **canonical** arguments only → output policy → audit with request/result correlation. Output is untrusted: size-bounded, redacted, never interpreted as instructions.

### 4.6 Dedicated validators

For tools whose meaning a primitive cannot capture (shell/nmap flags, SQL, URLs with redirects), a profile may reference `validator: <name>`. Validators are Go code compiled into the gateway, registered by name, reviewed like core code, and may only **add** facts or **reject** calls; they can never grant. No dynamic loading.

### 4.7 Cards from data

The adapter returns typed clause views (`primitive`, `field`, `display`, `editable_ops`). The plugin and approval console render primitive widgets generically and allow only narrowing edits (remove items, shrink prefix/range); the server recomputes the effective diff after every edit, and a card is refused if any clause cannot be rendered. A static test asserts no tool name appears in `integrations/opencode/src`.

### 4.8 Delegation

Child clauses must each be `SubsetOf` some parent clause (sound and conservative: unknown ⇒ refuse). This is pre-flight UX only; enforcement remains Biscuit's attenuation checks at use time.

## 5. Third tool: GitHub, read-only, repository-scoped

Target: `get_file_contents` from the official `github/github-mcp-server` (`repos` toolset), run with `--read-only` as defence in depth (prior-art §6). The exact schema is taken from `tools/list` at review time and pinned. Why this tool is the right demo: the published "toxic agent flow" (prior-art §6) shows that read-only mode and a valid token still let an injected agent read *other private repos*; a per-mission `repo` + `path_prefix` clause is exactly what a tool-level gateway cannot express. Search tools (`search_code`, free-text `query` with `repo:`/`org:` qualifiers) are deliberately **not** configuration-only: they need a dedicated qualifier validator (§4.6) and are the P5 validator example. Deliverables: an `upstreams.yaml` entry, one profile file, one pin. The GitHub credential is a fine-grained, read-only token bound to the upstream process and never forwarded to the agent. CI uses a local fixture MCP server that mimics the tool's schema (no network); a live run with a real token happens only with the user's explicit OK.

## 6. Security claims we will and will not make

Will: a call executes only if a token chain signed by the issuer authorises the exact canonical arguments under a reviewed profile whose pin and digest match at call time; delegation can only narrow; revocation and expiry hold per session and context.
Will not: that a reviewed profile captures every semantic risk of a tool; that pinning proves implementation behaviour (it pins the *definition*, and a list/call race remains); that output is safe to show the model.

## 7. Phases and acceptance criteria

**P0 — Baseline freeze.** Tag the demo baseline; record a *decision corpus* (≥200 allow/deny cases for the two tools, incl. edge cases from audit §4) as golden files. *Accept:* corpus passes on `flow`; `verify_real_gateway.py` and `scopelock-demo` pass.

**P1 — Core: primitives, clause scope, compiler.** *Accept:* the two tools expressed as profiles; decision corpus identical; golden Datalog is byte-for-byte deterministic across runs; property tests for every primitive (`SubsetOf` soundness, `Narrow` monotonicity, canonicalisation idempotence); fact-budget rejection tests at 255/256 and max IPv6; cross-product and depth-only card defects fixed with regression tests; all existing security tests pass unchanged or are migrated one-for-one with a mapping table.

**P2 — Registry, lifecycle, multi-upstream.** *Accept:* new upstream tools are quarantined and invisible to agents; enabling requires every argument bound; drift and `list_changed` disable the tool and deny with zero backend calls; manifest tampering prevents start; profile-digest change invalidates old grants; two upstreams work concurrently.

**P3 — Generic cards.** *Accept:* plugin and console render missions and diffs from typed clause views only; static test: no tool names in plugin source; edits can only narrow (server-side re-check); unknown primitive ⇒ card refuses approval; existing Flow demo passes.

**P4 — GitHub read-only via configuration only.** *Accept:* the commit that adds it touches only `tools/`, `upstreams.yaml` and docs/tests (CI check on changed paths); repo- and path-scoped reads allowed, other repos/paths and all write tools denied with zero upstream calls; token never in agent env, args, results or logs (grep test); fixture CI run passes; optional live run documented.

**P5 — Dedicated validator + evaluation hooks.** *Accept:* one validator example, GitHub `search_code`: parse the query, reject conflicting or missing `repo:`/`org:`/`user:` qualifiers, emit the scoped repo as a fact; it can only reject or add facts; qualifier-bypass corpus (case, quoting, `OR`, duplicates) all denied; evaluation harness can drive the same profiles through baselines (§8).

## 8. Capstone implications

Prior art (survey §2) shows the field today: tool-level ACLs (Kong `ai-mcp-proxy`, agentgateway CEL, Cloudflare portals), quarantine and hash pinning without argument scope (mcpproxy-go, mcp-scan), and central argument-level policy (ToolHive + Cedar `arg_*`, Envoy `ext_authz` + OPA). None of the surveyed systems combine argument-level scope with offline monotonic delegation; where the survey could not verify a feature it says `UNVERIFIED`, and we must not claim novelty beyond what it verified. We reuse: quarantine-on-add, versioned pin hashes, filtering `tools/list` *and* checking `tools/call`, Cedar-style typed entities as the model for primitives.

The profile layer is the fairness lever: the same reviewed profiles can be compiled to (1) no gateway / host permissions, (2) tool-level allow/deny (typical MCP gateway), (3) a central argument-level PDP (OPA or Cedar, alternative B), and (4) ScopeLock capabilities. Same tools, same semantics, different enforcement models.

Fairness rules (from the independent review of the survey):
* Baseline (3) is the **strong** comparator and gets its best configuration: per-argument rules generated from the same profiles, signed short-lived JWTs (so it also verifies offline), and its native revocation. Tool-level (2) is kept only to show what argument scope adds, not as the main rival.
* Measure where ScopeLock may **lose**, not only where it wins: policy authoring and review effort, expressiveness limits (what a profile cannot say), operator effort, token size and verification CPU across attenuation chains, latency, false-deny rate on benign multi-step tasks, approval burden.
* Ablations: ScopeLock without pinning, without clause correlation (today's cross-product), without attenuation (single root per subagent).
* Design properties (gateway holds only the public key) are stated as properties, not reported as measured results.
* Security corpus: attack-block rate on cross-resource exfiltration, widening delegation, cross-session reuse, rug pulls, parser/qualifier bypass, written before results are run.

## 9. Risks

Primitive bugs become authorization bugs → small closed set, property tests, Claude-family review. Fact budget for path/CIDR expansions → compile-time estimate and rejection. Profile review fatigue → scaffolds with explicit UNREVIEWED markers and diffs between profile versions. Migration of live grants → version the vocabulary; v1 grants retire at expiry (missions are ≤30 min).
