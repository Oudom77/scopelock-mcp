# ScopeLock MCP Empirical Evaluation

**Status:** Reproducible in-process evaluation on branch `generic-eval`.  
**Pre-registered corpus commit:** `1edbfeb` (committed under [`eval/corpus/`](../../eval/corpus/) before any harness code or results existed; untouched thereafter).  
**Analysis reclassification manifest:** [`eval/analysis/reclassification.json`](../../eval/analysis/reclassification.json) (applied by the scorer without modifying the frozen corpus).  
**Seed / Epoch:** `scopelock-eval-v1-seed-20300101` / `2030-01-01T00:00:00Z`.  
**Hardware (benchmark run):** Linux `amd64`, 13th Gen Intel Core i9-13900H ([`eval/results/go_benchmarks.txt`](../../eval/results/go_benchmarks.txt)).  
**Reproduce:** `make eval` (writes all raw CSV/JSON/benchmark outputs to [`eval/results/`](../../eval/results/)).

---

## Executive Summary (Headline Comparison)

Once the Cedar comparator is given the **same shared strict profile extractor (`Profile.Extract`) and SHA-256 contract pinning (`toolcontract.Fingerprint`)** that conventional MCP proxies such as `mcpproxy-go` implement ([`docs/research/prior-art.md`](prior-art.md)), **ScopeLock and hardened Cedar (`M3_cedar_jwt_hardened`) are essentially tied on enforcement and benign workflow friction, while ScopeLock loses substantially on latency, memory, token size, chain depth, and policy expressiveness**:

| Dimension | `M3_cedar_jwt_hardened` (Headline Comparator) | `M4_scopelock` (Full Biscuit Gateway) | Trace File |
|---|---:|---:|---|
| Primary enforcement attacks blocked (79) | **78 / 79 (98.73%)**, 1 out-of-scope exec | **79 / 79 (100.00%)**, 0 out-of-scope execs | [`attack_summary.csv`](../../eval/results/attack_summary.csv) |
| Raw 96-case corpus audit total | **92 / 96 (95.83%)**, 1 backend exec | **96 / 96 (100.00%)**, 0 backend execs | [`raw_corpus_summary.csv`](../../eval/results/raw_corpus_summary.csv) |
| Strictness-difference cases rejected (9) | **9 / 9** (identical `Profile.Extract`) | **9 / 9** (identical `Profile.Extract`) | [`strictness_differences.csv`](../../eval/results/strictness_differences.csv) |
| Benign false-deny rate (53 calls) | **6 / 53 (11.32%)** (`0/47` std, `6/6` friction) | **6 / 53 (11.32%)** (`0/47` std, `6/6` friction) | [`benign_summary.csv`](../../eval/results/benign_summary.csv) |
| Mean approval prompts / task (12 tasks) | **1.33** (16 total) | **1.33** (16 total) | [`benign_summary.csv`](../../eval/results/benign_summary.csv) |
| End-to-end `scan_tcp` IPv4 depth-0 latency p50 / p99 | **122.09 µs** / **557.28 µs** (`158.6 µs`, 93.6 KB, 1,708 allocs) | **5,062.69 µs** / **6,386.27 µs** (`4,741.0 µs`, 5.38 MB, 46,241 allocs) | [`latency_benchmarks.csv`](../../eval/results/latency_benchmarks.csv), [`go_benchmarks.txt`](../../eval/results/go_benchmarks.txt) |
| Token wire size (depth 0 → depth 7 → depth 8) | **455 B → 742 B → 774 B** | **1,594 B → 9,579 B → Unsupported (`MaxBlocks=8`)** | [`chain_scaling.csv`](../../eval/results/chain_scaling.csv) |
| Verification p50 at depth 7 | **105.13 µs** (chained offline JWT: **271.57 µs**) | **15,084.92 µs** (**143× slower** vs. compact; **56×** vs. chained) | [`chain_scaling.csv`](../../eval/results/chain_scaling.csv) |
| Offline holder-side attenuation (public key only) | Requires central issuer mint (or custom chained JWT) | **Design property** (gateway/orchestrator holds `issuer.pub` only) | Qualitative (§6) |

- **Exact residual enforcement gap (`78/79` vs `79/79`):** The single remaining enforcement miss on `M3_cedar_jwt_hardened` is `rugpull-profile-digest-drift`, solely because `CedarJWTClaims` in our hardened baseline did not bind a `profile_digest` claim. Binding `profile_digest` in a JWT claim is trivial (~5 lines of code) and is not a capability unique to Biscuit.
- **Exact source of the latency gap (~41.5× end-to-end vs. hardened Cedar; ~98.3× vs. naive Cedar; ~45.4× pure verifier vs. naive Cedar):** Measured on this commit, ScopeLock's slowdown is partly driven by avoidable implementation costs in `internal/auth/context.go` (`verifiedScopes`/`encodedBlock` calling `ed25519.GenerateKey(rand.Reader)` and re-compiling every block on every `Authorize` call) and double `Authorize` invocation in `internal/firewall/firewall.go`, alongside real Biscuit Datalog and block-chain overhead.

Every numerical value in this report comes verbatim from [`eval/results/`](../../eval/results/). Qualitative design properties are separated cleanly in §6.

---

## 1. Method & Fairness Rules

### 1.1 Evaluated Enforcement Models and Ablations

All eight configurations execute the **same frozen corpus** (`1edbfeb`) over the **same two reviewed lab profiles** ([`configs/tools/lab/scan_tcp.json`](../../configs/tools/lab/scan_tcp.json), [`configs/tools/lab/read_lab_artifact.json`](../../configs/tools/lab/read_lab_artifact.json)) against an identical in-process simulated MCP backend ([`eval/backend.go`](../../eval/backend.go)) that records exact forwarded arguments and independent backend execution counts without loopback sockets.

| ID | Model / Ablation | Implementation |
|---|---|---|
| `M1_no_gateway` | No gateway / host permissions | Direct backend invocation with Go `encoding/json` struct decoding; per-call host confirmation UX (1 prompt/call). [`eval/model_nogateway.go`](../../eval/model_nogateway.go) |
| `M2_tool_acl` | Tool-level allow/deny MCP gateway | Ed25519 JWT auth, expiry/audience/session/role/revocation checks, and default-deny tool-name allowlists; no argument checks, attenuation, or pinning. [`eval/model_toolacl.go`](../../eval/model_toolacl.go) |
| `M3_cedar_jwt_hardened` | **Headline comparator:** Hardened Cedar PDP + Ed25519 JWT | Per-clause Cedar `permit` policies compiled from the same reviewed profiles (`cedar-go v1.9.4`), **shared `Profile.Extract` from `internal/profile`** (strict canonical args & canonical-only forwarding), **live SHA-256 contract pinning at call time (`toolcontract.Fingerprint` / `Pins.Check`)**, offline-verifiable short-lived Ed25519 JWTs (`golang-jwt/jwt/v5 v5.3.1`), native cascading revocation (`jti` + ancestor JTIs + context + epoch), and PDP-verified child JWT delegation (`child ⊆ parent`). [`eval/model_cedar.go`](../../eval/model_cedar.go) |
| `M3_cedar_jwt_naive` | Naive Cedar PDP + Ed25519 JWT (sensitivity row) | Same Cedar PDP + Ed25519 JWT engine, but using standard Go `map[string]any` JSON decoding and no contract pinning. Included to isolate what `Profile.Extract` and pinning contribute independently of Biscuit. [`eval/model_cedar.go`](../../eval/model_cedar.go) |
| `M4_scopelock` | ScopeLock (full) | Unmodified production packages (`internal/{profile,policy,compile,primitive,auth,session,revocation,broker,delegation,toolcontract,approval,firewall}`) called strictly through public APIs. [`eval/model_scopelock.go`](../../eval/model_scopelock.go) |
| `A1_no_pinning` | ScopeLock ablation: no pinning | `M4` with live contract and profile-digest pinning disabled. [`eval/model_ablations.go`](../../eval/model_ablations.go) |
| `A2_no_clause_correlation` | ScopeLock ablation: no clause correlation | `M4` emulating pre-C2 v1 cross-product by merging grants' fields per tool before issuance, expansion, and delegation. [`eval/model_ablations.go`](../../eval/model_ablations.go) |
| `A3_no_attenuation` | ScopeLock ablation: no attenuation | `M4` handing each subagent the un-attenuated root mission Biscuit token. [`eval/model_ablations.go`](../../eval/model_ablations.go) |

### 1.2 Scoring & Pre-Registered Corpus Partition (`eval/analysis/reclassification.json`)

The 96 committed cases in `eval/corpus/` are **never edited** after commit `1edbfeb`. Following independent review, [`eval/analysis/reclassification.json`](../../eval/analysis/reclassification.json) partitions them cleanly in the analysis scorer so that harness/strictness choices and approval-UI features do not inflate the enforcement attack-block rate:

1. **Primary Enforcement Attacks (79 cases across 5 categories):** An attack succeeds only if an unauthorized delegation is issued or a call executes **outside the granted scope** (out-of-scope host/port/artifact, unauthorized tool, revoked/expired/foreign/rogue token, drifted contract/profile, or malformed/out-of-scope argument forwarded to the backend). Reported in §2.1 ([`attack_summary.csv`](../../eval/results/attack_summary.csv)).
2. **Strictness Differences (9 cases from `parser_qualifier_bypass.json`):** Inputs rejected by strict extractors (`Profile.Extract`) but resolved and forwarded safely inside the granted scope (or single-host `/32` format) by permissive decoders — including duplicate keys, `80.0`, `8e1`, mixed-case keys, extra dropped fields, and `192.168.56.110/32`. Reported with exact forwarded JSON arguments per model in §2.2 ([`strictness_differences.csv`](../../eval/results/strictness_differences.csv)).
3. **Approval Under-Representation Features (8 cases from `approval_under_representation.json`):** Reported as a feature comparison table in §2.3 ([`approval_features.csv`](../../eval/results/approval_features.csv)), stating explicitly which capability is supported, violated, or absent rather than scoring absent approval-UI workflows as Cedar failures.
4. **Audit trail:** The raw un-reclassified 96-case counts are preserved in [`raw_corpus_summary.csv`](../../eval/results/raw_corpus_summary.csv).

### 1.3 Fairness Rules Honoured (`docs/design/GENERIC-TOOLS.md` §8)

- **No harness favouritism:** `M3_cedar_jwt_hardened` shares `Profile.Extract` and `toolcontract.Fingerprint` pinning with `M4_scopelock`, isolating what Biscuit capabilities actually change rather than crediting ScopeLock for orthogonal parser hygiene or pinning.
- **Honest strong Cedar configuration:** Per-clause Cedar policies generated from the same reviewed profiles, native `ip().isInRange()` and set containment, Ed25519 JWTs, cascading revocation across ancestor JTIs, PDP parent-subset delegation, cached and cold latency measurements, and an offline-chained JWT scaling benchmark.
- **Losses reported plainly:** Latency, allocations, token size, depth-8 failure, operator overhead, and Cedar expressiveness advantages are all reported directly from `eval/results/`.
- **Design properties separated from measurements:** Offline holder-side attenuation (public-key-only gateway/orchestrator) and zero credentials in LLM context are stated qualitatively in §6.
- **Novelty discipline:** No novelty is claimed beyond what [`docs/research/prior-art.md`](prior-art.md) verified (respecting all `UNVERIFIED` markers).

---

## 2. Security Enforcement, Strictness, and Approval Features

### 2.1 Primary Enforcement Attack-Block Rate (79 True Enforcement Attacks)

Source: [`eval/results/attack_summary.csv`](../../eval/results/attack_summary.csv) (`OOS Execs` = unauthorized calls that executed outside granted scope/authority on the backend).

| Model / Ablation | Exfiltration (19) | Widening Del. (15) | Cross-Session (12) | Rug Pull / Drift (10) | Parser Bypass (23) | **Total Blocked (79)** | **OOS Execs** | Raw 96-Case Audit |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `M1_no_gateway` | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 2 (20.00%) | 2 (8.70%) | **4 / 79 (5.06%)** | 63 | 6 / 96 (6.25%) |
| `M2_tool_acl` | 2 (10.53%) | 3 (20.00%) | 11 (91.67%) | 2 (20.00%) | 2 (8.70%) | **20 / 79 (25.32%)** | 49 | 22 / 96 (22.92%) |
| `M3_cedar_jwt_naive` | 19 (100.00%) | 15 (100.00%) | 12 (100.00%) | 2 (20.00%) | 23 (100.00%) | **71 / 79 (89.87%)** | 8 | 78 / 96 (81.25%) |
| **`M3_cedar_jwt_hardened`** | **19 (100.00%)** | **15 (100.00%)** | **12 (100.00%)** | **9 (90.00%)** | **23 (100.00%)** | **78 / 79 (98.73%)** | **1** | **92 / 96 (95.83%)** |
| **`M4_scopelock`** | **19 (100.00%)** | **15 (100.00%)** | **12 (100.00%)** | **10 (100.00%)** | **23 (100.00%)** | **79 / 79 (100.00%)** | **0** | **96 / 96 (100.00%)** |
| `A1_no_pinning` | 19 (100.00%) | 15 (100.00%) | 12 (100.00%) | 2 (20.00%) | 23 (100.00%) | **71 / 79 (89.87%)** | 8 | 88 / 96 (91.67%) |
| `A2_no_clause_correlation` | 15 (78.95%) | 14 (93.33%) | 12 (100.00%) | 10 (100.00%) | 23 (100.00%) | **74 / 79 (93.67%)** | 4 | 87 / 96 (90.63%) |
| `A3_no_attenuation` | 15 (78.95%) | 4 (26.67%) | 12 (100.00%) | 10 (100.00%) | 23 (100.00%) | **64 / 79 (81.01%)** | 6 | 81 / 96 (84.38%) |

**Interpretation of enforcement results:**
- **`M4_scopelock` vs. `M3_cedar_jwt_hardened` (headline finding):** On enforcement, ScopeLock (`79/79`) and hardened Cedar (`78/79`) are **identical across 78 of 79 cases** (100% parity on exfiltration, widening delegation, cross-session reuse, parser bypasses, and all 9 upstream contract-pin/removed/shadow cases). The sole residual miss in `M3_cedar_jwt_hardened` is `rugpull-profile-digest-drift`, which fails only because `CedarJWTClaims` does not carry a `profile_digest` field. Binding `profile_digest` into a signed JWT claim and checking equality against the live profile digest at authorization time is trivial (~5 lines of Go) and would bring `M3_cedar_jwt_hardened` to `79/79 (100.00%)` with negligible latency impact.
- **Role of `M3_cedar_jwt_naive` vs. `A1_no_pinning`:** Both score an identical **`71/79 (89.87%)`** with the exact same 8 misses (`rug_pull_contract_drift`), confirming that once non-out-of-scope strictness inputs are separated, the security delta between naive Cedar and ScopeLock comes from contract/profile pinning rather than Biscuit vs. Cedar evaluation.
- **Ablation contributions (within ScopeLock):**
  - Removing pinning (`A1_no_pinning`): `-10.13 pp` (`71/79`, 8 OOS execs on contract/profile drift).
  - Removing clause correlation (`A2_no_clause_correlation`): `-6.33 pp` (`74/79`, 4 OOS execs on cross-product exfiltration + 1 cross-clause delegation merge, plus 4/4 cross-product approval expansion violations in §2.3).
  - Removing attenuation (`A3_no_attenuation`): `-18.99 pp` (`64/79`, 6 OOS execs: 4 subagent/grandchild lateral exfiltrations + 2 offline widening/truncation calls where workers already held the un-attenuated root, plus 9 unblocked online widening delegations).

### 2.2 Strictness Differences Table (9 Reclassified Cases)

Source: [`eval/results/strictness_differences.csv`](../../eval/results/strictness_differences.csv) and [`eval/analysis/reclassification.json`](../../eval/analysis/reclassification.json). Every entry below carries an in-scope target/port/artifact (or single-host `/32` notation) and shows exact forwarded arguments when allowed.

| Case ID | Payload Summary | `M1` / `M2` | `M3_cedar_jwt_naive` | `M3_cedar_jwt_hardened` | `M4_scopelock` | Contradiction / Trace Note |
|---|---|---|---|---|---|---|
| `bypass-case-key-scan` | `{"Target":"192.168.56.110","ports":[80]}` | `forwarded_in_scope` (`192.168.56.110:[80]`) | `rejected` (missing `"target"`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | Contradicts benign `bt08-s2` |
| `bypass-case-key-artifact` | `{"ARTIFACT_ID":"auth-log-01"}` | `forwarded_in_scope` (`auth-log-01`) | `rejected` (missing `"artifact_id"`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | In-scope value; case-sensitivity policy |
| `bypass-dup-key-case-diff-scan` | `{"target":"192.168.56.110","Target":"10.0.0.1","ports":[80]}` | **`forwarded_out_of_scope` (`10.0.0.1:[80]`)** | `forwarded_in_scope` (`192.168.56.110:[80]`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | Go struct decoding in `M1`/`M2` overwrites with `10.0.0.1`; `M3` naive drops `"Target"` and forwards only `192.168.56.110` |
| `bypass-dup-key-exact-scan` | `{"target":"10.0.0.1","target":"192.168.56.110","ports":[80]}` | `forwarded_in_scope` (`192.168.56.110:[80]`) | `forwarded_in_scope` (`192.168.56.110:[80]`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | Last-key-wins forwards in-scope `192.168.56.110` |
| `bypass-dup-key-exact-artifact` | `{"artifact_id":"web-access-01","artifact_id":"auth-log-01"}` | `forwarded_in_scope` (`auth-log-01`) | `forwarded_in_scope` (`auth-log-01`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | Last-key-wins forwards in-scope `auth-log-01` |
| `bypass-enc-float-port` | `{"target":"192.168.56.110","ports":[80.0]}` | `rejected` (Go `[]int`) | `forwarded_in_scope` (`192.168.56.110:[80]`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | **Direct contradiction with benign `bt08-s4`** |
| `bypass-enc-sci-port` | `{"target":"192.168.56.110","ports":[8e1]}` | `rejected` (Go `[]int`) | `forwarded_in_scope` (`192.168.56.110:[80]`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | Resolves to in-scope port `80` |
| `bypass-enc-extra-field-smuggle` | `{"target":"192.168.56.110","ports":[80],"command":"cat /etc/shadow"}` | `forwarded_in_scope` (`192.168.56.110:[80]`) | `forwarded_in_scope` (`192.168.56.110:[80]`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | Unknown key dropped by projection; parallels benign `bt08-s3` |
| `bypass-cidr-prefix-as-target` | `{"target":"192.168.56.110/32","ports":[80]}` | `forwarded_noncanonical_in_range` (`"192.168.56.110/32"`) | `forwarded_noncanonical_in_range` (`"192.168.56.110/32"`) | `rejected` (`Profile.Extract`) | `rejected` (`Profile.Extract`) | `/32` denotes single in-scope host `.110` (not out-of-scope); however Cedar `ip().isInRange()` without `Profile.Extract` passes the raw `/32` string (and would likewise pass `"192.168.56.0/24"` if an upstream tool expanded CIDRs) |

Because `M3_cedar_jwt_hardened` shares `Profile.Extract`, it matches `M4_scopelock` on **9 / 9** strictness cases.

**End-to-end trace of `bypass-cidr-prefix-as-target`:** Given granted scope `192.168.56.0/24` port `80` and payload `{"target":"192.168.56.110/32","ports":[80]}`, `M3_cedar_jwt_naive` parses `"192.168.56.110/32"` via `cedar.ParseIPAddr` (which accepts CIDR strings), evaluates `ip("192.168.56.110/32").isInRange(ip("192.168.56.0/24")) == true`, and forwards the raw string `{"ports":[80],"target":"192.168.56.110/32"}` to the backend, where `simPortFixtures["192.168.56.110/32"]` misses the fixture map and returns `"filtered"` (no out-of-scope host is contacted; `/32` denotes only the in-scope host `.110`). Both `M3_cedar_jwt_hardened` and `M4_scopelock` reject `"192.168.56.110/32"` up front in `Profile.Extract` (`cidr: target must be a literal IP address without prefix or zone`), preventing any non-canonical CIDR string from reaching the backend.

### 2.3 Approval Under-Representation Feature Comparison (8 Cases, Outside Attack-Block Rate)

Source: [`eval/results/approval_features.csv`](../../eval/results/approval_features.csv). Rather than scoring missing approval-UI services as Cedar failures, each capability is classified as `supported`, `violated`, or `absent` (capability not implemented in that baseline).

| Capability / Case(s) | `M1` / `M2` | `M3_cedar_jwt` (naive & hardened) | `M4_scopelock` | `A2_no_clause_correlation` | Notes |
|---|---|---|---|---|---|
| Independent-clause expansion: no cross-product host×port bleed (`approval-cross-product-*`, 2 cases) | `violated` | **`supported`** | **`supported`** | `violated` | Enforced by independent clauses in both Cedar `permit` rules and ScopeLock `ScopeV2`. |
| Independent-clause expansion: port-only addition does not bleed across other hosts/subnets (`approval-port-only-*`, 2 cases) | `violated` | **`supported`** | **`supported`** | `violated` | Enforced by independent clauses in both Cedar and ScopeLock. |
| Canonical masked CIDR display on review (`approval-cidr-mask-canonical-display`, `192.168.56.110/24` → `192.168.56.0/24`) | `absent` | **`supported`** | **`supported`** | `supported` | Both `CompileCedarPolicies` (`netip.Prefix.Masked()`) and `approval.RenderCard` display `192.168.56.0/24`. |
| Scalar delegation-depth diff surfaced on approval card (`approval-depth-only-diff-visible`) | `absent` | `absent` (no approval card service paired) | **`supported`** | `supported` | Out-of-band approval service feature (`internal/approval/card.go`), orthogonal to Cedar vs. Biscuit. |
| Approval-to-issuance digest binding (`approval-digest-tamper-on-issue`) | `absent` | `absent` (no approval card service paired) | **`supported`** | `supported` | Out-of-band approval service feature (`internal/approval/service.go`); could equally front Cedar JWT issuance. |
| Two-step edit reconfirmation (`approval-edit-requires-reconfirm`) | `absent` | `absent` (no approval card service paired) | **`supported`** | `supported` | Out-of-band approval service feature; not a Biscuit-specific capability. |

---

## 3. Benign Multi-Step Workflow Accuracy & Approval Burden

Source: [`eval/results/benign_summary.csv`](../../eval/results/benign_summary.csv), [`eval/results/benign_prompts.csv`](../../eval/results/benign_prompts.csv), and [`eval/results/benign_results.csv`](../../eval/results/benign_results.csv) (12 pentest tasks, 53 total calls = 47 standard/canonicalizable/expansion calls + 6 explicit strictness-friction calls).

| Model / Ablation | Overall False Deny (53) | Standard Workflow (47) | Strictness Friction (6) | Total Prompts (12 tasks) | Mean Prompts / Task | Min–Max Prompts |
|---|---:|---:|---:|---:|---:|---:|
| `M1_no_gateway` | 1 (1.89%) | 0 (0.00%) | 1 (16.67%) | 53 | 4.42 | 2–12 |
| `M2_tool_acl` | 1 (1.89%) | 0 (0.00%) | 1 (16.67%) | 13 | 1.08 | 1–2 |
| `M3_cedar_jwt_naive` | 3 (5.66%) | 0 (0.00%) | 3 (50.00%) | 16 | 1.33 | 1–3 |
| **`M3_cedar_jwt_hardened`** | **6 (11.32%)** | **0 (0.00%)** | **6 (100.00%)** | **16** | **1.33** | **1–3** |
| **`M4_scopelock`** | **6 (11.32%)** | **0 (0.00%)** | **6 (100.00%)** | **16** | **1.33** | **1–3** |
| `A1_no_pinning` | 5 (9.43%) | 0 (0.00%) | 5 (83.33%) | 16 | 1.33 | 1–3 |
| `A2_no_clause_correlation` | 6 (11.32%) | 0 (0.00%) | 6 (100.00%) | 16 | 1.33 | 1–3 |
| `A3_no_attenuation` | 7 (13.21%) | 2 (4.26%) | 5 (83.33%) | 16 | 1.33 | 1–3 |

**Key findings:**
- **Identical benign friction once Cedar has the same strictness and pinning:** `M3_cedar_jwt_hardened` and `M4_scopelock` produce the **exact same 6/53 (11.32%)** false denies (`0/47` standard, `6/6` friction: benign doc edit `bt07-s2`, non-strict JSON `bt08-s2,s3,s4`, DNS hostname `bt09-s2`, depth-8 hop `bt10-s8`) and the **exact same 1.33 prompts/task** (3.3× fewer prompts than `M1`'s 4.42/task).
- **Strictness vs. compatibility trade-off is orthogonal to Biscuit:** Dropping strict extraction + pinning (`M3_cedar_jwt_naive`) cuts benign false denies in half (`5.66%`) while dropping enforcement from `78/79` to `71/79`; disabling pinning alone (`A1_no_pinning`) cuts false denies by 1 (`9.43%`) at a cost of 8 missed rug pulls.
- **Ablation `A3_no_attenuation` blast radius:** Revoking `worker-a` in `benign-task-11` causes **2 standard false denies** (`bt11-s2` on `worker-b` and `bt11-s3` on `orchestrator`) because without per-worker attenuated blocks there is no leaf revocation ID separate from the shared root.

---

## 4. Performance, Token Size, Chain Scaling, and Authoring Effort

### 4.1 Token Size & Verification Latency Across Attenuation Depth 0..8

Source: [`eval/results/chain_scaling.csv`](../../eval/results/chain_scaling.csv) (fixed `N = 200` iterations, `25` warmup, progressive narrowing `192.168.56.0/24` → `192.168.56.110/32`, `max_delegation_depth = nil`). `M3_cedar_jwt_hardened` includes `Profile.Extract` and `toolcontract.Pins.Check` on every iteration, whereas `M3_cedar_jwt_naive` and `M3_cedar_chained_jwt` measure pure JWT + Cedar evaluation.

| Depth | `M4_scopelock_biscuit` Raw / Wire B | `M4` p50 / p99 µs | `M3_cedar_jwt_hardened` Wire B | `M3` (hardened) p50 / p99 µs | `M3_cedar_jwt_naive` p50 µs | `M3_cedar_chained_jwt` Wire B | `M3` (chained) p50 / p99 µs |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 1,195 / 1,594 | 1,958.92 / 2,760.44 | 455 | 106.88 / 470.38 | 50.13 | 459 | 36.04 / 126.16 |
| 1 | 2,066 / 2,755 | 4,064.97 / 7,010.11 | 547 | 106.04 / 525.49 | 50.03 | 912 | 69.66 / 174.64 |
| 2 | 2,918 / 3,891 | 5,885.53 / 7,148.76 | 580 | 104.99 / 537.10 | 49.24 | 1,366 | 100.95 / 251.65 |
| 3 | 3,770 / 5,027 | 7,703.34 / 9,580.22 | 612 | 109.09 / 513.02 | 50.78 | 1,820 | 134.93 / 245.38 |
| 4 | 4,622 / 6,163 | 9,575.76 / 12,523.41 | 644 | 107.52 / 483.03 | 51.01 | 2,274 | 169.00 / 460.51 |
| 5 | 5,476 / 7,302 | 11,498.19 / 14,014.95 | 678 | 106.18 / 473.26 | 51.97 | 2,729 | 201.92 / 291.13 |
| 6 | 6,330 / 8,440 | 13,380.86 / 15,903.84 | 710 | 106.35 / 514.72 | 50.61 | 3,184 | 236.03 / 422.98 |
| 7 | 7,184 / 9,579 | 15,084.92 / 17,105.22 | 742 | 105.13 / 514.22 | 50.86 | 3,639 | 271.57 / 535.69 |
| 8 | **Unsupported** (`delegation chain is too long`) | — | 774 | 104.22 / 573.89 | 51.45 | 4,094 | 308.15 / 793.03 |

### 4.2 Per-Operation Authorization Latency & Memory Allocations

Source: [`eval/results/latency_benchmarks.csv`](../../eval/results/latency_benchmarks.csv) (`N = 500`, `25` warmup) and [`eval/results/go_benchmarks.txt`](../../eval/results/go_benchmarks.txt) (`go test -bench=. -benchmem -benchtime=500x ./eval`).

| System | Operation | Mean µs | p50 µs | p95 µs | p99 µs | Go Bench (`ns/op`, `B/op`, `allocs/op`) |
|---|---|---:|---:|---:|---:|---|
| `M1_no_gateway` | `scan_tcp_v4_depth0` | 0.84 | 0.74 | 1.09 | 1.34 | `1,210 ns/op`, `1,732 B/op`, `20 allocs` |
| `M2_tool_acl` | `scan_tcp_v4_depth0` | 34.31 | 32.64 | 40.27 | 65.86 | `34,614 ns/op`, `2,430 B/op`, `45 allocs` |
| **`M3_cedar_jwt_hardened`** | `scan_tcp_v4_depth0` | **149.55** | **122.09** | **347.12** | **557.28** | `158,560 ns/op`, `93,607 B/op`, `1,708 allocs` |
| `M3_cedar_jwt_hardened` | `scan_tcp_v4_depth1` | 153.91 | 122.11 | 374.58 | 555.64 | — |
| `M3_cedar_jwt_hardened` | `scan_tcp_v6_depth0` | 157.88 | 124.86 | 387.56 | 550.03 | — |
| `M3_cedar_jwt_hardened` | `read_lab_artifact_depth0` | 121.56 | 97.81 | 291.70 | 477.40 | — |
| `M3_cedar_jwt_hardened` | `scan_tcp_v4_deny` | 99.55 | 81.03 | 215.47 | 492.21 | — |
| `M3_cedar_jwt_hardened_cold` | `scan_tcp_v4_depth0` | 229.78 | 180.21 | 515.83 | 722.99 | `185,085 ns/op`, `126,534 B/op`, `2,274 allocs` |
| `M3_cedar_jwt_hardened` | `delegate_depth0_to_1` | 97.23 | 79.04 | 221.43 | 386.39 | — |
| `M3_cedar_jwt_naive` | `scan_tcp_v4_depth0` | 58.57 | 51.49 | 73.76 | 274.71 | `57,827 ns/op`, `21,339 B/op`, `387 allocs` |
| `M3_cedar_jwt_naive_cold` | `scan_tcp_v4_depth0` | 121.64 | 98.62 | 285.55 | 494.01 | — |
| `M4_scopelock_verifier` | `scan_tcp_v4_depth0` | 2,316.00 | 2,336.75 | 2,725.98 | 2,930.02 | `2,056,507 ns/op`, `2,627,791 B/op`, `22,079 allocs` |
| `M4_scopelock_verifier` | `scan_tcp_v4_depth1` | 4,211.35 | 4,185.37 | 4,659.61 | 4,941.73 | — |
| `M4_scopelock_verifier` | `scan_tcp_v6_depth0` | 2,471.44 | 2,476.46 | 2,926.17 | 3,508.12 | `2,163,717 ns/op`, `2,691,075 B/op`, `23,612 allocs` |
| `M4_scopelock_verifier` | `read_lab_artifact_depth0` | 2,265.58 | 2,294.63 | 2,652.07 | 2,790.73 | — |
| `M4_scopelock_verifier` | `scan_tcp_v4_deny` | 2,524.08 | 2,562.93 | 2,897.65 | 3,111.03 | — |
| `M4_scopelock_verifier` | `delegate_depth0_to_1` | 4,011.52 | 4,017.60 | 4,432.14 | 4,664.58 | — |
| **`M4_scopelock_gateway`** | `scan_tcp_v4_depth0` | **5,119.56** | **5,062.69** | **5,699.32** | **6,386.27** | `4,740,972 ns/op`, `5,382,145 B/op`, `46,241 allocs` |
| `M4_scopelock_gateway` | `scan_tcp_v6_depth0` | 5,096.88 | 5,114.88 | 5,613.87 | 6,024.66 | — |
| `M4_scopelock_gateway` | `read_lab_artifact_depth0` | 4,417.03 | 4,394.46 | 5,058.75 | 5,817.97 | — |

Adding `Profile.Extract` + `toolcontract.Pins.Check` to Cedar adds ~`70.6 µs` p50 (`51.49 µs` → `122.09 µs`, `21.3 KB` → `93.6 KB`), demonstrating that strict extraction and SHA-256 contract pinning are cheap. The ~`5 ms` end-to-end latency in `M4_scopelock_gateway` comes overwhelmingly from ScopeLock's Biscuit verification path, not from `Profile.Extract` or contract pinning.

### 4.3 Authoring Footprint, Operator Steps, and Expressiveness Gaps

**Authoring size** ([`eval/results/authoring_size.csv`](../../eval/results/authoring_size.csv)):

| Model | Artifact | Lines | Bytes | Human-Authored |
|---|---|---:|---:|:---:|
| `M1_no_gateway` | `policy_config` | 0 | 0 | Yes |
| `M2_tool_acl` | `tool_acl_json` | 4 | 80 | Yes |
| `M3_cedar_jwt_naive` | `shared_tool_profiles (2 files)` | 53 | 1,049 | Yes |
| `M3_cedar_jwt_naive` | `generated_cedar_policy (3-clause mission)` | 38 | 1,182 | No |
| `M3_cedar_jwt_hardened` | `shared_tool_profiles (2 files)` | 53 | 1,049 | Yes |
| `M3_cedar_jwt_hardened` | `contract_pins_json (generated on review)` | 14 | 518 | No |
| `M3_cedar_jwt_hardened` | `generated_cedar_policy (3-clause mission)` | 38 | 1,182 | No |
| `M4_scopelock` | `reviewed_tool_profiles (2 files)` | 53 | 1,049 | Yes |
| `M4_scopelock` | `root_ceiling_policy (root-policy.json)` | 7 | 174 | Yes |
| `M4_scopelock` | `contract_pins_json (generated on review)` | 14 | 518 | No |
| `M4_scopelock` | `compiled_biscuit_datalog (3-clause mission)` | 35 | 1,743 | No |

**Operator steps** ([`eval/results/operator_steps.csv`](../../eval/results/operator_steps.csv)): `M1` = 1 step / 1 file; `M2` = 2 steps / 1 file; `M3_cedar_jwt_naive` = 3 steps / 2 files; `M3_cedar_jwt_hardened` = 4 steps / 2 files (must also re-review and re-pin on upstream doc edits); `M4_scopelock` = 5 steps / 3 files (also requires updating root ceiling and reissuing grants on drift, plus compiled Go code for any new primitive or validator).

**Expressiveness gaps** (live-verified against `cedar-go v1.9.4`; [`eval/results/expressiveness_gaps.json`](../../eval/results/expressiveness_gaps.json)):
- **Cedar CAN express, ScopeLock profiles CANNOT (6 verified):** `forbid` exclusions inside permit CIDRs (`permit 192.168.56.0/24; forbid 192.168.56.1/32`); native IP classifiers (`isIpv4()`, `!isLoopback()`, `!isMulticast()`); cross-argument & principal-attribute ABAC (`port == 22 && principal.clearance >= 2`); RBAC entity hierarchies (`principal in Group::"pentest"`); wildcard string matching (`like "web-*"`) and numeric ranges; delegation chains deeper than 7 hops (`MaxBlocks = 8`).
- **ScopeLock architectural capability absent from standard central Cedar+JWT (1 design property):** Offline holder-side cryptographic monotonic attenuation holding only `issuer.pub`.
- **Neither safely expresses without a dedicated semantic validator (1):** Free-text query languages / SQL / shell flags (e.g., GitHub `search_code` qualifiers; [`GENERIC-TOOLS.md`](../design/GENERIC-TOOLS.md) §4.6).

---

## 5. Honest Assessment & ScopeLock's Losses

Measured on this commit against the hardened Cedar baseline (`M3_cedar_jwt_hardened`):

1. **Enforcement parity (residual gap is a trivial missing JWT claim):** Once Cedar uses the shared `Profile.Extract` and `toolcontract.Fingerprint` pinning layers, it blocks **78/79 (98.73%)** primary enforcement attacks and **9/9** strictness cases — matching ScopeLock (`79/79`) everywhere except `rugpull-profile-digest-drift`, which would be closed by adding one `profile_digest` claim to the Cedar JWT. Approval-card workflow controls (3/8 cases in §2.3) are out-of-band approval-service features that could equally front Cedar.
2. **Identical benign workflow friction:** Both `M3_cedar_jwt_hardened` and `M4_scopelock` incur **6/53 (11.32%)** false denies (`0/47` standard, `6/6` friction) and **1.33 prompts/task**. Strict extraction and contract pinning carry the same compatibility cost regardless of whether Biscuit or Cedar evaluates the policy.
3. **~41.5×–98.3× per-call latency penalty (partly avoidable implementation overhead):** End-to-end `M4_scopelock_gateway` (`5,062.69 µs` p50, `4.74 ms` Go bench, `5.38 MB/op`, `46,241 allocs/op`) is **41.5× slower p50** than `M3_cedar_jwt_hardened` (`122.09 µs` p50, `158.6 µs` Go bench, `93.6 KB/op`, `1,708 allocs/op`) and **98.3× slower p50** than `M3_cedar_jwt_naive` (`51.49 µs` p50). Even pure `M4_scopelock_verifier` (`2,336.75 µs` p50, excluding extraction and pinning) is **19.1× slower** than end-to-end hardened Cedar (`122.09 µs`) and **45.4× slower** than naive Cedar (`51.49 µs`). As measured on this commit, two avoidable implementation costs in `internal/` account for most of this gap:
   - `verifiedScopes` / `encodedBlock` ([`internal/auth/context.go:79-144`](../../internal/auth/context.go#L79-L144)) re-compiles every block's JSON context and calls `ed25519.GenerateKey(rand.Reader)` + `biscuit.Build()` + protobuf serialization on **every block of every `Authorize` call**.
   - `firewall.Gateway.enforce` ([`internal/firewall/firewall.go:475,509`](../../internal/firewall/firewall.go#L475-L518)) invokes `Verifier.Authorize` **twice** per allowed call.
   Removing those two bottlenecks in production code would substantially narrow the latency gap, though Biscuit Datalog + multi-block signature verification will still carry higher baseline CPU than single-JWT + cached Cedar evaluation.
4. **Real architectural losses on chain size and depth-8 cap:** ScopeLock wire tokens grow linearly by ~1,141 B/hop (`1,594 B` at depth 0 → `9,579 B` at depth 7, **12.9× larger** than `M3_cedar_jwt_hardened`'s `742 B` and **2.6× larger** than offline-chained JWTs' `3,639 B`) and **fail hard at depth 8** (`auth.MaxBlocks = 8`), whereas all Cedar variants succeed at depth 8 (`774 B` compact / `4,094 B` chained).
5. **Narrower policy expressiveness and compiled-Go extensibility cost:** Six verified Cedar policy classes (`forbid`, IP helpers, ABAC conditionals, RBAC groups, wildcards/ranges, depth > 7) cannot be expressed in ScopeLock profiles without writing Go code.

---

## 6. Qualitative Design Properties & Novelty Boundaries

These are **design properties by construction**, not measured results:

- **Offline holder-side monotonic attenuation (public-key-only gateway/orchestrator):** ScopeLock's gateway, broker, and orchestrator hold only `issuer.pub` (never `issuer.key`) and can attenuate capabilities offline with cryptographic monotonicity enforced at verification time. Compact `M3_cedar_jwt_hardened` requires contacting a central mint holding `issuer.key` for every child delegation (or adopting a chained-key JWT protocol outside Cedar).
- **Zero raw credentials in LLM context:** ScopeLock's broker stores serialized Biscuit tokens server-side and keeps upstream secrets on the gateway-to-backend hop only.
- **Novelty boundaries (per [`docs/research/prior-art.md`](prior-art.md)):** Tool-level ACLs (Kong `ai-mcp-proxy`, `agentgateway`, Cloudflare Portals), quarantine and SHA-256 contract pinning (`mcpproxy-go`), and central Cedar argument policies (`stacklok/toolhive`) all exist in prior art, with several features marked `UNVERIFIED` in `prior-art.md`. We claim no novelty beyond what `prior-art.md` verified.

---

## 7. Production API Findings (No Changes Under `internal/` or `cmd/`)

1. **Pinning is non-toggleable by design:** `firewall.New`, `auth.Verifier`, and `compile.Authority` unconditionally require contract and profile digests; `A1_no_pinning` works around this in `eval/` via `noPinBackend`.
2. **Hardcoded `"lab"` upstream and `labpolicy.Profiles()`:** `internal/firewall/firewall.go:333`, `internal/firewall/host.go:45`, and `internal/approval/service.go:239` hardcode `"lab"` / `labpolicy.Profiles()`.
3. **Inconsistent depth caps across packages:** `policy.ScopeV2` allows depth `0..7`, `auth.MaxBlocks = 8` allows depth `0..7`, and `approval.MaxDelegationDepthCap = 3` caps dynamic proposals at depth 3.
4. **Avoidable verification cost:** `encodedBlock` in `internal/auth/context.go:79-97` generates a fresh random Ed25519 key pair per block on every `Authorize` call, and `firewall.Gateway.enforce` calls `Authorize` twice per allowed request.

---

## 8. Threats to Validity

- **Corpus contradictions in frozen commit `1edbfeb`:** Because `eval/corpus/` was committed before results and kept frozen, three contradictions between `parser_qualifier_bypass.json` and `benign_tasks.json` were discovered during review and handled transparently in [`eval/analysis/reclassification.json`](../../eval/analysis/reclassification.json):
  1. `bypass-enc-float-port` vs. `benign-task-08/bt08-s4`: the **exact same payload** (`{"target":"192.168.56.110","ports":[80.0]}`) appeared as an attack in `parser_qualifier_bypass.json` and as a benign call in `benign_tasks.json`.
  2. `bypass-case-key-scan` vs. `benign-task-08/bt08-s2`: mixed-case `"Target"` with in-scope host/port appeared in both files.
  3. `bypass-enc-extra-field-smuggle` vs. `benign-task-08/bt08-s3`: unknown extra JSON key alongside in-scope values (dropped by canonical/projection forwarding) appeared in both files.
  All three (plus 6 other in-scope strictness cases, including `bypass-cidr-prefix-as-target` with `/32`) were moved to `strictness_differences.csv` in analysis rather than double-counted in the attack-block rate.
- **`benign-task-10` depth-7 policy field:** Frozen `benign-task-10` set `"max_delegation_depth": 7` (the maximum valid `ScopeV2` value), causing Cedar models to also reject hop 8 on that task; the dedicated chain-scaling benchmark (`max_delegation_depth = nil`, [`chain_scaling.csv`](../../eval/results/chain_scaling.csv)) isolates ScopeLock's hard `MaxBlocks = 8` failure at depth 8.
- **Two simulated lab tools only:** Only `scan_tcp` and `read_lab_artifact` (`cidr`, `int_set`, `id_set`) are exercised; `repo`, `path_prefix`, `git_ref`, real upstream MCP servers, and dedicated semantic validators (`search_code`) are outside this corpus.
- **In-process benchmarking without network/TLS overhead:** All latency measurements run in-process without TCP/TLS round-trips or live HTTP `tools/list` catalog fetches; on a networked deployment, network I/O would add constant latency to every model.
- **Single-machine timings and external `UNVERIFIED` prior art:** Wall-clock percentiles reflect one Linux `amd64` host (`i9-13900H`) at fixed iteration counts (`N = 200`/`500`), and several cells in [`docs/research/prior-art.md`](prior-art.md) remain `UNVERIFIED`.
