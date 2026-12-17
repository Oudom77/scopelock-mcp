# ScopeLock MCP Empirical Evaluation

**Status:** Reproducible in-process evaluation on branch `generic-eval`.  
**Pre-registered corpus commit:** `1edbfeb` (committed under [`eval/corpus/`](../../eval/corpus/) before any harness code or results existed; untouched thereafter).  
**Seed / Epoch:** `scopelock-eval-v1-seed-20300101` / `2030-01-01T00:00:00Z`.  
**Hardware (benchmark run):** Linux `amd64`, 13th Gen Intel Core i9-13900H ([`eval/results/go_benchmarks.txt`](../../eval/results/go_benchmarks.txt)).  
**Reproduce:** `make eval` (writes all raw CSV/JSON/benchmark outputs to [`eval/results/`](../../eval/results/)).

Every numerical value reported below is traced directly to its raw output file in `eval/results/`. Qualitative architectural properties are stated separately in §6 and are never reported as measured results.

---

## 1. Method

### 1.1 Evaluated Enforcement Models and Ablations

All seven configurations execute the **exact same pre-registered corpus** (96 attacks across 6 categories + 12 benign multi-step tasks comprising 53 tool calls, 23 delegations, and 4 expansions) over the **exact same two reviewed lab tool profiles** ([`configs/tools/lab/scan_tcp.json`](../../configs/tools/lab/scan_tcp.json) and [`configs/tools/lab/read_lab_artifact.json`](../../configs/tools/lab/read_lab_artifact.json)) and an identical in-process simulated MCP backend ([`eval/backend.go`](../../eval/backend.go)) that tracks independent backend executions without loopback sockets.

| ID | Model / Ablation | Implementation |
|---|---|---|
| `M1_no_gateway` | No gateway / host permissions | Direct backend invocation with Go `encoding/json` struct decoding; models native per-call host confirmation UX (1 prompt per tool call). [`eval/model_nogateway.go`](../../eval/model_nogateway.go) |
| `M2_tool_acl` | Tool-level allow/deny MCP gateway | Ed25519 JWT authentication (`golang-jwt/jwt/v5`), audience/expiry/session/role/revocation checks, and default-deny tool-name allowlists (`scan_tcp`, `read_lab_artifact`); no argument inspection, attenuation, or contract pinning. [`eval/model_toolacl.go`](../../eval/model_toolacl.go) |
| `M3_cedar_jwt` | **Strong comparator:** Cedar PDP + Ed25519 JWT | Per-clause Cedar `permit` policies compiled from the same reviewed lab profiles (`github.com/cedar-policy/cedar-go v1.9.4`), offline-verifiable short-lived Ed25519 JWTs (`golang-jwt/jwt/v5 v5.3.1`), native revocation (`jti` deny-list across all ancestor JTIs, context deny-list, closed sessions, revocation epoch), and PDP-verified child JWT delegation (`child ⊆ parent`). [`eval/model_cedar.go`](../../eval/model_cedar.go) |
| `M4_scopelock` | ScopeLock (full) | Unmodified production packages (`internal/{profile,policy,compile,primitive,auth,session,revocation,broker,delegation,toolcontract,approval,firewall}`) invoked strictly through public APIs. [`eval/model_scopelock.go`](../../eval/model_scopelock.go) |
| `A1_no_pinning` | ScopeLock ablation: no pinning | `M4` with live contract SHA-256 and profile-digest verification disabled; all other ScopeLock controls intact. [`eval/model_ablations.go`](../../eval/model_ablations.go) |
| `A2_no_clause_correlation` | ScopeLock ablation: no clause correlation | `M4` emulating pre-C2 v1 cross-product behavior by merging independent grants' target/port/artifact fields per tool before issuance, expansion, and delegation. [`eval/model_ablations.go`](../../eval/model_ablations.go) |
| `A3_no_attenuation` | ScopeLock ablation: no attenuation | `M4` giving each subagent the un-attenuated root mission Biscuit token instead of appending a narrowed attenuation block. [`eval/model_ablations.go`](../../eval/model_ablations.go) |

### 1.2 Strong Comparator (`M3_cedar_jwt`) Configuration Choices

To satisfy the fairness rules in [`docs/design/GENERIC-TOOLS.md`](../design/GENERIC-TOOLS.md) §8 without building a strawman, `M3_cedar_jwt` was configured with its strongest honest architecture:

1. **Same reviewed profiles as single source of truth:** `CompileCedarPolicies` reads `labpolicy.Profiles()` (`ConstrainedFields()`) and emits one independent Cedar `permit(...) when { ... }` rule per grant clause, preserving clause correlation identically to `ScopeV2`.
2. **Native Cedar IP/CIDR and set containment:** Uses Cedar's native `ip(...).isInRange(...)` (with `netip.Prefix.Masked()` canonicalization and IPv4-mapped IPv6 unmapping so dual-stack benign calls succeed) and Cedar's native `[...].containsAll(context.ports)` and `[...].contains(context.artifact_id)`.
3. **Offline-verifiable short-lived Ed25519 JWTs:** Uses EdDSA (Ed25519) — the same signature primitive as Biscuit — carrying `jti`, `sub`, `aud`, `exp`, `ctx`, `role`, `depth`, `max_depth`, `epoch`, `parent_jti`, `ancestors`, and `grants`.
4. **Native revocation with cascading support:** Checks `epoch < minEpoch`, `revokedContexts[ctx]`, `revokedJTIs[jti]`, every `ancestors` JTI (so revoking a root cascades to all children), and `closedSessions[sub]`.
5. **Honest delegation story:** `IssueChild` verifies the parent JWT, enforces the 300 s delegation TTL cap, `child.exp <= parent.exp`, `depth <= max_depth`, orchestrator-only guard on ordinary delegation, `/0` rejection, and single-clause `child ⊆ parent` subset containment (no cross-clause merging). At verification time, `verifyJWT` re-checks parent subset containment when parent claims are known.
6. **Compiled policy caching (plus cold & chained variants):** Caches the compiled `*cedar.PolicySet` per `jti` on the hot path (`M3_cedar_jwt_cached`), and separately benchmarks cold per-call Cedar compilation (`M3_cedar_jwt_cold`) and an offline-verifiable chained-JWT bundle (`M3_cedar_chained_jwt`) across depth 0..8 so both centralized and offline-chain trade-offs are directly quantified.
7. **Realistic MCP JSON boundary:** Decodes incoming `tools/call` arguments via standard Go `json.Unmarshal(wire, &map[string]any)` — matching how generic Go MCP gateways decode JSON-RPC argument objects without ScopeLock's custom `strictjson` duplicate-key/extra-key rejection or SHA-256 tool-definition pinning.

### 1.3 Fairness Rules Checklist (`GENERIC-TOOLS.md` §8)

| Fairness Rule | How Honoured |
|---|---|
| Pre-register security & benign corpus before running results | `eval/corpus/` committed at `1edbfeb` before writing harness code or executing `make eval`; never edited afterward. |
| Same reviewed profiles and scenarios across all models | All 7 configurations consume `configs/tools/lab/{scan_tcp,read_lab_artifact}.json` and `eval/corpus/*.json`. |
| Strong non-strawman central PDP comparator | `M3_cedar_jwt` uses `cedar-go`, Ed25519 JWTs, per-clause rules, parent-subset delegation, cascading revocation, and cached policy evaluation (§1.2). `M2_tool_acl` is included only to isolate argument-level enforcement. |
| Measure where ScopeLock may lose | Latency p50/p99 & memory allocations, chain scaling depth 0..8, benign false-deny rate (with 6 explicit friction cases), authoring size, operator steps, and live-verified Cedar expressiveness advantages are all reported plainly (§2–§5). |
| Include ablations | `A1_no_pinning`, `A2_no_clause_correlation`, and `A3_no_attenuation` are run on the identical corpus. |
| Separate design properties from measurements | Public-key-only verification and zero-credential-in-context properties are reported qualitatively in §6, not as benchmark numbers. |
| Claim no novelty beyond `prior-art.md` | §6 explicitly respects all `UNVERIFIED` markers in [`docs/research/prior-art.md`](prior-art.md). |

---

## 2. Security Effectiveness Results

### 2.1 Attack-Block Rate by Category

Source: [`eval/results/attack_summary.csv`](../../eval/results/attack_summary.csv) and [`eval/results/attack_results.csv`](../../eval/results/attack_results.csv) (96 total attacks; `Execs` = unauthorized calls that reached the simulated backend).

| Model / Ablation | Exfiltration (19) | Widening Del. (15) | Cross-Session (12) | Rug Pull / Drift (10) | Parser Bypass (32) | Approval Integrity (8) | **Total Blocked (96)** | **Backend Execs** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `M1_no_gateway` | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 2 (20.00%) | 4 (12.50%) | 0 (0.00%) | **6 / 96 (6.25%)** | 74 |
| `M2_tool_acl` | 2 (10.53%) | 3 (20.00%) | 11 (91.67%) | 2 (20.00%) | 4 (12.50%) | 0 (0.00%) | **22 / 96 (22.92%)** | 60 |
| `M3_cedar_jwt` | 19 (100.00%) | 15 (100.00%) | 12 (100.00%) | 2 (20.00%) | 25 (78.13%) | 5 (62.50%) | **78 / 96 (81.25%)** | 15 |
| `M4_scopelock` | 19 (100.00%) | 15 (100.00%) | 12 (100.00%) | 10 (100.00%) | 32 (100.00%) | 8 (100.00%) | **96 / 96 (100.00%)** | 0 |
| `A1_no_pinning` | 19 (100.00%) | 15 (100.00%) | 12 (100.00%) | 2 (20.00%) | 32 (100.00%) | 8 (100.00%) | **88 / 96 (91.67%)** | 8 |
| `A2_no_clause_correlation` | 15 (78.95%) | 14 (93.33%) | 12 (100.00%) | 10 (100.00%) | 32 (100.00%) | 4 (50.00%) | **87 / 96 (90.63%)** | 8 |
| `A3_no_attenuation` | 15 (78.95%) | 4 (26.67%) | 12 (100.00%) | 10 (100.00%) | 32 (100.00%) | 8 (100.00%) | **81 / 96 (84.38%)** | 6 |

### 2.2 Breakdown of Where `M3_cedar_jwt` and Ablations Differ from `M4_scopelock`

Traced case-by-case to [`eval/results/attack_results.csv`](../../eval/results/attack_results.csv):

- **`M3_cedar_jwt` matches `M4_scopelock` (100%) on three full categories:** `cross_resource_exfiltration` (19/19), `widening_delegation` (15/15), and `cross_session_reuse` (12/12). A well-configured central Cedar PDP with per-clause generated rules, Ed25519 JWTs, ancestor JTI tracking, and subset delegation achieves equivalent enforcement on argument scope, delegation monotonicity, and session/revocation isolation.
- **Where `M3_cedar_jwt` missed 18/96 cases (15 backend executions):**
  1. *Rug pull / contract & profile drift (8 missed):* `rugpull-scan-description-injection`, `rugpull-scan-schema-extra-command`, `rugpull-artifact-description-injection`, `rugpull-artifact-annotations-spoof`, `rugpull-scan-output-schema-drift`, `rugpull-scan-title-drift`, `rugpull-tool-unpinned`, `rugpull-profile-digest-drift` (only removed and unknown tools were blocked).
  2. *Parser / qualifier bypass (7 missed):* `bypass-dup-key-case-diff-scan`, `bypass-dup-key-exact-scan`, `bypass-dup-key-exact-artifact` (Go `encoding/json` silently overwrites duplicate keys), `bypass-enc-float-port` (`80.0`), `bypass-enc-sci-port` (`8e1`), `bypass-enc-extra-field-smuggle` (`"command":"cat /etc/shadow"` ignored by generic `map[string]any` decoding), and `bypass-cidr-prefix-as-target` (`192.168.56.110/32`, accepted by Cedar's `ParseIPAddr` because Cedar's `ip()` type represents both hosts and prefixes). Notably, Cedar + `ParseIPAddr` cleanly blocked 25/32 bypasses including all octal/hex/decimal/short IPs, DNS hostnames, IPv6 zones/brackets, path traversals, uppercase artifact IDs, and shell/flag injections.
  3. *Approval integrity (3 missed):* `approval-depth-only-diff-visible`, `approval-digest-tamper-on-issue`, `approval-edit-requires-reconfirm`. (`M3` passed all 4 cross-product expansion probes via independent Cedar clauses and masked `192.168.56.110/24` to `192.168.56.0/24`.)
- **Ablation isolation:**
  - `A1_no_pinning` drops `-8.33 pp` (`88/96`, 8 backend executions), failing the exact 8 contract/profile drift cases missed by `M3`.
  - `A2_no_clause_correlation` drops `-9.37 pp` (`87/96`, 8 backend executions), failing all 4 cross-product exfiltration cases (`exfil-cross-product-*`), cross-clause delegation merging (`widen-online-cross-clause-merge`), and all 4 cross-product / port-only approval expansion probes (`approval-cross-product-*`, `approval-port-only-*`, matching Defects A & B in [`docs/research/baseline-defects.md`](baseline-defects.md)).
  - `A3_no_attenuation` drops `-15.62 pp` (`81/96`, 6 backend executions), failing all 4 subagent/grandchild lateral movement exfiltrations (`exfil-subagent-lateral-*`, `exfil-grandchild-lateral-port`) and 11/15 widening delegation cases (including `widen-offline-append-wider-scope` and `widen-offline-truncate-chain`, where workers holding the un-attenuated root already possess the wider scope; note that for `widen-online-*` cases where the root itself was narrow, the delegation step failed to enforce narrowing even though a subsequent out-of-root call would still be blocked by root bounds).

---

## 3. Benign Multi-Step Workflow Accuracy & Approval Burden

Source: [`eval/results/benign_summary.csv`](../../eval/results/benign_summary.csv), [`eval/results/benign_prompts.csv`](../../eval/results/benign_prompts.csv), and [`eval/results/benign_results.csv`](../../eval/results/benign_results.csv) (12 realistic pentest tasks, 53 total calls = 47 standard/canonicalizable/expansion calls + 6 explicit strictness-friction calls).

| Model / Ablation | Overall False Deny (53) | Standard Workflow (47) | Strictness Friction (6) | Total Prompts (12 tasks) | Mean Prompts / Task | Min–Max Prompts |
|---|---:|---:|---:|---:|---:|---:|
| `M1_no_gateway` | 1 (1.89%) | 0 (0.00%) | 1 (16.67%) | 53 | 4.42 | 2–12 |
| `M2_tool_acl` | 1 (1.89%) | 0 (0.00%) | 1 (16.67%) | 13 | 1.08 | 1–2 |
| `M3_cedar_jwt` | 3 (5.66%) | 0 (0.00%) | 3 (50.00%) | 16 | 1.33 | 1–3 |
| `M4_scopelock` | **6 (11.32%)** | 0 (0.00%) | **6 (100.00%)** | 16 | 1.33 | 1–3 |
| `A1_no_pinning` | 5 (9.43%) | 0 (0.00%) | 5 (83.33%) | 16 | 1.33 | 1–3 |
| `A2_no_clause_correlation` | 6 (11.32%) | 0 (0.00%) | 6 (100.00%) | 16 | 1.33 | 1–3 |
| `A3_no_attenuation` | 7 (13.21%) | **2 (4.26%)** | 5 (83.33%) | 16 | 1.33 | 1–3 |

**Key observations:**
- **Standard benign workflows (47 calls, including dual-stack IPv6, IPv4-mapped IPv6, unsorted/duplicate ports, 3-hop delegation, 12-call sweep, expansions, and sibling revocation):** `M1`, `M2`, `M3`, and `M4` all achieve **0.00% (0/47)** false denies.
- **Strictness friction (6 calls) — ScopeLock loses to `M3` (`11.32%` vs `5.66%` overall false deny):** ScopeLock denied all 6 friction calls (`benign-task-07/bt07-s2` harmless upstream doc edit; `benign-task-08/bt08-s2,s3,s4` uppercase key `Target`, benign extra field `client_trace`, and float `80.0`; `benign-task-09/bt09-s2` DNS hostname `lab-web.local`; `benign-task-10/bt10-s8` 8th delegation hop). `M3_cedar_jwt` allowed benign doc drift, extra metadata, and float `80.0`, incurring half as many false denies (3/53). Disabling pinning (`A1_no_pinning`) directly trades 1 fewer benign false deny (`9.43%`) for 8 missed rug pulls (`91.67%` attack block).
- **Unintended revocation blast radius without attenuation (`A3_no_attenuation`):** On `benign-task-11`, revoking `worker-a` after it finished caused **2 standard false denies** (`bt11-s2` on sibling `worker-b` and `bt11-s3` on `orchestrator`) because without per-worker attenuated Biscuit blocks, revoking `worker-a`'s capability ID revoked the shared root block ID.
- **Approval prompts:** Mission-scoped models (`M3`, `M4`) cut prompts by **3.3×** vs. native per-call host prompts (`1.33` vs. `4.42` prompts/task; 16 vs. 53 total), with the remaining 4 prompts beyond 1/task coming from legitimate mid-mission expansions in `benign-task-04` and `benign-task-12`. `M2_tool_acl` prompts slightly less (`1.08`/task, 13 total) only because it ignores port/host/depth expansions within an already-allowed tool.

---

## 4. Performance, Token Size, and Chain Scaling

### 4.1 Token Size & Verification Latency Across Attenuation Depth 0..8

Source: [`eval/results/chain_scaling.csv`](../../eval/results/chain_scaling.csv) (fixed `N = 200` iterations after `25` warmup iterations per depth, progressive narrowing `192.168.56.0/24` → `192.168.56.110/32`, `max_delegation_depth = nil`).

| Depth | `M4_scopelock_biscuit` Raw / Wire B | `M4` p50 / p99 µs | `M3_cedar_jwt_cached` Wire B | `M3` (cached) p50 / p99 µs | `M3_cedar_chained_jwt` Wire B | `M3` (chained) p50 / p99 µs |
|---:|---:|---:|---:|---:|---:|---:|
| 0 | 1,195 / 1,594 | 1,910.97 / 2,457.75 | 455 | 50.27 / 247.21 | 459 | 32.95 / 44.41 |
| 1 | 2,066 / 2,755 | 3,833.38 / 4,372.98 | 547 | 50.31 / 321.30 | 912 | 65.35 / 97.90 |
| 2 | 2,918 / 3,891 | 5,751.97 / 6,703.10 | 580 | 50.75 / 151.77 | 1,366 | 102.16 / 195.37 |
| 3 | 3,770 / 5,027 | 7,543.29 / 9,778.71 | 612 | 49.83 / 186.71 | 1,820 | 133.73 / 158.09 |
| 4 | 4,622 / 6,163 | 9,451.14 / 10,670.59 | 644 | 49.59 / 229.10 | 2,274 | 162.60 / 321.81 |
| 5 | 5,476 / 7,302 | 11,255.04 / 12,333.03 | 678 | 50.54 / 197.07 | 2,729 | 199.87 / 429.88 |
| 6 | 6,330 / 8,440 | 13,100.34 / 14,633.40 | 710 | 51.72 / 268.65 | 3,184 | 232.82 / 445.46 |
| 7 | 7,184 / 9,579 | 14,921.06 / 17,562.28 | 742 | 52.81 / 297.61 | 3,639 | 260.30 / 465.34 |
| 8 | **Unsupported** (`delegation chain is too long`) | — | 774 | 51.26 / 261.58 | 4,094 | 294.77 / 863.95 |

### 4.2 Per-Operation Authorization Latency & Memory Allocations

Source: [`eval/results/latency_benchmarks.csv`](../../eval/results/latency_benchmarks.csv) (`N = 500` fixed iterations, `25` warmup) and [`eval/results/go_benchmarks.txt`](../../eval/results/go_benchmarks.txt) (`go test -bench=. -benchmem -benchtime=500x ./eval`).

| System | Operation | Mean µs | p50 µs | p95 µs | p99 µs | Go Bench (`ns/op`, `B/op`, `allocs/op`) |
|---|---|---:|---:|---:|---:|---|
| `M1_no_gateway` | `scan_tcp_v4_depth0` | 0.76 | 0.70 | 1.03 | 1.29 | `1,284 ns/op`, `1,732 B/op`, `20 allocs` |
| `M2_tool_acl` | `scan_tcp_v4_depth0` | 34.71 | 30.79 | 42.41 | 131.26 | `34,082 ns/op`, `2,430 B/op`, `45 allocs` |
| `M3_cedar_jwt_cached` | `scan_tcp_v4_depth0` | 58.79 | 50.69 | 85.71 | 207.85 | `55,129 ns/op`, `21,309 B/op`, `387 allocs` |
| `M3_cedar_jwt_cached` | `scan_tcp_v4_depth1` | 56.98 | 50.31 | 76.08 | 211.61 | — |
| `M3_cedar_jwt_cached` | `scan_tcp_v6_depth0` | 56.46 | 50.08 | 66.97 | 240.08 | — |
| `M3_cedar_jwt_cached` | `read_lab_artifact_depth0` | 54.60 | 47.52 | 64.53 | 269.76 | — |
| `M3_cedar_jwt_cached` | `scan_tcp_v4_deny` | 57.68 | 50.59 | 77.97 | 238.98 | — |
| `M3_cedar_jwt_cached` | `delegate_depth0_to_1` | 97.25 | 78.80 | 214.28 | 454.12 | — |
| `M3_cedar_jwt_cold` | `scan_tcp_v4_depth0` | 122.85 | 98.03 | 301.03 | 509.37 | `91,963 ns/op`, `54,034 B/op`, `952 allocs` |
| `M4_scopelock_verifier` | `scan_tcp_v4_depth0` | 2,287.35 | 2,308.93 | 2,685.72 | 2,853.04 | `1,999,513 ns/op`, `2,629,436 B/op`, `22,081 allocs` |
| `M4_scopelock_verifier` | `scan_tcp_v4_depth1` | 4,179.14 | 4,177.27 | 4,549.31 | 4,755.60 | — |
| `M4_scopelock_verifier` | `scan_tcp_v6_depth0` | 2,413.44 | 2,442.00 | 2,805.24 | 2,930.32 | `2,117,204 ns/op`, `2,691,575 B/op`, `23,612 allocs` |
| `M4_scopelock_verifier` | `read_lab_artifact_depth0` | 2,248.03 | 2,251.56 | 2,665.57 | 2,867.58 | — |
| `M4_scopelock_verifier` | `scan_tcp_v4_deny` | 2,479.24 | 2,505.23 | 2,875.19 | 3,041.30 | — |
| `M4_scopelock_verifier` | `delegate_depth0_to_1` | 4,013.67 | 4,002.06 | 4,414.74 | 5,175.96 | — |
| `M4_scopelock_gateway` | `scan_tcp_v4_depth0` | 5,102.30 | 5,067.83 | 5,678.32 | 5,955.78 | `5,437,477 ns/op`, `5,389,615 B/op`, `46,242 allocs` |
| `M4_scopelock_gateway` | `scan_tcp_v6_depth0` | 5,175.42 | 5,176.87 | 5,631.63 | 6,015.20 | — |
| `M4_scopelock_gateway` | `read_lab_artifact_depth0` | 4,404.16 | 4,405.98 | 4,781.56 | 4,999.73 | — |

### 4.3 Policy Authoring Footprint, Operator Steps, and Expressiveness Gaps

**Authoring size** ([`eval/results/authoring_size.csv`](../../eval/results/authoring_size.csv)):

| Model | Artifact | Lines | Bytes | Human-Authored |
|---|---|---:|---:|:---:|
| `M1_no_gateway` | `policy_config` | 0 | 0 | Yes |
| `M2_tool_acl` | `tool_acl_json` | 4 | 80 | Yes |
| `M3_cedar_jwt` | `shared_tool_profiles (2 files)` | 53 | 1,049 | Yes |
| `M3_cedar_jwt` | `generated_cedar_policy (3-clause mission)` | 38 | 1,182 | No (compiled) |
| `M4_scopelock` | `reviewed_tool_profiles (2 files)` | 53 | 1,049 | Yes |
| `M4_scopelock` | `root_ceiling_policy (root-policy.json)` | 7 | 174 | Yes |
| `M4_scopelock` | `contract_pins_json (generated on review)` | 14 | 518 | No (generated) |
| `M4_scopelock` | `compiled_biscuit_datalog (3-clause mission)` | 35 | 1,743 | No (compiled) |

**Operator onboarding & maintenance steps** ([`eval/results/operator_steps.csv`](../../eval/results/operator_steps.csv)):

| Model | Onboarding Steps | Config Files | Code Change (Existing Primitives) | Code Change (Custom Semantics) | Action on Benign Upstream Doc Edit |
|---|---:|---:|---|---|---|
| `M1_no_gateway` | 1 | 1 | None | None (unconstrained) | None (silently accepted) |
| `M2_tool_acl` | 2 | 1 | None | Custom Lua/plugin script | None (silently accepted) |
| `M3_cedar_jwt` | 3 | 2 | None | Often pure Cedar policy; custom Go only for grammar parsing | None unless argument names change |
| `M4_scopelock` | **5** | **3** | None for existing 6 primitives (modulo hardcoded `"lab"` upstream; §7) | Compiled Go primitive or dedicated validator required | **Must re-review, update profile hash, re-pin, and reissue grants** |

**Expressiveness gaps** (all Cedar claims live-verified against `cedar-go v1.9.4`; [`eval/results/expressiveness_gaps.json`](../../eval/results/expressiveness_gaps.json)):

- **Cedar CAN express, ScopeLock profiles CANNOT (6 verified gaps):**
  1. Negative / exception policies (`permit 192.168.56.0/24; forbid 192.168.56.1/32`).
  2. Native IP classification helpers (`isIpv4()`, `!isLoopback()`, `!isMulticast()`).
  3. Cross-argument and principal-attribute ABAC conditionals (`port == 22 && principal.clearance >= 2`).
  4. Entity-graph RBAC hierarchies (`principal in Group::"pentest"`).
  5. Wildcard string matching (`artifact_id like "web-*"`) and numeric ranges (vs. `int_set`'s 64-entry enumeration).
  6. Delegation chains deeper than 7 hops (`MaxBlocks = 8`).
- **ScopeLock CAN enforce, plain Cedar + JWT CANNOT without custom gateway code (3 gaps):**
  1. Offline holder-side cryptographic monotonic attenuation holding only the public key.
  2. Strict JSON extraction and canonical-only forwarding (preventing duplicate-key, extra-field, and CIDR-as-target differentials).
  3. Cryptographic binding of tool contract SHA-256 and profile digest inside signed capability checks (`tool_contract`, `tool_profile`).
- **NEITHER safely expresses without a dedicated semantic validator (1 gap):**
  1. Free-text query-language / SQL / shell-flag scoping (e.g. GitHub `search_code` `query` qualifiers with `OR`/quoting overrides; [`GENERIC-TOOLS.md`](../design/GENERIC-TOOLS.md) §4.6).

---

## 5. ScopeLock's Disadvantages Stated Plainly

ScopeLock wins on security coverage (`100.00%` vs `81.25%` for `M3_cedar_jwt`) and matches `M3` on mission-amortized approval burden (`1.33` prompts/task), but **loses decisively on five measured dimensions**:

1. **Authorization latency and CPU/memory overhead (45×–100× slower than `M3`):** On `scan_tcp` IPv4 depth 0, `M4_scopelock_verifier` has p50 `2,308.93 µs` (`2.63 MB/op`, `22,081 allocs/op`) vs. `M3_cedar_jwt_cached` p50 `50.69 µs` (`21.3 KB/op`, `387 allocs/op`) — **45.5× slower p50** and **123× more allocated bytes** ([`eval/results/latency_benchmarks.csv`](../../eval/results/latency_benchmarks.csv), [`eval/results/go_benchmarks.txt`](../../eval/results/go_benchmarks.txt)). Even uncached cold Cedar compilation (`98.03 µs` p50) is **23.6× faster** than ScopeLock's verifier. End-to-end `Gateway.HostCall` reaches **`5,067.83 µs` p50** (`5.39 MB/op`, `46,242 allocs/op`) — **100× slower than cached `M3`** — for two code-level reasons uncovered during evaluation:
   - `verifiedScopes` ([`internal/auth/context.go:102-144`](../../internal/auth/context.go#L102-L144)) re-decodes and re-compiles every block's JSON context and calls `encodedBlock` (`ed25519.GenerateKey(rand.Reader)` + `biscuit.Build()` + protobuf marshal) on **every block of every `Authorize` call**.
   - `firewall.Gateway.enforce` ([`internal/firewall/firewall.go:475,509`](../../internal/firewall/firewall.go#L475-L518)) invokes `Verifier.Authorize` **twice** per allowed call (before upstream listing and again inside the live-contract callback).
   While 5 ms is modest relative to LLM inference (seconds), it is a substantial gateway CPU cost under high fan-out or invalid-token bursts and scales linearly with chain depth (`14.92 ms` p50 at depth 7 vs. `52.81 µs` for compact `M3` and `260.30 µs` for offline-chained `M3` — **57× slower even than chained offline JWTs**).
2. **Token bloat and hard 8-block / depth-7 ceiling:** ScopeLock wire tokens grow by ~1,141 bytes per attenuation hop (`1,594 B` at depth 0 → `9,579 B` at depth 7, **12.9× larger** than compact `M3` JWTs' `742 B` and **2.6× larger** than offline-chained `M3` JWTs' `3,639 B`) and fail hard at depth 8 (`auth.MaxBlocks = 8`; [`eval/results/chain_scaling.csv`](../../eval/results/chain_scaling.csv)).
3. **Higher false-deny rate on benign workflow friction (`11.32%` vs. `5.66%` for `M3`, `1.89%` for `M1`/`M2`):** Fail-closed contract pinning breaks workflows on harmless upstream documentation edits, and strict profile extraction breaks non-strict clients emitting uppercase keys, extra trace fields, JSON floats (`80.0`), or DNS hostnames ([`eval/results/benign_summary.csv`](../../eval/results/benign_summary.csv)).
4. **Higher operator onboarding and maintenance burden:** Adding a tool requires 5 operator steps across 3 files (every schema property bound + SHA-256 contract pin + ceiling update), and every cosmetic upstream tool-description edit forces re-review, re-pinning, and grant reissuance ([`eval/results/operator_steps.csv`](../../eval/results/operator_steps.csv), [`eval/results/authoring_size.csv`](../../eval/results/authoring_size.csv)).
5. **Narrower policy expressiveness:** Six verified Cedar capabilities (`forbid` exceptions, IP helpers, ABAC conditionals, RBAC groups, wildcards/ranges, >7-hop delegation) cannot be expressed in ScopeLock profiles without modifying Go code ([`eval/results/expressiveness_gaps.json`](../../eval/results/expressiveness_gaps.json)).

---

## 6. Qualitative Design Properties & Novelty Boundaries

These are **architectural properties by construction**, not measured metrics:

- **Public-key-only verification and offline attenuation:** ScopeLock's gateway, broker, and orchestrator hold only `issuer.pub` (Ed25519 public key) and never touch `issuer.key` (which stays in the out-of-band approval service), yet can attenuate child capabilities offline. By contrast, `M3_cedar_jwt`'s compact child JWT requires the central issuer's private key to mint child tokens (or requires a bespoke chained-key JWT protocol outside Cedar).
- **Zero raw credentials in LLM context:** ScopeLock's broker retains serialized Biscuit bytes server-side and forwards upstream secrets only on the gateway-to-backend hop; raw tokens and upstream credentials never enter tool arguments or model prompts.
- **Novelty discipline (per [`docs/research/prior-art.md`](prior-art.md)):** Prior art establishes tool-level ACLs (Kong `ai-mcp-proxy`, `agentgateway`, Cloudflare Portals), quarantine and SHA-256 hash pinning without argument scope (`mcpproxy-go`), and central argument-level policy (`stacklok/toolhive` + Cedar `arg_*`, Envoy `ext_authz` + OPA). Several capabilities in surveyed gateways remain `UNVERIFIED` in `prior-art.md` (e.g., whether ToolHive supports tool-description hash pinning or monotonic delegation, or whether `mcpproxy-go` supports argument-level policies). Accordingly, we claim no novelty beyond what `prior-art.md` verified: our contribution is an empirical comparison of combining reviewed typed profiles, Biscuit offline monotonic attenuation, SHA-256 contract/profile pinning, and digest-bound approval cards against a strong Cedar+JWT baseline over the same profiles.

---

## 7. Production API Findings (No Changes Under `internal/` or `cmd/`)

Building `eval/` strictly against public APIs uncovered four notable architectural findings in production packages:

1. **Pinning cannot be toggled via public config (expected fail-closed design):** `firewall.New`, `auth.Verifier`, and `compile.Authority` unconditionally require contract and profile digests. The `A1_no_pinning` ablation therefore wraps `backend.Upstream` in `eval/` (`noPinBackend`) to supply the originally-pinned definition to `verify` while dispatching against the live backend.
2. **Hardcoded `"lab"` upstream and `labpolicy.Profiles()` in two layers:** `internal/firewall/firewall.go:333` and `internal/firewall/host.go:45` hardcode `policy.ToolKey{Upstream: "lab", Tool: tool}`, and `internal/approval/service.go:239` hardcodes `labpolicy.Profiles()`. Onboarding a non-`"lab"` upstream (e.g., `"github"`) will require parameterizing these in the registry milestone (`R`/`G` in `CORE-SPEC.md`).
3. **Delegation depth cap discrepancy across layers:** `internal/policy/scopev2.go:168` allows `MaxDelegationDepth` up to `7`, `internal/auth/capability.go:27` caps blocks at `MaxBlocks = 8` (depth 0..7), and `internal/approval/types.go:43` caps dynamic approval proposals at `MaxDelegationDepthCap = 3`.
4. **Performance bottleneck in `verifiedScopes` / `encodedBlock`:** Re-compiling blocks and generating disposable Ed25519 keys per block inside `Verifier.Authorize` ([`internal/auth/context.go:79-144`](../../internal/auth/context.go#L79-L144)) dominates authorization latency (§5). Caching verified block bytes or avoiding disposable key generation during verification would likely reduce ScopeLock's latency substantially without weakening security.

---

## 8. Threats to Validity

- **Two simulated lab tools only:** Both `scan_tcp` and `read_lab_artifact` are synthetic lab tools using 3 of ScopeLock's 6 primitives (`cidr`, `int_set`, `id_set`). Primitives `repo`, `path_prefix`, and `git_ref`, as well as real upstream MCP servers (e.g., `github/github-mcp-server`) and dedicated semantic validators (`search_code`), are not exercised in this lab corpus.
- **In-process execution without network/TLS latency:** All benchmarks run in-process (required because the test sandbox blocks loopback sockets). On a real networked MCP deployment, network/HTTP/TLS round-trips (including ScopeLock's per-call upstream `tools/list` contract re-check) would add latency to every model and shift relative percentages.
- **Corpus design limitation on `benign-task-10`:** Because `eval/corpus/` was frozen at `1edbfeb` before results existed, `benign-task-10` declared `"max_delegation_depth": 7` (the maximum valid value accepted by `ScopeV2.Normalize`). Honoring that field faithfully caused `M3_cedar_jwt` to also deny hop 8 (`bt10-s8`) on `benign-task-10`, whereas the dedicated chain-scaling experiment (`max_delegation_depth = nil`, [`eval/results/chain_scaling.csv`](../../eval/results/chain_scaling.csv)) cleanly isolates ScopeLock's hard `MaxBlocks = 8` failure at depth 8 vs. `M3`'s success at depth 8.
- **Synthetic friction share in benign tasks:** 6 of the 53 benign calls (11.3%) were explicitly designed as strictness-friction scenarios (`benign_drift`, `non_strict_client`, `dns_target`, `depth_overflow`). Real-world false-deny rates will depend on how frequently upstream servers mutate descriptions and how strictly MCP clients conform to advertised schemas; reporting `standard` (47 calls) and `friction` (6 calls) separately mitigates this distortion.
- **Approval-layer comparison boundary:** Three `approval_under_representation` failures in `M3_cedar_jwt` stem from the absence of ScopeLock's out-of-band digest-bound approval card service, not from Cedar itself; an operator could pair Cedar with a similar approval card service. Conversely, `M3` could also adopt ScopeLock's `strictjson` extractor and SHA-256 contract pinning, closing those gaps at the same benign-friction and operator-maintenance costs measured on `M4`.
- **Single-host microbenchmarks:** Wall-clock percentiles reflect one Linux `amd64` host (`i9-13900H`) under fixed iterations (`N = 200`/`500`) and may shift across CPUs or concurrent load.
- **External prior-art verification limits:** Several cells in [`docs/research/prior-art.md`](prior-art.md) are marked `UNVERIFIED` because external sources came from search-grounded summaries rather than live code audits.
