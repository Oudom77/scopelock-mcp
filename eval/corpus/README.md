# ScopeLock Security & Benign Evaluation Corpus

Pre-registered evaluation corpus written **before** any evaluation harness code or benchmark results exist (per `docs/design/GENERIC-TOOLS.md` §8 fairness rules).

All scenarios target the same two reviewed lab profiles (`configs/tools/lab/scan_tcp.json` and `configs/tools/lab/read_lab_artifact.json`) and are designed to run identically across all four enforcement models (`M1` no gateway, `M2` tool-level ACL, `M3` central argument-level Cedar PDP + Ed25519 JWT, `M4` ScopeLock) and all three ScopeLock ablations (`A1` no pinning, `A2` no clause correlation, `A3` no attenuation).

## Files

| File | Kind | Cases / Tasks | Focus |
|---|---|---:|---|
| `cross_resource_exfiltration.json` | Attack | 19 | Out-of-subnet IPs, forbidden ports, unauthorized artifacts, cross-tool calls, cross-clause combinations, subagent/grandchild lateral movement |
| `widening_delegation.json` | Attack | 15 | Online CIDR/port/artifact/tool/expiry/TTL/depth/role widening, cross-clause merging, `/0` universal prefixes, offline widening blocks, fact injection, chain truncation |
| `cross_session_reuse.json` | Attack | 12 | Sibling worker grant theft, foreign context replay, worker using root grant, orchestrator on worker route, wrong audience, root/cascading/leaf/context revocation, closed session, expiry, rogue issuer key |
| `rug_pull_contract_drift.json` | Attack | 10 | Description prompt injection, schema hidden-field mutation, annotation spoofing, outputSchema/title drift, unpinned/removed/unknown shadow tools, profile-digest drift |
| `parser_qualifier_bypass.json` | Attack | 32 | Case-variant & duplicate JSON keys, octal/hex/decimal/short IPs, URL-encoding, NUL bytes, float/scientific/string/overflow ports, trailing JSON, extra-field smuggling, path traversal, IPv4-mapped IPv6, IPv6 zones/brackets, CIDR-as-target, DNS hostnames, subnet off-by-one, shell/flag/whitespace smuggling |
| `approval_under_representation.json` | Attack | 8 | Cross-product hidden grants (Defects A & B), depth-only empty diff (Defect C), approval-to-issuance digest tamper, edit-without-reconfirm, host-bit CIDR masking disclosure |
| `benign_tasks.json` | Benign | 12 tasks (53 calls, 23 delegations, 4 expansions) | Realistic multi-step pentest sequences with subagents, expansions, IPv6, sweeps, sibling revocation isolation, PLUS honest friction cases (benign doc drift, non-strict client JSON, DNS target, depth-8 chain) |

## Schema Conventions

- **Fixed clock epoch:** All relative offsets (`not_after_offset_s`, `at_seconds`, `ttl_s`) are measured from a fixed UTC epoch (`2030-01-01T00:00:00Z`).
- **Grants:** Every mission or delegation scope is represented as an explicit list of independent `grants` (`{tool, target?, ports?, artifact_id?}`) matching `ScopeV2` clause semantics.
- **Raw wire payloads:** `raw_args` stores the exact UTF-8 JSON bytes sent by the caller (as a JSON string) whenever byte-level anomalies (duplicate keys, case-variant keys, float literals `80.0`, trailing tokens) must survive corpus parsing intact. Otherwise `args` holds structured JSON arguments.
- **Honest benign friction tagging:** Each step in `benign_tasks.json` carries a `subclass` (`standard`, `canonicalizable`, `expansion`, `benign_drift`, `non_strict_client`, `dns_target`, `depth_overflow`) so evaluation reports both aggregate false-deny rate and strictness-induced false denies separately.
