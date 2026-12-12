# Cryptography

ScopeLock invents no cryptographic primitives or custom protocols. It uses **Biscuit v2** (Ed25519 signature chains + Datalog authorization) for capability issuance and offline attenuation, **SHA-256** for tool-contract fingerprinting, state-file integrity envelopes, and session-token hashing, and `crypto/rand` for all secret/handle entropy.

This document explains where cryptography is applied, where ordinary application logic takes over, and what the cryptography alone does **not** guarantee.

---

## 1. Biscuit's Public-Key Model (Ed25519)

A Biscuit token is an ordered list of signed **blocks**:

- **Block 0 (Authority Block):** Signed with the trusted administrator's Ed25519 private key (`secrets/issuer.key`). In static mode only `scopelock-admin` holds this key; in dynamic approval mode `cmd/scopelock-approval` (an out-of-process operator-authenticated daemon) also holds it to sign approved grants. Neither OpenCode nor `scopelock-gateway` ever accesses `issuer.key`.
- **Chained Ephemeral Keys:** Each block signature commits to a fresh ephemeral Ed25519 public key whose corresponding private key travels inside the token. Any holder can append block *n+1* signed with that ephemeral key, without contacting the issuer or holding `issuer.key`.
- **Verification:** Walks the entire Ed25519 chain from `issuer.pub` through block 0, block 1, ..., block *n*. Removing, reordering, or flipping any bit in any block breaks verification (verified exhaustively in `TestInvalidTokens`).

---

## 2. Authority Block vs. Attenuation Blocks

Issued by `scopelock-admin issue` (or the root issuer with an authorization context):

```datalog
// Block 0 — Authority block (signed by issuer.key)
right("scan_tcp");
right("read_lab_artifact");
check if audience("scopelock-lab-gateway");
check if time($t), $t <= 2026-12-09T17:18:53Z;
check if context("ctx_demo_01");
check if delegation_depth($d), $d <= 1;
check if operation("scan_tcp"), target_within("192.168.56.0/24"), ports($p), [22, 80, 443, 8080].contains($p)
      or operation("read_lab_artifact"), artifact($a), ["auth-log-01", "web-access-01"].contains($a);
```

Appended offline during orchestrator-to-worker delegation:

```datalog
// Block 1 — Attenuation block (signed with token's ephemeral key; no issuer.key needed)
check if time($t), $t <= 2026-12-09T16:53:11Z;
check if caller_role("worker");
check if operation("scan_tcp"), target_within("192.168.56.110/32"), ports($p), [80, 443].contains($p);
```

Notice why `context("ctx_demo_01")` and `caller_role("worker")` compose cleanly:
- Block 0 pins the **stable authorization context** (`ContextID`), which is inherited by every child session in the task tree.
- Block 1 narrows the **role** (`caller_role("worker")`), targets, ports, operations, and expiration without contradicting Block 0.
- Specific per-session ownership (`OwnerSessionID`) is enforced by the trusted server-side broker (`internal/broker`), avoiding contradictory per-session equality checks across Biscuit blocks.

---

## 3. Hardened Verification & DoS Defenses (`internal/auth`)

Before calling into `biscuit-go/v2`:

1. **Token Size & Wire Pre-Validation (`validateWire`):** Rejects oversized tokens (`> 16 KiB`, `MaxTokenBytes = 16 << 10`) and parses the Biscuit protobuf envelope (`pb.Biscuit`) to verify that `Proof.NextSecret` (if present) is exactly 32 bytes — preventing a known `ed25519.NewKeyFromSeed` panic in `biscuit-go v2.2.2` on malformed inputs.
2. **Panic Recovery Boundaries:** `safeUnmarshal`, `safeAuthorizer`, and `safeAuthorize` are wrapped in safe `recover()` guards and continuously tested via `FuzzCapabilityDoesNotPanic`.
3. **Bounded Datalog Execution:** Authorizer evaluation is strictly capped (`MaxTime: 100ms`, `MaxFacts: 256`, `MaxIterations: 64`) so adversarial Datalog rules cannot exhaust gateway CPU or RAM.
4. **Ambient Gateway Facts & Deny-by-Default Policy:** The gateway computes all request facts itself from strictly validated arguments and authenticated session state (rejecting zero/non-positive timestamps):
   ```datalog
   time(<gateway clock>);
   audience("scopelock-lab-gateway");
   delegation_depth(<verified Biscuit block count>);
   context("<authenticated ContextID>");
   caller_role("<authenticated role>");
   operation("scan_tcp");
   target_within("192.168.56.110/32"); ... target_within("0.0.0.0/0");
   ports([80, 443]);

   allow if operation($op), right($op);
   ```
5. **Block Isolation:** Biscuit evaluates Block 0's checks and the `allow` policy using only Authority + Authorizer facts before evaluating attenuation blocks. Forged `right(...)`, `context(...)`, `caller_role(...)`, or `target_within(...)` facts injected into an attenuation block cannot satisfy Block 0 or the `allow` policy (proven in `TestInjectedFactsCannotBroaden`).

---

## 4. Offline Attenuation vs. Stateful Revocation (Precise Terminology)

- **Offline attenuation** means an orchestrator (or gateway delegation helper) can derive a narrower child Biscuit **without** contacting the original root issuer or holding `issuer.key`.
- **ScopeLock is NOT stateless:** Immediate cascading revocation requires trusted current revocation state. Every Biscuit block has a deterministic `RevocationId` derived from its signature chain. `auth.Verifier.Authorize` returns all `RevocationIDs` (from block 0 through the leaf block), and the gateway checks every one of them against `internal/revocation` before upstream dispatch. Revoking the root ID immediately invalidates every offline-attenuated descendant.

---

## 5. SHA-256 Uses

1. **Tool-Contract Fingerprinting (`internal/toolcontract`):**
   ```text
   fingerprint = "sha256:" || hex( SHA-256( "scopelock-tool-contract-v1\n" || canonical(contract) ) )
   contract    = { "name", "title", "description", "inputSchema", "outputSchema", "annotations" }
   ```
   Canonical JSON sorts object keys deterministically, strips insignificant whitespace, normalizes integer representations, preserves array order, and rejects duplicate keys. Checked via `tools/list` before every `tools/call`.
2. **Crash-Safe State File Integrity (`internal/statefile`):**
   `state/revoked.json`, `state/sessions.json`, and `state/proposals.json` are written atomically (`0600` temp file -> `fsync` -> `os.Rename` -> parent dir `fsync`) wrapped in a `{version, sha256, payload}` envelope. On load, `ReadVerified` verifies regular-file mode, size bounds, strict envelope JSON, and SHA-256 digest; any mismatch or truncation returns `ErrCorrupt`, causing the gateway to **fail closed**.
3. **Canonical Approved-Scope Fingerprinting (`internal/approval`):**
   Approved scopes are frozen and hashed with domain-separated SHA-256 (`"scopelock-approved-scope-v1\n" || canonical_scope_json`) before single-use grant consumption.
4. **Session Token Hashing (`internal/session`):**
   Authenticated channel tokens (`slsess_` + 192 random bits from `crypto/rand`) are hashed with SHA-256 before being stored in `state/sessions.json`, so reading the session registry file does not expose live session tokens.

---

## 6. What Is Cryptographic vs. Ordinary Application Logic

| Property | Enforced by |
|---|---|
| Root grant authenticity | **Cryptography:** Ed25519 signature (Biscuit Block 0) |
| Tamper-proof attenuation chain | **Cryptography:** Chained Ed25519 signatures (Biscuit Blocks 1..*n*) |
| Offline narrowing without `issuer.key` | **Cryptography:** Per-block ephemeral Ed25519 keys |
| Upstream tool definition integrity | **Cryptography:** Domain-separated SHA-256 over canonical JSON |
| State file corruption detection | **Cryptography:** SHA-256 envelope in `internal/statefile` |
| Unguessable handles & session tokens | **Cryptography:** `crypto/rand` (128-bit handles, 192-bit session tokens, 256-bit secrets & magic login tokens) + SHA-256 at rest |
| Effective scope intersection & checks | **Logic:** Biscuit Datalog evaluation |
| CIDR containment & strict JSON parsing | **Application code:** `net/netip` + `internal/strictjson` |
| Per-session ownership & zero-credential lookup | **Application code:** Trusted `internal/broker` & `internal/session` |
| Immediate cascading revocation | **Trusted state + Biscuit IDs:** `internal/revocation` checked fail-closed |
| Rate limiting invalid capability loops | **Application code:** Bounded `DenialLimiter` |
| Network isolation of backend | **Deployment:** Docker `internal: true` network + bearer secret |

---

## 7. Not Provided Yet

- **Holder-of-key / proof-of-possession:** Capabilities are not bound to an agent-owned signing key.
- **Transport confidentiality / mTLS:** Local lab traffic uses loopback HTTP.
- **Signed / hash-chained audit logs:** Audit and execution JSONL logs are plain local files.
- **Backend code attestation:** Tool-contract SHA-256 hashes verify advertised schemas, not server binaries.
