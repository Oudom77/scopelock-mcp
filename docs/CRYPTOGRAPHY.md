# Cryptography

ScopeLock invents no cryptography. It uses Biscuit for signatures and delegation and SHA-256 for fingerprints. This document explains what those give, how ScopeLock uses them, and where cryptography stops and ordinary application policy begins.

## Biscuit's public-key model

A Biscuit token is a list of **blocks**. Each block holds Datalog (facts, rules, checks) and is signed.

- The **authority block** (block 0) is signed with the issuer's Ed25519 private key. Anyone with the issuer's public key can verify it; only the issuer can create it.
- When block *n* is signed, the signature also covers a fresh public key. The matching private key travels with the token and is used to sign block *n+1*. This is what lets a holder add a block without the issuer.
- Verification walks the chain: the root public key verifies block 0, the key named in block 0 verifies block 1, and so on.

Consequences:

- A token cannot be forged without the issuer key.
- Changing or removing any block breaks the chain. `TestInvalidTokens` flips every single bit of a token in turn and requires each variant to be rejected.
- Anyone holding a token can append a block. They cannot remove or alter existing ones.

The verifier needs only the **public** key. The gateway never has the private key, and neither does anything else reachable by an agent.

## Authority block versus attenuation blocks

Issued by `scopelock-admin issue` for the example policy:

```
// authority block, signed by the issuer
right("scan_tcp");
right("read_lab_artifact");
check if audience("scopelock-lab-gateway");
check if time($t), $t <= 2026-11-10T16:59:09Z;
check if operation("scan_tcp"), target_within("192.168.56.0/24"), ports($p), [22, 80, 443, 8080].contains($p)
      or operation("read_lab_artifact"), artifact($a), ["auth-log-01", "web-access-01"].contains($a);
```

Appended by a delegation:

```
// attenuation block, signed with the key carried in the token; no issuer involved
check if time($t), $t <= 2026-11-10T16:31:23Z;
check if operation("scan_tcp"), target_within("192.168.56.110/32"), ports($p), [80, 443].contains($p);
```

The authority block is where authority **comes from**: the `right(...)` facts. An attenuation block contains only **checks**, which can only take authority away.

## How offline attenuation works

`auth.Attenuate` calls Biscuit's `CreateBlock`, adds the parsed checks, and calls `Append` with `crypto/rand`. No private key is loaded, no network call is made, and the issuer is not told. `scopelock-admin attenuate` does the same from the command line to make the point that this really is offline.

The gateway's `delegate_capability` tool performs the same operation on behalf of the orchestrator. The gateway does not need, and does not have, any special power to do so.

## Effective permission evaluation

For each request the gateway supplies **ambient facts** and one **policy**:

```
time(<gateway clock>);
audience("scopelock-lab-gateway");            // the gateway's own configured identity
operation("scan_tcp");
target_within("192.168.56.110/32");            // one fact per prefix containing the target,
target_within("192.168.56.110/31");            //   /32 down to /0, computed with net/netip
...
target_within("192.168.56.0/24");
...
target_within("0.0.0.0/0");
ports([80, 443]);                              // the complete requested set

allow if operation($op), right($op);
```

The request is authorized only if **all** of the following hold:

1. the signature chain verifies;
2. every check in every block succeeds;
3. the allow policy matches.

Because of rule 2, the effective permission is the intersection of all blocks. A child cannot exceed its parent, in any dimension, by construction:

| Attempt | Why it fails |
|---|---|
| Child block names a wider network | The parent's `target_within("192.168.56.0/24")` check is still there and fails for addresses outside it |
| Child block lists more ports | The parent's `[...].contains($p)` check fails |
| Child block sets a later expiry | The parent's `time` check fails once the parent expires |
| Child block omits a restriction | Omitting a check in a new block does not delete it from an old one |

### CIDR containment without IP arithmetic in Datalog

Biscuit Datalog has no IP operations. Rather than extract networks from the token and compare them in Go (which would mean re-implementing "which block restricts what"), the gateway does the IP arithmetic on **its** side and gives Datalog plain strings to match: `policy.ContainingPrefixes` returns every prefix that contains the target, and one `target_within` fact is asserted for each. `check if target_within("192.168.56.0/24")` then succeeds exactly when the target is inside that network.

The facts are derived from the argument the gateway parsed. The client supplies an IP address and nothing else about its scope.

### One forbidden port denies the request

`ports($p)` binds the entire requested set, and in Biscuit `set.contains(set)` is a subset test. `[80, 443].contains([80, 443, 22])` is false, so the check fails for the whole call.

### Block scoping: why injected facts do not help an attacker

A delegate can put anything in a block it appends, including facts that imitate the gateway's or the issuer's:

```
right("exec_shell");  operation("read_lab_artifact");  time(2000-01-01T00:00:00Z);
target_within("192.168.56.0/24");  ports([80]);
```

If those were mixed into one pool, they would satisfy the issuer's checks. They are not. The Biscuit Go authorizer evaluates the authority block's checks and the allow policy against authority and authorizer facts only, **before** it loads any attenuation block. Each later block's facts are added to a private copy of the world that only that block's own checks see.

So a forged `right(...)` never reaches the policy, and a forged `target_within(...)` never reaches the issuer's check. The most a block's own facts can do is satisfy that same block's own checks, which is only a way of not restricting yourself.

ScopeLock relies on this and does not just assume it: `TestInjectedFactsCannotBroaden` appends exactly such a block with the raw Biscuit API and asserts that no forbidden request becomes authorized.

ScopeLock's own blocks never contain rules, and attenuation blocks never contain facts.

### Validating a requested delegation

`Verifier.ValidateSubset` answers "is this requested child scope inside the parent?" by running the real verifier against the extreme points of the request:

- each requested network is authorized as a prefix, asserting only prefixes that contain the whole network, so the parent's check passes only if the entire child network is inside it;
- the full requested port set is authorized at once;
- everything is evaluated at the requested expiry time, so a child that would outlive its parent fails the parent's own time check.

No second, hand-written comparison of scopes exists that could disagree with the verifier.

## SHA-256 contract fingerprinting

```
fingerprint = "sha256:" || hex( SHA-256( "scopelock-tool-contract-v1\n" || canonical(contract) ) )

contract = { "name", "title", "description", "inputSchema", "outputSchema", "annotations" }
```

Absent fields are hashed as `null`, so adding one later changes the fingerprint. The prefix is a domain separator and version tag.

### Canonicalization

Two JSON texts for the same schema can differ in key order, whitespace, string escapes, and number spelling. Hashing raw bytes would report a change where there is none. `toolcontract.Canonicalize`:

- sorts object members by key (byte-wise on the UTF-8 key);
- removes insignificant whitespace;
- re-escapes strings, so `"A"` and `"A"` are identical;
- prints integers below 2^53 without fraction or exponent, so `1`, `1.0` and `1e0` are identical;
- preserves array order, because it is meaningful;
- rejects duplicate object keys instead of silently choosing one.

This is in the spirit of RFC 8785 (JCS) but is **not** a full JCS implementation: JCS sorts keys by UTF-16 code units and prescribes ECMAScript number formatting. The property ScopeLock needs is that the pinning side and the checking side canonicalize identically, and both use this one function. The fingerprint of the mock backend's `scan_tcp` came out identical when computed natively on Windows and inside a Linux container.

Tests prove that key reordering does not change the fingerprint and that a changed name, description (even one trailing space), title, schema property, schema type, `required` order, output schema, or annotation does.

### What is included and excluded

Included: everything that describes the tool to a model or defines its interface. Excluded: `_meta` (free-form metadata) and `icons` (the gateway never shows them). The gateway does not forward any upstream text to the agent, so the excluded fields have no path to the model.

### What a matching fingerprint does not mean

It means the upstream is **advertising** the definition the administrator reviewed. It does not mean the code behind the tool is the code that was reviewed, or that it behaves as described. There is also a gap between the check and the call. Both are discussed in [THREAT_MODEL.md](THREAT_MODEL.md).

SHA-256 is used here for collision resistance on a public value. It is not a MAC and there is no secret involved; the pin file's integrity comes from where it is stored (with the gateway, written by the administrator), not from the hash.

## Why signature verification alone is insufficient

A valid signature says the token is genuine and unmodified. It says nothing about whether **this request** is allowed. A gateway that stopped at "signature valid" would let the worker's token for one host on two ports scan anything. Authorization requires evaluating the token's checks against the actual request, with facts the verifier computes itself, under a policy that denies by default. Even then the token says nothing about whether the tool on the other end is the one that was approved, which is what contract pinning adds.

## What is cryptographic and what is not

| Property | Enforced by |
|---|---|
| The root grant was created by the administrator | Ed25519 signature (Biscuit) |
| No block was altered or removed | Chained signatures (Biscuit) |
| A delegate could narrow without the issuer | Per-block ephemeral keys (Biscuit) |
| The upstream definition is the reviewed one | SHA-256 over canonical JSON |
| Handles are unguessable | 128 bits from `crypto/rand` |
| The request is within every block's restrictions | Biscuit Datalog evaluation: **logic, not cryptography** |
| The target is a valid address inside a network | `net/netip` in the gateway: **application code** |
| Arguments are well-formed | Strict decoding in the gateway: **application code** |
| The investigator cannot reach the orchestrator's tools | OpenCode permission rules: **host configuration** |
| The agent cannot reach the backend directly | Docker networking: **deployment** |
| The gateway's clock and audience are correct | **Trusted configuration** |

The cryptography guarantees *where authority came from and that it was not tampered with*. Everything about *what a request means* is ordinary code that has to be correct, which is why most of the test suite is aimed at it.

## Not provided

- **Proof of possession.** Capabilities are bearer credentials. Anyone who obtains a token or handle can use it within its scope. Biscuit attenuation does not authenticate which agent appended a block.
- **Revocation.** Biscuit exposes revocation identifiers (ScopeLock uses them as log IDs), but no revocation list is implemented. Short lifetimes are the only mitigation.
- **Confidentiality.** Tokens are signed, not encrypted. Local traffic is plain HTTP on loopback.
- **Signed audit logs.** Events are plain JSON lines.
