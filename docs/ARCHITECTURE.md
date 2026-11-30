# Architecture

## Components

| Component | Binary / package | Holds | Responsibility |
|---|---|---|---|
| Administrator tooling | `cmd/scopelock-admin` | Issuer **private** key | Generate keys, sign root capabilities, review and pin upstream tool contracts |
| Gateway | `cmd/scopelock-gateway`, `internal/firewall` | Issuer **public** key, pin file, task capability file, in-memory handle store | Verify capabilities, validate arguments, check contracts, forward, audit |
| Protected backend | `cmd/mock-tool-server`, `internal/mocktool` | Fixtures only | Execute the (simulated) tools |
| Agent host | OpenCode | Capability handles in model context | Run the orchestrator and investigator agents |

Supporting packages:

- `internal/policy`: the vocabulary. `Scope` (what a block grants or restricts to) and `Request` (one concrete call). Target, CIDR and port validation with `net/netip`. No cryptography.
- `internal/auth`: turns scopes into Biscuit Datalog, issues, attenuates, verifies. The only package that imports Biscuit.
- `internal/toolcontract`: canonical JSON, SHA-256 fingerprint, pin file, comparison.
- `internal/delegation`: handle store and the service that validates and performs a delegation.
- `internal/backend`: the gateway's MCP client for the upstream; checks the contract and calls the tool in one session.
- `internal/audit`: event type and sinks.

## Trust boundaries

```
+--------------------------- administrator (trusted) ---------------------------+
| issuer.key   root-policy.json   reviewed tool definitions                      |
+------------------+---------------------------+--------------------------------+
                   | signs                     | pins
                   v                           v
            state/task.cap          state/contracts.pinned.json     secrets/issuer.pub
                   \_________________________  |  ____________________/
                                             \ | /
+------ agent host (UNTRUSTED) ------+   +-----v-----------------+   +--- upstream (UNTRUSTED) ---+
| OpenCode, the model, both agents,  |   | gateway (trusted to   |   | mock-tool-server: its      |
| every argument and every           |-->| enforce; holds no     |-->| tool list, descriptions,   |
| capability reference they send     |   | signing key)          |   | schemas and results        |
+------------------------------------+   +-----------------------+   +----------------------------+
```

The gateway treats **both neighbours as untrusted**. From the agent side it trusts nothing but a capability that verifies. From the upstream side it trusts nothing but a definition whose fingerprint matches the administrator's pin, and it never relays upstream descriptions to the agent.

What separates the gateway from the agent:

- **Docker Compose deployment**: separate containers; the backend is on an internal network with no published MCP port, so the gateway is the only route to it from the host. The gateway container has the public key and read-only state, nothing else.
- **Local (`run`) deployment**: separate processes on loopback under the same OS user. Although the backend requires `secrets/backend.secret` and `/orchestrator/mcp` requires `secrets/orch.secret`, this is still a functional demonstration rather than OS isolation: another process running as the same OS user could read `secrets/` from disk.

Neither deployment resists a compromised host, a Docker administrator, or an agent with access to the Docker socket. See [THREAT_MODEL.md](THREAT_MODEL.md).

## Two endpoints

The gateway serves two MCP endpoints with disjoint privileged tools:

| Endpoint | Tools | Purpose |
|---|---|---|
| `/orchestrator/mcp` | `get_task_capability`, `delegate_capability`, `inspect_capability` | Capability management. Protected by a mandatory bearer token (`SCOPELOCK_ORCH_TOKEN` / `secrets/orch.secret`). |
| `/worker/mcp` | `scan_tcp`, `read_lab_artifact`, `inspect_capability` | Protected tools. Has no way to obtain the task capability or mint handles. |

OpenCode registers them as two MCP servers and each agent's permission rules allow only one. This is configuration in the agent host, not cryptography: both agents live in one OpenCode process, so the gateway cannot tell them apart by connection. What the split does provide is that a client limited to the worker endpoint cannot ask the gateway for the root capability at all.

## Delegation flow

```
admin            gateway                     orchestrator            investigator
  | issue           |                             |                       |
  |--task.cap------>| (file)                      |                       |
  |                 |<--get_task_capability-------|                       |
  |                 |  verify signature           |                       |
  |                 |--cap_ROOT handle + policy-->|                       |
  |                 |<--delegate_capability-------|                       |
  |                 |   (cap_ROOT, 192.168.56.110, [80,443], 300s)        |
  |                 |  1 ValidateSubset: run the real verifier on the     |
  |                 |    extreme points of the requested scope            |
  |                 |  2 Biscuit Append: add attenuation block (no key)   |
  |                 |  3 store child, mint handle                         |
  |                 |--cap_CHILD handle + scope-->|                       |
  |                 |                             |--task + cap_CHILD---->|
  |                 |<---------------- scan_tcp(target, ports, cap_CHILD)-|
```

Step 1 is a courtesy so the orchestrator gets a clear refusal. The security property does not depend on it: a child block that is wider than its parent is constructible by anyone with the token, and gains nothing, because the parent's checks are still in the token and still evaluated (tested in `TestOfflineWideningIsIneffectiveAtGateway`).

### Capability handles

A serialized Biscuit is 400 to 700 base64 characters. Language models, small local ones especially, do not copy strings that long reliably. The gateway therefore gives agents a handle, `cap_` plus 128 random bits in hex, that refers to a token held in gateway memory. The tools also accept a raw base64url token, which is what the offline `scopelock-admin attenuate` command produces.

A handle is a bearer reference with exactly the authority of its token. It is not an identity.

## MCP request path

For `scan_tcp` and `read_lab_artifact`, `internal/firewall` runs these steps in order and stops at the first failure:

1. **Parse.** Strict JSON decoding into a typed struct: unknown fields, wrong types, fractional or out-of-range ports, and trailing data are errors. The target must be a literal IP (no hostname, CIDR, or zone); IPv4-mapped IPv6 is unmapped. The artifact ID must match `[a-z0-9][a-z0-9_-]*`, so nothing path-like gets further. Failure: `TOOL_ARGUMENT_DENIED`.
2. **Resolve the capability.** Handle lookup or base64 decode. Missing or unknown: `INVALID_CAPABILITY`.
3. **Authorize.** Biscuit verifies the signature chain against the issuer public key, then evaluates every check in every block, then the allow policy, against facts the gateway builds from step 1. Failure: `INVALID_CAPABILITY`, `CAPABILITY_EXPIRED`, or `CAPABILITY_SCOPE_DENIED`.
4. **Check the tool contract.** Open an MCP session to the upstream, list its tools, fingerprint the current definition, compare with the pin. Failure: `TOOL_CONTRACT_MISMATCH`. Upstream unreachable: `UPSTREAM_UNAVAILABLE`.
5. **Forward** the values validated in step 1 (not the client's raw JSON) over the same session.
6. **Audit** and reply.

Authorization comes before any contact with the upstream, so an unauthorized request never causes upstream traffic.

A request for ports `[80, 443, 22]` with a capability for `[80, 443]` is denied whole. Forbidden ports are never silently dropped.

Every reply to the agent is a JSON document:

```json
{"decision":"deny","category":"CAPABILITY_SCOPE_DENIED","reason":"...","request_id":"35a3c5934157497d","backend_executed":false,"capability_id":"0f13ad691ae988d0"}
```

with the MCP `isError` flag set on denials.

## Tool integrity checking

- `scopelock-admin pin` connects to the upstream, prints each tool's name, description and input schema for review, and writes their fingerprints to a pin file that lives with the gateway.
- The gateway loads the pin file at startup and refuses to start without one.
- Before every forwarded call it re-fetches the upstream's definition and compares. There is no cache, so a change is caught on the next call and a restored definition works again without a restart.
- The upstream has no interface for changing a pin.
- The agent only ever sees the gateway's own tool descriptions, which are constants in `internal/firewall/server.go`.

The fingerprint covers `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations`. It excludes `_meta` and `icons`. Details and limits are in [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md).

## Audit events

One JSON object per line, to stdout and optionally a file:

```json
{"time":"2026-11-10T16:29:23.674Z","request_id":"6c48b355cbdaf9ce","endpoint":"worker","tool":"scan_tcp",
 "category":"AUTH_ALLOWED","outcome":"allow",
 "params":{"capability":"handle","ports":[80,443],"target":"192.168.56.110"},
 "capability_id":"0f13ad691ae988d0","root_capability_id":"2e5cd0c41e3e3a6c","delegation_depth":1,
 "checks_passed":["typed_arguments","biscuit_signature_chain","audience","expiration","operation_granted","capability_scope","tool_contract_fingerprint"],
 "tool_contract":{"status":"match","expected":"sha256:2d61...","actual":"sha256:2d61..."},
 "backend_attempted":true}
```

Categories: `AUTH_ALLOWED`, `INVALID_CAPABILITY`, `CAPABILITY_EXPIRED`, `CAPABILITY_SCOPE_DENIED`, `TOOL_ARGUMENT_DENIED`, `UNKNOWN_TOOL`, `TOOL_CONTRACT_MISMATCH`, `UPSTREAM_UNAVAILABLE`, `UPSTREAM_ERROR`, `DELEGATION_ISSUED`, `DELEGATION_SCOPE_VIOLATION`, `TASK_CAPABILITY_PROVIDED`, `TASK_CAPABILITY_UNAVAILABLE`, `CAPABILITY_INSPECTED`.

Events never contain a token or a handle. The `capability` parameter is logged only as `handle`, `token` or `missing`. `capability_id` is derived from the Biscuit block signature (its revocation identifier), which is public and cannot be used to reconstruct the token. A rejected artifact ID is logged as `(rejected)`, not verbatim. `TestAuditLogContainsNoSecrets` asserts this.
