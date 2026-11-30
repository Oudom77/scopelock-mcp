# Capstone roadmap

Everything in this document is **future work**. None of it is implemented in the course project. The list of what is implemented is in the README and in [THREAT_MODEL.md](THREAT_MODEL.md).

## Where the course project stops

Implemented and tested:

- Biscuit root issuance, offline attenuation, verification with a deny-by-default policy.
- A Go MCP gateway that authorizes typed arguments against the capability.
- SHA-256 tool-contract pinning with fail-closed runtime checks.
- A delegation tool with handle-based handoff; OpenCode configuration and agents.
- A deterministic security suite and demo.

Known limits that the capstone addresses: capabilities are bearer credentials; the two agents are not separately identified; the backend is simulated; the contract check does not cover implementations; multi-hop delegation works but has not been studied; nothing is measured.

## Reusable components

| Component | Reuse |
|---|---|
| `internal/auth` | The scope-to-Datalog mapping and the verifier are independent of MCP. New operations are a new alternative in the scope check and a new ambient fact. |
| `internal/policy` | `Scope` / `Request` and the `ContainingPrefixes` technique for CIDR checks in Datalog. |
| `internal/toolcontract` | Canonicalization and pinning are independent of the gateway; usable as a standalone MCP auditing tool. |
| `internal/firewall` | The parse, resolve, authorize, verify-contract, forward, audit pipeline. A new tool is a typed argument struct and a handler. |
| `internal/backend` | The `Upstream` interface is the seam for real MCP servers. |
| `internal/labenv`, `tests/` | The harness for every later experiment: it already runs the real stack on loopback with a controllable clock and a mutable upstream. |

## Capstone I (first three months)

### 1. Subagent identity and capability delivery

Goal: a stolen capability should be useless without a key the thief does not have.

- Proof of possession: bind each attenuation block to a holder public key (a fact in the block), and require each tool call to carry a signature over the request made with that key. Biscuit third-party blocks are one candidate mechanism.
- Per-agent channels: separate gateway credentials per agent so the orchestrator and worker are distinguished by something other than host configuration.
- Out-of-band delivery: an OpenCode plugin or adapter that injects the capability into the subagent's tool calls so it never appears in model context.

Evaluation question: how much of the bearer-theft risk does each step remove, and at what cost in integration complexity?

### 2. Additional MCP integrations

- Wrap two or three real MCP servers (for example filesystem and HTTP fetch) behind the gateway, with scopes for path prefixes and URL allow-lists.
- Generalize the per-tool handlers into a declarative mapping from tool arguments to authorization facts.
- A real Nmap adapter, restricted by a hard-coded lab allow-list in the backend that is independent of capabilities.

### 3. Stronger isolation

- Separate OS users or containers for the agent host, gateway and backend, with the agent host denied a route to the backend.
- mTLS between gateway and backend.
- Issuer key in an OS keystore or HSM rather than a file.
- Document what each isolation step does and does not add on Linux versus Docker Desktop.

### 4. Realistic security-agent workloads

- Multi-step lab investigations (enumerate, read logs, correlate) run by local models.
- Record how often models request more than they need, mishandle capabilities, or misreport denials.

## Internship gap (three months)

No development planned. Useful input to collect: how real teams scope agent permissions and where delegation occurs in practice.

## Capstone II (second three months)

### 1. Multi-hop delegation

The token format already supports chains (the course project caps them at eight blocks and tests that depth). Study:

- delegation trees with several workers and sub-workers;
- per-hop constraints such as "may delegate at most N more times";
- how readable and debuggable denial reasons remain at depth.

### 2. Capability-drift analysis

Compare what was delegated with what was used. From the audit log, compute per task the granted scope, the exercised scope, and the excess. Use it to quantify over-delegation by orchestrators and to recommend tighter scopes.

### 3. Comparative security evaluation

A fixed attack corpus (argument tampering, widening, token theft, rug pulls, injection through tool results) run against:

- no gateway, host permissions only;
- a gateway with static allow-lists and no delegation;
- ScopeLock as built here;
- ScopeLock with proof of possession.

Report which attacks each configuration stops, and be explicit about the ones none of them stop.

### 4. Performance benchmarks

- Latency added per call, split into Biscuit verification, Datalog evaluation, contract check and forwarding. The contract check currently costs an extra MCP round trip per call; measure caching strategies against the staleness they introduce.
- Cost as a function of chain length and scope size.
- Throughput under concurrency.

### 5. Signed audit checkpoints

Hash-chain audit events and periodically sign a checkpoint with a gateway key, so that deletion or alteration of earlier events is detectable. Add a verifier tool.

### 6. Revocation

A revocation list keyed on Biscuit revocation identifiers (already logged as capability IDs), with an administrator command to revoke a subtree of delegations.

### 7. Final academic report

Threat model, design, evaluation results, limitations, and comparison with related work (macaroons, OAuth token exchange and DPoP, MCP authorization specifications, agent sandboxing).

## Most promising research extension

**Proof of possession for delegated agent capabilities**, evaluated together with **capability-drift analysis**.

The first closes the largest gap in the present design: today a capability that leaks through model context is fully usable by whoever sees it. The second produces a measurable result that does not depend on any particular model behaving well: how much authority agents are given compared with how much they use. Together they turn the course project's mechanism into a study with a hypothesis, a baseline and numbers.
