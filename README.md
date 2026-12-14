# ScopeLock MCP

**Cryptographic authorization, offline capability attenuation, trusted session brokering, cascading revocation, and tool-contract integrity enforcement for autonomous AI agents.**

ScopeLock MCP is a Go security gateway that sits between an AI agent host (such as OpenCode) and a protected Model Context Protocol (MCP) tool server. A trusted human administrator signs a scoped root [Biscuit](https://www.biscuitsec.org/) capability using an Ed25519 private key that never leaves the admin CLI. An orchestrator agent attenuates that capability offline into a *narrower*, short-lived capability for a worker subagent. On every protected tool call, the gateway independently verifies:

1. **Bounded invalid-request rate limiting** (memory-capped cooldown on repeated invalid capability attempts; fail-closed only).
2. **Strict unambiguous JSON & typed arguments** (`net/netip` literal IP validation, port bounds, strict artifact IDs, duplicate/case-variant key rejection).
3. **Authenticated session context & server-side capability brokering** (`ContextID` + `Role` bound in Biscuit, `SessionID` ownership enforced in `internal/broker` so raw Biscuits and reusable handles stay out of model context).
4. **Biscuit Ed25519 signature chain & Datalog checks** (pre-validated protobuf wire format, panic guards, bounded Datalog execution, deny-by-default policy, CIDR containment, all-or-nothing port subset checks, expiration).
5. **Fail-closed cascading revocation** (checks every Biscuit `RevocationId` in the chain plus session/context IDs against a SHA-256-verified atomic state file; reloads live without gateway restart).
6. **SHA-256 tool-contract integrity** (canonical JSON fingerprint of the upstream tool's advertised definition checked against administrator-approved pins before dispatch).
7. **Authenticated upstream forwarding, correlated backend evidence & typed output validation** (`X-ScopeLock-Request-ID` recorded independently by the backend, bearer-authenticated hop, strict `StructuredContent` validation).
8. **Zero-secret structured JSONL audit logging** (with honest `AUDIT_UNAVAILABLE` reporting if audit persistence fails).

---

## Implementation Status (Implemented vs. Planned)

This repository is an active university Go cryptography project. The table below distinguishes **what is implemented and verified today (Milestones 1–2)** from **planned milestones (Milestones 3–4)**.

| Objective | Status | Details & Evidence |
|---|---|---|
| **Ed25519 keygen & Biscuit root issuance** | **Implemented & Verified** | `scopelock-admin keygen` / `issue`; `internal/auth`. Admin private key never touches gateway or agents. |
| **Offline cryptographic attenuation (subagent delegation)** | **Implemented & Verified** | `auth.Attenuate`, `scopelock-admin attenuate`, and MCP `delegate_capability`. Proven that widening blocks and injected Datalog facts cannot expand parent scope. |
| **Hardened Biscuit verification & DoS protection** | **Implemented & Verified** | Protobuf wire-shape pre-validation (`validateWire`), panic boundaries, Datalog world limits (`100ms`, `256` facts, `64` iterations), fuzz-tested (`200k+` execs). |
| **Session-aware authorization & `ContextID` / `Role` binding** | **Implemented & Verified** | `internal/session` (SHA-256 hashed `slsess_...` channel tokens, parent-child context inheritance) + Biscuit `context(...)` / `caller_role(...)` checks. |
| **Zero-credential server-side capability broker** | **Implemented & Verified (Go Core / Tests / Demo)** | `internal/broker` keeps raw Biscuits and handles out of LLM arguments and prevents workers from exercising parent, sibling, or cross-context grants. Live OpenCode v2.2.5 static `opencode.json` still uses short-lived `cap_...` handles; a per-session host adapter is **Planned (Future)**. |
| **Expiration & cascading fail-closed revocation** | **Implemented & Verified (Tests + Live CLI)** | `internal/revocation` + `internal/statefile` (atomic `0600` + SHA-256 integrity envelope) + `scopelock-admin revoke`. Revoking a root ID immediately invalidates all descendants without restarting the gateway; corruption fails closed (`REVOCATION_UNAVAILABLE`). |
| **Bounded invalid-request rate limiting** | **Implemented & Verified** | `internal/firewall/ratelimit.go` (`MaxKeys=1024`, cooldown on repeated invalid capability attempts, never authorizes requests). |
| **MCP tool authorization + typed argument firewall** | **Implemented & Verified** | Protected simulated tools (`scan_tcp`, `read_lab_artifact`), strict JSON decoding (`internal/strictjson`), `net/netip` IP unmapping & CIDR containment. |
| **SHA-256 tool-contract integrity (rug-pull defense)** | **Implemented & Verified** | `internal/toolcontract` domain-separated SHA-256 over canonical JSON; checked via `tools/list` before every `tools/call`. |
| **Independent correlated backend execution evidence** | **Implemented & Verified (Tests + Live Run)** | Gateway forwards `X-ScopeLock-Request-ID`; `mock-tool-server` records independent `ExecutionRecord` entries in `GET /status` and `--exec-log` JSONL. |
| **Deterministic security, race, fuzz & 18-step demo** | **Implemented & Verified** | `go test -count=1 -race ./...`, `FuzzCapabilityDoesNotPanic`, `cmd/scopelock-demo` (18 steps). |
| **OpenCode v2.2.5 live integration (local LLM)** | **Implemented & Verified** | Verified live with `opencode v2.2.5` + local `Ternary Bonsai 2 27B`: narrow delegation, authorized execution with correlated backend `request_id`, unauthorized denials, and live CLI revocation (`CAPABILITY_REVOKED`). See [docs/OPENCODE.md](docs/OPENCODE.md). |
| **Permission proposal engine & interactive trusted approval** | **Implemented & Verified (Milestone 2)** | `internal/approval`, `cmd/scopelock-approval`, and `/orchestrator/mcp` `request_approval`. Deterministic Go validation against administrator ceiling (`configs/root-policy.json`), separated gateway vs. operator auth (`secrets/gateway-approval.secret` vs. `secrets/approval.secret` / session PIN), editable scope narrowing, single-use anti-replay issuance, and one-click live revocation in the local approval web UI (`http://127.0.0.1:8095`). Start with `make run-dynamic`. |
| **Holder-of-key / proof-of-possession** | **Planned / Future** | Capabilities are not bound to an agent-held private signing key; Threat Model A isolation uses authenticated `X-ScopeLock-Session-Token` channels. |
| **ScopeLock Bench & conventional centralized baseline** | **Planned (Milestones 3–4)** | Automated comparative evaluation (Prompt-only vs. Native OpenCode vs. ScopeLock, and Biscuit vs. centralized opaque-token engine) is planned for Milestones 3–4. |

---

## Architecture

```mermaid
flowchart LR
  Admin["Trusted Approval Console\n(scopelock-approval :8095)\nholds issuer.key + approval.secret"] -->|"Single-use signed Biscuit\n+ active mission\n(gateway-approval.secret)"| GW
  Admin -->|"1-click revoke\n(revoked.json SHA-256 atomic)"| GW
  Orch["Orchestrator Agent"] -->|"/orchestrator/mcp\n(Bearer orch.secret)"| GW["ScopeLock Gateway (Go :8090)\n(holds issuer.pub ONLY)\nBroker + Session + Revocation + RateLimiter"]
  Worker["Worker Subagent"] -->|"/worker/mcp\n(Zero-cred Session Token or cap_...)"| GW
  GW -->|"Bearer backend.secret +\nX-ScopeLock-Request-ID\n1. tools/list pin check\n2. tools/call validated args"| Backend["Protected Mock MCP Server (:9000)\n(scan_tcp, read_lab_artifact)"]
  GW --> Audit["Gateway Audit Log\n(zero secrets)"]
  Backend --> ExecLog["Independent Backend Exec Log\n(correlated request_id)"]
```

---

## Quick Start

To change launcher ports, set `SCOPELOCK_BACKEND_PORT` (9000), `SCOPELOCK_MOCK_CONTROL_PORT` (9001), `SCOPELOCK_GATEWAY_PORT` (8090), or `SCOPELOCK_APPROVAL_PORT` (8095) in the repo-root `.env`. Environment variables take precedence. Choose distinct ports from 1 to 65535 on `127.0.0.1`. If you change the gateway port, update both MCP URLs in `opencode.json` before running `scopelock opencode`.

**Requirements:** Go `1.27+` (GCC/cgo required for `go test -race`). No LLM, cloud service, or paid API is required for tests or the deterministic demo.

### 1. Run the deterministic 18-step end-to-end demo (no setup required)

```bash
go run ./cmd/scopelock-demo
```

This launches an authenticated mock backend and gateway on loopback with ephemeral Ed25519 keys and connection secrets, then walks through 18 real MCP steps: root task handoff, narrow delegation, widening refusals, allowed execution, IP/port/operation scope denials, forged identity denial, path traversal denial, live description & schema rug-pull denials, recovery, **brokered zero-credential worker execution, cross-session root-grant rejection, cascading root-to-child revocation, and independent `request_id` backend log correlation**.

### 2. Run all verification checks

```bash
go vet ./...
go build ./...
go test -count=1 ./...
go test -count=1 -race ./...
go test ./internal/auth -fuzz FuzzCapabilityDoesNotPanic -fuzztime 3s
```

### 3. One-Command Launch (Auto-Setup + Dynamic Approval UI + OpenCode)

Build once (`make build`), then anyone can run ScopeLock like a normal CLI program — no manual keygen, pinning, `export`, or `pkill` commands needed:

```bash
# Option A (single command): auto-starts backend + approval UI + gateway, launches OpenCode, stops everything on exit
./bin/scopelock opencode

# Option B (two terminals, best for live demos):
./bin/scopelock up          # Terminal 1: auto-bootstraps, runs all 3 services, prints URL & 8-digit Operator PIN
./bin/scopelock opencode    # Terminal 2: launches OpenCode cleanly connected to the running gateway
```

`./bin/scopelock up` auto-opens your unlocked **Mission Control Dashboard** (`http://127.0.0.1:8095`) via a single-use auto-login link (zero PIN typing; 5-try locked fallback PIN printed only in the terminal and redacted from disk logs). Click a **1-Click Mission Preset** (or use `./bin/scopelock mission --targets 192.168.56.0/24 --ports 80,443`) for zero popups while in bounds, view plain-English correlated logs with `./bin/scopelock logs --follow`, or revoke live with `./bin/scopelock revoke --id <cap-id>`. Stop everything from any terminal with `./bin/scopelock stop`; if the dashboard tab was closed or the startup link expired, `./bin/scopelock login` opens it again with a fresh single-use link.

### 4. Run in static pre-issued mode (Linux / macOS / WSL)

```bash
make setup    # generates secrets/issuer.key, secrets/*.secret, state/contracts.pinned.json, state/task.cap
make run      # starts authenticated mock-tool-server (:9000/:9001) and scopelock-gateway (:8090)
```

Revoke a live capability, session, or context without restarting the gateway:

```bash
./bin/scopelock-admin revoke --id <capability-id> --reason "operator revocation"
```

### 5. Run with Docker Compose (network-separated backend)

```bash
make docker-setup
make docker-up
```

The backend's MCP port (`:9000`) stays on an internal Docker network (`backend_net`, `internal: true`) and additionally requires `secrets/backend.secret`. Neither container mounts `secrets/issuer.key`.

---

## Repository Layout

```text
cmd/
  scopelock/            unified CLI launcher: up, opencode, status, logs, mission, demo, revoke, inspect, setup
  scopelock-admin/      trusted offline CLI: keygen, secrets, issue, pin, attenuate, inspect, revoke
  scopelock-approval/   trusted out-of-process approval console (:8095) & Ed25519 Biscuit signer
  scopelock-gateway/    MCP authorization firewall (holds issuer PUBLIC key only)
  mock-tool-server/     authenticated simulated MCP backend + independent --exec-log
  scopelock-demo/       18-step deterministic MCP demo client
internal/
  approval/             proposal validator, ceiling enforcement, immutable anti-replay store, operator UI & client
  auth/                 Ed25519 keys, Biscuit issuance/attenuation/verification, ContextID & Role checks
  policy/               scopes, roles, net/netip CIDR prefix containment, port & artifact validation
  statefile/            crash-safe atomic 0600 JSON persistence with SHA-256 integrity envelope
  revocation/           fail-closed cascading revocation store (capability, session, context)
  session/              trusted session registry (SHA-256 hashed slsess_ tokens, cascading revocation)
  broker/               server-side zero-credential capability broker (session/role/context isolation)
  delegation/           legacy in-memory cap_ handle store & subset-validated attenuation
  strictjson/           unambiguous JSON parser (rejects duplicate/case-variant keys & deep nesting)
  toolcontract/         canonical JSON + domain-separated SHA-256 contract pinning
  firewall/             strict argument decoding, bounded DenialLimiter, 10-step pipeline, HTTP MCP servers
  backend/              authenticated upstream MCP client, X-ScopeLock-Request-ID, typed output validation
  mocktool/             deterministic simulated tools, correlated ExecutionRecords, rug-pull control plane
  audit/                zero-secret structured JSONL audit sink with error propagation
  labenv/               loopback lab harness for tests and standalone demo
  mcpclient/            MCP Streamable HTTP client (supports X-ScopeLock-Session-Token)
tests/                  real-HTTP MCP integration, session isolation, revocation, rate-limit, concurrency tests
configs/                root-policy.json, legacy OpenCode v1 example
.opencode/agents/       OpenCode v2.2.5 orchestrator and investigator definitions
docs/                   architecture, cryptography, threat model, OpenCode guide, demo, roadmap
```

---

## Security Boundaries & Explicit Non-Claims

- **Threat Model A vs. Threat Model B:** ScopeLock's Milestone 1 guarantees target **Threat Model A** (untrusted/prompt-injected LLM with a trusted runtime/adapter and gateway). Separate MCP endpoints inside one OpenCode process do **not** isolate a compromised OpenCode runtime (**Threat Model B**). See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
- **Deny by default & no self-approval:** Agents never have access to `secrets/issuer.key`.
- **Offline attenuation ≠ stateless revocation:** Attenuation happens offline without `issuer.key`, while immediate cascading revocation relies on trusted fail-closed revocation state (`state/revoked.json`). Revocation cannot undo already-executed backend calls.
- **Contract hashing is not implementation attestation:** SHA-256 verifies advertised definitions (`tools/list`), not hidden backend code or TOCTOU gaps between `tools/list` and `tools/call`.
- **Never commit secrets:** `secrets/`, `state/`, `*.key`, `*.cap`, `*.secret`, `*.log`, `*.jsonl`, `bin/`, and `.env` are git-ignored.

## Dependencies

| Module | Version | Role |
|---|---|---|
| `github.com/eclipse-biscuit/biscuit-go/v2` | `v2.2.2` | Ed25519 Biscuit token issuance, offline attenuation, Datalog verification |
| `github.com/modelcontextprotocol/go-sdk` | `v1.8.0` | Official MCP Streamable HTTP server and client |
| `google.golang.org/protobuf` | `v1.36.12` | Biscuit protobuf wire-format pre-validation before verification |
