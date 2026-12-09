# ScopeLock MCP

**Cryptographic authorization, offline capability attenuation, and tool-contract integrity enforcement for autonomous AI agents.**

ScopeLock MCP is a Go security gateway that sits between an AI agent host (such as OpenCode) and a protected Model Context Protocol (MCP) tool server. A trusted human administrator signs a scoped root [Biscuit](https://www.biscuitsec.org/) capability using an Ed25519 private key that never leaves the admin CLI. An orchestrator agent attenuates that capability offline into a *narrower*, short-lived capability for a worker subagent. On every protected tool call, the gateway independently verifies:

1. **Strict unambiguous JSON & typed arguments** (`net/netip` literal IP validation, port bounds, strict artifact IDs, duplicate/case-variant key rejection).
2. **Biscuit Ed25519 signature chain & Datalog checks** (pre-validated protobuf wire format, bounded Datalog execution, deny-by-default policy, CIDR containment via gateway-computed prefixes, all-or-nothing port subset checks, expiration).
3. **SHA-256 tool-contract integrity** (canonical JSON fingerprint of the upstream tool's advertised definition checked against administrator-approved pins before dispatch).
4. **Authenticated upstream forwarding & typed output validation** (bearer-authenticated gateway-to-backend hop, disabled redirects, bounded responses, strict structured output validation).
5. **Zero-secret structured JSONL audit logging** (with honest `AUDIT_UNAVAILABLE` reporting if audit persistence fails).

---

## Implementation Status (Implemented vs. Planned)

This repository is an active university Go cryptography project submission. The table below distinguishes **what is implemented and verified today** from **planned future milestones**.

| Objective | Status | Details & Evidence |
|---|---|---|
| **Ed25519 keygen & Biscuit root issuance** | **Implemented & Verified** | `scopelock-admin keygen` / `issue`; `internal/auth` (`Issue`, `GenerateIssuerKey`). Admin private key never touches gateway or agents. |
| **Offline cryptographic attenuation (subagent delegation)** | **Implemented & Verified** | `auth.Attenuate`, `scopelock-admin attenuate`, and MCP `delegate_capability` on `/orchestrator/mcp`. Proven that widening blocks and injected Datalog facts cannot expand parent scope. |
| **Hardened Biscuit verification & DoS protection** | **Implemented & Verified** | Protobuf wire-shape pre-validation (`validateWire` mitigating `biscuit-go` v2.2.2 proof-seed panic), panic boundaries, Datalog world limits (`100ms`, `256` facts, `64` iterations), fuzz-tested. |
| **MCP tool authorization + typed argument firewall** | **Implemented & Verified** | Two protected simulated tools (`scan_tcp`, `read_lab_artifact`), strict JSON decoding (`internal/strictjson` rejecting duplicate/case-variant keys & deep nesting), `net/netip` IP unmapping & CIDR containment. |
| **SHA-256 tool-contract integrity (rug-pull defense)** | **Implemented & Verified** | `internal/toolcontract` domain-separated SHA-256 over canonical JSON; checked via `tools/list` before every `tools/call`; detects description and schema mutations and recovers cleanly. |
| **Authenticated hops & typed output validation** | **Implemented & Verified** | Mandatory bearer secrets on `/orchestrator/mcp`, backend `/mcp`, and demo control plane; `http.NewCrossOriginProtection()`; strict validation of upstream `StructuredContent`. |
| **Deterministic security & concurrency tests** | **Implemented & Verified** | Unit, fuzz, race (`go test -race ./...`), and end-to-end real-HTTP MCP integration tests verifying backend execution count independently of gateway logs. |
| **Static human-approved policy issuance** | **Implemented (Static)** | Human reviews `configs/root-policy.json` and runs `scopelock-admin issue` / `pin`. Interactive approval UI / cryptographic approval receipts are **Planned**. |
| **OpenCode v2.2.5 live integration (local LLM)** | **Implemented & Verified** | Verified live with `opencode v2.2.5` + local `Ternary Bonsai 2 27B` (`llama-server`): orchestrator obtained root capability, attenuated child Biscuit (`192.168.56.110/32`, `[80,443]`, `300s`), handed off to `scopelock-investigator`; 1 authorized call allowed, 2 unauthorized calls + widening attempt denied, backend counter verified (`scan_tcp=1`, `read_lab_artifact=0`). See [docs/OPENCODE.md](docs/OPENCODE.md). |
| **Session-aware authorization & binding** | **Planned (Not Implemented)** | Session ID binding and per-session policy checks are not implemented yet. |
| **Capability revocation** | **Planned (Not Implemented)** | Biscuit `RevocationIds()` are extracted and logged as `capability_id` / `root_capability_id`, but a trusted revocation state store is not implemented yet. Short TTLs are the current mitigation. |
| **Holder-of-key / proof-of-possession** | **Planned (Not Implemented)** | Capabilities and `cap_...` handles are currently bearer credentials. |
| **Controlled comparative security experiments** | **Planned (Not Implemented)** | Benchmark harness comparing prompt-only, host-permission, and ScopeLock enforcement is planned for the final milestone. |

---

## Architecture

```mermaid
flowchart LR
  Admin["Trusted Admin CLI\n(scopelock-admin)\nholds issuer.key"] -->|"issuer.pub + pins.json + task.cap"| GW
  Orch["Orchestrator Agent\n(OpenCode / Client)"] -->|"/orchestrator/mcp\n(Bearer orch.secret)"| GW["ScopeLock Gateway (Go)\n(holds issuer.pub ONLY)"]
  Worker["Worker Subagent\n(OpenCode / Client)"] -->|"/worker/mcp\n(Biscuit cap_... or raw token)"| GW
  GW -->|"Authenticated HTTP MCP\n(Bearer backend.secret)\n1. tools/list pin check\n2. tools/call validated args"| Backend["Protected Mock MCP Server\n(scan_tcp, read_lab_artifact)"]
  GW --> Audit["Structured JSONL Audit Log\n(no secrets or bearer tokens)"]
```

---

## Quick Start

**Requirements:** Go `1.27+` (GCC/cgo required for `go test -race`). No LLM, cloud service, or paid API is required for tests or the deterministic demo.

### 1. Run the deterministic 14-step end-to-end demo (no setup required)

```bash
go run ./cmd/scopelock-demo
```

This launches an authenticated mock backend and gateway on loopback with ephemeral Ed25519 keys and connection secrets, then walks through 14 real MCP steps: root task handoff, narrow delegation, widening refusals, allowed execution, IP/port/operation scope denials, forged identity denial, path traversal denial, live description & schema rug-pull denials, recovery, and independent backend execution count verification (`2` executions total).

### 2. Run all verification checks

```bash
go vet ./...
go build ./...
go test -v ./...
go test -race ./...
go test ./internal/auth -fuzz FuzzCapabilityDoesNotPanic -fuzztime 5s
```

### 3. Run services locally (Linux / macOS / WSL)

```bash
make setup    # generates secrets/issuer.key, secrets/*.secret, state/contracts.pinned.json, state/task.cap
make run      # starts authenticated mock-tool-server (:9000/:9001) and scopelock-gateway (:8090)
```

In a second terminal:

```bash
make demo-live
```

On Windows (PowerShell):

```powershell
.\scripts\dev.ps1 setup
.\scripts\dev.ps1 run
# In a second terminal:
.\scripts\dev.ps1 demo-live
```

### 4. Run with Docker Compose (network-separated backend)

```bash
make docker-setup
make docker-up
```

The backend's MCP port (`:9000`) stays on an internal Docker network (`backend_net`, `internal: true`) and additionally requires `secrets/backend.secret`. Neither container mounts `secrets/issuer.key`.

---

## Repository Layout

```text
cmd/
  scopelock-admin/      trusted offline CLI: keygen, secrets, issue, pin, attenuate, inspect
  scopelock-gateway/    MCP authorization firewall (holds issuer PUBLIC key only)
  mock-tool-server/     authenticated simulated MCP backend (scan_tcp, read_lab_artifact)
  scopelock-demo/       14-step deterministic MCP demo client
internal/
  auth/                 Ed25519 keys, Biscuit issuance, offline attenuation, hardened verifier
  policy/               scopes, net/netip CIDR prefix containment, port & artifact validation
  strictjson/           unambiguous JSON parser (rejects duplicate/case-variant keys & deep nesting)
  toolcontract/         canonical JSON + domain-separated SHA-256 contract pinning
  firewall/             strict argument decoding, 7-step enforcement pipeline, HTTP MCP servers
  delegation/           in-memory cap_ handle store & attenuation service
  backend/              authenticated upstream MCP client & typed output validation
  mocktool/             deterministic simulated tools & authenticated rug-pull control plane
  audit/                structured JSONL audit sink with error propagation
  labenv/               loopback lab harness for tests and standalone demo
  mcpclient/            MCP Streamable HTTP client shared by tests and demo
tests/                  real-HTTP MCP integration, bypass, concurrency, and adversarial tests
configs/                root-policy.json, legacy OpenCode v1 example
.opencode/agents/       OpenCode v2.2.5 orchestrator and investigator definitions
docs/                   architecture, cryptography, threat model, demo, roadmap
```

---

## Security Boundaries & Explicit Non-Claims

- **Deny by default:** Every protected call requires a valid capability whose Ed25519 signature chain and every block's Datalog checks pass against gateway-computed facts.
- **No self-approval:** Agents never have access to `secrets/issuer.key`.
- **Bearer model (current):** Biscuit tokens and `cap_...` handles are bearer credentials; anyone who obtains one can use it within its scope until expiration.
- **No revocation or session binding yet:** Planned for the next milestone; short TTLs (`<= 30m` root, `<= 5m` delegated) bound exposure today.
- **Contract hashing is not implementation attestation:** SHA-256 detects advertised tool definition changes (`tools/list`), not hidden server behavior or TOCTOU changes between `tools/list` and `tools/call`.
- **Never commit secrets:** `secrets/`, `state/`, `*.key`, `*.cap`, `*.secret`, `*.log`, and `.env` are git-ignored. Always verify `git status` before committing.

## Dependencies

| Module | Version | Role |
|---|---|---|
| `github.com/eclipse-biscuit/biscuit-go/v2` | `v2.2.2` | Ed25519 Biscuit token issuance, offline attenuation, Datalog verification |
| `github.com/modelcontextprotocol/go-sdk` | `v1.8.0` | Official MCP Streamable HTTP server and client |
| `google.golang.org/protobuf` | `v1.36.12` | Biscuit protobuf wire-format pre-validation before verification |
