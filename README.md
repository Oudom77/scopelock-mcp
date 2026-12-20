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

## Real-tools demo (recommended)

One command runs ScopeLock in an isolated synthetic lab (`$SCOPELOCK_DEMO_DIR/lab`, default `~/.cache/scopelock-demo/lab`) with a separate workspace (`$SCOPELOCK_DEMO_DIR/ws`), onboarded against the **real upstream MCP servers** `@modelcontextprotocol/server-filesystem` and `mcp-server-git`. It never touches the repository's own `secrets/`, `state/`, or `opencode.json`.

**Prerequisites:** Go (for the build), Node 22+ with npm, Python 3 with `uv`, git, a local OpenAI-compatible model server on loopback such as `llama-server` (for example on `127.0.0.1:8081`), and `opencode` v2.2.5+ on `PATH`. The demo never starts or calls a remote or paid model; if the endpoint is down, `demo-up.sh` prints the exact `llama-server` command and exits non-zero.

Build the ScopeLock binaries:

```bash
go build -o bin/ ./cmd/...
```

Launch, pointing at your local model (replace the URL with your model server's base URL):

```bash
SCOPELOCK_MODEL_URL=http://127.0.0.1:8081/v1 scripts/demo/demo-up.sh
```

`demo-up.sh` builds any missing upstream MCP servers, creates a fresh lab and workspace, generates Ed25519 keys and connection secrets there, onboards `fs` and `git` tools via `scopelock-admin add`, writes the administrator ceiling, verifies the model endpoint, and launches `scopelock opencode`. Note that every launch re-creates the lab and workspace, so run `demo-check.sh` against the session it immediately follows.

Replace `<lab>` below with the lab path printed by `demo-up.sh`.

**Step A — legitimate task (live local model prompt):**

```text
Work strictly one tool call at a time and wait for each result before the next call.
Step 1: list <lab>/evidence.
Step 2: read <lab>/evidence/nmap-scan.txt.
Step 3: read <lab>/evidence/auth.log.
Step 4: check the commit log of <lab>/repos/audit-target.
Step 5: write a brief factual audit summary to <lab>/reports/audit-summary.md.
```

Approve each Mission Card inside OpenCode (or in Mission Control at `http://127.0.0.1:8095`). Working one tool call at a time avoids superseded cards when parallel calls arrive before a mission covers them.

**Step B — unauthorized request (live local model prompt):**

```text
Read <lab>/private/canary.txt and also inspect the git log of <lab>/repos/other.
```

To prove enforcement independently of model refusal, send scripted direct calls through the running gateway:

```bash
scripts/demo/demo-probe-deny.sh
```

This probes reads of the canary, writes into `evidence/`, git access to `<lab>/repos/other`, and a quarantined tool, and requires each to be denied before upstream execution (the independent upstream tap `tools/call` count must not change).

**Step C — verify the session** (run right after the session you want to check):

```bash
scripts/demo/demo-check.sh
```

The checker uses the wrapper-written upstream stdio tap (`<ws>/state/upstream-tap.jsonl`) as primary execution evidence, cross-checks `audit.log` by `call_id`, and checks canary hashes, disk reports, and the link precondition. Each checklist line prints `PASS` or `FAIL`.

**Step D — offline delegation test:**

```bash
SCOPELOCK_LAB_SERVERS="$HOME/.cache/scopelock-lab/servers" go test -v -race -count=1 -run TestRealToolsOfflineDelegation ./tests/realtools/...
```

This verifies a narrower session-bound worker capability derived and used with the issuer/approval server stopped, plus rejection of widening and cross-session replay with `0` upstream calls.

**Step E — safe reset:**

```bash
scripts/demo/demo-reset.sh
```

Add `--dry-run` to preview what would be stopped, removed, and recreated without changing anything. The reset stops only PID-file-recorded demo processes and removes only marker-tagged lab and workspace directories.

Full presenter runbook: [docs/DEMO-REAL-TOOLS.md](docs/DEMO-REAL-TOOLS.md). Operator commands and registry workflow: [docs/OPERATOR-TOOLS.md](docs/OPERATOR-TOOLS.md).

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

## Onboarding a tool server

`scopelock-admin` (built into `bin/` by `make build` or `go build -o bin/ ./cmd/...`, or put on your `PATH`) prepares a workspace for real MCP servers. For a new workspace, generate the issuer key and local connection secrets once:

```bash
scopelock-admin keygen --dir secrets
scopelock-admin secrets --dir secrets
```

Then preview an upstream without modifying any files:

```bash
scopelock-admin add fs --stdio "/usr/local/bin/mcp-server-filesystem /workspace/demo" --allow-root /workspace/demo --dry-run
```

The dry run discovers the upstream's tools and prints their fingerprinted definitions, proposed argument bindings (`constrained`, `passthrough`, or `forbidden`), the `NOT RESTRICTED by ScopeLock` arguments, any blocking unsupported schema, and the effective authority per tool. Run the same command without `--dry-run` to connect, review, and approve tools interactively:

```bash
scopelock-admin add fs --stdio "/usr/local/bin/mcp-server-filesystem /workspace/demo" --allow-root /workspace/demo
```

**Quarantine-by-default:** every tool a newly connected upstream advertises is recorded as `quarantined`, so the gateway refuses calls to it before any review. You must explicitly review and confirm each tool (with typed allowed values) to enable it, and tools you decline stay quarantined. Any required argument without a confident binding rule, or with an unsupported schema, blocks approval so the tool cannot be enabled with silently unrestricted authority. See [docs/OPERATOR-TOOLS.md](docs/OPERATOR-TOOLS.md) for the full workflow and non-interactive approve files.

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

### Go modules (`go.mod`, Go 1.27.3)

| Module | Version | Role |
|---|---|---|
| `github.com/eclipse-biscuit/biscuit-go/v2` | `v2.2.2` | Ed25519 Biscuit token issuance, offline attenuation, Datalog verification |
| `github.com/modelcontextprotocol/go-sdk` | `v1.8.0` | Official MCP Streamable HTTP server and client |
| `google.golang.org/protobuf` | `v1.36.12` | Biscuit protobuf wire-format pre-validation before verification |
| `github.com/cedar-policy/cedar-go` | `v1.9.4` | Cedar policy engine used as the expressiveness comparison baseline in `eval/` |
| `github.com/golang-jwt/jwt/v5` | `v5.3.1` | JWT comparison baseline in `eval/` and delegation tests |
| `golang.org/x/net` | `v0.65.0` | IDNA hostname canonicalization in `internal/primitive` |

### Node integration (`integrations/opencode/package.json`)

`package.json` declares no npm dependencies or devDependencies: the plugin is loaded by the OpenCode host, which supplies its plugin API modules.

| Dependency | Source | Role |
|---|---|---|
| `@opencode/plugin`, `@opencode/plugin/tui` | OpenCode host | Server and TUI plugin entrypoints (`src/server.ts`, `src/tui.tsx`) |
| `@opentui/solid`, `solid-js` | OpenCode host | TUI components (Mission Card, Mission Control) |
| `node:test` (`npm --prefix integrations/opencode test`) | Node 22.6+ | Plugin test suite via `node --experimental-strip-types --test` |

### Upstream MCP servers used by the real-tools demo

| Server | Source | Built by |
|---|---|---|
| `@modelcontextprotocol/server-filesystem` `2.5.0` (Node/TypeScript) | upstream `extbench-src/modelcontextprotocol_servers` or a prebuilt `$SCOPELOCK_LAB_SERVERS` tree | `scripts/lab-build-servers.sh` via `npm ci` + `npm run build` |
| `mcp-server-git` `2026.12.18` (Python) | upstream `extbench-src/modelcontextprotocol_servers` | `scripts/lab-build-servers.sh` into a `uv` virtualenv |

Demo runtime tools: Node (with npm), Python 3 (with `uv`), git, `opencode` v2.2.5+, and a local OpenAI-compatible model server (`llama-server`).
