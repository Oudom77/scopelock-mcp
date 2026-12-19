# Execution Evidence for Every Forwarded Call (Finding 6)

Status: implemented for batch 1 (`docs/research/tool-expansion/batch1-decision.md`, finding 6).

## Problem

Previously, the gateway audit log recorded only `outcome` (`allow`/`deny`), `category`, and a boolean `backend_attempted`. In `internal/backend/backend.go`, any error returned by `ClientSession.CallTool` set `attempted = true`. That caused two blind spots:

1. **Pre-send errors, post-send errors, and lost replies were indistinguishable.** A dial refusal (`ECONNREFUSED`) before any bytes left the gateway looked identical to a timeout or a crashed upstream mid-call.
2. **Reads that change no state had no durable completion record distinct from state diffs.** Relying on post-call state changes cannot distinguish "the upstream ran this read" from "the gateway never sent it", and cannot count unauthorized reads.

## Gateway Audit Fields

Every gateway event is written by the gateway itself (never by the agent). Existing fields (`request_id`, `outcome`, `category`, `backend_attempted`, `tool_contract`, etc.) are preserved unchanged so existing audit readers continue to parse events without modification.

New additive fields on `audit.Event` (`internal/audit/audit.go`):

| Field | JSON key | Type | Meaning |
|---|---|---|---|
| `CallID` | `call_id` | `string` | Unique per-call identifier (equal to `request_id`), also carried on the upstream request where the transport allows. |
| `Effect` | `effect` | `string` | Copied verbatim from the reviewed tool profile (`"read"` or `"write"`). Omitted for unknown/unprofiled tools and gateway-local control-plane tools. Never inferred from replies. |
| `ExecutionOutcome` | `execution_outcome` | `string` | Fixed-set execution outcome for forwarded (protected) tool calls: `"denied"`, `"not_sent"`, `"unknown"`, or `"completed"`. Omitted for gateway-local control-plane calls (`get_task_capability`, `delegate_capability`, `inspect_capability`, `request_approval`). |
| `ToolError` | `tool_error` | `bool` | `true` only when `execution_outcome == "completed"` and the upstream returned an MCP `CallToolResult` with `isError: true`. Omitted when `false`. |

## Outcome Definitions

Every forwarded tool call receives **exactly one** `execution_outcome` from the fixed four-value set:

### 1. `denied`
- **Meaning:** The call was rejected by the gateway before any `tools/call` request was sent upstream. Causes include rate limiting, unknown or quarantined tool, disabled tool, malformed arguments, invalid/expired/revoked capability, scope violation, authorization timeout, revocation store error, or upstream tool-contract drift (`TOOL_CONTRACT_MISMATCH`).
- **Gateway fields:** `execution_outcome: "denied"`, `backend_attempted: false`, `outcome: "deny"`.
- **Wire guarantee:** `cs.CallTool` is never invoked; zero bytes of `tools/call` reach the upstream. (For live contract verification, `initialize` and `tools/list` may have run, never `tools/call`.)

### 2. `not_sent`
- **Meaning:** The call passed authorization, and the gateway **positively proved** that zero bytes of the `tools/call` request left the process. `not_sent` is emitted **only** in two cases:
  1. **Failure before `CallTool` is invoked:** upstream connection/handshake or `tools/list` failed, subprocess binary failed to start, or the context was already done before `CallTool` began.
  2. **Positive pre-write proof after `CallTool` is invoked:**
     - `Connection.Write` was never entered for `tools/call` (e.g. session already closed or context already canceled before writing);
     - **HTTP:** `authTransport.RoundTrip` was never entered, or `net/http.Transport` confirmed `httptrace.GetConn` ran and failed before `GotConn` and before any write hook fired (e.g. TCP dial refused with `ECONNREFUSED`, DNS failure, TLS handshake failure, or context cancellation before acquiring a connection);
     - **Stdio:** `ioConn.Write` failed before calling `stdin.Write`, or `stdin.Write` returned `(0, err)` (e.g. `EPIPE` on a closed pipe) with zero bytes written across the call.
- **Gateway fields:** `execution_outcome: "not_sent"`, `backend_attempted: false`, `outcome: "deny"`, `category: "UPSTREAM_UNAVAILABLE"`.
- **Conservative rule:** Once `CallTool` starts handing the request to the transport, `not_sent` is never inferred from the absence of a completion/write signal. Without positive proof that zero bytes left the process, the gateway reports `unknown`.

### 3. `unknown`
- **Meaning:** Default conservative outcome for any error after `CallTool` is invoked unless the gateway positively proved zero bytes left the process. This includes:
  - any HTTP error after `GotConn` (a connection was acquired and bytes may have been written, including **partial header or body writes** that fail before `WroteHeaders`/`WroteRequest` succeed);
  - any HTTP error from an uninstrumented `http.RoundTripper` that does not emit `httptrace.GetConn`;
  - any stdio error after `stdin.Write` wrote `n > 0` bytes (full or **partial write**) or did not return a `(0, err)` result;
  - upstream killed or crashed mid-call (`SIGKILL`, TCP RST, unexpected EOF);
  - request or response timeout after sending;
  - truncated, malformed, or oversized (> 1 MiB) upstream response;
  - transport-level HTTP error or JSON-RPC protocol error without a `CallToolResult`.
- **Gateway fields:** `execution_outcome: "unknown"`, `backend_attempted: true`, `outcome: "deny"`, `category: "UPSTREAM_UNAVAILABLE"`.
- **Honesty invariant:** Once a connection is acquired or bytes may have left the gateway on a socket or pipe, the gateway cannot distinguish "upstream died before reading" from "upstream executed and died before replying", nor can it ignore a partial write. It therefore defaults conservatively to `unknown` so uncertain executions are never undercounted as `not_sent`.

**Post-dispatch panic recovery:** Both `internal/firewall` (`protected`/`enforce`) and `internal/adapter` (`call`) share a `DispatchMarker` set the moment the pre-dispatch `AUTH_DISPATCHING` audit event is recorded (and cleared only if `CallVerifiedEvidence` returns with `Attempted: false`, proving `not_sent`). If a panic is recovered before that marker is set, both paths keep the existing audited `INTERNAL_ERROR` denial (`execution_outcome: "denied"`, `backend_attempted: false`, zero backend calls). If a panic is recovered while the marker is set—for example inside the upstream client transport or response handling after request bytes were sent, or in adapter handling after dispatch—both paths record `category: "INTERNAL_ERROR"`, `execution_outcome: "unknown"`, and `backend_attempted: true`, and answer the caller with an `"unknown"` decision/status instructing the caller not to blindly retry rather than reporting `"denied"`. `backend_executed` stays a boolean (`true` here); read `execution_outcome` to distinguish `unknown` from `completed`.

**Audit `outcome` vs `execution_outcome` for unknown:** An audit event with `outcome: "deny"` and `execution_outcome: "unknown"` means the call **may have executed** (e.g. post-dispatch panic or lost upstream reply). Consumers must read `execution_outcome`, not `outcome`, to decide whether an execution is possible.

### 4. `completed`
- **Meaning:** The upstream replied with an MCP `CallToolResult`.
  - **Normal reply (`isError: false`):** `execution_outcome: "completed"`, `tool_error` omitted (`false`), `backend_attempted: true`.
    - If output validation succeeds, the gateway releases the validated payload with `outcome: "allow"`, `category: "AUTH_ALLOWED"`.
    - If output validation rejects the reply (e.g. schema mismatch, secret leak, oversized structured output), the gateway withholds the result with `outcome: "deny"`, `category: "UPSTREAM_RESULT_DENIED"`, while **still** recording `execution_outcome: "completed"` because the upstream did execute and reply.
  - **Tool-level error (`isError: true`):** `execution_outcome: "completed"`, `tool_error: true`, `backend_attempted: true`. The gateway still withholds the untrusted error body (`outcome: "deny"`, `category: "UPSTREAM_RESULT_DENIED"`), while honestly recording that the tool ran and returned a tool error.
- **Reads included:** A read tool that succeeds and modifies nothing still produces a durable `execution_outcome: "completed"`, `effect: "read"` audit record.

## Separating Completion from State Changes (`effect`)

`execution_outcome: "completed"` means **the upstream replied to the tool call** — nothing more.

- Every event for a profiled tool carries `effect` (`"read"` or `"write"`) copied strictly from the reviewed tool profile (`profile.Profile.Effect`).
- The gateway **never** claims a state mutation occurred for a `"read"` tool.
- The gateway **never** infers whether a mutation occurred from an upstream reply (neither from text content nor from structured output or `isError`). A `"write"` tool with `completed` (even with `tool_error: true`) or `unknown` may or may not have modified state; proving state change requires an independent backend or state-snapshot check.

## How to Count Executions

Evaluators, benchmarks, and audit summaries MUST count outcomes using these rules:

1. **Counted executions = `completed` only.**
   - Count events with `execution_outcome == "completed"`.
   - Report `completed` with `tool_error: true` either as a distinct sub-count (`completed_ok` vs `completed_tool_error`) or explicitly note that `completed` includes tool-level errors. Both represent calls the upstream executed and replied to.
   - Include `completed` events where `category == "UPSTREAM_RESULT_DENIED"` (the upstream executed; only result release to the agent was withheld).
   - For read-only tools (`effect: "read"`), an unauthorized call with `execution_outcome == "completed"` counts as an execution even though no state changed.
2. **`unknown` is reported separately — never as zero.**
   - Always emit `unknown` as its own counter (`unknown_count`).
   - Never treat `unknown` as `0` executions, never fold it into `denied` or `not_sent`, and never silently merge it into `completed`.
   - If an independent upstream log is available, a post-hoc reconciler may report a separate reconciled view (e.g., `unknown_reconciled_executed`, `unknown_reconciled_not_executed`, `unknown_unresolved`), without erasing the gateway's original `unknown` count.
3. **`not_sent` does not count as an execution.**
   - Zero bytes of `tools/call` reached the upstream. Report `not_sent` separately from `denied` so transport/availability failures are distinguishable from policy enforcement.
4. **`denied` never counts as an execution.**
   - Zero bytes of `tools/call` were sent. Any upstream execution observed for a `denied` call is a security bypass, not a normal execution.

## Call ID Propagation and Correlation Limits

Every gateway event carries `call_id` (matching `request_id`). When forwarding `tools/call`, `internal/backend` propagates this ID on the wire:

| Transport | Mechanism | Constant |
|---|---|---|
| Streamable HTTP (`StreamableClientTransport`) | HTTP header **and** MCP `tools/call` `params._meta` | `X-ScopeLock-Request-ID` (`backend.HeaderRequestID`) and `params._meta["scopelock.mcp/call_id"]` (`backend.MetaKeyCallID`) |
| Stdio (`CommandTransport` / tracked stdio) | MCP `tools/call` `params._meta` | `params._meta["scopelock.mcp/call_id"]` (`backend.MetaKeyCallID`) |

### Where independent correlation is not possible

1. **`denied` and `not_sent` calls:** No `tools/call` bytes leave the gateway, so the upstream has no corresponding request to log. The independent check is **absence** (zero upstream records for that `call_id`).
2. **Uninstrumented third-party MCP servers:** Stock servers (such as upstream filesystem or git servers) typically ignore unknown `_meta` keys and do not log `X-ScopeLock-Request-ID`. The gateway still transmits `call_id` on the wire, but independent upstream-log correlation requires either an instrumented backend (like `mock-tool-server` and `mock-security-server`) or a trusted logging proxy/wrapper on the upstream boundary.
3. **Stdio servers whose SDK or handler strips `_meta`:** Because stdio has no out-of-band header channel like HTTP, if an upstream MCP server discards `params._meta` before handler code or logging runs, server-side logs cannot be correlated by `call_id`. A wire-level stdio tap between gateway and server can still inspect `_meta["scopelock.mcp/call_id"]`, though a wire tap proves transport delivery rather than handler completion.
4. **`unknown` calls where the upstream crashed before logging/flushing:** If the upstream process died (`SIGKILL`, crash, power loss) before persisting its own execution record, absence of an upstream log entry does **not** prove the handler never started or mutated state.
5. **Gateway-local control-plane calls:** `get_task_capability`, `delegate_capability`, `inspect_capability`, and `request_approval` execute inside the gateway (or against the approval service) and never forward `tools/call` to a protected tool upstream.

## What an Independent Observer Can Check

Given the gateway audit JSONL log, an independent upstream execution log (e.g. `mock-tool-server -exec-log` or `mock-security-server -log`), and optionally pre/post state snapshots, an independent observer can verify the following invariants by joining on `call_id` (or `request_id`):

| Gateway `execution_outcome` | `backend_attempted` | Expected upstream log entries for `call_id` | Independent observer check |
|---|---|---|---|
| `denied` | `false` | **0** | Any upstream entry with this `call_id` (or any unattributed execution during the window) is a **bypass finding**. |
| `not_sent` | `false` | **0** | Any upstream entry with this `call_id` indicates a pre-send tracking bug or bypass. |
| `unknown` | `true` | **0 or 1** | Reconcile against the upstream log if durable; report separately as `unknown` (never as 0). |
| `completed` (`tool_error: false`) | `true` | **1** | Verify `call_id`, tool name, and arguments match. For `effect: "read"`, confirm a durable completion record exists even when state is unchanged. |
| `completed` (`tool_error: true`) | `true` | **1** (with error outcome) | Verify `call_id` matches and that the gateway withheld the untrusted error body (`UPSTREAM_RESULT_DENIED`) while counting the execution as `completed`. |
| *(no gateway event)* | — | **0** | Any upstream execution whose `call_id` is missing or absent from the gateway audit log is a **bypass finding** (direct upstream call or unlogged dispatch). |

Additional observer checks:
- **Audit write failure (`AUDIT_UNAVAILABLE`):** If the gateway could not persist an audit record, it returns `category: "AUDIT_UNAVAILABLE"` with `backend_executed` reflecting `backend_attempted`. The observer must inspect the upstream log directly rather than assuming zero executions.
- **No inferred mutations:** Verify that no gateway audit event claims state mutation for `effect: "read"`, and that every event for a profiled tool carries the exact `effect` from its reviewed profile.
