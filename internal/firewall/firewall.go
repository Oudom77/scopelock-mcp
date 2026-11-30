// Package firewall is the ScopeLock enforcement point. For every protected
// tool call it runs, in order:
//
//  1. strict unambiguous JSON and typed argument validation;
//  2. capability resolution (handle or token);
//  3. Biscuit signature-chain verification (with wire validation and Datalog
//     bounds) and evaluation of every block's checks plus the deny-by-default
//     policy, against facts the gateway derives from the parsed arguments;
//  4. upstream tool-contract SHA-256 fingerprint verification;
//  5. forwarding of exactly the validated arguments over authenticated HTTP;
//  6. strict typed validation of upstream structured output;
//  7. structured audit logging (with honest AUDIT_UNAVAILABLE on write error).
//
// Any failure stops the pipeline; later steps do not run.
package firewall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/toolcontract"
)

// Config wires the gateway's dependencies.
type Config struct {
	Verifier   *auth.Verifier
	Delegation *delegation.Service
	Upstream   backend.Upstream
	// Pins are the administrator-approved upstream tool contracts.
	Pins  *toolcontract.Pins
	Audit audit.Sink
	Now   func() time.Time
	// OrchestratorToken is REQUIRED and must be presented as a bearer token
	// on /orchestrator/mcp so unauthorized local clients cannot fetch root
	// task capabilities.
	OrchestratorToken string
	// WorkerToken, if non-empty, is additionally required as a bearer
	// connection credential on /worker/mcp (capabilities remain mandatory).
	WorkerToken string
}

// Gateway is the enforcement point.
type Gateway struct {
	cfg Config
}

// New validates the configuration and returns a Gateway.
func New(cfg Config) (*Gateway, error) {
	switch {
	case cfg.Verifier == nil:
		return nil, errors.New("firewall: verifier is required")
	case cfg.Delegation == nil || cfg.Delegation.Store == nil:
		return nil, errors.New("firewall: delegation service is required")
	case cfg.Upstream == nil:
		return nil, errors.New("firewall: upstream is required")
	case cfg.Pins == nil:
		return nil, errors.New("firewall: pinned tool contracts are required")
	case cfg.Audit == nil:
		return nil, errors.New("firewall: audit sink is required")
	case strings.TrimSpace(cfg.OrchestratorToken) == "":
		return nil, errors.New("firewall: orchestrator bearer token is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Gateway{cfg: cfg}, nil
}

// Response is the JSON document returned to the agent for every tool call.
type Response struct {
	Decision        string `json:"decision"`
	Category        string `json:"category"`
	Reason          string `json:"reason,omitempty"`
	RequestID       string `json:"request_id"`
	BackendExecuted bool   `json:"backend_executed"`
	CapabilityID    string `json:"capability_id,omitempty"`
	Result          any    `json:"result,omitempty"`
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b[:])
}

func (g *Gateway) newEvent(endpoint, tool string) audit.Event {
	return audit.Event{
		Time:      g.cfg.Now().UTC(),
		RequestID: newRequestID(),
		Endpoint:  endpoint,
		Tool:      tool,
		Outcome:   audit.Deny,
		Contract:  audit.Contract{Status: "not_checked"},
	}
}

func setCapability(ev *audit.Event, inf auth.Info) {
	if inf.ID == "" {
		return
	}
	ev.CapabilityID = inf.ID
	ev.RootCapabilityID = inf.RootID
	depth := inf.Depth
	ev.DelegationDepth = &depth
}

// finish records the event and renders the tool result. If persisting the audit
// record fails, finish reports AUDIT_UNAVAILABLE honestly while preserving
// whether the decision allowed and whether the backend already executed.
func (g *Gateway) finish(ev audit.Event, result any) *mcp.CallToolResult {
	auditErr := g.cfg.Audit.Record(ev)
	resp := Response{
		Decision:        ev.Outcome,
		Category:        ev.Category,
		Reason:          ev.Reason,
		RequestID:       ev.RequestID,
		BackendExecuted: ev.BackendAttempted,
		CapabilityID:    ev.CapabilityID,
		Result:          result,
	}
	isErr := ev.Outcome != audit.Allow
	if auditErr != nil {
		resp.Category = audit.AuditUnavailable
		resp.Reason = "decision log could not be written; inspect backend_executed before retrying"
		resp.Result = nil
		isErr = true
	}
	body, err := json.Marshal(resp)
	if err != nil {
		body = []byte(`{"decision":"deny","category":"INTERNAL_ERROR","backend_executed":false}`)
		isErr = true
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(body)}},
		IsError: isErr,
	}
}

func deny(ev *audit.Event, category, reason string) {
	ev.Outcome = audit.Deny
	ev.Category = category
	ev.Reason = reason
}

// denyAuth maps a capability rejection to an audit category.
func denyAuth(ev *audit.Event, err error, scopeCategory string) {
	switch auth.KindOf(err) {
	case auth.KindExpired:
		deny(ev, audit.CapabilityExpired, err.Error())
	case auth.KindScope:
		deny(ev, scopeCategory, err.Error())
	default:
		deny(ev, audit.InvalidCapability, err.Error())
	}
}

// refKind describes a capability reference for logs without revealing it.
func refKind(ref string) string {
	switch {
	case strings.TrimSpace(ref) == "":
		return "missing"
	case strings.HasPrefix(strings.TrimSpace(ref), delegation.HandlePrefix):
		return "handle"
	default:
		return "token"
	}
}

// ---- protected tools -------------------------------------------------------

// ScanTCP enforces and forwards a scan_tcp call.
func (g *Gateway) ScanTCP(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, policy.OpScanTCP)
	var a scanArgs
	if err := decodeStrict(raw, &a); err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	// Do not record raw unvalidated strings (could contain misplaced bearer
	// material) until parsed as a literal IP address.
	ev.Params = map[string]any{"port_count": len(a.Ports), "capability": refKind(a.Capability)}
	target, err := policy.ParseTarget(a.Target)
	if err != nil {
		ev.Params["target"] = "(rejected)"
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	ports, err := policy.ValidatePorts(a.Ports)
	if err != nil {
		ev.Params["target"] = target.String()
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	ev.Params = map[string]any{"target": target.String(), "ports": ports, "capability": refKind(a.Capability)}
	req := policy.ScanRequest(target, ports, g.cfg.Now())
	// Forward the values the gateway validated, not the client's raw JSON.
	intPorts := make([]int, len(ports))
	for i, p := range ports {
		intPorts[i] = int(p)
	}
	return g.enforce(ctx, ev, a.Capability, req, map[string]any{"target": target.String(), "ports": intPorts})
}

// ReadLabArtifact enforces and forwards a read_lab_artifact call.
func (g *Gateway) ReadLabArtifact(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, policy.OpReadLabArtifact)
	var a artifactArgs
	if err := decodeStrict(raw, &a); err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	ev.Params = map[string]any{"capability": refKind(a.Capability)}
	if !policy.ValidArtifactID(a.ArtifactID) {
		ev.Params["artifact_id"] = "(rejected)"
		deny(&ev, audit.ToolArgumentDenied, "artifact_id must be a predefined lab artifact identifier (lowercase letters, digits, '-' and '_')")
		return g.finish(ev, nil)
	}
	ev.Params["artifact_id"] = a.ArtifactID
	req := policy.ArtifactRequest(a.ArtifactID, g.cfg.Now())
	return g.enforce(ctx, ev, a.Capability, req, map[string]any{"artifact_id": a.ArtifactID})
}

// enforce runs steps 2-7 of the pipeline for an already-parsed request.
func (g *Gateway) enforce(ctx context.Context, ev audit.Event, capRef string, req policy.Request, upstreamArgs map[string]any) *mcp.CallToolResult {
	ev.ChecksPassed = []string{"typed_arguments"}

	if strings.TrimSpace(capRef) == "" {
		deny(&ev, audit.InvalidCapability, "missing capability: every protected tool call must present one")
		return g.finish(ev, nil)
	}
	token, _, err := g.cfg.Delegation.Store.Resolve(capRef)
	if err != nil {
		denyAuth(&ev, err, audit.CapabilityScopeDenied)
		return g.finish(ev, nil)
	}
	inf, err := g.cfg.Verifier.Authorize(token, req)
	setCapability(&ev, inf)
	if err != nil {
		if auth.KindOf(err) != auth.KindInvalid {
			ev.ChecksPassed = append(ev.ChecksPassed, "biscuit_signature_chain")
		}
		denyAuth(&ev, err, audit.CapabilityScopeDenied)
		return g.finish(ev, nil)
	}
	ev.ChecksPassed = append(ev.ChecksPassed,
		"biscuit_signature_chain", "audience", "expiration", "operation_granted", "capability_scope")

	var contract toolcontract.Result
	res, attempted, err := g.cfg.Upstream.CallVerified(ctx, req.Operation, upstreamArgs, func(current *mcp.Tool) error {
		contract = g.cfg.Pins.Check(req.Operation, current)
		if !contract.OK() {
			return fmt.Errorf("status %s", contract.Status)
		}
		return nil
	})
	ev.BackendAttempted = attempted
	if contract.Status != "" {
		ev.Contract = audit.Contract{Status: contract.Status, Expected: contract.Expected, Actual: contract.Actual}
	}
	switch {
	case errors.Is(err, backend.ErrContract):
		deny(&ev, audit.ToolContractMismatch,
			"the upstream tool definition does not match the administrator-approved contract ("+ev.Contract.Status+"); the tool was not called")
		return g.finish(ev, nil)
	case err != nil:
		deny(&ev, audit.UpstreamUnavailable, "the protected tool server could not be reached or verified; failing closed")
		return g.finish(ev, nil)
	}
	ev.ChecksPassed = append(ev.ChecksPassed, "tool_contract_fingerprint")

	result, err := backend.ValidateOutput(req.Operation, upstreamArgs, res)
	if err != nil {
		deny(&ev, audit.UpstreamResultDenied, "the protected tool returned an invalid or unexpected structured output")
		return g.finish(ev, nil)
	}
	ev.ChecksPassed = append(ev.ChecksPassed, "typed_upstream_output")
	ev.Outcome = audit.Allow
	ev.Category = audit.AuthAllowed
	return g.finish(ev, result)
}

// ---- orchestrator tools ----------------------------------------------------

// scopeView is the JSON rendering of a delegated scope.
type scopeView struct {
	Targets     []string `json:"targets,omitempty"`
	Ports       []uint16 `json:"ports,omitempty"`
	ArtifactIDs []string `json:"artifact_ids,omitempty"`
	Operations  []string `json:"operations"`
}

func viewScope(s policy.Scope) scopeView {
	v := scopeView{Ports: s.Ports, ArtifactIDs: s.Artifacts, Operations: s.Operations()}
	for _, n := range s.Networks {
		v.Targets = append(v.Targets, n.String())
	}
	return v
}

// GetTaskCapability hands the orchestrator a handle to the administrator-
// issued root capability for the current task.
func (g *Gateway) GetTaskCapability(_ context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, "get_task_capability")
	if err := decodeStrict(raw, &noArgs{}); err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	handle, inf, err := g.cfg.Delegation.TaskCapability()
	setCapability(&ev, inf)
	if err != nil {
		if auth.KindOf(err) != 0 {
			denyAuth(&ev, err, audit.InvalidCapability)
		} else {
			deny(&ev, audit.TaskCapabilityMissing, err.Error())
		}
		return g.finish(ev, nil)
	}
	ev.Outcome = audit.Allow
	ev.Category = audit.TaskCapabilityIssued
	ev.ChecksPassed = []string{"biscuit_signature_chain"}
	return g.finish(ev, map[string]any{
		"capability": handle,
		"policy":     inf.Dump,
		"note":       "Bearer reference to the administrator-issued capability. Delegate a narrower capability to subagents; never pass this one on.",
	})
}

// DelegateCapability attenuates a parent capability into a narrower child.
func (g *Gateway) DelegateCapability(_ context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, "delegate_capability")
	var a delegateArgs
	if err := decodeStrict(raw, &a); err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	// Never log proposed string slices before parsing/validation: a caller
	// could accidentally or maliciously put bearer material in targets or
	// artifact_ids.
	ev.Params = map[string]any{
		"target_count":   len(a.Targets),
		"port_count":     len(a.Ports),
		"artifact_count": len(a.ArtifactIDs),
		"ttl_seconds":    a.TTLSeconds,
		"capability":     refKind(a.Capability),
	}
	if strings.TrimSpace(a.Capability) == "" {
		deny(&ev, audit.InvalidCapability, "missing parent capability")
		return g.finish(ev, nil)
	}
	if a.TTLSeconds < 0 || a.TTLSeconds > 24*3600 {
		deny(&ev, audit.ToolArgumentDenied, "ttl_seconds is out of range")
		return g.finish(ev, nil)
	}
	for _, id := range a.ArtifactIDs {
		if !policy.ValidArtifactID(id) {
			deny(&ev, audit.ToolArgumentDenied, "artifact_ids must be predefined lab artifact identifiers")
			return g.finish(ev, nil)
		}
	}
	res, err := g.cfg.Delegation.Delegate(delegation.Request{
		Parent:    a.Capability,
		Targets:   a.Targets,
		Ports:     a.Ports,
		Artifacts: a.ArtifactIDs,
		TTL:       time.Duration(a.TTLSeconds) * time.Second,
	})
	setCapability(&ev, res.Parent)
	if err != nil {
		if errors.Is(err, delegation.ErrBadRequest) {
			deny(&ev, audit.ToolArgumentDenied, err.Error())
		} else {
			denyAuth(&ev, err, audit.DelegationScopeViolation)
		}
		return g.finish(ev, nil)
	}
	view := viewScope(res.Scope)
	ev.Params = map[string]any{
		"targets":      view.Targets,
		"ports":        view.Ports,
		"artifact_ids": view.ArtifactIDs,
		"ttl_seconds":  a.TTLSeconds,
		"capability":   refKind(a.Capability),
	}
	setCapability(&ev, res.Child)
	ev.Outcome = audit.Allow
	ev.Category = audit.DelegationIssued
	ev.ChecksPassed = []string{"typed_arguments", "biscuit_signature_chain", "requested_scope_within_parent", "biscuit_attenuation_block_appended"}
	return g.finish(ev, map[string]any{
		"capability":           res.Handle,
		"expires_at":           res.ExpiresAt.UTC().Format(time.RFC3339),
		"scope":                view,
		"delegation_depth":     res.Child.Depth,
		"parent_capability_id": res.Parent.ID,
		"note":                 "Give this capability (and only this one) to the worker subagent. It is a short-lived bearer reference limited to the scope shown.",
	})
}

// InspectCapability describes a capability without authorizing anything.
func (g *Gateway) InspectCapability(_ context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, "inspect_capability")
	var a inspectArgs
	if err := decodeStrict(raw, &a); err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	ev.Params = map[string]any{"capability": refKind(a.Capability)}
	token, _, err := g.cfg.Delegation.Store.Resolve(a.Capability)
	if err != nil {
		denyAuth(&ev, err, audit.InvalidCapability)
		return g.finish(ev, nil)
	}
	inf, err := g.cfg.Verifier.Inspect(token)
	if err != nil {
		denyAuth(&ev, err, audit.InvalidCapability)
		return g.finish(ev, nil)
	}
	setCapability(&ev, inf)
	ev.Outcome = audit.Allow
	ev.Category = audit.CapabilityInspected
	ev.ChecksPassed = []string{"biscuit_signature_chain"}
	return g.finish(ev, map[string]any{
		"capability_id":      inf.ID,
		"root_capability_id": inf.RootID,
		"delegation_depth":   inf.Depth,
		"biscuit":            inf.Dump,
		"note":               "Signature chain verified. Whether a specific request is authorized is decided only when a tool is called.",
	})
}
