package firewall

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
)

// HostServices returns the same session broker and submit-only approval
// client used by the MCP gateway.
func (g *Gateway) HostServices() (*broker.Broker, *approval.Client) {
	return g.cfg.Broker, g.cfg.ApprovalClient
}

// ProtectedTools exposes only the fields covered by the reviewed fingerprint.
func (g *Gateway) ProtectedTools(ctx context.Context) ([]*mcp.Tool, error) {
	tools, err := g.cfg.Registry.Tools(ctx)
	if err != nil {
		return nil, err
	}
	for i, tool := range tools {
		if tool == nil {
			continue
		}
		route, ok := g.cfg.Registry.Resolve(tool.Name)
		if !ok || g.cfg.Verifier == nil {
			continue
		}
		prof, ok := g.cfg.Verifier.Profiles().Lookup(route.Key)
		if !ok {
			continue
		}
		cp := *tool
		schema, ok := hideForbiddenSchema(tool.InputSchema, prof)
		if ok {
			cp.InputSchema = schema
		}
		tools[i] = &cp
	}
	return tools, nil
}

// hideForbiddenSchema returns a copy of raw with the profile's forbidden
// arguments removed from its top-level properties and required list.
func hideForbiddenSchema(raw any, prof *profile.Profile) (map[string]any, bool) {
	if raw == nil {
		return nil, false
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, false
	}
	var schema map[string]any
	if err := json.Unmarshal(encoded, &schema); err != nil || schema == nil {
		return nil, false
	}
	forbidden := map[string]bool{}
	for name, spec := range prof.Arguments {
		if spec.Bind == "forbidden" {
			forbidden[name] = true
		}
	}
	if len(forbidden) == 0 {
		return schema, true
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		for name := range forbidden {
			delete(props, name)
		}
	}
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, entry := range required {
			if name, ok := entry.(string); ok && forbidden[name] {
				continue
			}
			kept = append(kept, entry)
		}
		schema["required"] = kept
	}
	return schema, true
}

// GrantSelector runs after strict validation. An empty grant ID stops the
// pipeline and records the supplied denial category and safe reason.
type GrantSelector func(policy.Request) Selection
type Selection struct{ GrantID, Category, Reason string }

// HostCall always uses the broker path, including for roots. Reauthenticate
// after a long poll so closing or rotating a session invalidates pending calls.
func (g *Gateway) HostCall(ctx context.Context, token, tool string, raw json.RawMessage, choose GrantSelector) Response {
	const endpoint = "adapter"
	if g.cfg.Broker == nil || choose == nil {
		ev := g.newEvent(endpoint, "(unknown)")
		ev.ExecutionOutcome = audit.ExecutionDenied
		deny(&ev, audit.SessionDenied, "host adapter unavailable")
		return g.record(ev, nil)
	}
	reg := g.cfg.Broker.Sessions
	s, err := reg.Authenticate(token)
	if err != nil {
		ev := g.newEvent(endpoint, "(unknown)")
		ev.ExecutionOutcome = audit.ExecutionDenied
		deny(&ev, audit.SessionDenied, "session authentication failed")
		return g.record(ev, nil)
	}
	ctx = context.WithValue(ctx, callerSessionCtxKey{}, authenticatedSession{session: s})
	return g.protected(ctx, endpoint, tool, raw, func(req policy.Request) Selection {
		selection := choose(req)
		if current, err := reg.Authenticate(token); err != nil || current.ID != s.ID || ctx.Err() != nil {
			return Selection{Category: audit.SessionDenied, Reason: "session or request no longer active"}
		}
		return selection
	})
}

// DispatchMarker tracks whether a protected call has written its pre-dispatch
// audit event and entered backend dispatch. Callers such as the host adapter
// attach one to the request context with WithDispatchMarker so their own panic
// recovery can distinguish pre-dispatch panics (denied, 0 backend calls) from
// post-dispatch panics (execution outcome unknown).
type DispatchMarker struct {
	mu          sync.Mutex
	dispatching bool
	requestID   string
}

// Dispatched reports whether pre-dispatch audit logging succeeded and backend
// dispatch began (and was not subsequently proven not_sent).
func (m *DispatchMarker) Dispatched() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dispatching
}

// RequestID returns the correlated call/request ID once dispatch has begun.
func (m *DispatchMarker) RequestID() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requestID
}

func (m *DispatchMarker) mark(requestID string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.dispatching = true
	m.requestID = requestID
	m.mu.Unlock()
}

func (m *DispatchMarker) clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.dispatching = false
	m.mu.Unlock()
}

type dispatchMarkerCtxKey struct{}

// WithDispatchMarker attaches a DispatchMarker to ctx.
func WithDispatchMarker(ctx context.Context, m *DispatchMarker) context.Context {
	return context.WithValue(ctx, dispatchMarkerCtxKey{}, m)
}

func dispatchMarkerFromContext(ctx context.Context) *DispatchMarker {
	v, _ := ctx.Value(dispatchMarkerCtxKey{}).(*DispatchMarker)
	return v
}

// RecordInternalError writes an audited fail-closed denial after a recovered
// panic in the host adapter call path before dispatch.
func (g *Gateway) RecordInternalError(endpoint, sessionID, contextID, tool string) Response {
	name := "(unknown)"
	if tool != "" {
		name = audit.SanitizeToolName(tool)
	}
	ev := g.newEvent(endpoint, name)
	ev.SessionID = sessionID
	ev.ContextID = contextID
	ev.ExecutionOutcome = audit.ExecutionDenied
	deny(&ev, CategoryInternalError, "internal error")
	return g.record(ev, nil)
}

// RecordPostDispatchInternalError writes an audited unknown-outcome event
// after a recovered panic in the host adapter call path when dispatch to the
// backend had already begun.
func (g *Gateway) RecordPostDispatchInternalError(endpoint, sessionID, contextID, tool, requestID string) Response {
	name := "(unknown)"
	if tool != "" {
		name = audit.SanitizeToolName(tool)
	}
	ev := g.newEvent(endpoint, name)
	if requestID != "" {
		ev.RequestID = requestID
		ev.CallID = requestID
	}
	if tool != "" && g.cfg.Registry != nil {
		if route, ok := g.cfg.Registry.Resolve(tool); ok {
			ev.Tool = tool
			if g.cfg.Verifier != nil && g.cfg.Verifier.Profiles() != nil {
				if prof, hasProf := g.cfg.Verifier.Profiles().Lookup(route.Key); hasProf {
					ev.Effect = prof.Effect
				}
			}
		}
	}
	ev.SessionID = sessionID
	ev.ContextID = contextID
	ev.BackendAttempted = true
	ev.ExecutionOutcome = audit.ExecutionUnknown
	deny(&ev, CategoryInternalError, postDispatchPanicReason)
	resp := g.record(ev, nil)
	resp.Decision = audit.ExecutionUnknown
	resp.ExecutionOutcome = audit.ExecutionUnknown
	resp.BackendExecuted = true
	return resp
}
