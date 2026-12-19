package firewall

import (
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/policy"
)

// HostServices returns the same session broker and submit-only approval
// client used by the MCP gateway.
func (g *Gateway) HostServices() (*broker.Broker, *approval.Client) {
	return g.cfg.Broker, g.cfg.ApprovalClient
}

// ProtectedTools exposes only the fields covered by the reviewed fingerprint.
func (g *Gateway) ProtectedTools(ctx context.Context) ([]*mcp.Tool, error) {
	return g.cfg.Registry.Tools(ctx)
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

// RecordInternalError writes an audited fail-closed denial after a recovered
// panic in the host adapter call path.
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
