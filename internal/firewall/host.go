package firewall

import (
	"context"
	"encoding/json"
	"errors"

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
	catalog, ok := g.cfg.Upstream.(interface {
		ListTools(context.Context) ([]*mcp.Tool, error)
	})
	if !ok {
		return nil, errors.New("upstream catalog unavailable")
	}
	tools, err := catalog.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	out := []*mcp.Tool{}
	counts := map[string]int{}
	for _, tool := range tools {
		if tool != nil {
			counts[tool.Name]++
		}
	}
	for _, tool := range tools {
		if tool == nil || counts[tool.Name] != 1 {
			continue
		}
		p, ok := g.cfg.Verifier.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: tool.Name})
		if !ok {
			continue
		}
		check := g.cfg.Pins.Check(tool.Name, tool)
		if !check.OK() || check.Actual != p.Contract {
			continue
		}
		out = append(out, &mcp.Tool{Name: tool.Name, Title: tool.Title, Description: tool.Description, InputSchema: tool.InputSchema, OutputSchema: tool.OutputSchema, Annotations: tool.Annotations})
	}
	return out, nil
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
		deny(&ev, audit.SessionDenied, "host adapter unavailable")
		return g.record(ev, nil)
	}
	reg := g.cfg.Broker.Sessions
	s, err := reg.Authenticate(token)
	if err != nil {
		ev := g.newEvent(endpoint, "(unknown)")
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
