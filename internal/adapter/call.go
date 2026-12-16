package adapter

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/session"
)

type callInput struct {
	Tool       string          `json:"tool"`
	Args       json.RawMessage `json:"args"`
	Intent     string          `json:"intent,omitempty"`
	Wait       int             `json:"wait_s,omitempty"`
	ProposalID string          `json:"proposal_id,omitempty"`
}

func message(reason string) string {
	switch reason {
	case "paused":
		return "This mission is paused."
	case "revoked":
		return "Authorization has been revoked."
	case "expired":
		return "Authorization or the approval request has expired."
	case "declined":
		return "The operator declined this request."
	case "cancelled":
		return "The request was cancelled."
	case "superseded":
		return "The mission changed during review."
	case "outside_ceiling":
		return "This request exceeds the administrator's limits."
	case "outside_scope":
		return "The approved scope does not cover this call."
	case "invalid_proposal":
		return "The approval request does not match this call."
	case "approval_unavailable":
		return "The approval service is unavailable."
	case "audit_unavailable":
		return "The decision could not be logged. Check execution before retrying."
	case "tool_contract_mismatch":
		return "The protected tool definition changed."
	case "needs_approval":
		return "Waiting for human approval."
	default:
		return "ScopeLock could not authorize or complete this call."
	}
}

func blocked(reason string) firewall.Selection {
	category := map[string]string{
		"needs_approval": audit.ApprovalPending, "declined": audit.ApprovalDenied,
		"cancelled": audit.ApprovalCancelled,
		"revoked":   audit.CapabilityRevoked, "expired": audit.CapabilityExpired,
		"outside_ceiling": audit.ApprovalCeilingDenied, "outside_scope": audit.CapabilityScopeDenied,
		"approval_unavailable": audit.ApprovalUnavailable, "paused": audit.MissionPaused,
	}[reason]
	if category == "" {
		category = audit.SessionDenied
	}
	return firewall.Selection{Category: category, Reason: message(reason)}
}

func (s *server) call(w http.ResponseWriter, r *http.Request, caller session.Session) {
	var in callInput
	if !decode(w, r, &in) {
		return
	}
	if in.Wait < 0 || in.Wait > 60 || len(in.Args) == 0 || in.Tool == "" {
		fail(w, 400, "invalid_call", "Supply a tool, arguments and a wait of zero to 60 seconds.")
		return
	}
	var pending *proposalView
	var reason, summary string
	resp := s.gateway.HostCall(r.Context(), r.Header.Get(firewall.HeaderSessionToken), in.Tool, in.Args, func(req policy.Request) firewall.Selection {
		summary = display(narrow(req)).summary()
		var grantID string
		grantID, pending, reason = s.selectGrant(r.Context(), caller, req, in)
		if reason != "" {
			return blocked(reason)
		}
		return firewall.Selection{GrantID: grantID}
	})
	detail := object{"request_id": resp.RequestID, "backend_attempted": resp.BackendExecuted}
	switch resp.Category {
	case audit.AuthAllowed:
		s.events.add(caller.ContextID, caller.ID, "executed", "Completed request to "+summary+".", detail)
		text, _ := json.Marshal(resp.Result)
		respond(w, 200, object{"status": "ok", "result": &mcp.CallToolResult{
			StructuredContent: resp.Result, Content: []mcp.Content{&mcp.TextContent{Text: string(text)}},
		}})
		return
	case audit.ToolArgumentDenied, audit.UnknownTool:
		fail(w, 400, "invalid_call", "Unknown protected tool or invalid tool arguments.")
		return
	case audit.ApprovalPending:
		respond(w, 200, object{"status": "needs_approval", "proposal_id": pending.ID, "kind": pending.Kind, "summary": pending.Summary, "diff": pending.Diff})
		return
	case audit.CapabilityRevoked:
		reason = "revoked"
	case audit.CapabilityExpired:
		reason = "expired"
	case audit.CapabilityScopeDenied:
		reason = "outside_scope"
	case audit.AuditUnavailable:
		reason = "audit_unavailable"
	default:
		if reason == "" || reason == "needs_approval" {
			reason = strings.ToLower(resp.Category)
		}
	}
	allowed := display(policy.Scope{})
	if _, err := s.broker.Sessions.Authenticate(r.Header.Get(firewall.HeaderSessionToken)); err == nil {
		allowed = s.allowed(caller)
	} else {
		reason = "cancelled"
	}
	s.events.add(caller.ContextID, caller.ID, "denied", "Could not "+summary+". "+message(reason), detail)
	respond(w, 200, object{"status": "denied", "reason": reason, "message": message(reason), "allowed": allowed})
}

func (s *server) checkLocked(tree *mission, caller session.Session) string {
	if tree.paused {
		return "paused"
	}
	if _, err := s.broker.Sessions.Get(caller.ID); err != nil {
		return "cancelled"
	}
	chain, err := s.broker.Sessions.SessionChain(caller.ID)
	if err != nil {
		return "cancelled"
	}
	revoked, _, err := s.broker.Revocation.CheckChain(nil, chain, tree.id)
	if err != nil {
		return "revocation_unavailable"
	}
	if revoked {
		return "revoked"
	}
	if status := s.missionStatusLocked(tree); status != "active" {
		return status
	}
	return ""
}

func (s *server) selectGrant(ctx context.Context, caller session.Session, req policy.Request, in callInput) (string, *proposalView, string) {
	key := keyFor(caller.ID, req)
	s.mu.Lock()
	tree := s.contexts[caller.ContextID]
	if reason := s.checkLocked(tree, caller); reason != "" {
		s.mu.Unlock()
		return "", nil, reason
	}
	p := s.open[key]
	if in.ProposalID != "" {
		p = s.proposals[in.ProposalID]
		if p == nil || p.key != key || !slices.Equal(p.ports, req.Ports) {
			s.mu.Unlock()
			return "", nil, "invalid_proposal"
		}
	} else if s.covered(tree, caller, req) {
		id, reason := s.grantLocked(tree, caller, req)
		s.mu.Unlock()
		return id, nil, reason
	}
	for {
		if p == nil {
			if s.client == nil {
				s.mu.Unlock()
				return "", nil, "approval_unavailable"
			}
			p = s.startLocked(caller, tree, req, in.Intent)
		}
		s.mu.Unlock()
		if !p.wait(ctx, in.Wait) {
			return "", nil, "cancelled"
		}
		s.mu.Lock()
		if reason := s.checkLocked(tree, caller); reason != "" {
			s.mu.Unlock()
			return "", nil, reason
		}
		// A poll may reference either a retired card or the approval that
		// issued the expired mission. Preserve declines and cancellations.
		approved := p.doneClosed && p.reason == ""
		if tree.current.GrantID != "" || (!p.missionExpired && !approved) {
			break
		}
		// The base expired before or during this poll. Return the fresh
		// card without spending a second long-poll interval.
		p = s.open[key]
		in.Wait = 0
	}
	defer s.mu.Unlock()
	select {
	case <-p.done:
		if p.reason != "" {
			return "", nil, p.reason
		}
		if tree.current.CapabilityID != p.view.CapabilityID {
			return "", nil, "superseded"
		}
		if !s.covered(tree, caller, req) {
			return "", nil, "outside_scope"
		}
		id, reason := s.grantLocked(tree, caller, req)
		return id, nil, reason
	default:
		view := p.view
		return "", &view, "needs_approval"
	}
}

func (p *proposal) wait(ctx context.Context, seconds int) bool {
	select {
	case <-ctx.Done():
		return false
	case <-p.ready:
	}
	if seconds > 0 {
		timer := time.NewTimer(time.Duration(seconds) * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-p.done:
		case <-timer.C:
		}
	}
	return true
}

func (s *server) covered(tree *mission, caller session.Session, req policy.Request) bool {
	if tree.current.GrantID == "" {
		return false
	}
	sc := tree.current.Scope
	if !delta(sc, req).empty() {
		return false
	}
	chain, err := s.broker.Sessions.SessionChain(caller.ID)
	return err == nil && (sc.MaxDelegationDepth == nil || len(chain)-1 <= *sc.MaxDelegationDepth)
}

// Match only an exact attenuation of this call under the current mission.
// Even a cache hit must pass ResolveForCaller in the firewall. Never use
// another session's grant for dispatch or retry with a broader credential.
func (s *server) grantLocked(tree *mission, caller session.Session, req policy.Request) (string, string) {
	if caller.ID == tree.root {
		return tree.current.GrantID, ""
	}
	for _, g := range tree.grants {
		if g.OwnerSessionID != caller.ID || g.RootCapabilityID != tree.current.CapabilityID || !s.broker.Now().Before(g.ExpiresAt) {
			continue
		}
		if delta(g.Scope, req).empty() && slices.Equal(g.Scope.Ports, req.Ports) {
			return g.GrantID, ""
		}
	}
	parent, err := s.broker.Sessions.Get(caller.ParentSessionID)
	if err != nil {
		return "", "cancelled"
	}
	id, reason := s.grantLocked(tree, parent, req)
	if reason != "" {
		return "", reason
	}
	out, err := s.broker.Delegate(parent, id, narrow(req), 0, caller.ID)
	if err != nil {
		return "", grantError(err)
	}
	tree.grants = append(tree.grants, out.Grant)
	s.events.add(tree.id, caller.ID, "delegated", "Helper allowed to "+display(out.Grant.Scope).summary()+".", object{"grant_id": out.Grant.GrantID})
	return out.Grant.GrantID, ""
}

// Report only active scopes owned by the caller. Never combine distinct host
// and port sets into a cross product that could imply broader permissions.
func (s *server) allowed(caller session.Session) scope {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := display(policy.Scope{})
	for _, g := range s.contexts[caller.ContextID].grants {
		if g.OwnerSessionID != caller.ID || s.grantStatus(g) != "active" {
			continue
		}
		own := display(g.Scope)
		out.Artifacts = append(out.Artifacts, own.Artifacts...)
		if len(out.Targets) == 0 || slices.Equal(own.Targets, out.Targets) {
			out.Targets = own.Targets
			out.Ports = append(out.Ports, own.Ports...)
		}
	}
	return out
}
