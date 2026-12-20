package adapter

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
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
	case "outside_agent_ceiling":
		return "This call exceeds the configured limits for the helper or one of its parent agents."
	case "unknown_agent":
		return "ScopeLock has no configured ceiling for this helper agent."
	case "outside_scope":
		return "The approved scope does not cover this call."
	case "invalid_proposal":
		return "The approval request does not match this call."
	case "approval_unavailable":
		return "The approval service is unavailable."
	case "audit_unavailable":
		return "The decision could not be logged. Check execution before retrying."
	case "tool_contract_mismatch":
		return auth.ErrPolicyChanged.Error() + "."
	case "needs_approval":
		return "Waiting for human approval."
	case "internal_error":
		return "Internal error; request denied."
	case "internal_error_unknown":
		return "Internal error after dispatch; execution outcome unknown, do not blindly retry."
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
		"outside_agent_ceiling": audit.ApprovalCeilingDenied,
		"approval_unavailable":  audit.ApprovalUnavailable, "paused": audit.MissionPaused,
	}[reason]
	if category == "" {
		category = audit.SessionDenied
	}
	return firewall.Selection{Category: category, Reason: message(reason)}
}

func (s *server) call(w http.ResponseWriter, r *http.Request, caller session.Session) {
	var in callInput
	var dispatch firewall.DispatchMarker
	wrote := false
	respondUnknownHTTP := func(requestID, reasonCode string) {
		if wrote {
			return
		}
		wrote = true
		respond(w, http.StatusOK, object{
			"status":            audit.ExecutionUnknown,
			"reason":            reasonCode,
			"execution_outcome": audit.ExecutionUnknown,
			"backend_attempted": true,
			"backend_executed":  true,
			"request_id":        requestID,
			"message":           message("internal_error_unknown"),
		})
	}
	respondUnknown := func(requestID, reasonCode string) {
		msg := message("internal_error_unknown")
		s.events.add(caller.ContextID, caller.ID, audit.ExecutionUnknown, msg, object{
			"request_id":        requestID,
			"backend_attempted": true,
			"backend_executed":  true,
			"execution_outcome": audit.ExecutionUnknown,
		})
		respondUnknownHTTP(requestID, reasonCode)
	}
	defer func() {
		if recover() == nil {
			return
		}
		dispatched := dispatch.Dispatched()
		requestID := dispatch.RequestID()
		func() {
			defer func() {
				if recover() != nil {
					// Recording the recovered panic failed too (e.g. a panicking
					// audit sink). Still answer the caller instead of letting the
					// connection drop with no body.
					if dispatched {
						respondUnknownHTTP(requestID, "internal_error")
					} else if !wrote {
						wrote = true
						respond(w, http.StatusOK, object{"status": "denied", "reason": "internal_error", "message": message("internal_error")})
					}
				}
			}()
			if dispatched {
				resp := s.gateway.RecordPostDispatchInternalError("adapter", caller.ID, caller.ContextID, in.Tool, requestID)
				reasonCode := "internal_error"
				if resp.Category == audit.AuditUnavailable {
					reasonCode = "audit_unavailable"
				}
				respondUnknown(resp.RequestID, reasonCode)
				return
			}
			resp := s.gateway.RecordInternalError("adapter", caller.ID, caller.ContextID, in.Tool)
			s.events.add(caller.ContextID, caller.ID, "denied", "Internal error; request denied.", object{
				"request_id":        resp.RequestID,
				"backend_attempted": false,
			})
			if !wrote {
				wrote = true
				respond(w, http.StatusOK, object{
					"status":  "denied",
					"reason":  "internal_error",
					"message": message("internal_error"),
				})
			}
		}()
	}()
	if !decode(w, r, &in) {
		wrote = true
		return
	}
	if in.Wait < 0 || in.Wait > 60 || len(in.Args) == 0 || in.Tool == "" {
		wrote = true
		fail(w, 400, "invalid_call", "Supply a tool, arguments and a wait of zero to 60 seconds.")
		return
	}
	var pending *proposalView
	var reason, summary string
	callCtx := firewall.WithDispatchMarker(r.Context(), &dispatch)
	resp := s.gateway.HostCall(callCtx, r.Header.Get(firewall.HeaderSessionToken), in.Tool, in.Args, func(req policy.Request) firewall.Selection {
		summary = s.display(narrow(req)).summary()
		var grantID string
		grantID, pending, reason = s.selectGrant(r.Context(), caller, req, in)
		if reason != "" {
			return blocked(reason)
		}
		return firewall.Selection{GrantID: grantID}
	})
	if resp.Decision == audit.ExecutionUnknown {
		reasonCode := "internal_error"
		if resp.Category == audit.AuditUnavailable {
			reasonCode = "audit_unavailable"
		}
		respondUnknown(resp.RequestID, reasonCode)
		return
	}
	detail := object{"request_id": resp.RequestID, "backend_attempted": resp.BackendExecuted}
	switch resp.Category {
	case audit.AuthAllowed:
		s.events.add(caller.ContextID, caller.ID, "executed", "Completed request to "+summary+".", detail)
		text, _ := json.Marshal(resp.Result)
		wrote = true
		respond(w, 200, object{"status": "ok", "result": &mcp.CallToolResult{
			StructuredContent: resp.Result, Content: []mcp.Content{&mcp.TextContent{Text: string(text)}},
		}})
		return
	case audit.ToolArgumentDenied, audit.UnknownTool:
		wrote = true
		fail(w, 400, "invalid_call", "Unknown protected tool or invalid tool arguments.")
		return
	case audit.ApprovalPending:
		wrote = true
		out := object{"status": "needs_approval", "proposal_id": pending.ID, "kind": pending.Kind, "summary": pending.Summary, "diff": pending.Diff, "digest": pending.Digest}
		if pending.SessionTitle != "" {
			out["session_title"] = pending.SessionTitle
		}
		respond(w, 200, out)
		return
	case audit.CapabilityRevoked:
		reason = "revoked"
	case audit.CapabilityExpired:
		reason = "expired"
	case audit.CapabilityScopeDenied:
		reason = "outside_scope"
	case audit.AuditUnavailable:
		reason = "audit_unavailable"
	case firewall.CategoryInternalError:
		s.events.add(caller.ContextID, caller.ID, "denied", message("internal_error"), detail)
		wrote = true
		respond(w, 200, object{"status": "denied", "reason": "internal_error", "message": message("internal_error")})
		return
	default:
		if reason == "" || reason == "needs_approval" {
			reason = strings.ToLower(resp.Category)
		}
	}
	allowed := s.display(policy.ScopeV2{})
	if _, err := s.broker.Sessions.Authenticate(r.Header.Get(firewall.HeaderSessionToken)); err == nil {
		allowed = s.allowed(caller)
	} else {
		reason = "cancelled"
	}
	text := message(reason)
	if reason == "outside_scope" && resp.Reason == auth.ErrPolicyChanged.Error() {
		text = resp.Reason + "."
	}
	s.events.add(caller.ContextID, caller.ID, "denied", "Could not "+summary+". "+text, detail)
	wrote = true
	respond(w, 200, object{"status": "denied", "reason": reason, "message": text, "allowed": allowed})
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
	locked := false
	lock := func() {
		s.mu.Lock()
		locked = true
	}
	unlock := func() {
		if locked {
			locked = false
			s.mu.Unlock()
		}
	}
	defer unlock()

	lock()
	tree := s.contexts[caller.ContextID]
	if reason := s.checkLocked(tree, caller); reason != "" {
		return "", nil, reason
	}
	ceilings, reason := s.agentGrantCeilingsLocked(caller.ID, req.Grant())
	if reason != "" {
		return "", nil, reason
	}
	p := s.open[key]
	if in.ProposalID != "" {
		p = s.proposals[in.ProposalID]
		if p == nil || p.key != key {
			return "", nil, "invalid_proposal"
		}
	} else if s.covered(tree, caller, req) {
		id, reason := s.grantLocked(tree, caller, req)
		return id, nil, reason
	}
	for {
		if p == nil {
			if s.client == nil {
				return "", nil, "approval_unavailable"
			}
			p = s.startLocked(caller, tree, req, in.Intent, ceilings)
		}
		unlock()
		if !p.wait(ctx, in.Wait) {
			return "", nil, "cancelled"
		}
		lock()
		if reason := s.checkLocked(tree, caller); reason != "" {
			return "", nil, reason
		}
		ceilings, reason = s.agentGrantCeilingsLocked(caller.ID, req.Grant())
		if reason != "" {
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

func (s *server) agentGrantCeilingsLocked(callerID string, grant policy.Grant) ([][]policy.Grant, string) {
	if s.agentCeilings == nil {
		return nil, ""
	}
	var ceilings [][]policy.Grant
	seen := make(map[string]bool)
	for m := s.members[callerID]; m.parentID != ""; m = s.members[m.parentID] {
		if seen[m.agent] {
			continue
		}
		limits, known := s.agentCeilings.Limits(m.agent)
		if !known {
			return nil, "unknown_agent"
		}
		if !grant.CoveredBy(limits) {
			return nil, "outside_agent_ceiling"
		}
		ceilings = append(ceilings, limits)
		seen[m.agent] = true
	}
	return ceilings, ""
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
	if !req.Grant().CoveredBy(sc.Grants) {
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
		if len(g.Scope.Grants) == 1 && req.Grant().SubsetOf(g.Scope.Grants[0]) && g.Scope.Grants[0].SubsetOf(req.Grant()) {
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
	s.events.add(tree.id, caller.ID, "delegated", "Helper allowed to "+s.display(out.Grant.Scope).summary()+".", object{"grant_id": out.Grant.GrantID})
	return out.Grant.GrantID, ""
}

// Report only active scopes owned by the caller. Never combine distinct host
// and port sets into a cross product that could imply broader permissions.
func (s *server) allowed(caller session.Session) scope {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.display(policy.ScopeV2{})
	for _, g := range s.contexts[caller.ContextID].grants {
		if g.OwnerSessionID != caller.ID || s.grantStatus(g) != "active" {
			continue
		}
		out = append(out, s.display(g.Scope)...)
	}
	return out
}
