package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
)

// RequestApproval submits a structured permission proposal to the trusted
// out-of-process approval server, waits for the human operator's decision,
// verifies the returned Ed25519 Biscuit signature chain, and binds or stores
// the resulting capability for delegation.
func (g *Gateway) RequestApproval(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, "request_approval")
	if !g.cfg.Limiter.Allow(callerRateKey(ctx, endpoint)) {
		deny(&ev, audit.RateLimited, "too many invalid authorization attempts; try again after cooldown")
		return g.finish(ev, nil)
	}
	var a requestApprovalArgs
	if err := decodeStrict(raw, &a); err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	ev.Params = map[string]any{
		"target_count":   len(a.Targets),
		"port_count":     len(a.Ports),
		"artifact_count": len(a.ArtifactIDs),
		"ttl_seconds":    a.TTLSeconds,
	}

	if g.cfg.ApprovalClient == nil {
		deny(&ev, audit.ApprovalUnavailable, "dynamic interactive approval service is not configured on this gateway; use get_task_capability if a static task capability is configured")
		return g.finish(ev, nil)
	}

	// Deterministic pre-validation before forwarding to the approval server so
	// malformed targets/ports/artifacts are rejected immediately and never
	// logged verbatim.
	normTargets := make([]string, 0, len(a.Targets))
	for _, t := range a.Targets {
		p, err := policy.ParseNetwork(t)
		if err != nil {
			deny(&ev, audit.ToolArgumentDenied, "invalid network")
			return g.finish(ev, nil)
		}
		normTargets = append(normTargets, p.String())
	}
	var normPorts []int
	if len(a.Ports) > 0 {
		vp, err := policy.ValidatePorts(a.Ports)
		if err != nil {
			deny(&ev, audit.ToolArgumentDenied, err.Error())
			return g.finish(ev, nil)
		}
		normPorts = make([]int, len(vp))
		for i, p := range vp {
			normPorts[i] = int(p)
		}
	}
	for _, id := range a.ArtifactIDs {
		if !policy.ValidArtifactID(id) {
			deny(&ev, audit.ToolArgumentDenied, "artifact_ids must be predefined lab artifact identifiers")
			return g.finish(ev, nil)
		}
	}
	if a.TTLSeconds < 0 || a.TTLSeconds > 24*3600 {
		deny(&ev, audit.ToolArgumentDenied, "ttl_seconds is out of range")
		return g.finish(ev, nil)
	}

	// Attach authenticated session/context identity if present (never from agent args).
	rateKey := callerRateKey(ctx, endpoint)
	authSess, hasSession := callerSessionFromContext(ctx)
	if hasSession {
		if authSess.err != nil {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(&ev, audit.SessionDenied, "caller session authentication failed")
			return g.finish(ev, nil)
		}
		if authSess.session.Role != policy.RoleOrchestrator {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(&ev, audit.SessionDenied, "only orchestrator sessions may request root approval")
			return g.finish(ev, nil)
		}
		ev.SessionID = authSess.session.ID
		ev.ContextID = authSess.session.ContextID
	}
	// Fail closed on revoked caller sessions/contexts or corrupted revocation
	// state BEFORE submitting a proposal or bothering the human operator.
	if !g.checkRevocation(&ev, nil) {
		return g.finish(ev, nil)
	}

	grants, err := requestedGrants(g.cfg.Verifier.Profiles(), a.Grants, a.Targets, normPorts, a.ArtifactIDs)
	if err != nil || (a.Grants != nil && a.Ports != nil) {
		deny(&ev, audit.ToolArgumentDenied, "ambiguous or invalid grant selection")
		return g.finish(ev, nil)
	}
	propIn := approval.ProposalInput{
		TaskSummary:          strings.TrimSpace(a.TaskSummary),
		Grants:               grants,
		TTLSeconds:           int(a.TTLSeconds),
		AllowDelegation:      a.AllowDelegation,
		MaxDelegationDepth:   a.MaxDelegationDepth,
		ExplicitRequirements: a.ExplicitRequirements,
		InferredPermissions:  a.InferredPermissions,
		AmbiguousOrMissing:   a.AmbiguousOrMissing,
		SessionID:            ev.SessionID,
		ContextID:            ev.ContextID,
	}

	submitResp, err := g.cfg.ApprovalClient.Submit(ctx, propIn)
	if err != nil {
		var apiErr *approval.APIError
		if errors.As(err, &apiErr) {
			switch apiErr.Code {
			case "APPROVAL_CEILING_EXCEEDED":
				g.cfg.Limiter.RecordInvalid(rateKey)
				deny(&ev, audit.ApprovalCeilingDenied, apiErr.Message)
			case "INVALID_PROPOSAL":
				g.cfg.Limiter.RecordInvalid(rateKey)
				deny(&ev, audit.ToolArgumentDenied, "invalid proposal")
			default:
				deny(&ev, audit.ApprovalUnavailable, apiErr.Message)
			}
		} else {
			deny(&ev, audit.ApprovalUnavailable, "trusted approval service is unreachable")
		}
		return g.finish(ev, nil)
	}

	ev.ContextID = submitResp.Proposal.ContextID
	ev.Params = map[string]any{
		"proposal_id":  submitResp.Proposal.ID,
		"targets":      normTargets,
		"ports":        normPorts,
		"artifact_ids": a.ArtifactIDs,
		"ttl_seconds":  a.TTLSeconds,
	}

	waitResp, err := g.cfg.ApprovalClient.WaitAndConsume(ctx, submitResp.Proposal.ID)
	if err != nil {
		deny(&ev, audit.ApprovalUnavailable, "waiting for human approval failed: "+err.Error())
		return g.finish(ev, nil)
	}

	switch waitResp.Status {
	case approval.StatusDenied:
		reason := waitResp.Reason
		if reason == "" {
			reason = "permission proposal was denied by the human operator"
		}
		deny(&ev, audit.ApprovalDenied, reason)
		return g.finish(ev, nil)
	case approval.StatusExpired:
		deny(&ev, audit.ApprovalExpired, "permission proposal expired before human review")
		return g.finish(ev, nil)
	case approval.StatusApproved:
		if waitResp.Grant == nil || strings.TrimSpace(waitResp.Grant.Token) == "" {
			deny(&ev, audit.ApprovalUnavailable, "approval service returned an empty grant")
			return g.finish(ev, nil)
		}
	default:
		deny(&ev, audit.ApprovalUnavailable, "unexpected approval status")
		return g.finish(ev, nil)
	}

	grant := waitResp.Grant
	tokenBytes, err := auth.Decode(grant.Token)
	if err != nil {
		deny(&ev, audit.InvalidCapability, "approved capability token failed decoding")
		return g.finish(ev, nil)
	}
	inf, err := g.cfg.Verifier.Inspect(tokenBytes)
	if err != nil {
		denyAuth(&ev, err, audit.InvalidCapability)
		return g.finish(ev, nil)
	}
	if !matchesIssuedGrant(inf, grant) || grant.ApprovedScopeHash != waitResp.Proposal.Digest ||
		grant.ProposalID != submitResp.Proposal.ID || grant.ContextID != submitResp.Proposal.ContextID || waitResp.Proposal.ID != grant.ProposalID {
		deny(&ev, audit.InvalidCapability, "approved scope mismatch")
		return g.finish(ev, nil)
	}
	setCapability(&ev, inf)
	if !g.checkRevocation(&ev, inf.RevocationIDs) {
		return g.finish(ev, nil)
	}

	ev.Outcome = audit.Allow
	ev.Category = audit.ApprovalGranted
	ev.ChecksPassed = append(ev.ChecksPassed, "typed_arguments", "approval_ceiling_checked", "human_approved", "biscuit_signature_chain")

	// Brokered session mode: bind server-side, expose zero bearer credentials.
	if hasSession && g.cfg.Broker != nil {
		view, err := g.cfg.Broker.BindRoot(authSess.session, tokenBytes, grant.ExpiresAt)
		if err != nil {
			ev.Outcome = audit.Deny
			switch {
			case errors.Is(err, revocation.ErrUnavailable):
				deny(&ev, audit.RevocationUnavailable, "revocation state is unavailable or corrupted; failing closed")
			case errors.Is(err, broker.ErrGrantRevoked):
				deny(&ev, audit.CapabilityRevoked, "approved capability has been revoked")
			default:
				deny(&ev, audit.SessionDenied, err.Error())
			}
			return g.finish(ev, nil)
		}
		ev.GrantID = view.GrantID
		return g.finish(ev, map[string]any{
			"proposal_id":    grant.ProposalID,
			"grant_id":       view.GrantID,
			"context_id":     grant.ContextID,
			"capability_id":  inf.ID,
			"approved_scope": grant.ApprovedScope,
			"expires_at":     grant.ExpiresAt.UTC().Format(time.RFC3339),
			"approval_url":   submitResp.ApprovalURL,
			"note":           "Human approved and signed a fresh Biscuit capability bound to your broker session. Delegate ONLY within approved_scope.",
		})
	}

	// Legacy handle mode (OpenCode static MCP config): return short-lived handle.
	var handle string
	if aScope, ok := missionPolicyScope(g.cfg.Verifier.Profiles(), grant.ApprovedScope, grant.ContextID, grant.ExpiresAt); ok {
		handle, err = g.cfg.Delegation.Store.PutWithScope(tokenBytes, grant.ExpiresAt, aScope)
	} else {
		handle, err = g.cfg.Delegation.Store.Put(tokenBytes, grant.ExpiresAt)
	}
	if err != nil {
		ev.Outcome = audit.Deny
		deny(&ev, audit.TaskCapabilityMissing, "could not store approved capability handle: "+err.Error())
		return g.finish(ev, nil)
	}
	out := map[string]any{
		"proposal_id":    grant.ProposalID,
		"context_id":     grant.ContextID,
		"capability_id":  inf.ID,
		"approved_scope": grant.ApprovedScope,
		"expires_at":     grant.ExpiresAt.UTC().Format(time.RFC3339),
		"approval_url":   submitResp.ApprovalURL,
	}
	if g.cfg.ImplicitWorkerGrant {
		// The approved grant is now the active mission; delegate_capability
		// uses it without any handle in model context.
		out["note"] = "Human approved and signed a fresh Biscuit capability and it is now the active mission. No capability handle is needed: call delegate_capability WITHOUT a capability argument, within approved_scope."
	} else {
		out["capability"] = handle
		out["note"] = "Human approved and signed a fresh Biscuit capability. Use this handle ONLY as the parent for delegate_capability within approved_scope, and never print it to the user."
	}
	return g.finish(ev, out)
}

// Bind the returned metadata to the verified token before displaying,
// caching or binding a grant, including when retrieving an active mission.
func matchesIssuedGrant(inf auth.Info, grant *approval.IssuedGrant) bool {
	if inf.Depth != 0 || inf.ID != grant.CapabilityID || !inf.Scope.NotAfter.Equal(grant.ExpiresAt) || (inf.Scope.ContextID != "" && inf.Scope.ContextID != grant.ContextID) {
		return false
	}
	signed, err := inf.Scope.Digest()
	if err != nil || signed != grant.ApprovedScopeHash {
		return false
	}
	reviewed, err := grant.ApprovedScope.Digest()
	return err == nil && reviewed == signed
}
