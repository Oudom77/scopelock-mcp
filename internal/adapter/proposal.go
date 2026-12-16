package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/strictjson"
)

type proposalKey struct{ caller, tool, target, ports string }

func keyFor(caller string, req policy.Request) proposalKey {
	target := req.Artifact
	if req.Target.IsValid() {
		target = req.Target.String()
	}
	var ports string
	if len(req.Ports) > 0 {
		sorted := slices.Clone(req.Ports)
		slices.Sort(sorted)
		parts := make([]string, len(sorted))
		for i, p := range sorted {
			parts[i] = strconv.Itoa(int(p))
		}
		ports = strings.Join(parts, ",")
	}
	return proposalKey{caller, req.Operation, target, ports}
}

func rawArgsFor(req policy.Request) json.RawMessage {
	if req.Operation == policy.OpScanTCP {
		ports := make([]int, len(req.Ports))
		for i, p := range req.Ports {
			ports[i] = int(p)
		}
		b, _ := json.Marshal(object{"target": req.Target.Addr().String(), "ports": ports})
		return b
	}
	b, _ := json.Marshal(object{"artifact_id": req.Artifact})
	return b
}

type proposalView struct {
	approval.Proposal
	Kind    string     `json:"kind"`
	Summary string     `json:"summary"`
	Diff    difference `json:"diff"`
}

type proposal struct {
	key            proposalKey
	view           proposalView
	ports          []uint16
	rawArgs        json.RawMessage
	baseGrant      string
	missionExpired bool
	ready, done    chan struct{}
	doneClosed     bool
	cancelled      bool
	cancelWait     context.CancelFunc
	reason         string
}

func (p *proposal) closeDoneLocked() {
	if !p.doneClosed {
		p.doneClosed = true
		close(p.done)
	}
}

func (s *server) proposal(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	p := s.proposals[r.PathValue("id")]
	if p == nil {
		s.mu.Unlock()
		fail(w, 404, "unknown_proposal", "Unknown proposal.")
		return
	}
	view := p.view
	s.mu.Unlock()
	respond(w, 200, view)
}

func (s *server) revokeCancelled(ids ...string) {
	if s.broker == nil || s.broker.Revocation == nil {
		return
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			_ = s.broker.Revocation.RevokeCapability(id, "cancelled")
		}
	}
}

func (s *server) cancelProposal(w http.ResponseWriter, r *http.Request, caller session.Session) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, strictjson.MaxBytes+1))
	if err != nil || (len(bytes.TrimSpace(raw)) > 0 && strictjson.Decode(raw, &struct{}{}) != nil) {
		fail(w, 400, "invalid_request", "Expected a valid JSON object with only the documented fields.")
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	p := s.proposals[id]
	if p == nil || p.key.caller != caller.ID {
		s.mu.Unlock()
		fail(w, 404, "unknown_proposal", "Unknown proposal.")
		return
	}
	if p.cancelled || p.view.Status != approval.StatusPending {
		s.mu.Unlock()
		respond(w, 200, object{"ok": true})
		return
	}
	s.cancelLocked(p, "cancelled")
	tool, rawArgs, ctxID := p.key.tool, p.rawArgs, p.view.ContextID
	s.events.add(ctxID, caller.ID, "cancelled", message("cancelled"), object{"proposal_id": p.view.ID})
	s.mu.Unlock()

	s.withdraw(p, "cancelled by requesting session")
	s.gateway.HostCall(r.Context(), r.Header.Get(firewall.HeaderSessionToken), tool, rawArgs, func(policy.Request) firewall.Selection {
		return blocked("cancelled")
	})
	respond(w, 200, object{"ok": true})
}

func (s *server) cancelLocked(p *proposal, reason string) {
	p.cancelled = true
	p.reason = reason
	p.view.Status = approval.StatusCancelled
	if s.open[p.key] == p {
		delete(s.open, p.key)
	}
	p.closeDoneLocked()
	if p.cancelWait != nil {
		p.cancelWait()
	}
}

// Retire every pending card in this context before clearing the root. Even a
// card submitted before this mission would otherwise match an empty base again.
func (s *server) retireProposalsLocked(tree *mission) {
	for _, p := range s.open {
		if p.view.ContextID != tree.id {
			continue
		}
		p.missionExpired = true
		s.cancelLocked(p, "superseded")
		if p.view.ID != "" {
			go s.withdraw(p, "mission expired")
		}
	}
}

func (s *server) withdraw(p *proposal, reason string) {
	s.mu.Lock()
	id, capID := p.view.ID, p.view.CapabilityID
	s.mu.Unlock()
	var withdrawnCapID string
	if s.client != nil {
		withdrawCtx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
		withdrawn, werr := s.client.Withdraw(withdrawCtx, id, reason)
		cancel()
		if werr == nil && withdrawn.CapabilityID != "" {
			withdrawnCapID = withdrawn.CapabilityID
			s.mu.Lock()
			if p.view.CapabilityID == "" {
				p.view.CapabilityID = withdrawnCapID
			}
			s.mu.Unlock()
		}
	}
	s.revokeCancelled(capID, withdrawnCapID)
}

// Reserve the key before submitting. Only one waiter consumes the grant,
// even when the HTTP client disconnects or several polls resume together.
func (s *server) startLocked(caller session.Session, tree *mission, req policy.Request, intent string) *proposal {
	key := keyFor(caller.ID, req)
	d := delta(tree.current.Scope, req)
	summary := display(narrow(req)).summary()
	kind := "mission"
	if tree.current.GrantID != "" {
		kind = "expand"
	}
	if strings.TrimSpace(intent) == "" {
		intent = summary
	}
	in := approval.ProposalInput{
		SessionID: caller.ID, ContextID: tree.id, TaskSummary: intent, TTLSeconds: tree.ttlSeconds,
		Targets:     append(d.Current.Targets, d.Add.Targets...),
		Ports:       append(d.Current.Ports, d.Add.Ports...),
		ArtifactIDs: append(d.Current.Artifacts, d.Add.Artifacts...),
	}
	if tree.current.GrantID != "" {
		sc := tree.current.Scope
		in.MaxDelegationDepth = sc.MaxDelegationDepth
		allow := sc.MaxDelegationDepth != nil && *sc.MaxDelegationDepth > 0
		in.AllowDelegation = &allow
	}
	if chain, err := s.broker.Sessions.SessionChain(caller.ID); err == nil && len(chain) > 1 {
		depth := len(chain) - 1
		if in.MaxDelegationDepth == nil || *in.MaxDelegationDepth < depth {
			allow := true
			in.AllowDelegation = &allow
			in.MaxDelegationDepth = &depth
		}
	}
	p := &proposal{key: key, ports: req.Ports, rawArgs: rawArgsFor(req), baseGrant: tree.current.GrantID, ready: make(chan struct{}), done: make(chan struct{}),
		view: proposalView{Kind: kind, Summary: summary, Diff: d}}
	p.view.ContextID = tree.id
	s.open[key] = p
	go s.submit(tree, p, in)
	return p
}

func (s *server) submit(tree *mission, p *proposal, in approval.ProposalInput) {
	waitCtx, cancelWait := context.WithCancel(s.ctx)
	defer cancelWait()

	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	sub, err := s.client.Submit(ctx, in)
	cancel()
	s.mu.Lock()
	if err != nil || sub.Proposal.ContextID != tree.id || sub.Proposal.SessionID != p.key.caller || !policy.ValidIdentifier(sub.Proposal.ID) {
		p.reason = "approval_unavailable"
		var api *approval.APIError
		if errors.As(err, &api) && api.Code == "APPROVAL_CEILING_EXCEEDED" {
			p.reason = "outside_ceiling"
		}
		if s.open[p.key] == p {
			delete(s.open, p.key)
		}
		close(p.ready)
		p.closeDoneLocked()
		s.mu.Unlock()
		return
	}
	p.cancelWait = cancelWait
	p.view.Proposal = sub.Proposal
	if p.missionExpired {
		// The mission ended while Submit was in flight.
		p.view.Status = approval.StatusCancelled
		close(p.ready)
		s.mu.Unlock()
		s.withdraw(p, "mission expired")
		return
	}
	if len(s.proposals) >= approval.MaxStoredProposals {
		var oldest *proposal
		for _, candidate := range s.proposals {
			if candidate.view.Status != approval.StatusPending && (oldest == nil || candidate.view.CreatedAt.Before(oldest.view.CreatedAt)) {
				oldest = candidate
			}
		}
		if oldest != nil {
			delete(s.proposals, oldest.view.ID)
		}
	}
	s.proposals[p.view.ID] = p
	s.events.add(tree.id, p.key.caller, "pending", "Waiting for approval to "+p.view.Summary+".", object{"proposal_id": p.view.ID})
	close(p.ready)
	s.mu.Unlock()

	wait, err := s.client.WaitAndConsume(waitCtx, sub.Proposal.ID)
	var revokeIDs []string
	s.mu.Lock()
	if !p.cancelled && err == nil && wait.Status == approval.StatusApproved {
		// A decision can be the first observer of expiry. Keep the proposal
		// in the open set until any stale cards have been retired.
		s.missionStatusLocked(tree)
	}
	if p.cancelled {
		revokeIDs = append(revokeIDs, p.view.CapabilityID)
		if err == nil {
			if wait.Grant != nil {
				revokeIDs = append(revokeIDs, wait.Grant.CapabilityID)
			}
			revokeIDs = append(revokeIDs, wait.Proposal.CapabilityID)
		}
		s.mu.Unlock()
		s.revokeCancelled(revokeIDs...)
		return
	}
	if s.open[p.key] == p {
		delete(s.open, p.key)
	}
	p.reason = "approval_unavailable"
	if err == nil && wait.Proposal.ID == p.view.ID && wait.Proposal.ContextID == tree.id && wait.Proposal.SessionID == p.key.caller {
		p.view.Proposal = wait.Proposal
		switch wait.Status {
		case approval.StatusDenied:
			p.reason = "declined"
		case approval.StatusExpired:
			p.reason = "expired"
		case approval.StatusCancelled:
			p.reason = "cancelled"
		case approval.StatusApproved:
			p.reason = s.bindLocked(tree, p, wait.Grant)
		}
	}
	if p.reason == "cancelled" {
		revokeIDs = append(revokeIDs, p.view.CapabilityID)
		if err == nil {
			if wait.Grant != nil {
				revokeIDs = append(revokeIDs, wait.Grant.CapabilityID)
			}
			revokeIDs = append(revokeIDs, wait.Proposal.CapabilityID)
		}
	}
	if p.reason != "" {
		p.view.Status = p.reason
		if p.reason == "declined" {
			p.view.Status = approval.StatusDenied
		}
		s.events.add(tree.id, p.key.caller, p.reason, message(p.reason), object{"proposal_id": p.view.ID})
	}
	p.closeDoneLocked()
	s.mu.Unlock()
	s.revokeCancelled(revokeIDs...)
}

// bindLocked serializes mission replacement. A decision for a stale difference
// card cannot overwrite a newer mission or restore a revoked one.
func (s *server) bindLocked(tree *mission, p *proposal, grant *approval.IssuedGrant) string {
	if p.cancelled {
		return "cancelled"
	}
	if grant == nil || grant.ProposalID != p.view.ID || grant.ContextID != tree.id || grant.CapabilityID != p.view.CapabilityID {
		return "invalid_grant"
	}
	if tree.current.GrantID != p.baseGrant {
		return "superseded"
	}
	if _, err := s.broker.Sessions.Get(p.key.caller); err != nil {
		return "cancelled"
	}
	root, err := s.broker.Sessions.Get(tree.root)
	if err != nil {
		return "cancelled"
	}
	if p.baseGrant != "" {
		if err := s.broker.CheckGrant(p.baseGrant); err != nil {
			return grantError(err)
		}
	}
	if !s.broker.Now().Before(grant.ExpiresAt) {
		return "expired"
	}
	hash, err := approval.HashCanonicalScope(grant.ApprovedScope)
	if err != nil || hash != grant.ApprovedScopeHash || hash != p.view.ApprovedScopeHash {
		return "invalid_grant"
	}
	token, err := auth.Decode(grant.Token)
	if err != nil {
		return "invalid_grant"
	}
	sc, err := grant.ApprovedScope.ToPolicyScope(tree.id, "", grant.ExpiresAt)
	if err != nil {
		return "invalid_grant"
	}
	view, err := s.broker.BindRoot(root, token, grant.ExpiresAt, sc)
	if err != nil {
		return grantError(err)
	}
	if view.CapabilityID != grant.CapabilityID || view.DelegationDepth != 0 {
		_ = s.broker.RevokeGrant(view.GrantID, "invalid approval response")
		return "invalid_grant"
	}
	if p.baseGrant != "" {
		// The approval console also checks the public capability ID.
		if err := s.broker.Revocation.RevokeCapability(tree.current.CapabilityID, "superseded"); err != nil {
			_ = s.broker.RevokeGrant(view.GrantID, "replacement failed")
			return "revocation_unavailable"
		}
		s.events.add(tree.id, root.ID, "superseded", "Previous mission replaced.", object{"grant_id": p.baseGrant})
	}
	tree.ttlSeconds = grant.ApprovedScope.TTLSeconds
	tree.ended = false
	tree.current = view
	tree.grants = append(tree.grants, view)
	s.events.add(tree.id, root.ID, "approved", fmt.Sprintf("Approved to %s for %s.", display(sc).summary(), time.Duration(grant.ApprovedScope.TTLSeconds)*time.Second), object{"proposal_id": p.view.ID, "grant_id": view.GrantID})
	return ""
}

func grantError(err error) string {
	switch {
	case errors.Is(err, broker.ErrGrantRevoked), errors.Is(err, session.ErrSessionRevoked):
		return "revoked"
	case errors.Is(err, broker.ErrGrantExpired), errors.Is(err, session.ErrSessionExpired), auth.KindOf(err) == auth.KindExpired:
		return "expired"
	case auth.KindOf(err) == auth.KindScope:
		return "outside_scope"
	default:
		return "authorization_unavailable"
	}
}
