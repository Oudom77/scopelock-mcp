package adapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/session"
)

type proposalKey struct{ caller, tool, target string }

func keyFor(caller string, req policy.Request) proposalKey {
	target := req.Artifact
	if req.Target.IsValid() {
		target = req.Target.String()
	}
	return proposalKey{caller, req.Operation, target}
}

type proposalView struct {
	approval.Proposal
	Kind    string     `json:"kind"`
	Summary string     `json:"summary"`
	Diff    difference `json:"diff"`
}

type proposal struct {
	key         proposalKey
	view        proposalView
	ports       []uint16
	baseGrant   string
	ready, done chan struct{}
	reason      string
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
	p := &proposal{key: key, ports: req.Ports, baseGrant: tree.current.GrantID, ready: make(chan struct{}), done: make(chan struct{}),
		view: proposalView{Kind: kind, Summary: summary, Diff: d}}
	s.open[key] = p
	go s.submit(tree, p, in)
	return p
}

func (s *server) submit(tree *mission, p *proposal, in approval.ProposalInput) {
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
		delete(s.open, p.key)
		close(p.ready)
		close(p.done)
		s.mu.Unlock()
		return
	}
	p.view.Proposal = sub.Proposal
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

	wait, err := s.client.WaitAndConsume(s.ctx, sub.Proposal.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(p.done)
	delete(s.open, p.key)
	p.reason = "approval_unavailable"
	if err == nil && wait.Proposal.ID == p.view.ID && wait.Proposal.ContextID == tree.id && wait.Proposal.SessionID == p.key.caller {
		p.view.Proposal = wait.Proposal
		switch wait.Status {
		case approval.StatusDenied:
			p.reason = "declined"
		case approval.StatusExpired:
			p.reason = "expired"
		case approval.StatusApproved:
			p.reason = s.bindLocked(tree, p, wait.Grant)
		}
	}
	if p.reason != "" {
		p.view.Status = p.reason
		if p.reason == "declined" {
			p.view.Status = approval.StatusDenied
		}
		s.events.add(tree.id, p.key.caller, p.reason, message(p.reason), object{"proposal_id": p.view.ID})
	}
}

// bindLocked serializes mission replacement. A decision for a stale difference
// card cannot overwrite a newer mission or restore a revoked one.
func (s *server) bindLocked(tree *mission, p *proposal, grant *approval.IssuedGrant) string {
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
