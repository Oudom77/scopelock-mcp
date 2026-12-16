package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/testcap"
)

func runSession(t *testing.T, raw json.RawMessage) outcome {
	in := decode[struct {
		Action         string
		Depth, Seconds int
	}](t, raw)
	l := newLab(t)
	b := l.br
	sc := policy.ScopeV2{Version: 2, Audience: "lab", Grants: labpolicy.Grants(nil, nil, []string{"auth-log-01"}), MaxDelegationDepth: approval.IntPtr(2)}
	root, bearer, grant := l.root(t, sc)
	caller, id := root, grant.GrantID
	var middle broker.GrantView
	for i := 0; i < in.Depth; i++ {
		child, token, err := b.Sessions.CreateChild(caller.ID, "", time.Hour)
		check(t, err)
		out, err := b.Delegate(caller, id, sc, time.Minute, child.ID)
		check(t, err)
		caller, bearer, id = child, token, out.Grant.GrantID
		if i == 0 {
			middle = out.Grant
		}
	}
	l.now = l.now.Add(time.Duration(in.Seconds) * time.Second)
	switch in.Action {
	case "resolve":
	case "implicit":
		id = ""
	case "missing":
		id = "unknown"
	case "root-grant":
		id = grant.GrantID
	case "wrong-role":
		caller.Role = policy.RoleWorker
	case "wrong-context":
		caller.ContextID = "unrelated"
	case "parent":
		parent, err := b.Sessions.Get(caller.ParentSessionID)
		check(t, err)
		caller = parent
	case "other-root":
		other, _, err := b.Sessions.CreateRoot("other", "", time.Hour)
		check(t, err)
		caller = other
	case "sibling":
		sibling, _, err := b.Sessions.CreateChild(caller.ParentSessionID, "", time.Hour)
		check(t, err)
		caller = sibling
	case "revoke-root":
		check(t, b.RevokeGrant(grant.GrantID, "test"))
	case "revoke-short":
		check(t, b.Revocation.RevokeCapability(grant.CapabilityID, "test"))
	case "revoke-middle":
		check(t, b.Revocation.RevokeCapability(middle.CapabilityID, "test"))
	case "revoke-leaf":
		check(t, b.RevokeGrant(id, "test"))
	case "revoke-session":
		check(t, b.Revocation.RevokeSession(root.ID, "test"))
	case "registry-resolve":
		_, err := b.Sessions.Revoke(root.ID, "test")
		check(t, err)
	case "revoke-context":
		check(t, b.Revocation.RevokeContext(root.ContextID, "test"))
	case "revoke-other":
		check(t, b.Revocation.RevokeContext("other", "test"))
	case "close-root":
		check(t, b.Sessions.Close(root.ID))
	case "rotate", "renew", "authenticate", "registry-authenticate":
		if in.Action == "registry-authenticate" {
			_, err := b.Sessions.Revoke(root.ID, "test")
			check(t, err)
		} else if in.Action != "authenticate" {
			fresh, err := b.Sessions.RotateToken(caller.ID)
			check(t, err)
			if in.Action == "renew" {
				bearer = fresh
			}
		}
		_, err := b.Sessions.Authenticate(bearer)
		if err != nil {
			return outcome{"deny", err.Error()}
		}
		return outcome{"allow", "authenticated"}
	default:
		t.Fatal("unknown action")
	}
	token, view, err := b.ResolveForCaller(caller, id)
	if err != nil {
		return outcome{"deny", err.Error()}
	}
	if view.DelegationDepth != in.Depth {
		t.Fatal("unexpected delegation depth")
	}
	req := testcap.Request(policy.OpReadLabArtifact, map[string]string{"artifact_id": "auth-log-01"}, l.now)
	req.ContextID, req.CallerRole = caller.ContextID, caller.Role
	_, err = b.Verifier.Authorize(token, req)
	return authResult(t, err)
}

func (l *lab) service(t *testing.T, ceiling *approval.Ceiling) *approval.Service {
	svc, err := approval.NewService(approval.ServiceConfig{IssuerKey: l.key, Audience: "lab", Ceiling: ceiling, Revocation: l.br.Revocation, Now: l.clock})
	check(t, err)
	return svc
}

func runApproval(t *testing.T, raw json.RawMessage) outcome {
	in := decode[struct {
		Proposal selection
		Decision decision
		Action   string
	}](t, raw)
	l := newLab(t)
	svc := l.service(t, &approval.Ceiling{Networks: []string{"192.0.2.0/24", "2001:db8::/64"}, Ports: []int{80, 443, 65535}, Artifacts: []string{"auth-log-01", "web-access-01"}})
	p, err := svc.Submit(approval.ProposalInput{TaskSummary: "Inspect lab", Grants: labpolicy.Grants(in.Proposal.Targets, in.Proposal.Ports, in.Proposal.IDs), TTLSeconds: in.Proposal.TTL})
	check(t, err)
	switch in.Action {
	case "withdraw":
		_, err = svc.Withdraw(p.ID, "cancelled")
		check(t, err)
	case "expire":
		l.now = p.ExpiresAt
	case "repeat":
		_, err = review(t, svc, p, in.Decision)
		check(t, err)
	case "", "replay", "expire-grant":
	default:
		t.Fatal("unknown action")
	}
	decided, err := review(t, svc, p, in.Decision)
	switch {
	case errors.Is(err, approval.ErrInvalidProposal):
		return outcome{"deny", "invalid edit"}
	case errors.Is(err, approval.ErrExceedsCeiling):
		return outcome{"deny", "ceiling"}
	case err != nil:
		return outcome{"deny", err.Error()}
	}
	if in.Action == "expire-grant" {
		l.now = *decided.CapabilityExpiresAt
	}
	grant, _, err := svc.Consume(p.ID)
	if err != nil {
		return outcome{"deny", err.Error()}
	}
	if in.Action == "replay" {
		_, _, err = svc.Consume(p.ID)
		if err != nil {
			return outcome{"deny", err.Error()}
		}
	}
	token, err := auth.Decode(grant.Token)
	check(t, err)
	info, err := l.br.Verifier.Inspect(token)
	check(t, err)
	if info.ID != decided.CapabilityID || grant.ApprovedScopeHash != decided.ApprovedScopeHash {
		t.Fatal("issued grant differs from decision")
	}
	sc := grant.ApprovedScope
	return outcome{"allow", fmt.Sprintf("%s %ds depth %d", decided.Status, int(sc.NotAfter.Sub(epoch)/time.Second), *sc.MaxDelegationDepth)}
}
