package main

import (
	"scopelock-mcp/internal/strictjson"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/policy"
)

// Decode the frozen corpus vocabulary only at the fixture boundary.
type fixtureScope struct{ policy.ScopeV2 }

func (f *fixtureScope) UnmarshalJSON(raw []byte) error {
	var in struct {
		Networks, Artifacts []string
		Ports               []int
		NotAfter            time.Time `json:"not_after"`
		ContextID           string    `json:"context_id"`
		AllowedRole         string    `json:"allowed_role"`
		Depth               *int      `json:"max_delegation_depth"`
	}
	if err := strictjson.Decode(raw, &in); err != nil {
		return err
	}
	f.ScopeV2 = labpolicy.ScopeV2("lab", in.NotAfter, in.Networks, in.Ports, in.Artifacts)
	f.ContextID, f.AllowedRole, f.MaxDelegationDepth = in.ContextID, in.AllowedRole, in.Depth
	return nil
}

type selection struct {
	Targets  []string
	Ports    []int
	IDs      []string `json:"artifact_ids"`
	TTL      int      `json:"ttl_seconds"`
	Depth    *int     `json:"max_delegation_depth"`
	Delegate *bool    `json:"allow_delegation"`
}
type decision struct {
	selection
	Approve bool
	Edit    bool `json:"use_edited_scope"`
}

func review(t *testing.T, svc *approval.Service, p approval.Proposal, d decision) (approval.Proposal, error) {
	t.Helper()
	if d.Edit {
		edited := p.ProposedScope.Clone()
		edited.Grants = labpolicy.Grants(d.Targets, d.Ports, d.IDs)
		if d.Depth != nil {
			edited.MaxDelegationDepth = d.Depth
		}
		if d.Delegate != nil && !*d.Delegate {
			edited.MaxDelegationDepth = approval.IntPtr(0)
		}
		if d.TTL != 0 {
			edited.NotAfter = epoch.Add(time.Duration(d.TTL) * time.Second)
		}
		updated, err := svc.Decide(p.ID, approval.DecisionInput{Digest: p.Digest, EditedScope: &edited})
		if err != nil {
			return approval.Proposal{}, err
		}
		if updated.Status != approval.StatusPending || updated.CapabilityID != "" {
			t.Fatal("edit signed without fresh approval")
		}
		p = updated
	}
	digest, err := p.ProposedScope.Digest()
	if err != nil || digest != p.Digest {
		t.Fatal("proposal digest mismatch")
	}
	return svc.Decide(p.ID, approval.DecisionInput{Approve: d.Approve, Digest: p.Digest})
}
