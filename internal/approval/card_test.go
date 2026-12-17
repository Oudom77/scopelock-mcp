package approval

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
)

func TestCardSingleGrantCoverageAndScalars(t *testing.T) {
	profiles := labpolicy.Profiles()
	old := labpolicy.ScopeV2("lab", time.Now().Add(time.Hour), []string{"192.0.2.77/24"}, []int{80}, nil)
	old.Grants = append(old.Grants, labpolicy.Grants([]string{"192.0.2.0/24"}, []int{443}, nil)...)
	old.MaxDelegationDepth = IntPtr(0)
	old.ContextID = "first"
	old.AllowedRole = policy.RoleWorker
	old, err := old.Normalize(profiles)
	if err != nil {
		t.Fatal(err)
	}
	next := old.Clone()
	next.ContextID = "second"
	next.AllowedRole = ""
	next.MaxDelegationDepth = IntPtr(1)
	next.NotAfter = next.NotAfter.Add(time.Minute)
	// One request is covered. The other needs both old grants, which is insufficient.
	next.Grants = append(next.Grants, labpolicy.Grants([]string{"192.0.2.1"}, []int{80}, nil)...)
	next.Grants = append(next.Grants, labpolicy.Grants([]string{"192.0.2.77/24"}, []int{80, 443}, nil)...)
	next, err = next.Normalize(profiles)
	if err != nil {
		t.Fatal(err)
	}
	card := RenderCard(old, next, profiles)
	if card.Mode != "diff" || len(card.Add) != 1 || len(card.Current) != 2 || len(card.Add[0].Fields) != 2 {
		t.Fatalf("bad card: %+v", card)
	}
	grant := card.Add[0]
	if grant.Op != "lab/scan_tcp" || grant.Verb == "" || grant.Fields[0].Primitive != "cidr" || grant.Fields[0].Field != "target" || !slices.Equal(grant.Fields[0].Display, []string{"192.0.2.0/24"}) || !slices.Equal(grant.Fields[1].Display, []string{"80", "443"}) {
		t.Fatalf("bad grant: %+v", grant)
	}
	fields := []string{}
	for _, change := range card.Changes {
		if change.Before == change.After {
			t.Fatalf("unchanged: %+v", change)
		}
		fields = append(fields, change.Field)
	}
	if !slices.Equal(fields, []string{"expiry", "delegation depth", "role", "context"}) {
		t.Fatalf("bad changes: %+v", card.Changes)
	}
}

func TestCardFullMode(t *testing.T) {
	p, _ := profiletest.MustVerify(t, profile.Profile{ProfileVersion: 1, Tool: profile.ToolRef{Upstream: "example", Name: "list"}, Effect: "read",
		Arguments: map[string]profile.ArgSpec{"path": {Bind: "constrained", Primitive: "path_prefix", Required: true}},
		Output:    profile.OutputSpec{MaxBytes: 65536}, Card: profile.CardSpec{Verb: "List", Fields: []string{"path"}}},
		json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}`))
	profiles, err := policy.NewProfileMap(p)
	if err != nil {
		t.Fatal(err)
	}
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	sc, err := (policy.ScopeV2{Version: 2, Audience: "example", NotAfter: time.Now().Add(time.Minute), Grants: []policy.Grant{
		{Tool: policy.ToolKey{Upstream: p.Tool.Upstream, Tool: p.Tool.Name}, Contract: p.Contract, Profile: d, Constraints: map[string]policy.Constraint{"path": {Primitive: "path_prefix", Values: []string{""}}}},
	}}).Normalize(profiles)
	if err != nil {
		t.Fatal(err)
	}
	// The primitive describes the empty path using a human-readable alias.
	card := RenderCard(policy.ScopeV2{}, sc, profiles)
	raw, err := sc.CanonicalJSON()
	if err != nil || card.Mode != "full" || card.Full != string(raw) || len(card.Add)+len(card.Changes) != 0 {
		t.Fatalf("incomplete full review: %+v %v", card, err)
	}
}

func TestTamperBeforeIssuance(t *testing.T) {
	_, key, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{IssuerKey: key, Audience: testCeiling().Audience, Ceiling: testCeiling()})
	if err != nil {
		t.Fatal(err)
	}
	p, err := svc.Submit(ProposalInput{TaskSummary: "Review access", Grants: labpolicy.Grants([]string{"192.168.56.1"}, []int{80}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	d, err := p.ProposedScope.Digest()
	if err != nil || d != p.Digest {
		t.Fatal("digest does not match exact scope")
	}
	for _, digest := range []string{"", d[:19]} {
		if _, err := svc.Decide(p.ID, DecisionInput{Approve: true, Digest: digest}); !errors.Is(err, ErrScopeTampered) {
			t.Fatalf("invalid echo accepted: %v", err)
		}
	}
	// Simulate changing the stored proposal after the operator reviewed and echoed d.
	for _, mutate := range []func(*policy.ScopeV2){
		func(s *policy.ScopeV2) { s.Audience = "another" },
		func(s *policy.ScopeV2) {
			s.Grants = append(s.Grants, labpolicy.Grants([]string{"192.168.56.2"}, []int{443}, nil)...)
		},
		func(s *policy.ScopeV2) { s.NotAfter = s.NotAfter.Add(time.Minute) },
	} {
		changed := p.snapshot()
		mutate(&changed.ProposedScope)
		svc.proposals[p.ID] = changed
		if _, err := svc.Decide(p.ID, DecisionInput{Approve: true, Digest: d}); !errors.Is(err, ErrScopeTampered) {
			t.Fatalf("tampered proposal accepted: %v", err)
		}
		if len(svc.readyGrants) != 0 || svc.activeMission != nil {
			t.Fatal("issued tampered scope")
		}
	}
}

func TestExpansionCannotEditPriorGrant(t *testing.T) {
	_, key, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{IssuerKey: key, Audience: testCeiling().Audience, Ceiling: testCeiling()})
	if err != nil {
		t.Fatal(err)
	}
	in := ProposalInput{SessionID: "session", ContextID: "context", TaskSummary: "Review access", Grants: labpolicy.Grants([]string{"192.168.56.1"}, []int{80}, nil)}
	p, err := svc.Submit(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(p.ID, DecisionInput{Approve: true, Digest: p.Digest}); err != nil {
		t.Fatal(err)
	}
	g, _, err := svc.Consume(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	in.BaseCapabilityID = g.CapabilityID
	in.Grants = labpolicy.Grants([]string{"192.168.56.2"}, []int{443}, nil)
	q, err := svc.Submit(in)
	if err != nil {
		t.Fatal(err)
	}
	edit := q.ProposedScope.Clone()
	edit.Grants = in.Grants
	if _, err := svc.Decide(q.ID, DecisionInput{EditedScope: &edit, Digest: q.Digest}); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("base grant dropped: %v", err)
	}
}

func labWording(src string) bool {
	compact := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r
		}
		if r == ' ' || r == '_' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, strings.ToLower(src))
	for _, term := range []string{"scantcp", "readlabartifact", "tcpport", "labartifact", "runcommand"} {
		if strings.Contains(compact, term) {
			return true
		}
	}
	return false
}

func TestLabWordingVariants(t *testing.T) {
	for _, term := range []string{"scanTcp", "ScanTCP", "scan-tcp", "scan_tcp", "TCP Ports", "Lab Artifacts", "ReadLabArtifact", "read-lab-artifact", "run_command"} {
		if !labWording(term) {
			t.Errorf("missed %q", term)
		}
	}
}

func TestApprovalUIsHaveNoLabToolNames(t *testing.T) {
	for _, root := range []string{".", "../../integrations/opencode/src"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if labWording(string(data)) {
				t.Errorf("%s contains hard-coded tool wording", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestUnknownPrimitiveRefusesApproval(t *testing.T) {
	_, key, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{IssuerKey: key, Audience: "test"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := svc.Submit(ProposalInput{TaskSummary: "test", Grants: labpolicy.Grants([]string{"192.0.2.2"}, []int{80}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	p.ProposedScope.Grants[0].Constraints["extra"] = policy.Constraint{Primitive: "future", Values: []string{"value"}}
	p.Digest, err = p.ProposedScope.Digest()
	if err != nil {
		t.Fatal(err)
	}
	p.Diff = RenderCard(policy.ScopeV2{}, p.ProposedScope, svc.profiles)
	svc.proposals[p.ID] = p
	if p.Diff.Mode != "invalid" {
		t.Fatal(p.Diff)
	}
	if _, err := svc.Decide(p.ID, DecisionInput{Approve: true, Digest: p.Digest}); !errors.Is(err, ErrScopeTampered) || len(svc.readyGrants) != 0 {
		t.Fatal(err)
	}
}
