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

func toolWording(src string) bool {
	compact := strings.NewReplacer(" ", "", "_", "", "-", "", "\t", "").Replace(strings.ToLower(src))
	// Check legacy labels before removing path separators so a shell example
	// such as /dev/tcp/.../PORT doesn't look like a card label.
	if strings.Contains(compact, "tcpport") || strings.Contains(compact, "labartifact") {
		return true
	}
	compact = strings.NewReplacer(".", "", "/", "").Replace(compact)
	for _, term := range []string{
		"scantcp", "readlabartifact", "runcommand",
		"getfilecontents", "searchcode", "createorupdatefile", "pushfiles",
	} {
		if strings.Contains(compact, term) {
			return true
		}
	}
	return false
}

func TestToolWordingVariants(t *testing.T) {
	for _, term := range []string{
		"scanTcp", "ScanTCP", "scan-tcp", "scan_tcp", "TCP Ports", "Lab Artifacts", "ReadLabArtifact", "read-lab-artifact", "run_command",
		"lab.scan_tcp", "lab/scan.tcp", "github/get_file_contents", "github__get_file_contents", "get/file/contents",
		"github.search_code", "create_or_update_file", "push_files",
	} {
		if !toolWording(term) {
			t.Errorf("missed %q", term)
		}
	}
}

func TestApprovalUIsHaveNoToolNames(t *testing.T) {
	for _, root := range []string{".", "../adapter", "../launcher", "../firewall/host.go", "../../integrations/opencode/src"} {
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
			if toolWording(string(data)) {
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
	if renderCard(policy.ScopeV2{}, p.ProposedScope, svc.profiles, true).Mode != "invalid" {
		t.Fatal("forced full review bypassed unknown primitive check")
	}
	if _, err := svc.Decide(p.ID, DecisionInput{Approve: true, Digest: p.Digest}); !errors.Is(err, ErrScopeTampered) || len(svc.readyGrants) != 0 {
		t.Fatal(err)
	}
}

func TestFirstMissionEditsKeepOriginalReference(t *testing.T) {
	_, key, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	ceil := testCeiling()
	svc, err := NewService(ServiceConfig{IssuerKey: key, Audience: ceil.Audience, Ceiling: ceil})
	if err != nil {
		t.Fatal(err)
	}
	host := []string{"192.168.56.1"}
	p, err := svc.Submit(ProposalInput{TaskSummary: "Review ports", Grants: labpolicy.Grants(host, []int{22, 80, 443}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		ports []int
		mode  string
	}{
		{[]int{80}, "diff"},
		{[]int{80, 443}, "diff"}, // still within the original request
		{[]int{80, 443, 8080}, "full"},
	} {
		edit := p.ProposedScope.Clone()
		edit.Grants = labpolicy.Grants(host, step.ports, nil)
		next, err := svc.Decide(p.ID, DecisionInput{Digest: p.Digest, EditedScope: &edit})
		if err != nil || next.Diff.Mode != step.mode || next.Digest == p.Digest || next.OriginalScope != nil {
			t.Fatalf("ports %v: %s %v", step.ports, next.Diff.Mode, err)
		}
		p = next
	}
}

func TestWideningEditRequiresFullReapproval(t *testing.T) {
	for _, scenario := range []string{"first", "first-depth", "first-expiry", "expansion", "expansion-relative-to-base"} {
		t.Run(scenario, func(t *testing.T) {
			pub, key, err := auth.GenerateIssuerKey()
			if err != nil {
				t.Fatal(err)
			}
			ceil := testCeiling()
			cfg := ServiceConfig{IssuerKey: key, Audience: ceil.Audience, Ceiling: ceil, StatePath: filepath.Join(t.TempDir(), "proposals.json")}
			svc, err := NewService(cfg)
			if err != nil {
				t.Fatal(err)
			}
			in := ProposalInput{SessionID: "session", ContextID: "context", TaskSummary: "Review access", TTLSeconds: 120,
				Grants: labpolicy.Grants([]string{"192.168.56.1"}, []int{80}, nil)}
			if strings.HasPrefix(scenario, "expansion") {
				first, err := svc.Submit(in)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = svc.Decide(first.ID, DecisionInput{Approve: true, Digest: first.Digest}); err != nil {
					t.Fatal(err)
				}
				base, _, err := svc.Consume(first.ID)
				if err != nil {
					t.Fatal(err)
				}
				in.BaseCapabilityID = base.CapabilityID
				in.Grants = labpolicy.Grants([]string{"192.168.56.2"}, []int{80, 443}, nil)
			}
			p, err := svc.Submit(in)
			if err != nil || p.Diff.Mode != "diff" {
				t.Fatalf("original proposal: %s %v", p.Diff.Mode, err)
			}
			edit := p.ProposedScope.Clone()
			switch scenario {
			case "first-depth":
				edit.MaxDelegationDepth = IntPtr(2)
			case "first-expiry":
				edit.NotAfter = edit.NotAfter.Add(time.Minute)
			case "expansion-relative-to-base":
				// Removing one port still grants a new host beyond the active mission.
				for _, g := range edit.Grants {
					if len(g.Constraints["ports"].Values) > 1 {
						g.Constraints["ports"] = policy.Constraint{Primitive: "int_set", Values: []string{"443"}}
					}
				}
				if !edit.SubsetOf(p.ProposedScope) || edit.SubsetOf(*p.BaseScope) {
					t.Fatal("invalid expansion fixture")
				}
			default:
				edit.Grants = append(edit.Grants, labpolicy.Grants(nil, nil, []string{"web-access-01"})...)
			}
			expected, err := edit.Normalize(labpolicy.Profiles())
			if err != nil {
				t.Fatal(err)
			}
			want, err := expected.CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			digest, err := expected.Digest()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = svc.Decide(p.ID, DecisionInput{Approve: true, Digest: p.Digest, EditedScope: &edit}); !errors.Is(err, ErrInvalidProposal) {
				t.Fatalf("combined edit and approval: %v", err)
			}
			next, err := svc.Decide(p.ID, DecisionInput{Digest: p.Digest, EditedScope: &edit})
			if err != nil {
				t.Fatal(err)
			}
			if next.Status != StatusPending || next.CapabilityID != "" || next.ApprovedScope != nil || next.Digest == p.Digest || next.Digest != digest || len(svc.readyGrants) != 0 {
				t.Fatal("edit must only create a new pending review")
			}
			card := next.Diff
			if card.Mode != "full" || card.Full != string(want) || len(card.Current)+len(card.Add)+len(card.Changes) != 0 {
				t.Fatalf("incomplete full review: %+v", card)
			}
			// Restart before approval. A substituted diff must still fail even
			// when the operator echoes the correct new digest.
			svc, err = NewService(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = svc.Decide(p.ID, DecisionInput{Approve: true, Digest: p.Digest}); !errors.Is(err, ErrScopeTampered) {
				t.Fatalf("stale approval: %v", err)
			}
			stored := svc.proposals[p.ID]
			changed := stored
			var base policy.ScopeV2
			if p.BaseScope != nil {
				base = *p.BaseScope
			}
			changed.Diff = RenderCard(base, expected, labpolicy.Profiles())
			svc.proposals[p.ID] = changed
			if _, err = svc.Decide(p.ID, DecisionInput{Approve: true, Digest: next.Digest}); !errors.Is(err, ErrScopeTampered) || len(svc.readyGrants) != 0 {
				t.Fatalf("downgraded review: %v", err)
			}
			svc.proposals[p.ID] = stored
			if _, err = svc.Decide(p.ID, DecisionInput{Approve: true, Digest: next.Digest}); err != nil {
				t.Fatal(err)
			}
			grant, _, err := svc.Consume(p.ID)
			if err != nil {
				t.Fatal(err)
			}
			token, err := auth.Decode(grant.Token)
			if err != nil {
				t.Fatal(err)
			}
			v, err := auth.NewVerifier(pub, ceil.Audience, labpolicy.Profiles())
			if err != nil {
				t.Fatal(err)
			}
			info, err := v.Inspect(token)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := info.Scope.CanonicalJSON()
			if err != nil || grant.ApprovedScopeHash != next.Digest || string(signed) != card.Full {
				t.Fatalf("signed authority differs from displayed scope: %v", err)
			}
		})
	}
}
