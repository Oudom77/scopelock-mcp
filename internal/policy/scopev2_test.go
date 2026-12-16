package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
)

const testScopeV2Audience = "scopelock-lab-gateway"

func loadLabProfiles(t *testing.T) (*ProfileMap, *profile.Profile, *profile.Profile) {
	t.Helper()
	scanP, artP := profiletest.LoadLabProfiles(t, "../..")
	pm, err := NewProfileMap(scanP, artP)
	if err != nil {
		t.Fatal(err)
	}
	return pm, scanP, artP
}

type fakeLookup map[ToolKey]*profile.Profile

func (f fakeLookup) Lookup(key ToolKey) (*profile.Profile, bool) {
	p, ok := f[key]
	return p, ok && p != nil
}

func makeScanGrant(t *testing.T, p *profile.Profile, targets, ports []string) Grant {
	t.Helper()
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return Grant{
		Tool:     ToolKey{Upstream: p.Tool.Upstream, Tool: p.Tool.Name},
		Contract: p.Contract,
		Profile:  d,
		Constraints: map[string]Constraint{
			"target": {Primitive: "cidr", Values: targets},
			"ports":  {Primitive: "int_set", Values: ports},
		},
	}
}

func TestScopeV2NormalizeAndExactDedupOnly(t *testing.T) {
	pm, scanP, _ := loadLabProfiles(t)
	exp := time.Date(2026, 12, 16, 15, 0, 0, 999000000, time.FixedZone("ICT", 7*3600))

	// Two distinct grants + one exact duplicate (differing only in unnormalized input form).
	g1 := makeScanGrant(t, scanP, []string{"192.168.56.77/24"}, []string{"443", "80"})
	g1Dup := makeScanGrant(t, scanP, []string{"192.168.56.0/24", "192.168.56.1/24"}, []string{"80", "443", "80"})
	g2 := makeScanGrant(t, scanP, []string{"10.0.0.1"}, []string{"22"})

	s := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{g2, g1, g1Dup},
		NotAfter: exp,
	}
	norm, err := s.Normalize(pm)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	// Exact duplicate g1Dup removed; g1 and g2 NEVER merged.
	if len(norm.Grants) != 2 {
		t.Fatalf("got %d grants, want 2: %+v", len(norm.Grants), norm.Grants)
	}
	// Digest must be identical regardless of input grant order or duplicate presence.
	d1, err := norm.Digest()
	if err != nil {
		t.Fatal(err)
	}
	norm2, err := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{g1, g2},
		NotAfter: exp.UTC(),
	}.Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := norm2.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("digest mismatch: %s vs %s", d1, d2)
	}
	// Item 7 regression: changing Audience MUST change Digest().
	otherAud, err := ScopeV2{
		Version:  2,
		Audience: "other-gateway",
		Grants:   []Grant{g1, g2},
		NotAfter: exp.UTC(),
	}.Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	dOther, err := otherAud.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if dOther == d1 {
		t.Fatal("changing Audience must change ScopeV2.Digest()")
	}
	// Canonical JSON must encode Audience and NotAfter in RFC 3339 UTC seconds.
	canon, err := norm.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canon), `"audience":"`+testScopeV2Audience+`"`) {
		t.Fatalf("missing audience in canonical JSON %s", canon)
	}
	if !strings.Contains(string(canon), `"not_after":"2026-12-16T08:00:00Z"`) {
		t.Fatalf("unexpected canonical not_after in %s", canon)
	}
}

func TestScopeV2RejectsInvalidInputs(t *testing.T) {
	pm, scanP, _ := loadLabProfiles(t)
	exp := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	validGrant := makeScanGrant(t, scanP, []string{"192.168.56.0/24"}, []string{"80"})

	tooMany := make([]Grant, MaxGrantsV2+1)
	for i := range tooMany {
		tooMany[i] = validGrant
	}
	badDepth := 8
	negDepth := -1

	cases := map[string]ScopeV2{
		"wrong version":        {Version: 1, Audience: testScopeV2Audience, Grants: []Grant{validGrant}, NotAfter: exp},
		"missing audience":     {Version: 2, Grants: []Grant{validGrant}, NotAfter: exp},
		"whitespace audience":  {Version: 2, Audience: "bad aud", Grants: []Grant{validGrant}, NotAfter: exp},
		"zero grants":          {Version: 2, Audience: testScopeV2Audience, Grants: nil, NotAfter: exp},
		"over 32 grants":       {Version: 2, Audience: testScopeV2Audience, Grants: tooMany, NotAfter: exp},
		"missing expiry":       {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{validGrant}},
		"invalid context":      {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{validGrant}, NotAfter: exp, ContextID: "../bad"},
		"invalid role":         {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{validGrant}, NotAfter: exp, AllowedRole: "admin"},
		"depth too high":       {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{validGrant}, NotAfter: exp, MaxDelegationDepth: &badDepth},
		"depth negative":       {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{validGrant}, NotAfter: exp, MaxDelegationDepth: &negDepth},
		"unknown tool":         {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{{Tool: ToolKey{Upstream: "lab", Tool: "nope"}, Contract: validGrant.Contract, Profile: validGrant.Profile, Constraints: validGrant.Constraints}}, NotAfter: exp},
		"wrong contract":       {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{{Tool: validGrant.Tool, Contract: "sha256:" + strings.Repeat("0", 64), Profile: validGrant.Profile, Constraints: validGrant.Constraints}}, NotAfter: exp},
		"wrong profile digest": {Version: 2, Audience: testScopeV2Audience, Grants: []Grant{{Tool: validGrant.Tool, Contract: validGrant.Contract, Profile: "sha256:" + strings.Repeat("0", 64), Constraints: validGrant.Constraints}}, NotAfter: exp},
		"missing field": {
			Version:  2,
			Audience: testScopeV2Audience,
			Grants: []Grant{{
				Tool: validGrant.Tool, Contract: validGrant.Contract, Profile: validGrant.Profile,
				Constraints: map[string]Constraint{"target": {Primitive: "cidr", Values: []string{"192.168.56.0/24"}}},
			}},
			NotAfter: exp,
		},
		"extra field": {
			Version:  2,
			Audience: testScopeV2Audience,
			Grants: []Grant{{
				Tool: validGrant.Tool, Contract: validGrant.Contract, Profile: validGrant.Profile,
				Constraints: map[string]Constraint{
					"target": {Primitive: "cidr", Values: []string{"192.168.56.0/24"}},
					"ports":  {Primitive: "int_set", Values: []string{"80"}},
					"extra":  {Primitive: "id_set", Values: []string{"x"}},
				},
			}},
			NotAfter: exp,
		},
		"unknown primitive": {
			Version:  2,
			Audience: testScopeV2Audience,
			Grants: []Grant{{
				Tool: validGrant.Tool, Contract: validGrant.Contract, Profile: validGrant.Profile,
				Constraints: map[string]Constraint{
					"target": {Primitive: "bogus", Values: []string{"192.168.56.0/24"}},
					"ports":  {Primitive: "int_set", Values: []string{"80"}},
				},
			}},
			NotAfter: exp,
		},
		"primitive mismatch": {
			Version:  2,
			Audience: testScopeV2Audience,
			Grants: []Grant{{
				Tool: validGrant.Tool, Contract: validGrant.Contract, Profile: validGrant.Profile,
				Constraints: map[string]Constraint{
					"target": {Primitive: "id_set", Values: []string{"abc"}},
					"ports":  {Primitive: "int_set", Values: []string{"80"}},
				},
			}},
			NotAfter: exp,
		},
		"empty constraint": {
			Version:  2,
			Audience: testScopeV2Audience,
			Grants: []Grant{{
				Tool: validGrant.Tool, Contract: validGrant.Contract, Profile: validGrant.Profile,
				Constraints: map[string]Constraint{
					"target": {Primitive: "cidr", Values: []string{}},
					"ports":  {Primitive: "int_set", Values: []string{"80"}},
				},
			}},
			NotAfter: exp,
		},
		"/0 CIDR forbidden": {
			Version:  2,
			Audience: testScopeV2Audience,
			Grants:   []Grant{makeScanGrant(t, scanP, []string{"0.0.0.0/0"}, []string{"80"})},
			NotAfter: exp,
		},
	}

	for name, sc := range cases {
		if _, err := sc.Normalize(pm); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := (ScopeV2{Version: 2, Audience: testScopeV2Audience, Grants: []Grant{validGrant}, NotAfter: exp}).Normalize(nil); err == nil {
		t.Error("nil ProfileLookup must fail")
	}
}

func TestScopeV2SubsetOfDoesNotCombineGrants(t *testing.T) {
	pm, scanP, _ := loadLabProfiles(t)
	exp := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)

	parent, err := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants: []Grant{
			makeScanGrant(t, scanP, []string{"192.168.56.10/32"}, []string{"80"}),
			makeScanGrant(t, scanP, []string{"192.168.56.20/32"}, []string{"443"}),
		},
		NotAfter: exp,
	}.Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}

	// Valid narrowing: covered by grant 1 alone.
	goodChild, err := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{makeScanGrant(t, scanP, []string{"192.168.56.10/32"}, []string{"80"})},
		NotAfter: exp.Add(-time.Minute),
	}.Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	if !goodChild.SubsetOf(parent) {
		t.Fatal("goodChild should be SubsetOf parent")
	}

	// Different audience MUST NOT be a subset.
	wrongAudChild, err := ScopeV2{
		Version:  2,
		Audience: "other-gateway",
		Grants:   []Grant{makeScanGrant(t, scanP, []string{"192.168.56.10/32"}, []string{"80"})},
		NotAfter: exp.Add(-time.Minute),
	}.Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	if wrongAudChild.SubsetOf(parent) {
		t.Fatal("child with different audience must NOT be SubsetOf parent")
	}

	// Cross-product child (A:443) MUST NOT be a subset!
	crossChild, err := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{makeScanGrant(t, scanP, []string{"192.168.56.10/32"}, []string{"443"})},
		NotAfter: exp,
	}.Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	if crossChild.SubsetOf(parent) {
		t.Fatal("cross-product grant A:443 must NOT be SubsetOf {A:80, B:443}")
	}

	// Combined ports child (A:[80,443]) MUST NOT be a subset!
	comboChild, err := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{makeScanGrant(t, scanP, []string{"192.168.56.10/32"}, []string{"80", "443"})},
		NotAfter: exp,
	}.Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	if comboChild.SubsetOf(parent) {
		t.Fatal("combined ports A:[80,443] must NOT be SubsetOf {A:80, B:443}")
	}
}

func TestIDSetMatchesV1ValidArtifactIDExactly(t *testing.T) {
	p := primitive.IDSet{}
	samples := []string{
		"", "a", "0", "auth-log-01", "web_access_2", "a-b_c-0",
		"-a", "_a", "A", "a.txt", "../x", "a/b", "a b", "a\x00",
		strings.Repeat("a", 64), strings.Repeat("a", 65),
	}
	for _, s := range samples {
		want := ValidArtifactID(s)
		_, err := p.Canonical(s)
		got := err == nil
		if got != want {
			t.Errorf("id_set.Canonical(%q) ok=%v, want ValidArtifactID=%v", s, got, want)
		}
	}
}

// TestUnverifiedProfileRefusedByPolicy (F1 regression): a Profile created via
// json.Unmarshal + Validate() must be refused by NewProfileMap and ScopeV2.Normalize.
func TestUnverifiedProfileRefusedByPolicy(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "tools", "lab", "scan_tcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var unverified profile.Profile
	if err := json.Unmarshal(raw, &unverified); err != nil {
		t.Fatal(err)
	}
	if err := unverified.Validate(); err != nil {
		t.Fatalf("Validate should pass on valid JSON: %v", err)
	}
	if _, err := NewProfileMap(&unverified); err == nil {
		t.Fatal("NewProfileMap must refuse unverified Profile")
	}
	// Even if a custom ProfileLookup returns an unverified profile, Normalize must refuse it.
	manualLookup := fakeLookup{
		{Upstream: "lab", Tool: "scan_tcp"}: &unverified,
	}
	sc := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{makeScanGrant(t, &unverified, []string{"192.168.56.10/32"}, []string{"80"})},
		NotAfter: time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC),
	}
	if _, err := sc.Normalize(manualLookup); err == nil {
		t.Fatal("ScopeV2.Normalize must refuse unverified Profile")
	}
}

// TestProfileMapAndLookupCorrespondence (F5 regression):
//   - NewProfileMap rejects nil, unverified, and duplicate entries;
//   - zero-value ProfileMap fails closed;
//   - a custom ProfileLookup returning tool B's profile for tool A's ToolKey is rejected;
//   - same tool name on two different upstreams cannot be interchanged;
//   - contract-digest and profile-digest mismatches are rejected.
func TestProfileMapAndLookupCorrespondence(t *testing.T) {
	_, scanP, artP := loadLabProfiles(t)
	exp := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)

	// NewProfileMap rejects nil and duplicates.
	if _, err := NewProfileMap(nil); err == nil {
		t.Fatal("NewProfileMap(nil) must fail")
	}
	if _, err := NewProfileMap(scanP, scanP); err == nil {
		t.Fatal("NewProfileMap with duplicate ToolKey must fail")
	}
	// Zero-value ProfileMap safely fails closed.
	var empty ProfileMap
	if p, ok := empty.Lookup(ToolKey{Upstream: "lab", Tool: "scan_tcp"}); ok || p != nil {
		t.Fatal("zero-value ProfileMap.Lookup must return (nil, false)")
	}

	// Custom ProfileLookup returning read_lab_artifact profile for scan_tcp key MUST be rejected.
	swappedLookup := fakeLookup{
		{Upstream: "lab", Tool: "scan_tcp"}: artP,
	}
	artDigest, err := artP.Digest()
	if err != nil {
		t.Fatal(err)
	}
	swappedScope := ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants: []Grant{{
			Tool:     ToolKey{Upstream: "lab", Tool: "scan_tcp"},
			Contract: artP.Contract,
			Profile:  artDigest,
			Constraints: map[string]Constraint{
				"artifact_id": {Primitive: "id_set", Values: []string{"auth-log-01"}},
			},
		}},
		NotAfter: exp,
	}
	if _, err := swappedScope.Normalize(swappedLookup); err == nil {
		t.Fatal("Normalize must reject ProfileLookup returning tool B's profile for tool A's key")
	}

	// Cross-upstream name collision: same tool name "scan_tcp" on upstream "lab2".
	scanSchema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"target": {"type": "string"},
			"ports": {"type": "array", "items": {"type": "integer"}}
		},
		"required": ["target", "ports"]
	}`)
	scanLab2, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab2", Name: "scan_tcp"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"target": {Bind: "constrained", Primitive: "cidr", Required: true},
			"ports":  {Bind: "constrained", Primitive: "int_set", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 65536},
		Card:       profile.CardSpec{Verb: "Scan TCP ports", Fields: []string{"target", "ports"}},
	}, scanSchema)

	// Registry accepts both lab/scan_tcp and lab2/scan_tcp without collision.
	bothPM, err := NewProfileMap(scanP, scanLab2)
	if err != nil {
		t.Fatalf("NewProfileMap(lab/scan_tcp, lab2/scan_tcp): %v", err)
	}
	got1, ok1 := bothPM.Lookup(ToolKey{Upstream: "lab", Tool: "scan_tcp"})
	got2, ok2 := bothPM.Lookup(ToolKey{Upstream: "lab2", Tool: "scan_tcp"})
	if !ok1 || !ok2 || got1.Tool.Upstream != "lab" || got2.Tool.Upstream != "lab2" {
		t.Fatalf("cross-upstream lookup failed: got1=%v(%v) got2=%v(%v)", got1, ok1, got2, ok2)
	}

	// Custom lookup returning lab/scan_tcp profile for lab2/scan_tcp grant MUST be rejected.
	crossUpstreamLookup := fakeLookup{
		{Upstream: "lab2", Tool: "scan_tcp"}: scanP,
	}
	gCross := makeScanGrant(t, scanP, []string{"192.168.56.10/32"}, []string{"80"})
	gCross.Tool.Upstream = "lab2"
	if _, err := (ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{gCross},
		NotAfter: exp,
	}).Normalize(crossUpstreamLookup); err == nil {
		t.Fatal("Normalize must reject cross-upstream profile substitution (lab vs lab2)")
	}

	// Contract-digest and profile-digest mismatches against valid ProfileMap rejected.
	gBadContract := makeScanGrant(t, scanLab2, []string{"192.168.56.10/32"}, []string{"80"})
	gBadContract.Contract = scanP.Contract // wrong contract (from lab instead of lab2)
	if _, err := (ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{gBadContract},
		NotAfter: exp,
	}).Normalize(bothPM); err == nil {
		t.Fatal("Normalize must reject contract digest mismatch")
	}
	gBadProfile := makeScanGrant(t, scanLab2, []string{"192.168.56.10/32"}, []string{"80"})
	gBadProfile.Profile, _ = scanP.Digest()
	if _, err := (ScopeV2{
		Version:  2,
		Audience: testScopeV2Audience,
		Grants:   []Grant{gBadProfile},
		NotAfter: exp,
	}).Normalize(bothPM); err == nil {
		t.Fatal("Normalize must reject profile digest mismatch")
	}
}

// TestProfileMapMutationIsolation (F6 regression): mutating input profiles after
// NewProfileMap or mutating retrieved profiles/accessors cannot affect stored profiles.
func TestProfileMapMutationIsolation(t *testing.T) {
	maxLen := 32
	minVal := int64(1)
	maxVal := int64(10)
	schema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"owner": {"type": "string"},
			"repo": {"type": "string"},
			"path": {"type": "string"},
			"mode": {"type": "string"},
			"limit": {"type": "integer"}
		},
		"required": ["owner", "repo", "path"]
	}`)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "github", Name: "list_files"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":  {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"mode":  {Bind: "passthrough", Type: "string", MaxLen: &maxLen, Enum: []string{"fast", "full"}},
			"limit": {Bind: "passthrough", Type: "int", Min: &minVal, Max: &maxVal},
		},
		Composites: map[string]profile.CompositeSpec{
			"repo": {Primitive: "repo", Fields: []string{"owner", "repo"}, Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "List files", Fields: []string{"repo", "path"}},
	}, schema)

	origDigest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pm, err := NewProfileMap(p)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate input p after registration.
	*p.Arguments["mode"].MaxLen = 999
	p.Arguments["mode"].Enum[0] = "evil"
	*p.Arguments["limit"].Max = 999
	p.Composites["repo"].Fields[0] = "evil"
	p.Card.Fields[0] = "evil"
	p.Tool.Name = "hacked"

	key := ToolKey{Upstream: "github", Tool: "list_files"}
	got, ok := pm.Lookup(key)
	if !ok || !got.Verified() {
		t.Fatal("ProfileMap must remain intact and Verified after input mutation")
	}
	if d, err := got.Digest(); err != nil || d != origDigest {
		t.Fatalf("stored profile digest changed: %q (%v), want %q", d, err, origDigest)
	}

	// Mutate retrieved copy and its accessor returns.
	*got.Arguments["mode"].MaxLen = 1
	got.Arguments["mode"].Enum[0] = "mutated"
	got.Composites["repo"].Fields[1] = "mutated"
	got.Card.Fields[1] = "mutated"
	cf := got.ConstrainedFields()
	cf["path"] = "cidr"
	scf := got.SortedConstrainedFields()
	scf[0] = "mutated"

	got2, ok := pm.Lookup(key)
	if !ok || !got2.Verified() {
		t.Fatal("ProfileMap must remain intact after mutating Lookup result")
	}
	if d, err := got2.Digest(); err != nil || d != origDigest {
		t.Fatalf("second Lookup digest changed: %q (%v), want %q", d, err, origDigest)
	}
}
