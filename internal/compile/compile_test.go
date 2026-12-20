package compile_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
)

type fakeProfileLookup map[policy.ToolKey]*profile.Profile

func (f fakeProfileLookup) Lookup(key policy.ToolKey) (*profile.Profile, bool) {
	p, ok := f[key]
	return p, ok && p != nil
}

var updateGolden = flag.Bool("update-golden", false, "regenerate golden datalog fixtures")

const testAudience = "scopelock-lab-gateway"

var (
	fixedNow = time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	fixedExp = time.Date(2026, 12, 16, 14, 30, 0, 0, time.UTC)
)

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(42 + i)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

func loadLabProfiles(t *testing.T) (*policy.ProfileMap, *profile.Profile, *profile.Profile) {
	t.Helper()
	scanP, artP := profiletest.LoadLabProfiles(t, "../..")
	pm, err := policy.NewProfileMap(scanP, artP)
	if err != nil {
		t.Fatal(err)
	}
	return pm, scanP, artP
}

func grantFor(t *testing.T, p *profile.Profile, constraints map[string]policy.Constraint) policy.Grant {
	t.Helper()
	d, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return policy.Grant{
		Tool:        policy.ToolKey{Upstream: p.Tool.Upstream, Tool: p.Tool.Name},
		Contract:    p.Contract,
		Profile:     d,
		Constraints: constraints,
	}
}

func issueToken(t *testing.T, priv ed25519.PrivateKey, scope policy.ScopeV2, profiles policy.ProfileLookup) *biscuit.Biscuit {
	t.Helper()
	cb, err := compile.Authority(scope, testAudience, profiles)
	if err != nil {
		t.Fatalf("compile.Authority: %v", err)
	}
	blk, err := cb.ToBiscuit()
	if err != nil {
		t.Fatalf("ToBiscuit: %v", err)
	}
	builder := biscuit.NewBuilder(priv)
	if err := builder.AddBlock(blk); err != nil {
		t.Fatalf("AddBlock: %v", err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return tok
}

func attenuateToken(t *testing.T, parent *biscuit.Biscuit, childScope policy.ScopeV2, profiles policy.ProfileLookup) *biscuit.Biscuit {
	t.Helper()
	cb, err := compile.Attenuation(childScope, testAudience, profiles)
	if err != nil {
		t.Fatalf("compile.Attenuation: %v", err)
	}
	blk, err := cb.ToBiscuit()
	if err != nil {
		t.Fatalf("ToBiscuit: %v", err)
	}
	bb := parent.CreateBlock()
	if err := bb.AddBlock(blk); err != nil {
		t.Fatalf("AddBlock: %v", err)
	}
	child, err := parent.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	return child
}

func authorizeCall(t *testing.T, pub ed25519.PublicKey, tok *biscuit.Biscuit, p *profile.Profile, rawArgs string, opts ...func(*compile.AmbientRequest)) error {
	t.Helper()
	ext, err := p.Extract(json.RawMessage(rawArgs))
	if err != nil {
		t.Fatalf("Extract(%s): %v", rawArgs, err)
	}
	req := compile.AmbientRequest{
		Profile:   p,
		Extracted: ext,
		Contract:  p.Contract,
		Now:       fixedNow,
		Audience:  testAudience,
		Depth:     tok.BlockCount(),
	}
	for _, fn := range opts {
		fn(&req)
	}
	facts, err := compile.AmbientFacts(req)
	if err != nil {
		t.Fatalf("AmbientFacts: %v", err)
	}
	a, err := tok.Authorizer(pub, biscuit.WithWorldOptions(
		datalog.WithMaxDuration(100*time.Millisecond),
		datalog.WithMaxFacts(256),
		datalog.WithMaxIterations(64),
	))
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	for _, f := range facts {
		a.AddFact(f)
	}
	pol, err := parser.FromStringPolicy(compile.AllowPolicySource)
	if err != nil {
		t.Fatalf("AllowPolicy: %v", err)
	}
	a.AddPolicy(pol)
	return a.Authorize()
}

func TestGoldenDatalogStableOver100Runs(t *testing.T) {
	pm, scanP, artP := loadLabProfiles(t)
	maxDepth := 2

	cases := []struct {
		name   string
		golden string
		build  func(run int) (compile.CompiledBlock, error)
	}{
		{
			name:   "lab_scan_tcp",
			golden: filepath.Join("testdata", "lab_scan_tcp.golden"),
			build: func(run int) (compile.CompiledBlock, error) {
				// Alternate input ordering across runs to prove canonical stability.
				ports := []string{"443", "80", "22", "8080"}
				nets := []string{"192.168.56.110/24", "10.0.0.5"}
				if run%2 == 1 {
					ports = []string{"22", "8080", "80", "443", "80"}
					nets = []string{"10.0.0.5/32", "192.168.56.0/24"}
				}
				sc := policy.ScopeV2{
					Version:  2,
					Audience: testAudience,
					Grants: []policy.Grant{grantFor(t, scanP, map[string]policy.Constraint{
						"target": {Primitive: "cidr", Values: nets},
						"ports":  {Primitive: "int_set", Values: ports},
					})},
					NotAfter: fixedExp,
				}
				return compile.Authority(sc, testAudience, pm)
			},
		},
		{
			name:   "lab_read_lab_artifact",
			golden: filepath.Join("testdata", "lab_read_lab_artifact.golden"),
			build: func(run int) (compile.CompiledBlock, error) {
				arts := []string{"web-access-01", "auth-log-01"}
				if run%2 == 1 {
					arts = []string{"auth-log-01", "web-access-01", "auth-log-01"}
				}
				sc := policy.ScopeV2{
					Version:  2,
					Audience: testAudience,
					Grants: []policy.Grant{grantFor(t, artP, map[string]policy.Constraint{
						"artifact_id": {Primitive: "id_set", Values: arts},
					})},
					NotAfter: fixedExp,
				}
				return compile.Authority(sc, testAudience, pm)
			},
		},
		{
			name:   "lab_combined_with_scalars",
			golden: filepath.Join("testdata", "lab_combined.golden"),
			build: func(run int) (compile.CompiledBlock, error) {
				gScan := grantFor(t, scanP, map[string]policy.Constraint{
					"target": {Primitive: "cidr", Values: []string{"192.168.56.0/24"}},
					"ports":  {Primitive: "int_set", Values: []string{"80", "443"}},
				})
				gArt := grantFor(t, artP, map[string]policy.Constraint{
					"artifact_id": {Primitive: "id_set", Values: []string{"auth-log-01"}},
				})
				grants := []policy.Grant{gScan, gArt}
				if run%2 == 1 {
					grants = []policy.Grant{gArt, gScan}
				}
				sc := policy.ScopeV2{
					Version:            2,
					Audience:           testAudience,
					Grants:             grants,
					NotAfter:           fixedExp,
					ContextID:          "mission-42",
					AllowedRole:        policy.RoleWorker,
					MaxDelegationDepth: &maxDepth,
				}
				return compile.Authority(sc, testAudience, pm)
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			first, err := tc.build(0)
			if err != nil {
				t.Fatalf("run 0: %v", err)
			}
			// Verify the compiled block parses cleanly into a real Biscuit block.
			if _, err := first.ToBiscuit(); err != nil {
				t.Fatalf("ToBiscuit: %v", err)
			}
			rendered := first.RenderGolden()

			for run := 1; run < 100; run++ {
				cb, err := tc.build(run)
				if err != nil {
					t.Fatalf("run %d: %v", run, err)
				}
				if got := cb.RenderGolden(); got != rendered {
					t.Fatalf("non-deterministic compilation on run %d:\nwant:\n%s\ngot:\n%s", run, rendered, got)
				}
			}

			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(tc.golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.golden, []byte(rendered), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}

			wantBytes, err := os.ReadFile(tc.golden)
			if err != nil {
				t.Fatalf("read golden %s: %v", tc.golden, err)
			}
			if string(wantBytes) != rendered {
				t.Fatalf("golden mismatch for %s:\n--- want ---\n%s\n--- got ---\n%s", tc.golden, string(wantBytes), rendered)
			}
		})
	}
}

func TestBiscuitSingleGrantRoundTrip(t *testing.T) {
	pub, priv := testKeys(t)
	pm, scanP, artP := loadLabProfiles(t)
	maxDepth := 1

	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{
			grantFor(t, scanP, map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.0/24", "fd00::/64"}},
				"ports":  {Primitive: "int_set", Values: []string{"80", "443"}},
			}),
		},
		NotAfter:           fixedExp,
		ContextID:          "ctx-1",
		AllowedRole:        policy.RoleWorker,
		MaxDelegationDepth: &maxDepth,
	}
	tok := issueToken(t, priv, sc, pm)

	withCtx := func(r *compile.AmbientRequest) {
		r.ContextID = "ctx-1"
		r.CallerRole = policy.RoleWorker
	}

	// Allowed IPv4 and IPv6 calls succeed.
	if err := authorizeCall(t, pub, tok, scanP, `{"target":"192.168.56.110","ports":[80,443]}`, withCtx); err != nil {
		t.Fatalf("expected IPv4 allow, got %v", err)
	}
	if err := authorizeCall(t, pub, tok, scanP, `{"target":"fd00::1","ports":[443]}`, withCtx); err != nil {
		t.Fatalf("expected IPv6 allow (129 facts), got %v", err)
	}

	// Out-of-scope target, port, ungranted tool, wrong contract, wrong audience, expired, wrong context/role/depth all deny.
	denials := map[string]struct {
		prof *profile.Profile
		args string
		mod  func(*compile.AmbientRequest)
	}{
		"wrong target":   {scanP, `{"target":"10.0.0.1","ports":[80]}`, withCtx},
		"wrong port":     {scanP, `{"target":"192.168.56.110","ports":[22]}`, withCtx},
		"mixed ports":    {scanP, `{"target":"192.168.56.110","ports":[80,22]}`, withCtx},
		"ungranted tool": {artP, `{"artifact_id":"auth-log-01"}`, withCtx},
		"contract drift": {scanP, `{"target":"192.168.56.110","ports":[80]}`, func(r *compile.AmbientRequest) {
			withCtx(r)
			r.Contract = "sha256:" + strings.Repeat("f", 64)
		}},
		"wrong audience": {scanP, `{"target":"192.168.56.110","ports":[80]}`, func(r *compile.AmbientRequest) {
			withCtx(r)
			r.Audience = "other-gateway"
		}},
		"expired": {scanP, `{"target":"192.168.56.110","ports":[80]}`, func(r *compile.AmbientRequest) {
			withCtx(r)
			r.Now = fixedExp.Add(time.Second)
		}},
		"wrong context": {scanP, `{"target":"192.168.56.110","ports":[80]}`, func(r *compile.AmbientRequest) {
			r.ContextID = "ctx-2"
			r.CallerRole = policy.RoleWorker
		}},
		"wrong role": {scanP, `{"target":"192.168.56.110","ports":[80]}`, func(r *compile.AmbientRequest) {
			r.ContextID = "ctx-1"
			r.CallerRole = policy.RoleOrchestrator
		}},
		"depth exceeded": {scanP, `{"target":"192.168.56.110","ports":[80]}`, func(r *compile.AmbientRequest) {
			withCtx(r)
			r.Depth = 2
		}},
	}
	for name, tc := range denials {
		if err := authorizeCall(t, pub, tok, tc.prof, tc.args, tc.mod); err == nil {
			t.Errorf("%s: expected denial, got allow", name)
		}
	}
}

// TestBiscuitGrantsNeverCombine verifies Invariant 1:
// grant1 A:{80} + grant2 B:{443} allows A:80 and B:443, and MUST deny A:443, B:80, and A:[80,443].
func TestBiscuitGrantsNeverCombine(t *testing.T) {
	pub, priv := testKeys(t)
	pm, scanP, _ := loadLabProfiles(t)

	const hostA = "192.168.56.10"
	const hostB = "192.168.56.20"

	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{
			grantFor(t, scanP, map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{hostA + "/32"}},
				"ports":  {Primitive: "int_set", Values: []string{"80"}},
			}),
			grantFor(t, scanP, map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{hostB + "/32"}},
				"ports":  {Primitive: "int_set", Values: []string{"443"}},
			}),
		},
		NotAfter: fixedExp,
	}
	tok := issueToken(t, priv, sc, pm)

	// Allowed: single grant covers every field.
	if err := authorizeCall(t, pub, tok, scanP, `{"target":"`+hostA+`","ports":[80]}`); err != nil {
		t.Fatalf("A:80 must be allowed, got %v", err)
	}
	if err := authorizeCall(t, pub, tok, scanP, `{"target":"`+hostB+`","ports":[443]}`); err != nil {
		t.Fatalf("B:443 must be allowed, got %v", err)
	}

	// Denied: cross-product combinations across grants MUST fail.
	mustDeny := []struct {
		name string
		args string
	}{
		{"A:443", `{"target":"` + hostA + `","ports":[443]}`},
		{"B:80", `{"target":"` + hostB + `","ports":[80]}`},
		{"A:[80,443]", `{"target":"` + hostA + `","ports":[80,443]}`},
		{"B:[80,443]", `{"target":"` + hostB + `","ports":[80,443]}`},
	}
	for _, tc := range mustDeny {
		if err := authorizeCall(t, pub, tok, scanP, tc.args); err == nil {
			t.Errorf("%s MUST be denied (grants must never combine)", tc.name)
		}
	}
}

func makeGitHubProfile(t *testing.T) *profile.Profile {
	t.Helper()
	schema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"owner": {"type": "string"},
			"repo": {"type": "string"},
			"path": {"type": "string"},
			"ref": {"type": "string"}
		},
		"required": ["owner", "repo", "path"]
	}`)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "github", Name: "get_file_contents"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"ref":  {Bind: "constrained", Primitive: "git_ref", Required: false},
		},
		Composites: map[string]profile.CompositeSpec{
			"repo": {Primitive: "repo", Fields: []string{"owner", "repo"}, Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 262144},
		Card:   profile.CardSpec{Verb: "Read repository file", Fields: []string{"repo", "path", "ref"}},
	}, schema)
	return p
}

// TestBiscuitRepoDisjunctionStaysIsolatedPerGrant checks that when a grant has
// both exact and owner/* repo values, its internal disjunction never leaks
// constraints into another grant.
func TestBiscuitRepoDisjunctionStaysIsolatedPerGrant(t *testing.T) {
	pub, priv := testKeys(t)
	ghP := makeGitHubProfile(t)
	pm, err := policy.NewProfileMap(ghP)
	if err != nil {
		t.Fatal(err)
	}

	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{
			grantFor(t, ghP, map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/*", "gamma/one"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
				"ref":  {Primitive: "git_ref", Values: []string{"default"}},
			}),
			grantFor(t, ghP, map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"beta/app"}},
				"path": {Primitive: "path_prefix", Values: []string{"src"}},
				"ref":  {Primitive: "git_ref", Values: []string{"refs/heads/main"}},
			}),
		},
		NotAfter: fixedExp,
	}
	tok := issueToken(t, priv, sc, pm)

	allow := []string{
		`{"owner":"acme","repo":"anything","path":"docs/readme.md"}`,
		`{"owner":"gamma","repo":"one","path":"docs"}`,
		`{"owner":"beta","repo":"app","path":"src/main.go","ref":"refs/heads/main"}`,
	}
	for _, args := range allow {
		if err := authorizeCall(t, pub, tok, ghP, args); err != nil {
			t.Errorf("expected allow for %s, got %v", args, err)
		}
	}
	deny := []string{
		`{"owner":"acme","repo":"anything","path":"src/main.go","ref":"refs/heads/main"}`,
		`{"owner":"gamma","repo":"one","path":"src/main.go","ref":"refs/heads/main"}`,
		`{"owner":"beta","repo":"app","path":"docs/readme.md"}`,
		`{"owner":"acme","repo":"anything","path":"docs/readme.md","ref":"refs/heads/main"}`,
		`{"owner":"gamma","repo":"two","path":"docs/readme.md"}`,
	}
	for _, args := range deny {
		if err := authorizeCall(t, pub, tok, ghP, args); err == nil {
			t.Errorf("expected deny for %s, got allow", args)
		}
	}
}

// TestAttenuationNarrowingEveryPrimitive verifies monotonic attenuation:
//   - child grants allow requests inside child;
//   - child grants deny requests inside parent but outside child;
//   - a bogus wider attenuation block STILL cannot authorize anything outside parent.
func TestAttenuationNarrowingEveryPrimitive(t *testing.T) {
	pub, priv := testKeys(t)
	_, scanP, artP := loadLabProfiles(t)
	ghP := makeGitHubProfile(t)
	fetchP, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "web", Name: "fetch"},
		Effect:         "read",
		Arguments:      map[string]profile.ArgSpec{"url": {Bind: "constrained", Primitive: "url_prefix", Required: true}},
		Output:         profile.OutputSpec{MaxBytes: 1024},
		Card:           profile.CardSpec{Verb: "Fetch", Fields: []string{"url"}},
	}, json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","format":"uri","minLength":1}},"required":["url"]}`))
	pm, err := policy.NewProfileMap(scanP, artP, ghP, fetchP)
	if err != nil {
		t.Fatal(err)
	}

	const sha1 = "0123456789abcdef0123456789abcdef01234567"
	const sha2 = "fedcba9876543210fedcba9876543210fedcba98"

	cases := []struct {
		name              string
		prof              *profile.Profile
		parentConstraints map[string]policy.Constraint
		childConstraints  map[string]policy.Constraint
		wideConstraints   map[string]policy.Constraint
		allowChild        []string
		denyChildInParent []string
		denyParentOutside []string
	}{
		{
			name: "cidr",
			prof: scanP,
			parentConstraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.0/24"}},
				"ports":  {Primitive: "int_set", Values: []string{"80"}},
			},
			childConstraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.110/32"}},
				"ports":  {Primitive: "int_set", Values: []string{"80"}},
			},
			wideConstraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"10.0.0.0/8"}},
				"ports":  {Primitive: "int_set", Values: []string{"80"}},
			},
			allowChild:        []string{`{"target":"192.168.56.110","ports":[80]}`},
			denyChildInParent: []string{`{"target":"192.168.56.111","ports":[80]}`},
			denyParentOutside: []string{`{"target":"10.0.0.1","ports":[80]}`},
		},
		{
			name: "int_set",
			prof: scanP,
			parentConstraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.110/32"}},
				"ports":  {Primitive: "int_set", Values: []string{"22", "80", "443", "8080"}},
			},
			childConstraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.110/32"}},
				"ports":  {Primitive: "int_set", Values: []string{"80", "443"}},
			},
			wideConstraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.110/32"}},
				"ports":  {Primitive: "int_set", Values: []string{"80", "9000"}},
			},
			allowChild:        []string{`{"target":"192.168.56.110","ports":[80,443]}`},
			denyChildInParent: []string{`{"target":"192.168.56.110","ports":[22]}`, `{"target":"192.168.56.110","ports":[80,8080]}`},
			denyParentOutside: []string{`{"target":"192.168.56.110","ports":[9000]}`},
		},
		{
			name: "id_set",
			prof: artP,
			parentConstraints: map[string]policy.Constraint{
				"artifact_id": {Primitive: "id_set", Values: []string{"auth-log-01", "web-access-01"}},
			},
			childConstraints: map[string]policy.Constraint{
				"artifact_id": {Primitive: "id_set", Values: []string{"auth-log-01"}},
			},
			wideConstraints: map[string]policy.Constraint{
				"artifact_id": {Primitive: "id_set", Values: []string{"auth-log-01", "secret-keys"}},
			},
			allowChild:        []string{`{"artifact_id":"auth-log-01"}`},
			denyChildInParent: []string{`{"artifact_id":"web-access-01"}`},
			denyParentOutside: []string{`{"artifact_id":"secret-keys"}`},
		},
		{
			name: "repo",
			prof: ghP,
			parentConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/*", "beta/tools"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
				"ref":  {Primitive: "git_ref", Values: []string{"default"}},
			},
			childConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/site"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
				"ref":  {Primitive: "git_ref", Values: []string{"default"}},
			},
			wideConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"evil/*"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
				"ref":  {Primitive: "git_ref", Values: []string{"default"}},
			},
			allowChild: []string{`{"owner":"acme","repo":"site","path":"docs/index.md"}`},
			denyChildInParent: []string{
				`{"owner":"acme","repo":"other","path":"docs/index.md"}`,
				`{"owner":"beta","repo":"tools","path":"docs/index.md"}`,
			},
			denyParentOutside: []string{`{"owner":"evil","repo":"secret","path":"docs/index.md"}`},
		},
		{
			name: "path_prefix",
			prof: ghP,
			parentConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/site"}},
				"path": {Primitive: "path_prefix", Values: []string{""}},
				"ref":  {Primitive: "git_ref", Values: []string{"default"}},
			},
			childConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/site"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs/api"}},
				"ref":  {Primitive: "git_ref", Values: []string{"default"}},
			},
			wideConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/site"}},
				"path": {Primitive: "path_prefix", Values: []string{""}},
				"ref":  {Primitive: "git_ref", Values: []string{"default"}},
			},
			allowChild: []string{
				`{"owner":"acme","repo":"site","path":"docs/api"}`,
				`{"owner":"acme","repo":"site","path":"docs/api/v1.md"}`,
			},
			denyChildInParent: []string{
				`{"owner":"acme","repo":"site","path":""}`,
				`{"owner":"acme","repo":"site","path":"docs"}`,
				`{"owner":"acme","repo":"site","path":"docs/api2/v1.md"}`,
				`{"owner":"acme","repo":"site","path":"src/main.go"}`,
			},
			denyParentOutside: []string{},
		},
		{
			name: "url_prefix",
			prof: fetchP,
			parentConstraints: map[string]policy.Constraint{
				"url": {Primitive: "url_prefix", Values: []string{"https://docs.lab.invalid/api"}},
			},
			childConstraints: map[string]policy.Constraint{
				"url": {Primitive: "url_prefix", Values: []string{"https://docs.lab.invalid/api/v1/"}},
			},
			wideConstraints: map[string]policy.Constraint{
				"url": {Primitive: "url_prefix", Values: []string{"https://docs.lab.invalid/"}},
			},
			allowChild:        []string{`{"url":"https://docs.lab.invalid:443/api/v1/page?q=a%2Fb"}`},
			denyChildInParent: []string{`{"url":"https://docs.lab.invalid/api/v1"}`, `{"url":"https://docs.lab.invalid/api/v2/"}`},
			denyParentOutside: []string{`{"url":"https://docs.lab.invalid/apiX"}`, `{"url":"https://docs.lab.invalid:444/api/v1/"}`},
		},
		{
			name: "git_ref",
			prof: ghP,
			parentConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/site"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
				"ref":  {Primitive: "git_ref", Values: []string{"default", "refs/heads/main", sha1}},
			},
			childConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/site"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
				"ref":  {Primitive: "git_ref", Values: []string{"refs/heads/main"}},
			},
			wideConstraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: []string{"acme/site"}},
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
				"ref":  {Primitive: "git_ref", Values: []string{"refs/heads/main", sha2}},
			},
			allowChild: []string{`{"owner":"acme","repo":"site","path":"docs/a.md","ref":"refs/heads/main"}`},
			denyChildInParent: []string{
				`{"owner":"acme","repo":"site","path":"docs/a.md"}`,
				`{"owner":"acme","repo":"site","path":"docs/a.md","ref":"` + sha1 + `"}`,
			},
			denyParentOutside: []string{`{"owner":"acme","repo":"site","path":"docs/a.md","ref":"` + sha2 + `"}`},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			parentScope := policy.ScopeV2{
				Version:  2,
				Audience: testAudience,
				Grants:   []policy.Grant{grantFor(t, tc.prof, tc.parentConstraints)},
				NotAfter: fixedExp,
			}
			childScope := policy.ScopeV2{
				Version:  2,
				Audience: testAudience,
				Grants:   []policy.Grant{grantFor(t, tc.prof, tc.childConstraints)},
				NotAfter: fixedExp.Add(-5 * time.Minute),
			}
			wideScope := policy.ScopeV2{
				Version:  2,
				Audience: testAudience,
				Grants:   []policy.Grant{grantFor(t, tc.prof, tc.wideConstraints)},
				NotAfter: fixedExp.Add(time.Hour),
			}

			if !childScope.SubsetOf(parentScope) {
				t.Fatalf("expected childScope.SubsetOf(parentScope) == true")
			}

			rootTok := issueToken(t, priv, parentScope, pm)
			childTok := attenuateToken(t, rootTok, childScope, pm)

			// Confirm parent allowed denyChildInParent before attenuation.
			for _, args := range tc.denyChildInParent {
				if err := authorizeCall(t, pub, rootTok, tc.prof, args); err != nil {
					t.Fatalf("parent should allow %s before attenuation, got %v", args, err)
				}
			}

			// Child allows narrowed set.
			for _, args := range tc.allowChild {
				if err := authorizeCall(t, pub, childTok, tc.prof, args); err != nil {
					t.Fatalf("child should allow %s, got %v", args, err)
				}
			}
			// Child denies everything outside child (even inside parent).
			for _, args := range tc.denyChildInParent {
				if err := authorizeCall(t, pub, childTok, tc.prof, args); err == nil {
					t.Fatalf("child MUST deny %s", args)
				}
			}
			// Child enforces its shorter expiry.
			if len(tc.allowChild) > 0 {
				if err := authorizeCall(t, pub, childTok, tc.prof, tc.allowChild[0], func(r *compile.AmbientRequest) {
					r.Now = fixedExp.Add(-time.Minute) // before parent exp, after child exp
				}); err == nil {
					t.Fatal("child MUST deny after child expiry even before parent expiry")
				}
			}

			// Hostile widening attenuation STILL cannot bypass parent's checks.
			wideTok := attenuateToken(t, rootTok, wideScope, pm)
			for _, args := range tc.denyParentOutside {
				if err := authorizeCall(t, pub, wideTok, tc.prof, args); err == nil {
					t.Fatalf("widened child MUST still deny %s outside parent", args)
				}
			}
		})
	}
}

func TestFactBudgetRejectionInCompile(t *testing.T) {
	// Profile exceeding 200 facts (two CIDR fields = 9 + 129 + 129 = 267) must be
	// rejected by profile validation, ProfileMap, Authority compilation, and AmbientFacts.
	badProf := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "over_budget"},
		Contract:       "sha256:" + strings.Repeat("9", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"src": {Bind: "constrained", Primitive: "cidr", Required: true},
			"dst": {Bind: "constrained", Primitive: "cidr", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Over budget", Fields: []string{"src", "dst"}},
	}
	if err := badProf.Validate(); err == nil {
		t.Fatal("over-budget profile must fail Validate")
	}
	if _, err := policy.NewProfileMap(badProf); err == nil {
		t.Fatal("over-budget profile must fail NewProfileMap")
	}
	// Even if a custom ProfileLookup returns an over-budget profile, compile.Authority must fail closed.
	forcedLookup := fakeProfileLookup{
		{Upstream: "lab", Tool: "over_budget"}: badProf,
	}
	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{{
			Tool:     policy.ToolKey{Upstream: "lab", Tool: "over_budget"},
			Contract: badProf.Contract,
			Profile:  "sha256:" + strings.Repeat("8", 64),
			Constraints: map[string]policy.Constraint{
				"src": {Primitive: "cidr", Values: []string{"10.0.0.0/8"}},
				"dst": {Primitive: "cidr", Values: []string{"10.0.0.0/8"}},
			},
		}},
		NotAfter: fixedExp,
	}
	if _, err := compile.Authority(sc, testAudience, forcedLookup); err == nil {
		t.Fatal("compile.Authority must reject over-budget profile")
	}
	if _, err := compile.AmbientFacts(compile.AmbientRequest{
		Profile:   badProf,
		Extracted: &profile.ExtractedArgs{},
		Contract:  badProf.Contract,
		Now:       fixedNow,
		Audience:  testAudience,
		Depth:     0,
	}); err == nil {
		t.Fatal("compile.AmbientFacts must reject over-budget profile")
	}
}

func TestTwoFieldsSamePrimitiveNoVarCollision(t *testing.T) {
	pub, priv := testKeys(t)
	schema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"src_id": {"type": "string"},
			"dst_id": {"type": "string"}
		},
		"required": ["src_id", "dst_id"]
	}`)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "copy_artifact"},
		Effect:         "write",
		Arguments: map[string]profile.ArgSpec{
			"src_id": {Bind: "constrained", Primitive: "id_set", Required: true},
			"dst_id": {Bind: "constrained", Primitive: "id_set", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Copy artifact", Fields: []string{"src_id", "dst_id"}},
	}, schema)
	pm, err := policy.NewProfileMap(p)
	if err != nil {
		t.Fatal(err)
	}
	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, p, map[string]policy.Constraint{
			"src_id": {Primitive: "id_set", Values: []string{"src-1"}},
			"dst_id": {Primitive: "id_set", Values: []string{"dst-2"}},
		})},
		NotAfter: fixedExp,
	}
	tok := issueToken(t, priv, sc, pm)

	if err := authorizeCall(t, pub, tok, p, `{"src_id":"src-1","dst_id":"dst-2"}`); err != nil {
		t.Fatalf("distinct values on two id_set fields must be allowed, got %v", err)
	}
	if err := authorizeCall(t, pub, tok, p, `{"src_id":"dst-2","dst_id":"src-1"}`); err == nil {
		t.Fatal("swapped field values must be denied")
	}
}

func TestHolderForgedFactsCannotSatisfyAuthorityChecks(t *testing.T) {
	pub, priv := testKeys(t)
	pm, scanP, artP := loadLabProfiles(t)

	// Root grants ONLY scan_tcp on 192.168.56.10:80.
	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, scanP, map[string]policy.Constraint{
			"target": {Primitive: "cidr", Values: []string{"192.168.56.10/32"}},
			"ports":  {Primitive: "int_set", Values: []string{"80"}},
		})},
		NotAfter: fixedExp,
	}
	rootTok := issueToken(t, priv, sc, pm)

	// Malicious holder appends an attenuation block forging arg_net, arg_ints, and right.
	forgedBlk, err := parser.FromStringBlock(`
		right("lab/read_lab_artifact");
		arg_net("target", "192.168.56.10/32");
		arg_ints("ports", [80]);
		check if true;
	`)
	if err != nil {
		t.Fatal(err)
	}
	bb := rootTok.CreateBlock()
	if err := bb.AddBlock(forgedBlk); err != nil {
		t.Fatal(err)
	}
	forgedTok, err := rootTok.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatal(err)
	}

	// Forged facts MUST NOT allow an out-of-scope target/port or ungranted tool.
	if err := authorizeCall(t, pub, forgedTok, scanP, `{"target":"10.0.0.1","ports":[443]}`); err == nil {
		t.Fatal("forged holder facts bypassed authority scope check")
	}
	if err := authorizeCall(t, pub, forgedTok, artP, `{"artifact_id":"auth-log-01"}`); err == nil {
		t.Fatal("forged holder right() fact bypassed authority allow policy")
	}
}

// TestCollisionProofParameterAndVariableNames (Item 6 regression): fields named
// "r", "r_owner", "op", "contract", and "profile" must never collide with grant
// metadata parameters (g0_op, g0_contract, g0_profile) or repo wildcard params.
func TestCollisionProofParameterAndVariableNames(t *testing.T) {
	pub, priv := testKeys(t)
	schema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"owner": {"type": "string"},
			"repo": {"type": "string"},
			"r_owner": {"type": "string"},
			"op": {"type": "string"},
			"contract": {"type": "string"},
			"profile": {"type": "string"}
		},
		"required": ["owner", "repo", "r_owner", "op", "contract", "profile"]
	}`)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "tricky_names"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"r_owner":  {Bind: "constrained", Primitive: "id_set", Required: true},
			"op":       {Bind: "constrained", Primitive: "id_set", Required: true},
			"contract": {Bind: "constrained", Primitive: "id_set", Required: true},
			"profile":  {Bind: "constrained", Primitive: "id_set", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{
			"r": {Primitive: "repo", Fields: []string{"owner", "repo"}, Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 1024},
		Card:   profile.CardSpec{Verb: "Tricky names", Fields: []string{"r", "r_owner", "op", "contract", "profile"}},
	}, schema)
	pm, err := policy.NewProfileMap(p)
	if err != nil {
		t.Fatal(err)
	}
	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, p, map[string]policy.Constraint{
			"r":        {Primitive: "repo", Values: []string{"acme/*", "beta/app"}},
			"r_owner":  {Primitive: "id_set", Values: []string{"owner-1"}},
			"op":       {Primitive: "id_set", Values: []string{"op-1"}},
			"contract": {Primitive: "id_set", Values: []string{"contract-1"}},
			"profile":  {Primitive: "id_set", Values: []string{"profile-1"}},
		})},
		NotAfter: fixedExp,
	}
	tok := issueToken(t, priv, sc, pm)

	// Allowed: both wildcard and exact branches of "r", with matching tricky field values.
	for _, args := range []string{
		`{"owner":"acme","repo":"any","r_owner":"owner-1","op":"op-1","contract":"contract-1","profile":"profile-1"}`,
		`{"owner":"beta","repo":"app","r_owner":"owner-1","op":"op-1","contract":"contract-1","profile":"profile-1"}`,
	} {
		if err := authorizeCall(t, pub, tok, p, args); err != nil {
			t.Fatalf("expected allow for %s, got %v", args, err)
		}
	}
	// Denied: wrong value on any single one of the 5 fields.
	for _, args := range []string{
		`{"owner":"evil","repo":"app","r_owner":"owner-1","op":"op-1","contract":"contract-1","profile":"profile-1"}`,
		`{"owner":"acme","repo":"any","r_owner":"owner-2","op":"op-1","contract":"contract-1","profile":"profile-1"}`,
		`{"owner":"acme","repo":"any","r_owner":"owner-1","op":"op-2","contract":"contract-1","profile":"profile-1"}`,
		`{"owner":"acme","repo":"any","r_owner":"owner-1","op":"op-1","contract":"contract-2","profile":"profile-1"}`,
		`{"owner":"acme","repo":"any","r_owner":"owner-1","op":"op-1","contract":"contract-1","profile":"profile-2"}`,
	} {
		if err := authorizeCall(t, pub, tok, p, args); err == nil {
			t.Fatalf("expected deny for %s, got allow", args)
		}
	}
}

// TestAuthorityRejectsAudienceMismatch (Item 7 regression): signing audience
// must match the Audience bound into ScopeV2.Digest().
func TestAuthorityRejectsAudienceMismatch(t *testing.T) {
	pm, scanP, _ := loadLabProfiles(t)
	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, scanP, map[string]policy.Constraint{
			"target": {Primitive: "cidr", Values: []string{"192.168.56.10/32"}},
			"ports":  {Primitive: "int_set", Values: []string{"80"}},
		})},
		NotAfter: fixedExp,
	}
	if _, err := compile.Authority(sc, "different-gateway", pm); err == nil {
		t.Fatal("compile.Authority must reject mismatch between scope.Audience and signing audience")
	}
}

// TestAmbientFactsRejectsExtractedProfileDigestMismatch (Item 8 regression):
// compile.AmbientFacts must fail closed if ExtractedArgs.ProfileDigest does not
// match req.Profile.Digest().
func TestAmbientFactsRejectsExtractedProfileDigestMismatch(t *testing.T) {
	_, scanP, artP := loadLabProfiles(t)
	extArt, err := artP.Extract(json.RawMessage(`{"artifact_id":"auth-log-01"}`))
	if err != nil {
		t.Fatal(err)
	}
	// ExtractedArgs from read_lab_artifact passed with scan_tcp profile -> MUST fail.
	if _, err := compile.AmbientFacts(compile.AmbientRequest{
		Profile:   scanP,
		Extracted: extArt,
		Contract:  scanP.Contract,
		Now:       fixedNow,
		Audience:  testAudience,
		Depth:     0,
	}); err == nil {
		t.Fatal("AmbientFacts must reject ExtractedArgs from a different profile")
	}
	// Tampered ProfileDigest -> MUST fail.
	extScan, err := scanP.Extract(json.RawMessage(`{"target":"192.168.56.10","ports":[80]}`))
	if err != nil {
		t.Fatal(err)
	}
	extScan.ProfileDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := compile.AmbientFacts(compile.AmbientRequest{
		Profile:   scanP,
		Extracted: extScan,
		Contract:  scanP.Contract,
		Now:       fixedNow,
		Audience:  testAudience,
		Depth:     0,
	}); err == nil {
		t.Fatal("AmbientFacts must reject tampered ExtractedArgs.ProfileDigest")
	}
}

// TestAttenuationRejectsAudienceMismatch (F3 regression): compile.Attenuation
// must assert that child scope's Audience equals parentAudience.
func TestAttenuationRejectsAudienceMismatch(t *testing.T) {
	pm, scanP, _ := loadLabProfiles(t)
	childScope := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, scanP, map[string]policy.Constraint{
			"target": {Primitive: "cidr", Values: []string{"192.168.56.10/32"}},
			"ports":  {Primitive: "int_set", Values: []string{"80"}},
		})},
		NotAfter: fixedExp,
	}
	if _, err := compile.Attenuation(childScope, "", pm); err == nil {
		t.Fatal("compile.Attenuation must reject empty parentAudience")
	}
	if _, err := compile.Attenuation(childScope, "different-gateway", pm); err == nil {
		t.Fatal("compile.Attenuation must reject child Audience != parentAudience")
	}
	if _, err := compile.Attenuation(childScope, testAudience, pm); err != nil {
		t.Fatalf("compile.Attenuation with matching audience failed: %v", err)
	}
}

// TestUnverifiedProfileRefusedByCompile (F1 regression): a Profile built via
// json.Unmarshal + Validate() must be refused by Authority, Attenuation, and
// AmbientFacts even if inserted into a ProfileMap directly.
func TestUnverifiedProfileRefusedByCompile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "tools", "lab", "scan_tcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var unverified profile.Profile
	if err := json.Unmarshal(raw, &unverified); err != nil {
		t.Fatal(err)
	}
	if err := unverified.Validate(); err != nil {
		t.Fatalf("Validate should succeed: %v", err)
	}
	manualLookup := fakeProfileLookup{
		{Upstream: "lab", Tool: "scan_tcp"}: &unverified,
	}
	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, &unverified, map[string]policy.Constraint{
			"target": {Primitive: "cidr", Values: []string{"192.168.56.10/32"}},
			"ports":  {Primitive: "int_set", Values: []string{"80"}},
		})},
		NotAfter: fixedExp,
	}
	if _, err := compile.Authority(sc, testAudience, manualLookup); err == nil {
		t.Fatal("compile.Authority must refuse unverified Profile")
	}
	if _, err := compile.Attenuation(sc, testAudience, manualLookup); err == nil {
		t.Fatal("compile.Attenuation must refuse unverified Profile")
	}

	// Obtain real ExtractedArgs from the verified profile, then pass unverified profile to AmbientFacts.
	_, verifiedScanP, _ := loadLabProfiles(t)
	ext, err := verifiedScanP.Extract(json.RawMessage(`{"target":"192.168.56.10","ports":[80]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compile.AmbientFacts(compile.AmbientRequest{
		Profile:   &unverified,
		Extracted: ext,
		Contract:  unverified.Contract,
		Now:       fixedNow,
		Audience:  testAudience,
		Depth:     0,
	}); err == nil {
		t.Fatal("compile.AmbientFacts must refuse unverified Profile")
	}
}

// TestCompileRejectsMismatchedProfileLookupAndCrossUpstream (F5 regression):
//   - a ProfileLookup returning tool B's verified profile for tool A's key is rejected;
//   - same tool name on two different upstreams (lab vs lab2) cannot be substituted
//     at compile time or at Biscuit authorization time;
//   - contract and profile digest mismatches are rejected by Authority and Attenuation.
func TestCompileRejectsMismatchedProfileLookupAndCrossUpstream(t *testing.T) {
	pub, priv := testKeys(t)
	pm, scanP, artP := loadLabProfiles(t)

	// 1. Swapped lookup (tool B's profile returned for tool A's ToolKey).
	swappedLookup := fakeProfileLookup{
		{Upstream: "lab", Tool: "scan_tcp"}: artP,
	}
	artDigest, err := artP.Digest()
	if err != nil {
		t.Fatal(err)
	}
	swappedScope := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{{
			Tool:     policy.ToolKey{Upstream: "lab", Tool: "scan_tcp"},
			Contract: artP.Contract,
			Profile:  artDigest,
			Constraints: map[string]policy.Constraint{
				"artifact_id": {Primitive: "id_set", Values: []string{"auth-log-01"}},
			},
		}},
		NotAfter: fixedExp,
	}
	if _, err := compile.Authority(swappedScope, testAudience, swappedLookup); err == nil {
		t.Fatal("compile.Authority must reject swapped ProfileLookup (tool B for tool A)")
	}
	if _, err := compile.Attenuation(swappedScope, testAudience, swappedLookup); err == nil {
		t.Fatal("compile.Attenuation must reject swapped ProfileLookup (tool B for tool A)")
	}

	// 2. Cross-upstream collision: identical tool name "scan_tcp" on upstream "lab2".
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

	// Custom lookup returning lab/scan_tcp for lab2/scan_tcp must fail closed.
	crossLookup := fakeProfileLookup{
		{Upstream: "lab2", Tool: "scan_tcp"}: scanP,
	}
	crossGrant := grantFor(t, scanP, map[string]policy.Constraint{
		"target": {Primitive: "cidr", Values: []string{"192.168.56.10/32"}},
		"ports":  {Primitive: "int_set", Values: []string{"80"}},
	})
	crossGrant.Tool.Upstream = "lab2"
	crossScope := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants:   []policy.Grant{crossGrant},
		NotAfter: fixedExp,
	}
	if _, err := compile.Authority(crossScope, testAudience, crossLookup); err == nil {
		t.Fatal("compile.Authority must reject cross-upstream profile substitution")
	}
	if _, err := compile.Attenuation(crossScope, testAudience, crossLookup); err == nil {
		t.Fatal("compile.Attenuation must reject cross-upstream profile substitution")
	}

	// Real Biscuit token for lab/scan_tcp MUST allow lab/scan_tcp and MUST DENY lab2/scan_tcp.
	labScope := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, scanP, map[string]policy.Constraint{
			"target": {Primitive: "cidr", Values: []string{"192.168.56.10/32"}},
			"ports":  {Primitive: "int_set", Values: []string{"80"}},
		})},
		NotAfter: fixedExp,
	}
	tok := issueToken(t, priv, labScope, pm)
	if err := authorizeCall(t, pub, tok, scanP, `{"target":"192.168.56.10","ports":[80]}`); err != nil {
		t.Fatalf("lab/scan_tcp should be allowed: %v", err)
	}
	if err := authorizeCall(t, pub, tok, scanLab2, `{"target":"192.168.56.10","ports":[80]}`); err == nil {
		t.Fatal("token for lab/scan_tcp MUST DENY lab2/scan_tcp (cross-upstream isolation)")
	}

	// 3. Contract-digest and profile-digest mismatches rejected by Authority and Attenuation.
	badContract := labScope
	badContract.Grants = []policy.Grant{labScope.Grants[0]}
	badContract.Grants[0].Contract = "sha256:" + strings.Repeat("0", 64)
	if _, err := compile.Authority(badContract, testAudience, pm); err == nil {
		t.Fatal("compile.Authority must reject contract digest mismatch")
	}
	if _, err := compile.Attenuation(badContract, testAudience, pm); err == nil {
		t.Fatal("compile.Attenuation must reject contract digest mismatch")
	}
	badProfile := labScope
	badProfile.Grants = []policy.Grant{labScope.Grants[0]}
	badProfile.Grants[0].Profile = "sha256:" + strings.Repeat("0", 64)
	if _, err := compile.Authority(badProfile, testAudience, pm); err == nil {
		t.Fatal("compile.Authority must reject profile digest mismatch")
	}
	if _, err := compile.Attenuation(badProfile, testAudience, pm); err == nil {
		t.Fatal("compile.Attenuation must reject profile digest mismatch")
	}
}

// TestCompileImmutableUnderPostRegistrationAndRetrievalMutation (F6 regression):
// mutating inputs after NewProfileMap and mutating everything returned by
// Lookup / accessors leaves compiled output, verification, and authorization
// completely unchanged.
func TestCompileImmutableUnderPostRegistrationAndRetrievalMutation(t *testing.T) {
	pub, priv := testKeys(t)
	scanP, _ := profiletest.LoadLabProfiles(t, "../..")
	origDigest, err := scanP.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pm, err := policy.NewProfileMap(scanP)
	if err != nil {
		t.Fatal(err)
	}

	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{grantFor(t, scanP, map[string]policy.Constraint{
			"target": {Primitive: "cidr", Values: []string{"192.168.56.10/32"}},
			"ports":  {Primitive: "int_set", Values: []string{"80"}},
		})},
		NotAfter: fixedExp,
	}
	baselineBlock, err := compile.Authority(sc, testAudience, pm)
	if err != nil {
		t.Fatal(err)
	}
	baselineGolden := baselineBlock.RenderGolden()

	// Mutate input scanP after registration.
	scanP.Arguments["target"] = profile.ArgSpec{Bind: "forbidden"}
	scanP.Arguments["injected"] = profile.ArgSpec{Bind: "constrained", Primitive: "id_set", Required: true}
	scanP.Card.Fields[0] = "tampered"
	scanP.Contract = "sha256:" + strings.Repeat("0", 64)
	if scanP.Verified() {
		t.Fatal("mutated input profile must fail Verified()")
	}

	// Retrieve from pm and mutate everything returned by Lookup and accessors.
	key := policy.ToolKey{Upstream: "lab", Tool: "scan_tcp"}
	got, ok := pm.Lookup(key)
	if !ok || !got.Verified() {
		t.Fatal("pm.Lookup must return verified profile after input mutation")
	}
	got.Arguments["ports"] = profile.ArgSpec{Bind: "forbidden"}
	got.Card.Fields[1] = "tampered"
	cf := got.ConstrainedFields()
	cf["target"] = "id_set"
	scf := got.SortedConstrainedFields()
	scf[0] = "tampered"

	// Re-compile and re-authorize using pm + freshly retrieved profile.
	afterBlock, err := compile.Authority(sc, testAudience, pm)
	if err != nil {
		t.Fatalf("compile.Authority after mutations: %v", err)
	}
	if afterBlock.RenderGolden() != baselineGolden {
		t.Fatalf("compiled output changed after external mutations:\nwant:\n%s\ngot:\n%s",
			baselineGolden, afterBlock.RenderGolden())
	}

	fresh, ok := pm.Lookup(key)
	if !ok || !fresh.Verified() {
		t.Fatal("fresh Lookup must still be Verified()")
	}
	if d, err := fresh.Digest(); err != nil || d != origDigest {
		t.Fatalf("fresh Digest = %q (%v), want %q", d, err, origDigest)
	}
	tok := issueToken(t, priv, sc, pm)
	if err := authorizeCall(t, pub, tok, fresh, `{"target":"192.168.56.10","ports":[80]}`); err != nil {
		t.Fatalf("authorization after mutations should allow valid call: %v", err)
	}
	if err := authorizeCall(t, pub, tok, fresh, `{"target":"192.168.56.10","ports":[443]}`); err == nil {
		t.Fatal("authorization after mutations must still deny out-of-scope port")
	}
}

// TestConcurrentLookupExtractAndCompile (F6 race-safety & determinism regression):
// concurrent Lookup, Extract, Authority, Attenuation, and AmbientFacts must be
// race-free and produce byte-identical compiled output.
func TestConcurrentLookupExtractAndCompile(t *testing.T) {
	pm, scanP, artP := loadLabProfiles(t)
	sc := policy.ScopeV2{
		Version:  2,
		Audience: testAudience,
		Grants: []policy.Grant{
			grantFor(t, scanP, map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.0/24"}},
				"ports":  {Primitive: "int_set", Values: []string{"80", "443"}},
			}),
			grantFor(t, artP, map[string]policy.Constraint{
				"artifact_id": {Primitive: "id_set", Values: []string{"auth-log-01"}},
			}),
		},
		NotAfter: fixedExp,
	}
	wantAuth, err := compile.Authority(sc, testAudience, pm)
	if err != nil {
		t.Fatal(err)
	}
	wantAuthGolden := wantAuth.RenderGolden()
	wantAtt, err := compile.Attenuation(sc, testAudience, pm)
	if err != nil {
		t.Fatal(err)
	}
	wantAttGolden := wantAtt.RenderGolden()

	const workers = 16
	const iters = 25
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				p, ok := pm.Lookup(policy.ToolKey{Upstream: "lab", Tool: "scan_tcp"})
				if !ok || !p.Verified() {
					errCh <- os.ErrInvalid
					return
				}
				_ = p.ConstrainedFields()
				_ = p.SortedConstrainedFields()
				ext, err := p.Extract(json.RawMessage(`{"target":"192.168.56.110","ports":[443,80]}`))
				if err != nil {
					errCh <- err
					return
				}
				if _, err := compile.AmbientFacts(compile.AmbientRequest{
					Profile:   p,
					Extracted: ext,
					Contract:  p.Contract,
					Now:       fixedNow,
					Audience:  testAudience,
					Depth:     0,
				}); err != nil {
					errCh <- err
					return
				}
				ab, err := compile.Authority(sc, testAudience, pm)
				if err != nil {
					errCh <- err
					return
				}
				if ab.RenderGolden() != wantAuthGolden {
					errCh <- os.ErrInvalid
					return
				}
				at, err := compile.Attenuation(sc, testAudience, pm)
				if err != nil {
					errCh <- err
					return
				}
				if at.RenderGolden() != wantAttGolden {
					errCh <- os.ErrInvalid
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent execution failed: %v", err)
	}
}

func TestRegistryPrimitiveAttenuation(t *testing.T) {
	pub, priv := testKeys(t)
	for _, tc := range []struct{ name, allow, deny, outside string }{
		{"hostname", "a.example.org", "b.example.org", "example.org"},
		{"enum", "quick", "slow", "other"},
		{"exact", "full string", "full string ", "FULL STRING"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := profile.ArgSpec{Bind: "constrained", Primitive: tc.name, Required: true}
			if tc.name == "enum" {
				spec.Enum = []string{tc.allow, tc.deny, tc.outside}
			}
			p, _ := profiletest.MustVerify(t, profile.Profile{ProfileVersion: 1, Tool: profile.ToolRef{Upstream: "test", Name: "action"}, Effect: "read", Arguments: map[string]profile.ArgSpec{"field": spec}, Card: profile.CardSpec{Verb: "Action", Fields: []string{"field"}}, Output: profile.OutputSpec{MaxBytes: 1024}}, json.RawMessage(`{"type":"object","properties":{"field":{"type":"string"}},"required":["field"]}`))
			pm, err := policy.NewProfileMap(p)
			if err != nil {
				t.Fatal(err)
			}
			scope := func(values ...string) policy.ScopeV2 {
				return policy.ScopeV2{Version: 2, Audience: testAudience, NotAfter: fixedExp, Grants: []policy.Grant{grantFor(t, p, map[string]policy.Constraint{"field": {Primitive: tc.name, Values: values}})}}
			}
			parent := scope(tc.allow, tc.deny)
			if tc.name == "hostname" {
				parent = scope("*.example.org")
			}
			child := scope(tc.allow)
			if !child.SubsetOf(parent) || parent.SubsetOf(child) {
				t.Fatal("incorrect attenuation")
			}
			root := issueToken(t, priv, parent, pm)
			narrow := attenuateToken(t, root, child, pm)
			wide := attenuateToken(t, root, scope(tc.outside), pm)
			args := func(v string) string { return fmt.Sprintf(`{"field":%q}`, v) }
			if authorizeCall(t, pub, root, p, args(tc.deny)) != nil || authorizeCall(t, pub, narrow, p, args(tc.allow)) != nil || authorizeCall(t, pub, narrow, p, args(tc.deny)) == nil || authorizeCall(t, pub, wide, p, args(tc.outside)) == nil {
				t.Fatal("attenuation failed", authorizeCall(t, pub, root, p, args(tc.deny)), authorizeCall(t, pub, narrow, p, args(tc.allow)), authorizeCall(t, pub, narrow, p, args(tc.deny)), authorizeCall(t, pub, wide, p, args(tc.outside)))
			}
			if tc.name == "enum" {
				if _, err := p.Extract([]byte(args("not-declared"))); err == nil {
					t.Fatal("undeclared argument")
				}
				if _, err := scope("not-declared").Normalize(pm); err == nil {
					t.Fatal("undeclared grant")
				}
			}
		})
	}
}

func TestPortListProfileAttenuationAndCard(t *testing.T) {
	pub, priv := testKeys(t)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "kali", Name: "nmap_scan"},
		Effect:         "read",
		Arguments:      map[string]profile.ArgSpec{"ports": {Bind: "constrained", Primitive: "port_list", Required: true}},
		Card:           profile.CardSpec{Verb: "Scan", Fields: []string{"ports"}},
		Output:         profile.OutputSpec{MaxBytes: 1024},
	}, json.RawMessage(`{"type":"object","properties":{"ports":{"type":"string"}},"required":["ports"]}`))
	pm, err := policy.NewProfileMap(p)
	if err != nil {
		t.Fatal(err)
	}
	scope := func(values ...string) policy.ScopeV2 {
		return policy.ScopeV2{
			Version:  2,
			Audience: testAudience,
			NotAfter: fixedExp,
			Grants: []policy.Grant{grantFor(t, p, map[string]policy.Constraint{
				"ports": {Primitive: "port_list", Values: values},
			})},
		}
	}
	parent, err := scope("18200", "18202").Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scope("1-1024", "1025").Normalize(pm); err == nil {
		t.Fatal("scope should enforce the expansion limit across allowed values")
	}
	child := scope("18202")
	wider := scope("18200-18202")
	if !child.SubsetOf(parent) || wider.SubsetOf(parent) {
		t.Fatal("delegation must narrow the expanded set of ports")
	}
	rootToken := issueToken(t, priv, parent, pm)
	childToken := attenuateToken(t, rootToken, child, pm)
	for _, tc := range []struct {
		token *biscuit.Biscuit
		args  string
		allow bool
	}{
		{rootToken, `{"ports":"18202 , 18200"}`, true},
		{rootToken, `{"ports":"18200-18202"}`, false},
		{childToken, `{"ports":"18202"}`, true},
		{childToken, `{"ports":"18200"}`, false},
	} {
		if err := authorizeCall(t, pub, tc.token, p, tc.args); (err == nil) != tc.allow {
			t.Errorf("authorize(%s) = %v, want allow=%v", tc.args, err, tc.allow)
		}
	}
	req, err := policy.Extract(pm, parent.Grants[0].Tool, json.RawMessage(`{"ports":"18202 , 18200"}`), fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(req.Args.CanonicalJSON); got != `{"ports":"18200,18202"}` {
		t.Fatalf("forwarded arguments = %s", got)
	}
	if !req.Grant().SubsetOf(parent.Grants[0]) {
		t.Fatal("the inferred grant must cover exactly the requested ports")
	}
	card := approval.RenderCard(policy.ScopeV2{}, parent, pm)
	if card.Mode != "diff" || len(card.Add) != 1 || len(card.Add[0].Fields) != 1 {
		t.Fatalf("expected diff card with one field, got %+v", card)
	}
	field := card.Add[0].Fields[0]
	if field.Primitive != "port_list" || len(field.Display) != 1 || field.Display[0] != "18200, 18202" {
		t.Fatalf("unexpected port list field view: %+v", field)
	}
}

func TestAbsPathPrefixProfileAttenuationAndCard(t *testing.T) {
	pub, priv := testKeys(t)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "fs", Name: "read_text_file"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path": {Bind: "constrained", Primitive: "abs_path_prefix", Required: true},
		},
		Card:   profile.CardSpec{Verb: "Read file", Fields: []string{"path"}},
		Output: profile.OutputSpec{MaxBytes: 65536},
	}, json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}`))

	budget, err := p.EstimateFacts()
	if err != nil || budget != profile.FixedAmbientFacts+32 {
		t.Fatalf("EstimateFacts() = (%d, %v), want (%d, nil)", budget, err, profile.FixedAmbientFacts+32)
	}

	pm, err := policy.NewProfileMap(p)
	if err != nil {
		t.Fatal(err)
	}

	makeScope := func(paths ...string) policy.ScopeV2 {
		return policy.ScopeV2{
			Version:  2,
			Audience: testAudience,
			NotAfter: fixedExp,
			Grants: []policy.Grant{
				grantFor(t, p, map[string]policy.Constraint{
					"path": {Primitive: "abs_path_prefix", Values: paths},
				}),
			},
		}
	}

	// Root "/" must be refused at normalization.
	if _, err := makeScope("/").Normalize(pm); err == nil {
		t.Fatal("expected root '/' grant to be rejected")
	}

	parent, err := makeScope("/lab").Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	child, err := makeScope("/lab/evidence").Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	wider, err := makeScope("/lab/evidence", "/etc").Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := makeScope("/lab/evidence2").Normalize(pm)
	if err != nil {
		t.Fatal(err)
	}

	if !child.SubsetOf(parent) {
		t.Fatal("narrowing /lab -> /lab/evidence must satisfy SubsetOf")
	}
	if parent.SubsetOf(child) {
		t.Fatal("widening /lab/evidence -> /lab must fail SubsetOf")
	}
	if wider.SubsetOf(parent) {
		t.Fatal("widening /lab -> {/lab/evidence, /etc} must fail SubsetOf")
	}
	if sibling.SubsetOf(child) {
		t.Fatal("sibling /lab/evidence2 must not be subset of /lab/evidence")
	}

	rootTok := issueToken(t, priv, parent, pm)
	narrowTok := attenuateToken(t, rootTok, child, pm)
	wideTok := attenuateToken(t, rootTok, wider, pm)

	// Narrowed token allows /lab/evidence and descendants, denies /lab/evidence2 and /lab/reports.
	for _, allowed := range []string{`{"path":"/lab/evidence"}`, `{"path":"/lab/evidence/log.txt"}`} {
		if err := authorizeCall(t, pub, narrowTok, p, allowed); err != nil {
			t.Fatalf("narrow token should allow %s: %v", allowed, err)
		}
	}
	for _, denied := range []string{`{"path":"/lab"}`, `{"path":"/lab/evidence2"}`, `{"path":"/lab/reports/a.md"}`, `{"path":"/etc/passwd"}`} {
		if err := authorizeCall(t, pub, narrowTok, p, denied); err == nil {
			t.Fatalf("narrow token should deny %s", denied)
		}
	}
	// Holder-appended widening block cannot escape parent (/etc/passwd still denied by Biscuit conjunction).
	if err := authorizeCall(t, pub, wideTok, p, `{"path":"/etc/passwd"}`); err == nil {
		t.Fatal("widened token must still be denied /etc/passwd")
	}

	// Card rendering shows the folder in lossless diff mode.
	card := approval.RenderCard(policy.ScopeV2{}, child, pm)
	if card.Mode != "diff" || len(card.Add) != 1 || len(card.Add[0].Fields) != 1 {
		t.Fatalf("expected diff card with 1 field, got %+v", card)
	}
	fv := card.Add[0].Fields[0]
	if fv.Field != "path" || fv.Primitive != "abs_path_prefix" || len(fv.Display) != 1 || fv.Display[0] != "/lab/evidence" {
		t.Fatalf("unexpected field view: %+v", fv)
	}
	if !strings.Contains(card.Add[0].Summary(), "/lab/evidence") {
		t.Fatalf("card summary %q does not show folder /lab/evidence", card.Add[0].Summary())
	}
}
