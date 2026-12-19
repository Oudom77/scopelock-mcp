package eval

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/golang-jwt/jwt/v5"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
)

func TestCedarAbsPathPrefixAgreement(t *testing.T) {
	var prim primitive.AbsPathPrefix
	roots := []string{"lab", "Lab", "tmp"}
	segs := []string{"ev", "evidence", "evidence2", "Evidence", "reports", "a*b", "dir\"q", "my file.txt", "sub-1"}

	genPath := func(rng *rand.Rand) string {
		depth := 1 + rng.Intn(5)
		parts := make([]string, depth)
		parts[0] = roots[rng.Intn(len(roots))]
		for i := 1; i < depth; i++ {
			parts[i] = segs[rng.Intn(len(segs))]
		}
		return "/" + strings.Join(parts, "/")
	}

	rng := rand.New(rand.NewSource(20261219))
	const policyCount = 1000
	const argsPerPolicy = 10 // 10,000 live Cedar evaluations
	var allowCount, denyCount int

	for pi := 0; pi < policyCount; pi++ {
		n := 1 + rng.Intn(4)
		prefixes := make([]string, n)
		for i := range prefixes {
			prefixes[i] = genPath(rng)
		}
		expr, err := CedarAbsPathPrefixExpr("path", prefixes)
		if err != nil {
			t.Fatalf("policy %d: CedarAbsPathPrefixExpr(%v): %v", pi, prefixes, err)
		}
		src := fmt.Sprintf("permit(principal, action, resource) when { %s };\n", expr)
		ps, err := cedar.NewPolicySetFromBytes("abs_path.cedar", []byte(src))
		if err != nil {
			t.Fatalf("policy %d: compile %q: %v", pi, src, err)
		}

		for ai := 0; ai < argsPerPolicy; ai++ {
			cand := genPath(rng)
			raw, _ := json.Marshal(cand)
			arg, err := prim.CanonicalArg(raw)
			if err != nil {
				t.Fatalf("CanonicalArg(%q): %v", cand, err)
			}
			want := prim.Covers(prefixes, arg)
			req := cedar.Request{
				Principal: cedar.NewEntityUID("Agent", "w1"),
				Action:    cedar.NewEntityUID("Action", "fs/read_text_file"),
				Resource:  cedar.NewEntityUID("Tool", "fs/read_text_file"),
				Context:   cedar.NewRecord(cedar.RecordMap{"path": cedar.String(arg.Canonical)}),
			}
			dec, _ := cedar.Authorize(ps, cedar.EntityMap{}, req)
			got := dec == cedar.Allow
			if got != want {
				t.Fatalf("Cedar vs AbsPathPrefix disagreement: prefixes=%v path=%q Covers=%v Cedar=%v expr=%s",
					prefixes, cand, want, got, expr)
			}
			if want {
				allowCount++
			} else {
				denyCount++
			}
		}
	}
	if allowCount == 0 || denyCount == 0 {
		t.Fatalf("expected both allow (%d) and deny (%d) cases", allowCount, denyCount)
	}
	t.Logf("Cedar abs_path_prefix agreement: %d evals (allow=%d, deny=%d)", allowCount+denyCount, allowCount, denyCount)
}

func TestCedarAbsPathPrefixBoundaryAndCompilePolicies(t *testing.T) {
	// Escaping metacharacters: literal '*' in prefix must NOT act as a wildcard in Cedar like.
	expr, err := CedarAbsPathPrefixExpr("path", []string{"/lab/a*b", "/lab/evidence"})
	if err != nil {
		t.Fatal(err)
	}
	ps, err := cedar.NewPolicySetFromBytes("boundary.cedar", []byte("permit(principal, action, resource) when { "+expr+" };\n"))
	if err != nil {
		t.Fatal(err)
	}
	evalPath := func(p string) bool {
		dec, _ := cedar.Authorize(ps, cedar.EntityMap{}, cedar.Request{
			Principal: cedar.NewEntityUID("Agent", "w1"),
			Action:    cedar.NewEntityUID("Action", "lab/read_file"),
			Resource:  cedar.NewEntityUID("Tool", "lab/read_file"),
			Context:   cedar.NewRecord(cedar.RecordMap{"path": cedar.String(p)}),
		})
		return dec == cedar.Allow
	}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/lab/evidence", true},
		{"/lab/evidence/log.txt", true},
		{"/lab/evidence2", false},
		{"/lab/evidence2/log.txt", false},
		{"/lab/ev", false},
		{"/Lab/evidence", false},
		{"/lab/a*b", true},
		{"/lab/a*b/file.txt", true},
		{"/lab/aXXb", false},
		{"/lab/aXXb/file.txt", false},
	} {
		if got := evalPath(tc.path); got != tc.want {
			t.Errorf("Cedar(%q) = %v, want %v (expr=%s)", tc.path, got, tc.want, expr)
		}
	}

	// Invalid prefixes rejected.
	for _, bad := range []string{"/", "", "/lab/", "/lab//x", "/lab/../etc", "relative/x", "~/x"} {
		if _, err := CedarAbsPathPrefixExpr("path", []string{bad}); err == nil {
			t.Errorf("CedarAbsPathPrefixExpr(%q) should fail", bad)
		}
	}

	// End-to-end CompileCedarPolicies with a verified profile binding abs_path_prefix.
	prof, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "read_text_file"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path": {Bind: "constrained", Primitive: "abs_path_prefix", Required: true},
		},
		Card:   profile.CardSpec{Verb: "Read file", Fields: []string{"path"}},
		Output: profile.OutputSpec{MaxBytes: 65536},
	}, json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}`))
	pm, err := policy.NewProfileMap(prof)
	if err != nil {
		t.Fatal(err)
	}
	claims := CedarJWTClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Audience:  jwt.ClaimStrings{"scopelock-lab-gateway"},
			ExpiresAt: jwt.NewNumericDate(FixedEpoch.Add(time.Hour)),
		},
		ContextID: "ctx-1",
		Role:      "worker",
		Grants: []GrantSpec{
			{
				Tool:          "read_text_file",
				AbsPathPrefix: map[string][]string{"path": {"/lab/evidence"}},
			},
		},
	}
	_, compiled, err := CompileCedarPolicies("w1", claims, pm)
	if err != nil {
		t.Fatalf("CompileCedarPolicies: %v", err)
	}
	checkCompiled := func(path string) cedar.Decision {
		dec, _ := cedar.Authorize(compiled, cedar.EntityMap{}, cedar.Request{
			Principal: cedar.NewEntityUID("Agent", "w1"),
			Action:    cedar.NewEntityUID("Action", "lab/read_text_file"),
			Resource:  cedar.NewEntityUID("Tool", "lab/read_text_file"),
			Context: cedar.NewRecord(cedar.RecordMap{
				"audience":         cedar.String("scopelock-lab-gateway"),
				"context_id":       cedar.String("ctx-1"),
				"caller_role":      cedar.String("worker"),
				"now":              cedar.Long(FixedEpoch.Add(time.Minute).Unix()),
				"delegation_depth": cedar.Long(0),
				"path":             cedar.String(path),
			}),
		})
		return dec
	}
	if checkCompiled("/lab/evidence/notes.txt") != cedar.Allow {
		t.Fatal("expected /lab/evidence/notes.txt to be allowed")
	}
	if checkCompiled("/lab/evidence2/notes.txt") != cedar.Deny {
		t.Fatal("expected /lab/evidence2/notes.txt to be denied")
	}
}
