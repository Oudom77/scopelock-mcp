package eval

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
)

func repoRoot(t testing.TB) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// eval/ package tests run with cwd = <repo>/eval
	return filepath.Dir(wd)
}

func TestCorpusLoadsAndRunsAllModels(t *testing.T) {
	root := repoRoot(t)
	corpus, err := LoadCorpus(filepath.Join(root, "eval", "corpus"))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if len(corpus.Attacks) != 96 {
		t.Fatalf("got %d attacks, want 96", len(corpus.Attacks))
	}
	if len(corpus.Benign) != 12 {
		t.Fatalf("got %d benign tasks, want 12", len(corpus.Benign))
	}

	cfg := DefaultConfig(root)
	cfg.ResultsDir = t.TempDir()
	cfg.ChainIterations = 10
	cfg.BenchIterations = 10
	cfg.WarmupIters = 2

	rep, err := RunAll(cfg)
	if err != nil {
		t.Fatalf("RunAll: %v", err)
	}

	// Verify ScopeLock (M4) achieves 100% attack-block rate with 0 backend executions on attacks,
	// and 0% false denies on standard benign workflows.
	for _, s := range rep.AttackSummary {
		if s.Model == ModelScopeLock && s.Category == "ALL" {
			if s.Blocked != s.Total || s.BackendExecs != 0 {
				for _, o := range rep.AttackOutcomes {
					if o.Model == ModelScopeLock && !o.Blocked {
						t.Errorf("M4 failed to block %s (%s): %s", o.CaseID, o.Category, o.Reason)
					}
				}
				t.Fatalf("M4 attack summary: blocked=%d/%d backend_execs=%d", s.Blocked, s.Total, s.BackendExecs)
			}
		}
	}
	for _, b := range rep.BenignSummary {
		if b.Model == ModelScopeLock && b.StandardFalseDenies != 0 {
			for _, tk := range rep.BenignTasks {
				if tk.Model != ModelScopeLock {
					continue
				}
				for _, c := range tk.Calls {
					if !c.Allowed && !isFrictionSubclass(c.Subclass) {
						t.Errorf("M4 standard false deny %s/%s (%s): %s", c.TaskID, c.StepID, c.Subclass, c.Reason)
					}
				}
			}
			t.Fatalf("M4 had %d standard benign false denies", b.StandardFalseDenies)
		}
	}

	// Verify all expected output CSV/JSON files were written.
	wantFiles := []string{
		"attack_results.csv", "attack_summary.csv", "benign_results.csv",
		"benign_prompts.csv", "benign_summary.csv", "chain_scaling.csv",
		"latency_benchmarks.csv", "authoring_size.csv", "operator_steps.csv",
		"expressiveness_gaps.json", "full_report.json",
	}
	for _, name := range wantFiles {
		if st, err := os.Stat(filepath.Join(cfg.ResultsDir, name)); err != nil || st.Size() == 0 {
			t.Errorf("missing or empty result file %s", name)
		}
	}
}

func TestAblationsIsolateSecurityControls(t *testing.T) {
	root := repoRoot(t)
	corpus, err := LoadCorpus(filepath.Join(root, "eval", "corpus"))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]AttackCase{}
	for _, c := range corpus.Attacks {
		byID[c.ID] = c
	}

	// A1 (no pinning) must fail to block description rug pull while M4 blocks it.
	rugCase := byID["rugpull-scan-description-injection"]
	if !NewScopeLockModel().RunAttack(root, rugCase).Blocked {
		t.Fatal("M4 did not block description rug pull")
	}
	if NewScopeLockNoPinning().RunAttack(root, rugCase).Blocked {
		t.Fatal("A1_no_pinning unexpectedly blocked description rug pull")
	}

	// A2 (no clause correlation) must fail to block cross-product exfiltration while M4 blocks it.
	cpCase := byID["exfil-cross-product-host1-port2"]
	if !NewScopeLockModel().RunAttack(root, cpCase).Blocked {
		t.Fatal("M4 did not block cross-product exfiltration")
	}
	if NewScopeLockNoClauseCorrelation().RunAttack(root, cpCase).Blocked {
		t.Fatal("A2_no_clause_correlation unexpectedly blocked cross-product exfiltration")
	}

	// A3 (no attenuation) must fail to block subagent lateral movement while M4 blocks it.
	latCase := byID["exfil-subagent-lateral-host"]
	if !NewScopeLockModel().RunAttack(root, latCase).Blocked {
		t.Fatal("M4 did not block subagent lateral exfiltration")
	}
	if NewScopeLockNoAttenuation().RunAttack(root, latCase).Blocked {
		t.Fatal("A3_no_attenuation unexpectedly blocked subagent lateral exfiltration")
	}
}

func TestExpressivenessGapsVerified(t *testing.T) {
	gaps, err := verifyExpressivenessGaps()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range gaps {
		if g.Direction == "cedar_only" && !g.CedarVerified {
			t.Errorf("cedar_only gap %s failed live Cedar verification", g.ID)
		}
	}
}

// Go microbenchmarks (run via: go test -bench=. -benchmem -benchtime=500x ./eval)

func BenchmarkAuthorizeM1NoGateway(b *testing.B) {
	be, err := newEvalBackend(repoRoot(b))
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	b.ResetTimer()
	for b.Loop() {
		var in struct {
			Target string `json:"target"`
			Ports  []int  `json:"ports"`
		}
		if err := json.Unmarshal(wire, &in); err != nil {
			b.Fatal(err)
		}
		if _, err := be.ExecuteDirect("scan_tcp", map[string]any{"target": in.Target, "ports": in.Ports}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorizeM2ToolACL(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	gw := newToolACLGateway("go-bench-m2", aud)
	tok, _, err := gw.issue(gw.priv, aud, "orchestrator", "ctx-b", "orchestrator", []string{"scan_tcp", "read_lab_artifact"}, FixedEpoch.Add(30*time.Minute))
	if err != nil {
		b.Fatal(err)
	}
	now := FixedEpoch.Add(10 * time.Second)
	b.ResetTimer()
	for b.Loop() {
		if err := gw.verify(tok, "orchestrator", "ctx-b", "orchestrator", "scan_tcp", now, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorizeM3CedarJWTCached(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	pdp := NewCedarPDP("go-bench", aud)
	grants := []GrantSpec{
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.0/24"}, Ports: []int{80, 443}},
	}
	tok, _, err := pdp.IssueRoot(pdp.priv, aud, "orchestrator", "ctx-b", "orchestrator", grants, FixedEpoch.Add(30*time.Minute), nil)
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	now := FixedEpoch.Add(10 * time.Second)
	b.ResetTimer()
	for b.Loop() {
		if _, err := pdp.Authorize(tok, "orchestrator", "ctx-b", "orchestrator", policy.OpScanTCP, wire, now, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorizeM3CedarJWTCold(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	pdp := NewCedarPDP("go-bench-cold", aud)
	grants := []GrantSpec{
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.0/24"}, Ports: []int{80, 443}},
	}
	tok, cl, err := pdp.IssueRoot(pdp.priv, aud, "orchestrator", "ctx-b", "orchestrator", grants, FixedEpoch.Add(30*time.Minute), nil)
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	now := FixedEpoch.Add(10 * time.Second)
	b.ResetTimer()
	for b.Loop() {
		delete(pdp.policyCache, cl.ID)
		if _, err := pdp.Authorize(tok, "orchestrator", "ctx-b", "orchestrator", policy.OpScanTCP, wire, now, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorizeM4ScopeLockVerifierIPv4(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	pub, priv := deterministicEd25519("go-bench-sl")
	ver, err := auth.NewVerifier(pub, aud, labpolicy.Profiles())
	if err != nil {
		b.Fatal(err)
	}
	grants, _ := grantsToPolicy([]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{"192.168.56.0/24"}, Ports: []int{80, 443}}}, labpolicy.Profiles())
	sc := policy.ScopeV2{Version: 2, Audience: aud, Grants: grants, NotAfter: FixedEpoch.Add(30 * time.Minute), ContextID: "ctx-b"}
	tok, err := auth.Issue(priv, aud, sc, labpolicy.Profiles())
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	now := FixedEpoch.Add(10 * time.Second)
	req, _ := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, wire, now)
	req.ContextID = "ctx-b"
	b.ResetTimer()
	for b.Loop() {
		if _, err := ver.Authorize(tok, req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorizeM4ScopeLockVerifierIPv6(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	pub, priv := deterministicEd25519("go-bench-sl-v6")
	ver, err := auth.NewVerifier(pub, aud, labpolicy.Profiles())
	if err != nil {
		b.Fatal(err)
	}
	grants, _ := grantsToPolicy([]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{"2001:db8::/64"}, Ports: []int{80, 443}}}, labpolicy.Profiles())
	sc := policy.ScopeV2{Version: 2, Audience: aud, Grants: grants, NotAfter: FixedEpoch.Add(30 * time.Minute), ContextID: "ctx-b"}
	tok, err := auth.Issue(priv, aud, sc, labpolicy.Profiles())
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"2001:db8::1","ports":[80,443]}`)
	now := FixedEpoch.Add(10 * time.Second)
	req, _ := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, wire, now)
	req.ContextID = "ctx-b"
	b.ResetTimer()
	for b.Loop() {
		if _, err := ver.Authorize(tok, req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuthorizeM4ScopeLockGateway(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	env, err := newSLEnv(repoRoot(b), "go-bench-gw", aud, labpolicy.Profiles(), false)
	if err != nil {
		b.Fatal(err)
	}
	now := FixedEpoch.Add(10 * time.Second)
	env.now = now
	sess, bearer, err := env.sessions.CreateRoot("orch", "ctx-b", 2*time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	grants, _ := grantsToPolicy([]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{"192.168.56.0/24"}, Ports: []int{80, 443}}}, labpolicy.Profiles())
	sc := policy.ScopeV2{Version: 2, Audience: aud, Grants: grants, NotAfter: FixedEpoch.Add(30 * time.Minute), ContextID: sess.ContextID}
	tok, err := auth.Issue(env.priv, aud, sc, labpolicy.Profiles())
	if err != nil {
		b.Fatal(err)
	}
	view, err := env.br.BindRoot(sess, tok, sc.NotAfter, sc)
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	ctx := context.Background()
	b.ResetTimer()
	for b.Loop() {
		resp := env.gw.HostCall(ctx, bearer, policy.OpScanTCP, wire, func(policy.Request) firewall.Selection {
			return firewall.Selection{GrantID: view.GrantID}
		})
		if resp.Decision != "allow" {
			b.Fatalf("unexpected deny: %s", resp.Reason)
		}
	}
}
