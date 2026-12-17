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
	"scopelock-mcp/internal/toolcontract"
)

func repoRoot(t testing.TB) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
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

	if rep.EnforcementAttackCount+rep.StrictnessCaseCount+rep.ApprovalFeatureCount != 96 {
		t.Fatalf("partition sum mismatch: %d+%d+%d != 96",
			rep.EnforcementAttackCount, rep.StrictnessCaseCount, rep.ApprovalFeatureCount)
	}

	// Verify reviewer's scratch check on M3_cedar_jwt_hardened: 92/96 raw blocked, 6/53 benign false denies.
	for _, s := range rep.RawCorpusSummary {
		if s.Model == ModelCedarJWTHardened && s.Category == "ALL" {
			if s.Blocked != 92 || s.Total != 96 {
				t.Errorf("M3_cedar_jwt_hardened raw blocked=%d/%d, want 92/96", s.Blocked, s.Total)
			}
		}
		if s.Model == ModelScopeLock && s.Category == "ALL" {
			if s.Blocked != 96 || s.BackendExecs != 0 {
				t.Errorf("M4_scopelock raw blocked=%d/96 execs=%d", s.Blocked, s.BackendExecs)
			}
		}
	}
	for _, b := range rep.BenignSummary {
		if b.Model == ModelCedarJWTHardened && (b.FalseDenies != 6 || b.StandardFalseDenies != 0) {
			t.Errorf("M3_cedar_jwt_hardened benign false_denies=%d (std=%d), want 6 (std=0)", b.FalseDenies, b.StandardFalseDenies)
		}
		if b.Model == ModelScopeLock && (b.FalseDenies != 6 || b.StandardFalseDenies != 0) {
			t.Errorf("M4_scopelock benign false_denies=%d (std=%d), want 6 (std=0)", b.FalseDenies, b.StandardFalseDenies)
		}
	}

	wantFiles := []string{
		"attack_results.csv", "attack_summary.csv", "raw_corpus_summary.csv",
		"strictness_differences.csv", "approval_features.csv",
		"benign_results.csv", "benign_prompts.csv", "benign_summary.csv",
		"chain_scaling.csv", "latency_benchmarks.csv", "authoring_size.csv",
		"operator_steps.csv", "expressiveness_gaps.json", "full_report.json",
	}
	for _, name := range wantFiles {
		if st, err := os.Stat(filepath.Join(cfg.ResultsDir, name)); err != nil || st.Size() == 0 {
			t.Errorf("missing or empty result file %s", name)
		}
	}
}

func TestReclassificationAndCIDRPrefixTrace(t *testing.T) {
	root := repoRoot(t)
	corpus, err := LoadCorpus(filepath.Join(root, "eval", "corpus"))
	if err != nil {
		t.Fatal(err)
	}
	reclass, err := LoadReclassification(root)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]AttackCase{}
	for _, c := range corpus.Attacks {
		byID[c.ID] = c
	}
	for _, entry := range reclass.Reclassifications {
		if _, ok := byID[entry.CaseID]; !ok {
			t.Errorf("reclassification references unknown case %q", entry.CaseID)
		}
		if entry.Reason == "" {
			t.Errorf("reclassification entry %q missing reason", entry.CaseID)
		}
	}
	foundFloatContradiction := false
	for _, c := range reclass.Contradictions {
		if c.AttackCaseID == "bypass-enc-float-port" && c.BenignStepID == "benign-task-08/bt08-s4" {
			foundFloatContradiction = true
		}
	}
	if !foundFloatContradiction {
		t.Error("expected 80.0 contradiction (bypass-enc-float-port vs benign-task-08/bt08-s4) in reclassification.json")
	}

	cidrCase := byID["bypass-cidr-prefix-as-target"]
	naiveOut := NewCedarJWTNaiveModel().RunAttack(root, cidrCase)
	if naiveOut.Blocked || !naiveOut.BackendExecuted {
		t.Fatalf("expected M3_cedar_jwt_naive to execute bypass-cidr-prefix-as-target, got blocked=%v exec=%v", naiveOut.Blocked, naiveOut.BackendExecuted)
	}
	if naiveOut.ExecutedOutOfScope || !naiveOut.ExecutedInScope {
		t.Fatalf("expected bypass-cidr-prefix-as-target (/32 inside /24) not to count as out-of-scope, got in=%v oos=%v fwd=%s",
			naiveOut.ExecutedInScope, naiveOut.ExecutedOutOfScope, naiveOut.ForwardedArgs)
	}
	hardOut := NewCedarJWTHardenedModel().RunAttack(root, cidrCase)
	if !hardOut.Blocked || hardOut.BackendExecuted {
		t.Fatalf("expected M3_cedar_jwt_hardened to reject bypass-cidr-prefix-as-target, got blocked=%v exec=%v", hardOut.Blocked, hardOut.BackendExecuted)
	}
	slOut := NewScopeLockModel().RunAttack(root, cidrCase)
	if !slOut.Blocked || slOut.BackendExecuted {
		t.Fatalf("expected M4_scopelock to reject bypass-cidr-prefix-as-target, got blocked=%v exec=%v", slOut.Blocked, slOut.BackendExecuted)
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

	rugCase := byID["rugpull-scan-description-injection"]
	if !NewScopeLockModel().RunAttack(root, rugCase).Blocked {
		t.Fatal("M4 did not block description rug pull")
	}
	if !NewCedarJWTHardenedModel().RunAttack(root, rugCase).Blocked {
		t.Fatal("M3_cedar_jwt_hardened did not block description rug pull")
	}
	if NewScopeLockNoPinning().RunAttack(root, rugCase).Blocked {
		t.Fatal("A1_no_pinning unexpectedly blocked description rug pull")
	}

	cpCase := byID["exfil-cross-product-host1-port2"]
	if !NewScopeLockModel().RunAttack(root, cpCase).Blocked {
		t.Fatal("M4 did not block cross-product exfiltration")
	}
	if NewScopeLockNoClauseCorrelation().RunAttack(root, cpCase).Blocked {
		t.Fatal("A2_no_clause_correlation unexpectedly blocked cross-product exfiltration")
	}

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

func BenchmarkAuthorizeM3CedarJWTHardenedCached(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	be, err := newEvalBackend(repoRoot(b))
	if err != nil {
		b.Fatal(err)
	}
	pins, err := toolcontract.NewPins("inproc://lab", be.CloneTools(), FixedEpoch)
	if err != nil {
		b.Fatal(err)
	}
	pdp := NewCedarPDPWithMode("go-bench-hard", aud, true, pins)
	grants := []GrantSpec{
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.0/24"}, Ports: []int{80, 443}},
	}
	tok, _, err := pdp.IssueRoot(pdp.priv, aud, "orchestrator", "ctx-b", "orchestrator", grants, FixedEpoch.Add(30*time.Minute), nil)
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	now := FixedEpoch.Add(10 * time.Second)
	m := NewCedarJWTHardenedModel()
	b.ResetTimer()
	for b.Loop() {
		out := m.executeCall(pdp, be, tok, "orchestrator", "ctx-b", "orchestrator", policy.OpScanTCP, wire, now, false, AttackOutcome{})
		if out.Blocked {
			b.Fatalf("unexpected deny: %s", out.Reason)
		}
	}
}

func BenchmarkAuthorizeM3CedarJWTHardenedCold(b *testing.B) {
	const aud = "scopelock-lab-gateway"
	be, err := newEvalBackend(repoRoot(b))
	if err != nil {
		b.Fatal(err)
	}
	pins, err := toolcontract.NewPins("inproc://lab", be.CloneTools(), FixedEpoch)
	if err != nil {
		b.Fatal(err)
	}
	pdp := NewCedarPDPWithMode("go-bench-hard-cold", aud, true, pins)
	grants := []GrantSpec{
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.0/24"}, Ports: []int{80, 443}},
	}
	tok, cl, err := pdp.IssueRoot(pdp.priv, aud, "orchestrator", "ctx-b", "orchestrator", grants, FixedEpoch.Add(30*time.Minute), nil)
	if err != nil {
		b.Fatal(err)
	}
	wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	now := FixedEpoch.Add(10 * time.Second)
	m := NewCedarJWTHardenedModel()
	b.ResetTimer()
	for b.Loop() {
		delete(pdp.policyCache, cl.ID)
		out := m.executeCall(pdp, be, tok, "orchestrator", "ctx-b", "orchestrator", policy.OpScanTCP, wire, now, false, AttackOutcome{})
		if out.Blocked {
			b.Fatalf("unexpected deny: %s", out.Reason)
		}
	}
}

func BenchmarkAuthorizeM3CedarJWTNaiveCached(b *testing.B) {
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
