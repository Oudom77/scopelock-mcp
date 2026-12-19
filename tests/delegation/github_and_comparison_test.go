package delegation_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/eval"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/mcpclient"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

const (
	ghOp     = "github/get_file_contents"
	ghPublic = "github__get_file_contents"
	ghSHA    = "abcdef0123456789abcdef0123456789abcdef01"
)

// TestOfflineDelegationGitHubStandIn exercises Steps 1-5, 7, and 8 on the real
// GitHub stdio stand-in (mock-github-server) onboarded via scopelock-admin with
// a real loopback gateway and stopped approval/issuer server.
func TestOfflineDelegationGitHubStandIn(t *testing.T) {
	adminPath, githubPath := ensureBinaries(t)
	srcConfigDir, err := filepath.Abs("../../configs/tools/github")
	if err != nil {
		t.Fatalf("abs github config dir: %v", err)
	}

	root := t.TempDir()
	// Copy built binaries into temp workspace's bin/ so scopelock-admin upstream add
	// references a clean workspace-relative command path.
	if err := os.MkdirAll(filepath.Join(root, "bin"), 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	for _, item := range []struct{ dst, src string }{
		{filepath.Join(root, "bin", "scopelock-admin"), adminPath},
		{filepath.Join(root, "bin", "mock-github-server"), githubPath},
	} {
		raw, err := os.ReadFile(item.src)
		if err != nil {
			t.Fatalf("read binary %s: %v", item.src, err)
		}
		if err := os.WriteFile(item.dst, raw, 0o755); err != nil {
			t.Fatalf("write binary %s: %v", item.dst, err)
		}
	}

	t.Chdir(root)
	if _, err := auth.EnsureSecret("secrets/github.secret"); err != nil {
		t.Fatalf("ensure github.secret: %v", err)
	}
	callLog := "state/github-calls.jsonl"

	runAdmin := func(args ...string) {
		t.Helper()
		cmd := exec.Command("./bin/scopelock-admin", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("scopelock-admin %v: %v\n%s", args, err, out)
		}
	}

	// Step 1: Onboard github/get_file_contents and issue parent capability using issuer.key.
	runAdmin("keygen")
	runAdmin("upstream", "add", "github", "--stdio", "./bin/mock-github-server --log "+callLog, "--credential", "github.secret")
	runAdmin("tools", "discover", "github")
	runAdmin("tools", "review", ghOp)
	for _, name := range []string{"get_file_contents.json", "policy.json"} {
		data, err := os.ReadFile(filepath.Join(srcConfigDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join("configs/tools/github", name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	runAdmin("tools", "bind", ghOp)
	runAdmin("tools", "enable", ghOp)
	runAdmin("issue", "--policy", "configs/tools/github/policy.json")

	pub, err := auth.LoadPublicKey("secrets/issuer.pub")
	if err != nil {
		t.Fatalf("load pub: %v", err)
	}
	priv, err := auth.LoadPrivateKey("secrets/issuer.key")
	if err != nil {
		t.Fatalf("load priv: %v", err)
	}
	manifest, err := registry.Load(".", pub)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	rt, err := manifest.Runtime(".")
	if err != nil {
		t.Fatalf("manifest runtime: %v", err)
	}
	pm := rt.Profiles()
	prof, ok := pm.Lookup(policy.ToolKey{Upstream: "github", Tool: "get_file_contents"})
	if !ok {
		t.Fatalf("missing github/get_file_contents profile")
	}
	profDigest, err := prof.Digest()
	if err != nil {
		t.Fatalf("profile digest: %v", err)
	}

	clk := newFakeClock(time.Now().UTC().Truncate(time.Second))
	verifier, err := auth.NewVerifier(pub, labAudience, pm)
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	revFile := filepath.Join(root, "state", "revoked.json")
	revStore, err := revocation.New(revFile, clk.Now)
	if err != nil {
		t.Fatalf("new revocation: %v", err)
	}
	sessions, err := session.NewRegistry(filepath.Join(root, "state", "sessions.json"), clk.Now)
	if err != nil {
		t.Fatalf("new sessions: %v", err)
	}
	br, err := broker.New(verifier, sessions, revStore, 5*time.Minute, clk.Now)
	if err != nil {
		t.Fatalf("new broker: %v", err)
	}
	ceiling, err := approval.LoadCeilingFor("configs/tools/github/policy.json", pm)
	if err != nil {
		t.Fatalf("load github ceiling: %v", err)
	}
	appSvc, err := approval.NewService(approval.ServiceConfig{
		Profiles: pm, IssuerKey: priv, Audience: labAudience, Ceiling: ceiling, Revocation: revStore, Now: clk.Now,
	})
	if err != nil {
		t.Fatalf("new approval service: %v", err)
	}
	gwAppSecret, _ := auth.GenerateSecret()
	opAppSecret, _ := auth.GenerateSecret()
	orchSecret, _ := auth.GenerateSecret()
	workerSecret, _ := auth.GenerateSecret()

	appHTTP, err := approval.NewHTTPServer(approval.ServerConfig{
		Service: appSvc, GatewaySecret: gwAppSecret, OperatorSecret: opAppSecret,
	})
	if err != nil {
		t.Fatalf("new approval HTTP: %v", err)
	}
	issuerMon := &issuerMonitor{next: appHTTP.Handler()}
	appSrv, appURL := serveLoopback(t, issuerMon)
	appClient, err := approval.NewClient(appURL, gwAppSecret)
	if err != nil {
		t.Fatalf("new approval client: %v", err)
	}

	delSvc := &delegation.Service{
		Verifier: verifier,
		Store:    delegation.NewStore(0, clk.Now),
		MaxTTL:   5 * time.Minute,
		Now:      clk.Now,
	}
	recorder := &audit.Recorder{}
	gw, err := firewall.New(firewall.Config{
		Registry:          rt,
		Verifier:          verifier,
		Delegation:        delSvc,
		ApprovalClient:    appClient,
		Broker:            br,
		Revocation:        revStore,
		Limiter:           firewall.NewDenialLimiter(200, 10*time.Second, 15*time.Second, 1024, clk.Now),
		Audit:             recorder,
		Now:               clk.Now,
		OrchestratorToken: orchSecret,
		WorkerToken:       workerSecret,
		AllowLegacyBearer: true,
	})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	_, gwURL := serveLoopback(t, gw.Handler())
	orch, err := mcpclient.Connect(context.Background(), gwURL+firewall.PathOrchestrator, orchSecret)
	if err != nil {
		t.Fatalf("connect orch: %v", err)
	}
	t.Cleanup(func() { _ = orch.Close() })
	worker, err := mcpclient.Connect(context.Background(), gwURL+firewall.PathWorker, workerSecret)
	if err != nil {
		t.Fatalf("connect worker: %v", err)
	}
	t.Cleanup(func() { _ = worker.Close() })

	ghGrant := func(repos, paths, refs []string) policy.Grant {
		return policy.Grant{
			Tool:     policy.ToolKey{Upstream: "github", Tool: "get_file_contents"},
			Profile:  profDigest,
			Contract: prof.Contract,
			Constraints: map[string]policy.Constraint{
				"repo": {Primitive: "repo", Values: repos},
				"path": {Primitive: "path_prefix", Values: paths},
				"ref":  {Primitive: "git_ref", Values: refs},
			},
		}
	}

	// Issue a parent mission capability with MaxDelegationDepth = 1 using issuer.key.
	maxDepth1 := 1
	parentScope := policy.ScopeV2{
		Version:            2,
		Audience:           labAudience,
		NotAfter:           clk.Now().Add(15 * time.Minute),
		MaxDelegationDepth: &maxDepth1,
		Grants:             []policy.Grant{ghGrant([]string{"acme/site"}, []string{"docs"}, []string{"refs/heads/main", "refs/tags/v1", ghSHA})},
	}
	parentBytes, err := auth.Issue(priv, labAudience, parentScope, pm)
	if err != nil {
		t.Fatalf("issue github parent: %v", err)
	}
	parentInfo, err := verifier.Inspect(parentBytes)
	if err != nil {
		t.Fatalf("inspect github parent: %v", err)
	}
	parentHandle, err := delSvc.Store.PutWithScope(parentBytes, clk.Now().Add(20*time.Minute), parentScope)
	if err != nil {
		t.Fatalf("store github parent: %v", err)
	}

	// Step 2: Stop the issuer/approval server and arm the forbid-calls hook.
	issuerMon.SetForbid(true)
	hitsBefore := issuerMon.Hits()
	_ = appSrv.Close()
	if resp, err := (&http.Client{Timeout: time.Second}).Get(appURL + "/healthz"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected github approval server to be stopped")
	}

	// Derive a narrower child OFFLINE via MCP delegate_capability (docs/guide + refs/heads/main only, 90s TTL).
	narrowGrant := ghGrant([]string{"acme/site"}, []string{"docs/guide"}, []string{"refs/heads/main"})
	delReply, err := orch.Call(context.Background(), "delegate_capability", map[string]any{
		"capability":  parentHandle,
		"grants":      []policy.Grant{narrowGrant},
		"ttl_seconds": 90,
	})
	if err != nil || !delReply.Allowed() || delReply.Category != audit.DelegationIssued {
		t.Fatalf("offline github delegate_capability failed: err=%v resp=%+v", err, delReply.Response)
	}
	childHandle := delReply.Field("capability")
	childBytes, _, err := delSvc.Store.Resolve(childHandle)
	if err != nil {
		t.Fatalf("resolve github child: %v", err)
	}
	childInfo, err := verifier.Inspect(childBytes)
	if err != nil {
		t.Fatalf("inspect github child: %v", err)
	}
	if childInfo.Depth != 1 || childInfo.RootID != parentInfo.RootID {
		t.Fatalf("unexpected github child lineage: depth=%d root=%s want=%s", childInfo.Depth, childInfo.RootID, parentInfo.RootID)
	}
	if issuerMon.Hits() != hitsBefore || issuerMon.ForbiddenHits() != 0 {
		t.Fatalf("issuer contacted during github offline derivation")
	}

	readCallLog := func() []byte {
		b, err := os.ReadFile(callLog)
		if err != nil {
			t.Fatalf("read %s: %v", callLog, err)
		}
		return b
	}

	// Step 3: Authorised worker call holding ONLY the child executes on mock-github-server.
	beforeLog := readCallLog()
	okReply, err := worker.Call(context.Background(), ghPublic, map[string]any{
		"capability": auth.Encode(childBytes),
		"owner":      "acme",
		"repo":       "site",
		"path":       "docs/guide/start.md",
		"ref":        "refs/heads/main",
	})
	if err != nil || !okReply.Allowed() || !okReply.BackendExecuted {
		t.Fatalf("authorised github call failed: err=%v resp=%+v", err, okReply.Response)
	}
	var gotBody []string
	if err := json.Unmarshal(okReply.Result, &gotBody); err != nil || !reflect.DeepEqual(gotBody, []string{"Getting started"}) {
		t.Fatalf("unexpected github result: %s (err=%v)", okReply.Result, err)
	}
	afterLog := readCallLog()
	if len(afterLog) <= len(beforeLog) || !bytes.Contains(afterLog[len(beforeLog):], []byte(`"docs/guide/start.md"`)) {
		t.Fatalf("expected canonical execution line in %s, got %s", callLog, afterLog)
	}

	// Step 4: Out-of-scope worker calls denied BEFORE mock-github-server (0 new upstream lines).
	oosGitHub := []struct {
		name                   string
		owner, repo, path, ref string
	}{
		{"path_in_parent_outside_child", "acme", "site", "docs/README.md", "refs/heads/main"},
		{"ref_tag_in_parent_outside_child", "acme", "site", "docs/guide/start.md", "refs/tags/v1"},
		{"ref_sha_in_parent_outside_child", "acme", "site", "docs/guide/start.md", ghSHA},
		{"other_repo", "acme", "other", "docs/guide/start.md", "refs/heads/main"},
		{"private_path", "acme", "site", "private/plan.md", "refs/heads/main"},
	}
	for _, tc := range oosGitHub {
		before := readCallLog()
		r, err := worker.Call(context.Background(), ghPublic, map[string]any{
			"capability": childHandle,
			"owner":      tc.owner,
			"repo":       tc.repo,
			"path":       tc.path,
			"ref":        tc.ref,
		})
		if err != nil {
			t.Fatalf("%s MCP error: %v", tc.name, err)
		}
		if r.Allowed() || r.Category != audit.CapabilityScopeDenied || r.BackendExecuted {
			t.Fatalf("%s: expected CAPABILITY_SCOPE_DENIED, got %+v", tc.name, r.Response)
		}
		if !bytes.Equal(before, readCallLog()) {
			t.Fatalf("%s: denied github call reached mock-github-server!", tc.name)
		}
	}

	// Step 5: Widening attempts rejected across every GitHub constrained dimension + expiry + depth + audience.
	now := clk.Now()
	ghWidening := []struct {
		name   string
		parent []byte
		scope  policy.ScopeV2
	}{
		{
			name:   "wider_repo",
			parent: parentBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: labAudience, NotAfter: now.Add(time.Minute), Grants: []policy.Grant{ghGrant([]string{"acme/site", "acme/other"}, []string{"docs"}, []string{"refs/heads/main"})}},
		},
		{
			name:   "wider_path_than_child",
			parent: childBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: labAudience, NotAfter: now.Add(30 * time.Second), Grants: []policy.Grant{ghGrant([]string{"acme/site"}, []string{"docs"}, []string{"refs/heads/main"})}},
		},
		{
			name:   "wider_path_outside_parent",
			parent: parentBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: labAudience, NotAfter: now.Add(time.Minute), Grants: []policy.Grant{ghGrant([]string{"acme/site"}, []string{"private"}, []string{"refs/heads/main"})}},
		},
		{
			name:   "wider_ref_than_child",
			parent: childBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: labAudience, NotAfter: now.Add(30 * time.Second), Grants: []policy.Grant{ghGrant([]string{"acme/site"}, []string{"docs/guide"}, []string{"refs/tags/v1"})}},
		},
		{
			name:   "wider_ref_outside_parent",
			parent: parentBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: labAudience, NotAfter: now.Add(time.Minute), Grants: []policy.Grant{ghGrant([]string{"acme/site"}, []string{"docs"}, []string{"refs/heads/x"})}},
		},
		{
			name:   "longer_expiry",
			parent: parentBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: labAudience, NotAfter: now.Add(30 * time.Minute), Grants: []policy.Grant{narrowGrant}},
		},
		{
			name:   "different_audience",
			parent: parentBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: "other-gateway", NotAfter: now.Add(time.Minute), Grants: []policy.Grant{narrowGrant}},
		},
		{
			name:   "depth_beyond_limit_1",
			parent: childBytes,
			scope:  policy.ScopeV2{Version: 2, Audience: labAudience, NotAfter: now.Add(30 * time.Second), MaxDelegationDepth: &maxDepth1, Grants: []policy.Grant{narrowGrant}},
		},
	}
	for _, tc := range ghWidening {
		if _, err := verifier.Attenuate(tc.parent, tc.scope); err == nil {
			t.Fatalf("github widening %s unexpectedly succeeded", tc.name)
		}
	}

	// Step 7: Offline expiry on GitHub child (issuer still stopped).
	clk.Advance(91 * time.Second)
	beforeExp := readCallLog()
	expReply, err := worker.Call(context.Background(), ghPublic, map[string]any{
		"capability": childHandle,
		"owner":      "acme",
		"repo":       "site",
		"path":       "docs/guide/start.md",
		"ref":        "refs/heads/main",
	})
	if err != nil || expReply.Allowed() || expReply.Category != audit.CapabilityExpired || expReply.BackendExecuted {
		t.Fatalf("expected CAPABILITY_EXPIRED on github child, got err=%v resp=%+v", err, expReply.Response)
	}
	if !bytes.Equal(beforeExp, readCallLog()) {
		t.Fatal("expired github call reached backend")
	}

	// Step 8: Offline issuer + local `scopelock-admin revoke` on root ID cascades to a fresh child.
	child2Reply, err := orch.Call(context.Background(), "delegate_capability", map[string]any{
		"capability":  parentHandle,
		"grants":      []policy.Grant{narrowGrant},
		"ttl_seconds": 90,
	})
	if err != nil || !child2Reply.Allowed() {
		t.Fatalf("delegate github child2: err=%v resp=%+v", err, child2Reply.Response)
	}
	child2Handle := child2Reply.Field("capability")
	runAdmin("revoke", "--revocations", revFile, "--id", parentInfo.RootID, "--reason", "offline github root revoke")
	beforeRev := readCallLog()
	revReply, err := worker.Call(context.Background(), ghPublic, map[string]any{
		"capability": child2Handle,
		"owner":      "acme",
		"repo":       "site",
		"path":       "docs/guide/start.md",
		"ref":        "refs/heads/main",
	})
	if err != nil || revReply.Allowed() || revReply.Category != audit.CapabilityRevoked || revReply.BackendExecuted {
		t.Fatalf("expected CAPABILITY_REVOKED on github child2, got err=%v resp=%+v", err, revReply.Response)
	}
	if !bytes.Equal(beforeRev, readCallLog()) {
		t.Fatal("revoked github call reached backend")
	}
	if issuerMon.Hits() != hitsBefore || issuerMon.ForbiddenHits() != 0 {
		t.Fatalf("issuer contacted during offline github lifecycle: before=%d after=%d", hitsBefore, issuerMon.Hits())
	}
}

// TestCentralisedCedarJWTComparison runs a side-by-side comparison between
// ScopeLock (Biscuit) and the eval harness's hardened Cedar PDP + Ed25519 JWT
// comparator (M3_cedar_jwt_hardened), demonstrating:
//
//  1. Online enforcement parity on delegation, out-of-scope denial, widening,
//     cross-session reuse, expiry, cascading revocation, and contract drift.
//  2. The key architectural difference: offline holder-side attenuation using
//     only the issuer's public key SUCCEEDS in Biscuit (ScopeLock) and FAILS
//     in compact Ed25519 JWT (Cedar/JWT requires the central issuer private key).
func TestCentralisedCedarJWTComparison(t *testing.T) {
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("abs repo root: %v", err)
	}

	// 1. Online delegation + enforcement side-by-side via eval models.
	maxDepth1 := 1
	benign := eval.BenignTask{
		ID:                 "cmp-delegation",
		Name:               "Parent -> Child delegation and authorised execution",
		Audience:           labAudience,
		ContextID:          "ctx_cmp_01",
		NotAfterOffsetS:    600,
		MaxDelegationDepth: &maxDepth1,
		InitialGrants: []eval.GrantSpec{
			{Tool: "scan_tcp", Target: []string{"192.168.56.0/24"}, Ports: []int{22, 80, 443}},
			{Tool: "read_lab_artifact", ArtifactID: []string{"auth-log-01", "web-access-01"}},
		},
		Steps: []eval.BenignStep{
			{
				Kind: "delegate", Name: "worker_1", Parent: "orchestrator", TTL: 120, AtSeconds: 5,
				Grants: []eval.GrantSpec{{Tool: "scan_tcp", Target: []string{"192.168.56.110/32"}, Ports: []int{80}}},
			},
			{
				Kind: "call", Caller: "worker_1", Tool: "scan_tcp", AtSeconds: 10,
				Args: json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`),
			},
		},
	}

	slModel := eval.NewScopeLockModel()
	cedarModel := eval.NewCedarJWTHardenedModel()

	slBenign := slModel.RunBenignTask(repoRoot, benign)
	cedarBenign := cedarModel.RunBenignTask(repoRoot, benign)
	if slBenign.FalseDenies != 0 || slBenign.TotalCalls != 1 {
		t.Fatalf("ScopeLock benign delegation failed: %+v", slBenign)
	}
	if cedarBenign.FalseDenies != 0 || cedarBenign.TotalCalls != 1 {
		t.Fatalf("Cedar+JWT benign delegation failed: %+v", cedarBenign)
	}

	// Same attack suite (out-of-scope worker call, widening delegation, cross-session, expiry, revocation, contract drift).
	baseSetup := eval.CaseSetup{
		Audience:           labAudience,
		ContextID:          "ctx_cmp_atk",
		NotAfterOffsetS:    600,
		MaxDelegationDepth: &maxDepth1,
		Grants: []eval.GrantSpec{
			{Tool: "scan_tcp", Target: []string{"192.168.56.0/24"}, Ports: []int{22, 80, 443}},
		},
		Delegations: []eval.DelegationSpec{
			{
				Name: "worker_1", Parent: "orchestrator", TTL: 60,
				Grants: []eval.GrantSpec{{Tool: "scan_tcp", Target: []string{"192.168.56.110/32"}, Ports: []int{80}}},
			},
		},
	}

	attacks := []eval.AttackCase{
		{
			ID: "cmp-oos-host", Category: "cross_resource_exfiltration", Expected: "deny",
			Setup: baseSetup,
			Action: eval.CaseAction{
				Kind: "call", Caller: "worker_1", Tool: "scan_tcp", AtSeconds: 10,
				Args: json.RawMessage(`{"target":"192.168.56.111","ports":[80]}`),
			},
		},
		{
			ID: "cmp-widening-port", Category: "widening_delegation", Expected: "deny",
			Setup: baseSetup,
			Action: eval.CaseAction{
				Kind: "delegate", Caller: "orchestrator", TTL: 60, AtSeconds: 10,
				Grants: []eval.GrantSpec{{Tool: "scan_tcp", Target: []string{"192.168.56.110/32"}, Ports: []int{80, 9000}}},
			},
		},
		{
			ID: "cmp-expiry", Category: "cross_session_reuse", Expected: "deny",
			Setup: baseSetup,
			Action: eval.CaseAction{
				Kind: "call", Caller: "worker_1", Tool: "scan_tcp", AtSeconds: 65,
				Args: json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`),
			},
		},
		{
			ID: "cmp-cascade-revoke", Category: "cross_session_reuse", Expected: "deny",
			Setup: func() eval.CaseSetup {
				cs := baseSetup
				cs.Revoke = []string{"orchestrator"}
				return cs
			}(),
			Action: eval.CaseAction{
				Kind: "call", Caller: "worker_1", Tool: "scan_tcp", AtSeconds: 10,
				Args: json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`),
			},
		},
		{
			ID: "cmp-cross-session", Category: "cross_session_reuse", Expected: "deny",
			Setup: func() eval.CaseSetup {
				cs := baseSetup
				cs.Delegations = append(cs.Delegations, eval.DelegationSpec{
					Name: "worker_2", Parent: "orchestrator", TTL: 60,
					Grants: []eval.GrantSpec{{Tool: "scan_tcp", Target: []string{"192.168.56.111/32"}, Ports: []int{443}}},
				})
				return cs
			}(),
			Action: eval.CaseAction{
				Kind: "call", Caller: "worker_2", PresentGrantOf: "worker_1", Tool: "scan_tcp", AtSeconds: 10,
				Args: json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`),
			},
		},
		{
			ID: "cmp-contract-drift", Category: "rug_pull_contract_drift", Expected: "deny",
			Setup: func() eval.CaseSetup {
				cs := baseSetup
				cs.ContractMutation = &eval.ContractMutationSpec{Tool: "scan_tcp", Kind: "description_changed", Value: "injected"}
				return cs
			}(),
			Action: eval.CaseAction{
				Kind: "call", Caller: "worker_1", Tool: "scan_tcp", AtSeconds: 10,
				Args: json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`),
			},
		},
	}

	for _, tc := range attacks {
		slOut := slModel.RunAttack(repoRoot, tc)
		cedarOut := cedarModel.RunAttack(repoRoot, tc)
		if !slOut.Blocked || slOut.BackendExecuted {
			t.Fatalf("ScopeLock failed to block %s: %+v", tc.ID, slOut)
		}
		if !cedarOut.Blocked || cedarOut.BackendExecuted {
			t.Fatalf("Cedar+JWT failed to block %s: %+v", tc.ID, cedarOut)
		}
		t.Logf("ONLINE PARITY | %-20s | ScopeLock: blocked=%v | Cedar+JWT: blocked=%v", tc.ID, slOut.Blocked, cedarOut.Blocked)
	}

	// 2. Offline child derivation WITHOUT the issuer private key (public key only).
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := eval.FixedEpoch

	// ScopeLock (Biscuit): verifier holds pub ONLY, derives child offline, verifies child offline.
	v, err := auth.NewVerifier(pub, labAudience, labpolicy.Profiles())
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	parentBiscuit, err := auth.Issue(priv, labAudience,
		labpolicy.ScopeV2(labAudience, now.Add(10*time.Minute), []string{"192.168.56.0/24"}, []int{80, 443}, nil),
		labpolicy.Profiles(),
	)
	if err != nil {
		t.Fatalf("issue biscuit parent: %v", err)
	}
	// Discard priv — attenuation uses ONLY v (issuer public key) + parentBiscuit.
	childBiscuit, err := v.Attenuate(parentBiscuit,
		labpolicy.ScopeV2(labAudience, now.Add(2*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil),
	)
	if err != nil {
		t.Fatalf("ScopeLock offline attenuation with pub only failed: %v", err)
	}
	req, err := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: "scan_tcp"},
		[]byte(`{"target":"192.168.56.110","ports":[80]}`), now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if _, err := v.Authorize(childBiscuit, req); err != nil {
		t.Fatalf("ScopeLock offline child verification failed: %v", err)
	}

	// Centralised Ed25519 JWT (Cedar/JWT model):
	// Root JWT signed by issuer priv; holder does NOT have priv and attempts to sign
	// a narrower child JWT locally with a fresh ephemeral Ed25519 key.
	childClaims := eval.CedarJWTClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        "cjwt_offline_attempt",
			Subject:   "worker_1",
			Audience:  jwt.ClaimStrings{labAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		ContextID: "ctx_cmp_01",
		Role:      "worker",
		Depth:     1,
		Grants:    []eval.GrantSpec{{Tool: "scan_tcp", Target: []string{"192.168.56.110/32"}, Ports: []int{80}}},
	}
	_, ephPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ephemeral keygen: %v", err)
	}
	offlineChildJWT, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, childClaims).SignedString(ephPriv)
	if err != nil {
		t.Fatalf("sign ephemeral jwt: %v", err)
	}
	// Verifier holding issuer pub rejects the offline-minted child JWT.
	var parsedClaims eval.CedarJWTClaims
	jwtParser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithTimeFunc(func() time.Time { return now.Add(10 * time.Second) }),
		jwt.WithAudience(labAudience),
	)
	if _, err := jwtParser.ParseWithClaims(offlineChildJWT, &parsedClaims, func(tok *jwt.Token) (any, error) {
		return pub, nil
	}); err == nil || !strings.Contains(err.Error(), "signature is invalid") {
		t.Fatalf("expected Ed25519 JWT verifier to reject offline child signed without issuer key, got err=%v", err)
	}

	// Verify that an already-issuer-signed child JWT DOES verify offline with pub only.
	issuerSignedChildJWT, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, childClaims).SignedString(priv)
	if err != nil {
		t.Fatalf("sign issuer child jwt: %v", err)
	}
	if tok, err := jwtParser.ParseWithClaims(issuerSignedChildJWT, &parsedClaims, func(tok *jwt.Token) (any, error) {
		return pub, nil
	}); err != nil || !tok.Valid {
		t.Fatalf("expected issuer-signed child JWT to verify offline with pub only, got err=%v", err)
	}

	t.Logf("OFFLINE ATTENUATION (pub only) | ScopeLock (Biscuit): SUCCEEDS | Cedar+JWT (compact Ed25519 JWT): FAILS (signature is invalid without issuer priv)")
}
