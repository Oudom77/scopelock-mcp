package broker

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/testcap"
)

func TestBrokerEntitlementIsolationAndCascadingRevocation(t *testing.T) {
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	dir := t.TempDir()

	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := auth.NewVerifier(pub, "scopelock-lab-gateway", labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewRegistry(filepath.Join(dir, "sessions.json"), clock)
	if err != nil {
		t.Fatal(err)
	}
	revStore, err := revocation.New(filepath.Join(dir, "revoked.json"), clock)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(verifier, sessions, revStore, 5*time.Minute, clock)
	if err != nil {
		t.Fatal(err)
	}

	// Create two unrelated orchestrator contexts: ctx_A and ctx_B.
	orchA, _, err := sessions.CreateRoot("ctx_A", "", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	orchB, _, err := sessions.CreateRoot("ctx_B", "", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Issue root Biscuit bound to ctx_A and bind it inside the broker.
	rootScope := labpolicy.ScopeV2("scopelock-lab-gateway", now.Add(30*time.Minute), []string{"192.168.56.0/24"}, []int{22, 80, 443, 8080}, []string{"auth-log-01"})
	rootScope.ContextID = "ctx_A"
	rootTok, err := auth.Issue(priv, "scopelock-lab-gateway", rootScope, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	rootGrant, err := b.BindRoot(orchA, rootTok, rootScope.NotAfter)
	if err != nil {
		t.Fatal(err)
	}

	// Delegate two distinct sibling worker sessions under orchA.
	del1, err := b.Delegate(orchA, rootGrant.GrantID, labpolicy.ScopeV2("scopelock-lab-gateway", time.Time{}, []string{"192.168.56.110/32"}, []int{80, 443}, nil), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	del2, err := b.Delegate(orchA, rootGrant.GrantID, labpolicy.ScopeV2("scopelock-lab-gateway", time.Time{}, []string{"192.168.56.111/32"}, []int{22}, nil), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Worker 1 auto-resolves its own bound grant with NO grantID passed!
	tok1, view1, err := b.ResolveForCaller(del1.WorkerSession, "")
	if err != nil || view1.GrantID != del1.Grant.GrantID {
		t.Fatalf("worker1 auto-resolve failed: view=%+v err=%v", view1, err)
	}
	req1 := testcap.Request(policy.OpScanTCP, map[string]any{"target": "192.168.56.110", "ports": []uint16{80, 443}}, now)
	req1.ContextID = del1.WorkerSession.ContextID
	req1.CallerRole = del1.WorkerSession.Role
	if _, err := verifier.Authorize(tok1, req1); err != nil {
		t.Fatalf("worker1 authorized scan failed: %v", err)
	}

	// 2. Worker 1 CANNOT exercise parent orchestrator's root grant!
	if _, _, err := b.ResolveForCaller(del1.WorkerSession, rootGrant.GrantID); !errors.Is(err, ErrUnauthorizedGrant) {
		t.Fatalf("worker1 accessed parent root grant: %v", err)
	}

	// 3. Worker 1 CANNOT exercise sibling worker 2's grant!
	if _, _, err := b.ResolveForCaller(del1.WorkerSession, del2.Grant.GrantID); !errors.Is(err, ErrUnauthorizedGrant) {
		t.Fatalf("worker1 accessed sibling grant: %v", err)
	}

	// 4. Unrelated session orchB (ctx_B) CANNOT exercise ctx_A's root or child grant!
	if _, _, err := b.ResolveForCaller(orchB, rootGrant.GrantID); !errors.Is(err, ErrUnauthorizedGrant) {
		t.Fatalf("unrelated session orchB accessed ctx_A root grant: %v", err)
	}
	if _, _, err := b.ResolveForCaller(orchB, del1.Grant.GrantID); !errors.Is(err, ErrUnauthorizedGrant) {
		t.Fatalf("unrelated session orchB accessed ctx_A child grant: %v", err)
	}

	// 5. Worker 1 CANNOT delegate!
	if _, err := b.Delegate(del1.WorkerSession, del1.Grant.GrantID, labpolicy.ScopeV2("scopelock-lab-gateway", time.Time{}, []string{"192.168.56.110/32"}, []int{80}, nil), time.Minute); !errors.Is(err, ErrUnauthorizedGrant) {
		t.Fatalf("worker session allowed to delegate: %v", err)
	}

	// 6. Cascading root revocation invalidates BOTH worker 1 and worker 2!
	if err := b.RevokeGrant(rootGrant.GrantID, "root revoked"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ResolveForCaller(del1.WorkerSession, ""); !errors.Is(err, ErrGrantRevoked) {
		t.Fatalf("worker1 still active after root revocation: %v", err)
	}
	if _, _, err := b.ResolveForCaller(del2.WorkerSession, ""); !errors.Is(err, ErrGrantRevoked) {
		t.Fatalf("worker2 still active after root revocation: %v", err)
	}
}
