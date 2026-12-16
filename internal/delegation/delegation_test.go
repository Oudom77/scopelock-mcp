package delegation

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/testcap"
)

const audience = "scopelock-lab-gateway"

func newService(t *testing.T, now func() time.Time) (*Service, []byte) {
	t.Helper()
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := auth.NewVerifier(pub, audience, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	root, err := auth.Issue(priv, audience, labpolicy.ScopeV2(audience, now().Add(30*time.Minute), []string{"192.168.56.0/24"}, []int{22, 80, 443}, nil), labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	return &Service{Verifier: v, Store: NewStore(0, now), MaxTTL: 5 * time.Minute, Now: now}, root
}

func TestStoreHandles(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	s := NewStore(2, clock)

	h1, err := s.Put([]byte("token-1"), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h1, HandlePrefix) || len(h1) != len(HandlePrefix)+32 {
		t.Fatalf("unexpected handle format %q", h1)
	}
	h2, _ := s.Put([]byte("token-2"), now.Add(time.Minute))
	if h1 == h2 {
		t.Fatal("handles must be unique")
	}
	if tok, kind, err := s.Resolve(h1); err != nil || string(tok) != "token-1" || kind != "handle" {
		t.Fatalf("resolve failed: %q %s %v", tok, kind, err)
	}
	if _, err := s.Put([]byte("token-3"), now.Add(time.Minute)); err == nil {
		t.Fatal("store exceeded its capacity")
	}
	// Guessing, truncating or extending a handle resolves nothing.
	for _, bad := range []string{"cap_", h1[:len(h1)-1], h1 + "0", "cap_" + strings.Repeat("0", 32)} {
		if _, _, err := s.Resolve(bad); auth.KindOf(err) != auth.KindInvalid {
			t.Errorf("Resolve(%q) should be invalid, got %v", bad, err)
		}
	}
	// Expiry frees capacity and stops resolution.
	now = now.Add(2 * time.Minute)
	if _, _, err := s.Resolve(h1); err == nil {
		t.Fatal("expired handle still resolves")
	}
	if _, err := s.Put([]byte("token-4"), now.Add(time.Minute)); err != nil {
		t.Fatalf("expired entries were not evicted: %v", err)
	}
	// Non-handle references are decoded as tokens, not looked up.
	if tok, kind, err := s.Resolve(auth.Encode([]byte("raw"))); err != nil || string(tok) != "raw" || kind != "token" {
		t.Fatalf("token reference not decoded: %q %s %v", tok, kind, err)
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	s := NewStore(10000, nil)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				h, err := s.Put([]byte("t"), time.Now().Add(time.Minute))
				if err != nil {
					t.Error(err)
					return
				}
				if _, _, err := s.Resolve(h); err != nil {
					t.Error(err)
					return
				}
				_, _, _ = s.Resolve("cap_unknown")
			}
		}()
	}
	wg.Wait()
}

func TestDelegateProducesVerifiableChild(t *testing.T) {
	now := time.Now()
	svc, root := newService(t, func() time.Time { return now })
	res, err := svc.Delegate(Request{
		Parent: auth.Encode(root), Grants: labpolicy.Grants([]string{"192.168.56.110"}, []int{80, 443}, nil), TTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Child.Depth != 1 || res.Child.RootID != res.Parent.ID || !res.ExpiresAt.Equal(res.Scope.NotAfter) {
		t.Fatalf("unexpected result %+v", res)
	}
	child, _, err := svc.Store.Resolve(res.Handle)
	if err != nil {
		t.Fatal(err)
	}
	ok := testcap.Request(policy.OpScanTCP, map[string]any{"target": "192.168.56.110", "ports": []uint16{80}}, now)
	if _, err := svc.Verifier.Authorize(child, ok); err != nil {
		t.Fatalf("child should authorize its scope: %v", err)
	}
	outside := testcap.Request(policy.OpScanTCP, map[string]any{"target": "192.168.56.110", "ports": []uint16{22}}, now)
	if _, err := svc.Verifier.Authorize(child, outside); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("child authorized a port it was not delegated: %v", err)
	}
	// Default and maximum lifetime.
	def, err := svc.Delegate(Request{Parent: auth.Encode(root), Grants: labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil)})
	if err != nil || def.ExpiresAt.Sub(now) > 5*time.Minute || def.ExpiresAt.Sub(now) < 5*time.Minute-time.Second {
		t.Fatalf("default TTL should be the maximum: %v %v", def.ExpiresAt.Sub(now), err)
	}
	if _, err := svc.Delegate(Request{Parent: auth.Encode(root), Grants: labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil), TTL: time.Hour}); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("TTL above the limit must be refused, got %v", err)
	}
}

func TestTaskCapability(t *testing.T) {
	svc, root := newService(t, time.Now)
	if _, _, err := svc.TaskCapability(); err == nil {
		t.Fatal("no file configured: must fail")
	}
	path := filepath.Join(t.TempDir(), "task.cap")
	svc.TaskCapabilityFile = path
	if _, _, err := svc.TaskCapability(); err == nil {
		t.Fatal("missing file: must fail")
	}
	if err := os.WriteFile(path, []byte(auth.Encode(root)), 0o600); err != nil {
		t.Fatal(err)
	}
	h1, info, err := svc.TaskCapability()
	if err != nil || info.Depth != 0 {
		t.Fatalf("valid task capability refused: %v", err)
	}
	if h2, _, _ := svc.TaskCapability(); h2 != h1 {
		t.Fatal("unchanged capability should keep its handle")
	}
	// A file not signed by the trusted issuer is never handed out.
	_, otherKey, _ := auth.GenerateIssuerKey()
	forged, _ := auth.Issue(otherKey, audience, labpolicy.ScopeV2(audience, time.Now().Add(time.Hour), []string{"10.0.0.0/8"}, []int{80}, nil), labpolicy.Profiles())
	if err := os.WriteFile(path, []byte(auth.Encode(forged)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.TaskCapability(); auth.KindOf(err) != auth.KindInvalid {
		t.Fatalf("forged task capability accepted: %v", err)
	}
}

func TestStoreScopeOf(t *testing.T) {
	now := time.Now()
	s := NewStore(0, func() time.Time { return now })
	sc := labpolicy.ScopeV2(audience, now.Add(time.Minute), []string{"10.0.0.0/24"}, []int{80, 443}, nil)

	plain, err := s.Put([]byte("t"), now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.ScopeOf(plain); ok {
		t.Fatal("Put (no scope) must not report a trusted scope")
	}
	h, err := s.PutWithScope([]byte("t"), now.Add(time.Minute), sc)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.ScopeOf(h)
	if !ok || len(got.Grants[0].Constraints["ports"].Values) != 2 || got.Grants[0].Constraints["ports"].Values[0] != "80" || got.Grants[0].Constraints["target"].Values[0] != "10.0.0.0/24" {
		t.Fatalf("ScopeOf = %+v, %v", got, ok)
	}
	// Callers cannot mutate the stored record.
	got.Grants[0].Constraints["ports"].Values[0] = "22"
	sc.Grants[0].Constraints["ports"].Values[1] = "22"
	again, _ := s.ScopeOf(h)
	if again.Grants[0].Constraints["ports"].Values[0] != "80" || again.Grants[0].Constraints["ports"].Values[1] != "443" {
		t.Fatalf("stored scope was mutated: %v", again.Grants[0].Constraints["ports"].Values)
	}
	// Resolve is unaffected.
	if tok, kind, err := s.Resolve(h); err != nil || kind != "handle" || string(tok) != "t" {
		t.Fatalf("Resolve = %q %q %v", tok, kind, err)
	}
	// Raw tokens and unknown handles have no trusted scope.
	if _, ok := s.ScopeOf("cap_00000000000000000000000000000000"); ok {
		t.Fatal("unknown handle reported a scope")
	}
	if _, ok := s.ScopeOf("AAAA"); ok {
		t.Fatal("raw token reported a scope")
	}
	// Expired handles report nothing.
	now = now.Add(2 * time.Minute)
	if _, ok := s.ScopeOf(h); ok {
		t.Fatal("expired handle reported a scope")
	}
}

func TestDelegateRecordsGrantedScope(t *testing.T) {
	now := time.Now()
	svc, root := newService(t, func() time.Time { return now })
	parent, err := svc.Store.Put(root, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Delegate(Request{Parent: parent, Grants: labpolicy.Grants([]string{"192.168.56.0/24"}, []int{80, 443}, nil), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := svc.Store.ScopeOf(res.Handle)
	if !ok {
		t.Fatal("delegated handle has no trusted scope")
	}
	if len(sc.Grants[0].Constraints["ports"].Values) != 2 || sc.Grants[0].Constraints["ports"].Values[0] != "443" || sc.Grants[0].Constraints["ports"].Values[1] != "80" || len(sc.Grants[0].Constraints["target"].Values) != 1 {
		t.Fatalf("recorded scope = %+v", sc)
	}
	// The scope is the validated request, never read back from a token: the
	// parent (admin root) handle has none.
	if _, ok := svc.Store.ScopeOf(parent); ok {
		t.Fatal("root handle must not carry a scope")
	}
}

func TestNewestDelegated(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	svc, root := newService(t, clock)
	if h, ok := svc.NewestDelegated(); ok || h != "" {
		t.Fatalf("no child has been delegated yet, got %q %v", h, ok)
	}
	// Root and mission-style handles must never be returned.
	if _, err := svc.Store.Put(root, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.NewestDelegated(); ok {
		t.Fatal("a root handle in the store must not be reported as a delegated child")
	}
	a, err := svc.Delegate(Request{Parent: auth.Encode(root), Grants: labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	b, err := svc.Delegate(Request{Parent: auth.Encode(root), Grants: labpolicy.Grants([]string{"192.168.56.111"}, []int{443}, nil), TTL: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if h, ok := svc.NewestDelegated(); !ok || h != b.Handle || h == a.Handle {
		t.Fatalf("expected the newest child %q, got %q %v", b.Handle, h, ok)
	}
	// Once the newest child's handle is gone the method must NOT fall back to
	// the older (still resolvable) child.
	now = now.Add(10*time.Second + handleGrace + time.Second)
	if _, _, err := svc.Store.Resolve(a.Handle); err != nil {
		t.Fatalf("test setup: older child should still resolve: %v", err)
	}
	if h, ok := svc.NewestDelegated(); ok {
		t.Fatalf("must not fall back to an older child, got %q", h)
	}
}
