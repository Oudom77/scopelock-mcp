package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"

	"scopelock-mcp/internal/policy"
)

const testAudience = "scopelock-lab-gateway"

type fixture struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	v    *Verifier
	now  time.Time
	root []byte
}

func rootScope(now time.Time) policy.Scope {
	return policy.Scope{
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.56.0/24")},
		Ports:     []uint16{22, 80, 443, 8080},
		Artifacts: []string{"auth-log-01", "web-access-01"},
		NotAfter:  now.Add(30 * time.Minute),
	}
}

func childScope(now time.Time) policy.Scope {
	return policy.Scope{
		Networks: []netip.Prefix{netip.MustParsePrefix("192.168.56.110/32")},
		Ports:    []uint16{80, 443},
		NotAfter: now.Add(5 * time.Minute),
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(pub, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root, err := Issue(priv, testAudience, rootScope(now))
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{pub: pub, priv: priv, v: v, now: now, root: root}
}

func scan(ip string, now time.Time, ports ...uint16) policy.Request {
	return policy.ScanRequest(netip.MustParseAddr(ip), ports, now)
}

func mustAttenuate(t *testing.T, token []byte, s policy.Scope) []byte {
	t.Helper()
	out, err := Attenuate(token, s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// appendRaw appends an arbitrary Datalog block with Biscuit's own API,
// bypassing every ScopeLock helper — what a malicious holder would do.
func appendRaw(t *testing.T, token []byte, datalog string) []byte {
	t.Helper()
	b, err := biscuit.Unmarshal(token)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := parser.FromStringBlock(datalog)
	if err != nil {
		t.Fatal(err)
	}
	bb := b.CreateBlock()
	if err := bb.AddBlock(blk); err != nil {
		t.Fatal(err)
	}
	out, err := b.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatal(err)
	}
	ser, err := out.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return ser
}

func TestRootCapability(t *testing.T) {
	f := newFixture(t)
	tests := []struct {
		name string
		req  policy.Request
		want Kind // 0 = allowed
	}{
		{"scan inside network", scan("192.168.56.110", f.now, 80, 443), 0},
		{"scan all granted ports", scan("192.168.56.7", f.now, 22, 80, 443, 8080), 0},
		{"artifact granted", policy.ArtifactRequest("auth-log-01", f.now), 0},
		{"ip outside network", scan("192.168.57.110", f.now, 80), KindScope},
		{"public ip", scan("8.8.8.8", f.now, 80), KindScope},
		{"ipv6 target", scan("fd00::1", f.now, 80), KindScope},
		{"one forbidden port poisons the request", scan("192.168.56.110", f.now, 80, 3389), KindScope},
		{"artifact not granted", policy.ArtifactRequest("secret-keys", f.now), KindScope},
		{"unknown operation", policy.Request{Operation: "exec_shell", Now: f.now}, KindScope},
		{"expired", scan("192.168.56.110", f.now.Add(31*time.Minute), 80), KindExpired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.v.Authorize(f.root, tc.req)
			if got := KindOf(err); got != tc.want {
				t.Fatalf("kind = %d (%v), want %d", got, err, tc.want)
			}
			if tc.want == 0 && err != nil {
				t.Fatalf("expected allow, got %v", err)
			}
		})
	}
}

func TestIPv4MappedTargetIsUnmapped(t *testing.T) {
	f := newFixture(t)
	addr, err := policy.ParseTarget("::ffff:192.168.57.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Authorize(f.root, policy.ScanRequest(addr, []uint16{80}, f.now)); KindOf(err) != KindScope {
		t.Fatalf("mapped address outside scope must be denied, got %v", err)
	}
}

func TestOfflineAttenuation(t *testing.T) {
	f := newFixture(t)
	// No private key is involved from here on.
	child := mustAttenuate(t, f.root, childScope(f.now))

	inf, err := f.v.Authorize(child, scan("192.168.56.110", f.now, 80, 443))
	if err != nil {
		t.Fatalf("delegated capability should authorize its own scope: %v", err)
	}
	if inf.Depth != 1 || inf.ID == "" || inf.ID == inf.RootID {
		t.Fatalf("unexpected info %+v", inf)
	}

	tests := []struct {
		name string
		req  policy.Request
		want Kind
	}{
		{"forbidden ip (in parent, not child)", scan("192.168.56.111", f.now, 80), KindScope},
		{"forbidden port (in parent, not child)", scan("192.168.56.110", f.now, 22), KindScope},
		{"mixed ports", scan("192.168.56.110", f.now, 80, 443, 22), KindScope},
		{"forbidden operation (in parent, not child)", policy.ArtifactRequest("auth-log-01", f.now), KindScope},
		{"after child expiry, before parent expiry", scan("192.168.56.110", f.now.Add(6*time.Minute), 80), KindExpired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.v.Authorize(child, tc.req); KindOf(err) != tc.want {
				t.Fatalf("kind = %d (%v), want %d", KindOf(err), err, tc.want)
			}
			// The same request is fine for the parent (or within parent
			// lifetime), proving the child block is what denies it.
			if _, err := f.v.Authorize(f.root, tc.req); err != nil {
				t.Fatalf("parent should allow %s: %v", tc.name, err)
			}
		})
	}
}

// A child block that claims more than its parent is constructible — Biscuit
// attenuation is offline, nobody can stop a holder appending a block — but
// the verifier still evaluates the parent's checks, so nothing is gained.
func TestWideningAttemptsGainNothing(t *testing.T) {
	f := newFixture(t)
	wide := func(mod func(*policy.Scope)) []byte {
		s := rootScope(f.now)
		mod(&s)
		return mustAttenuate(t, f.root, s)
	}
	tests := []struct {
		name  string
		token []byte
		req   policy.Request
		want  Kind
	}{
		{
			"widen subnet to /16",
			wide(func(s *policy.Scope) { s.Networks = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")} }),
			scan("192.168.57.1", f.now, 80), KindScope,
		},
		{
			"widen subnet to 0.0.0.0/0",
			wide(func(s *policy.Scope) { s.Networks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }),
			scan("8.8.8.8", f.now, 80), KindScope,
		},
		{
			"widen ports",
			wide(func(s *policy.Scope) { s.Ports = append(s.Ports, 3389, 5900) }),
			scan("192.168.56.110", f.now, 3389), KindScope,
		},
		{
			"extend expiration",
			wide(func(s *policy.Scope) { s.NotAfter = f.now.Add(24 * time.Hour) }),
			scan("192.168.56.110", f.now.Add(2*time.Hour), 80), KindExpired,
		},
		{
			"add artifact",
			wide(func(s *policy.Scope) { s.Artifacts = append(s.Artifacts, "secret-keys") }),
			policy.ArtifactRequest("secret-keys", f.now), KindScope,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.v.Authorize(tc.token, tc.req); KindOf(err) != tc.want {
				t.Fatalf("widened child must be denied with kind %d, got %d (%v)", tc.want, KindOf(err), err)
			}
			// Still usable inside the parent's real scope.
			if _, err := f.v.Authorize(tc.token, scan("192.168.56.110", f.now, 80)); err != nil {
				t.Fatalf("in-scope request should still pass: %v", err)
			}
		})
	}
}

// A hostile holder appends a block full of facts that imitate the gateway's
// ambient facts and the issuer's grants. Biscuit scopes block facts to the
// block's own checks, so none of it may influence authority checks or the
// allow policy.
func TestInjectedFactsCannotBroaden(t *testing.T) {
	f := newFixture(t)
	child := mustAttenuate(t, f.root, childScope(f.now))
	evil := `
		right("read_lab_artifact");
		right("exec_shell");
		operation("read_lab_artifact");
		operation("exec_shell");
		artifact("auth-log-01");
		audience("scopelock-lab-gateway");
		time(2000-01-01T00:00:00Z);
		target_within("192.168.56.110/32");
		target_within("192.168.56.0/24");
		ports([80]);
		forged($x) <- operation($x);
	`
	for name, base := range map[string][]byte{"on root": f.root, "on child": child} {
		t.Run(name, func(t *testing.T) {
			tok := appendRaw(t, base, evil)
			deny := []policy.Request{
				scan("10.0.0.1", f.now, 80),
				scan("192.168.56.110", f.now, 3389),
				scan("192.168.56.110", f.now.Add(48*time.Hour), 80),
				{Operation: "exec_shell", Now: f.now},
				policy.ArtifactRequest("secret-keys", f.now),
			}
			for _, r := range deny {
				if _, err := f.v.Authorize(tok, r); err == nil {
					t.Fatalf("injected facts broadened authority for %+v", r)
				}
			}
		})
	}
	// The child never had the artifact operation; forged right()/operation()
	// facts must not restore it.
	tok := appendRaw(t, child, evil)
	if _, err := f.v.Authorize(tok, policy.ArtifactRequest("auth-log-01", f.now)); err == nil {
		t.Fatal("forged facts re-enabled an operation the child block removed")
	}
}

func TestInvalidTokens(t *testing.T) {
	f := newFixture(t)
	child := mustAttenuate(t, f.root, childScope(f.now))
	req := scan("192.168.56.110", f.now, 80)

	t.Run("signed by a different issuer", func(t *testing.T) {
		_, otherPriv, _ := GenerateIssuerKey()
		forged, err := Issue(otherPriv, testAudience, rootScope(f.now))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.v.Authorize(forged, req); KindOf(err) != KindInvalid {
			t.Fatalf("want KindInvalid, got %v", err)
		}
	})
	t.Run("every single-bit modification is rejected", func(t *testing.T) {
		for i := range child {
			mod := append([]byte(nil), child...)
			mod[i] ^= 0x01
			if _, err := f.v.Authorize(mod, req); err == nil {
				t.Fatalf("token modified at byte %d was accepted", i)
			}
		}
	})
	t.Run("truncated", func(t *testing.T) {
		for _, n := range []int{0, 1, len(child) / 2, len(child) - 1} {
			if _, err := f.v.Authorize(child[:n], req); KindOf(err) != KindInvalid {
				t.Fatalf("truncated to %d bytes: want KindInvalid, got %v", n, err)
			}
		}
	})
	t.Run("garbage", func(t *testing.T) {
		if _, err := f.v.Authorize([]byte("not a biscuit"), req); KindOf(err) != KindInvalid {
			t.Fatalf("want KindInvalid, got %v", err)
		}
	})
	t.Run("wrong audience", func(t *testing.T) {
		other, err := NewVerifier(f.pub, "some-other-service")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.Authorize(f.root, req); err == nil {
			t.Fatal("capability accepted by a gateway with a different audience")
		}
	})
	t.Run("authority block with no rights", func(t *testing.T) {
		// Signed by the real issuer but grants nothing: deny by default.
		b := biscuit.NewBuilder(f.priv)
		blk, _ := parser.FromStringBlock(`note("hello");`)
		if err := b.AddBlock(blk); err != nil {
			t.Fatal(err)
		}
		tok, err := b.Build()
		if err != nil {
			t.Fatal(err)
		}
		ser, _ := tok.Serialize()
		if _, err := f.v.Authorize(ser, req); KindOf(err) != KindScope {
			t.Fatalf("empty authority must not authorize, got %v", err)
		}
	})
}

func TestValidateSubset(t *testing.T) {
	f := newFixture(t)
	ok := childScope(f.now)
	if _, err := f.v.ValidateSubset(f.root, ok, f.now); err != nil {
		t.Fatalf("valid subset rejected: %v", err)
	}
	tests := []struct {
		name string
		mod  func(*policy.Scope)
	}{
		{"wider subnet", func(s *policy.Scope) { s.Networks = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")} }},
		{"sibling subnet", func(s *policy.Scope) { s.Networks = []netip.Prefix{netip.MustParsePrefix("192.168.57.0/24")} }},
		{"one network out of two outside", func(s *policy.Scope) {
			s.Networks = append(s.Networks, netip.MustParsePrefix("10.0.0.1/32"))
		}},
		{"extra port", func(s *policy.Scope) { s.Ports = []uint16{80, 443, 3389} }},
		{"longer expiry", func(s *policy.Scope) { s.NotAfter = f.now.Add(31 * time.Minute) }},
		{"expiry in the past", func(s *policy.Scope) { s.NotAfter = f.now.Add(-time.Minute) }},
		{"unknown artifact", func(s *policy.Scope) { s.Artifacts = []string{"secret-keys"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := childScope(f.now)
			tc.mod(&s)
			if _, err := f.v.ValidateSubset(f.root, s, f.now); KindOf(err) != KindScope {
				t.Fatalf("want KindScope, got %v", err)
			}
		})
	}
	t.Run("grandchild must fit inside child", func(t *testing.T) {
		child := mustAttenuate(t, f.root, ok)
		g := childScope(f.now)
		g.Ports = []uint16{80}
		g.NotAfter = f.now.Add(time.Minute)
		if _, err := f.v.ValidateSubset(child, g, f.now); err != nil {
			t.Fatalf("narrower grandchild rejected: %v", err)
		}
		g.Ports = []uint16{22} // in root, not in child
		if _, err := f.v.ValidateSubset(child, g, f.now); KindOf(err) != KindScope {
			t.Fatalf("grandchild wider than child accepted: %v", err)
		}
	})
	t.Run("expired parent", func(t *testing.T) {
		later := f.now.Add(time.Hour)
		s := childScope(later)
		if _, err := f.v.ValidateSubset(f.root, s, later); KindOf(err) != KindExpired {
			t.Fatalf("want KindExpired, got %v", err)
		}
	})
}

func TestMultiHopAttenuation(t *testing.T) {
	f := newFixture(t)
	tok := f.root
	for i := 0; i < MaxBlocks-1; i++ {
		tok = mustAttenuate(t, tok, childScope(f.now))
	}
	if _, err := f.v.Authorize(tok, scan("192.168.56.110", f.now, 80)); err != nil {
		t.Fatalf("chain at max depth should verify: %v", err)
	}
	if _, err := Attenuate(tok, childScope(f.now)); KindOf(err) != KindInvalid {
		t.Fatalf("chain longer than MaxBlocks must be refused, got %v", err)
	}
}

func TestEncodeDecode(t *testing.T) {
	f := newFixture(t)
	got, err := Decode(" " + Encode(f.root) + "\n")
	if err != nil || string(got) != string(f.root) {
		t.Fatalf("round trip failed: %v", err)
	}
	for _, bad := range []string{"", "   ", "!!!not base64!!!"} {
		if _, err := Decode(bad); KindOf(err) != KindInvalid {
			t.Fatalf("Decode(%q) should be KindInvalid, got %v", bad, err)
		}
	}
}

func TestInfoNeverContainsToken(t *testing.T) {
	f := newFixture(t)
	inf, err := f.v.Inspect(f.root)
	if err != nil {
		t.Fatal(err)
	}
	if len(inf.ID) != 16 || inf.Depth != 0 || len(inf.Attenuations) != 0 || !strings.Contains(inf.Dump, `right("scan_tcp")`) {
		t.Fatalf("unexpected info: %+v", inf)
	}
}

func TestMalformedProtobufNeverPanics(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)
	wires := []*pb.Biscuit{
		{},
		{Authority: &pb.SignedBlock{}},
		{Authority: &pb.SignedBlock{NextKey: &pb.PublicKey{}}},
		{Authority: &pb.SignedBlock{NextKey: &pb.PublicKey{}}, Proof: &pb.Proof{}},
	}
	for i, w := range wires {
		raw, err := (proto.MarshalOptions{AllowPartial: true}).Marshal(w)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.v.Inspect(raw); KindOf(err) != KindInvalid {
			t.Fatalf("case %d Inspect: want KindInvalid, got %v", i, err)
		}
		if _, err := f.v.Authorize(raw, req); KindOf(err) != KindInvalid {
			t.Fatalf("case %d Authorize: want KindInvalid, got %v", i, err)
		}
	}
}

// Regression test for biscuit-go v2.2.2 panic in Authorizer when Proof.NextSecret
// is not 32 bytes (ed25519.NewKeyFromSeed panics on wrong seed length).
func TestMalformedProofOnValidBiscuitDeniedWithoutPanic(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)
	for _, size := range []int{0, 1, 31, 33, 64} {
		var wire pb.Biscuit
		if err := proto.Unmarshal(f.root, &wire); err != nil {
			t.Fatal(err)
		}
		wire.Proof.Content = &pb.Proof_NextSecret{NextSecret: make([]byte, size)}
		modified, err := proto.Marshal(&wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.v.Inspect(modified); KindOf(err) != KindInvalid {
			t.Fatalf("Inspect accepted proof seed length %d: %v", size, err)
		}
		if _, err := f.v.Authorize(modified, req); KindOf(err) != KindInvalid {
			t.Fatalf("Authorize accepted proof seed length %d: %v", size, err)
		}
	}
}

func TestChildCannotTruncateParentChain(t *testing.T) {
	f := newFixture(t)
	child := mustAttenuate(t, f.root, childScope(f.now))
	var wire pb.Biscuit
	if err := proto.Unmarshal(child, &wire); err != nil {
		t.Fatal(err)
	}
	// Strip the attenuation block while keeping the child's proof.
	wire.Blocks = nil
	truncated, err := proto.Marshal(&wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Inspect(truncated); KindOf(err) != KindInvalid {
		t.Fatalf("truncated child token accepted: %v", err)
	}
}

func TestIPv6TargetAuthorization(t *testing.T) {
	pub, priv, err := GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(pub, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok, err := Issue(priv, testAudience, policy.Scope{
		Networks: []netip.Prefix{netip.MustParsePrefix("fd00:1234::/64")},
		Ports:    []uint16{443},
		NotAfter: now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Authorize(tok, scan("fd00:1234::1", now, 443)); err != nil {
		t.Fatalf("valid IPv6 target rejected (check maxDatalogFacts): %v", err)
	}
	if _, err := v.Authorize(tok, scan("fd00:9999::1", now, 443)); KindOf(err) != KindScope {
		t.Fatalf("out-of-scope IPv6 target should fail with KindScope, got %v", err)
	}
}

func FuzzCapabilityDoesNotPanic(f *testing.F) {
	for _, raw := range [][]byte{{}, {1}, {10, 0}, {10, 2, 10, 0}, []byte("not a biscuit")} {
		f.Add(raw)
	}
	pub, _, err := GenerateIssuerKey()
	if err != nil {
		f.Fatal(err)
	}
	v, err := NewVerifier(pub, testAudience)
	if err != nil {
		f.Fatal(err)
	}
	req := scan("192.168.56.110", time.Now(), 80)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > MaxTokenBytes {
			return
		}
		_, _ = v.Inspect(raw)
		_, _ = v.Authorize(raw, req)
	})
}

func TestContextAndRoleBindingAcrossDelegationChain(t *testing.T) {
	pub, priv, err := GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(pub, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// Root capability bound to stable task context "ctx_task_01", without a
	// conflicting per-session equality check.
	rootScope := rootScope(now)
	rootScope.ContextID = "ctx_task_01"
	root, err := Issue(priv, testAudience, rootScope)
	if err != nil {
		t.Fatal(err)
	}
	rootInfo, err := v.Inspect(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(rootInfo.RevocationIDs) != 1 || rootInfo.RevocationIDs[0] == "" {
		t.Fatalf("expected 1 full revocation ID on root, got %v", rootInfo.RevocationIDs)
	}

	// Child attenuation narrows scope and restricts to worker role, inheriting ctx_task_01.
	cs := childScope(now)
	cs.ContextID = "ctx_task_01"
	cs.AllowedRole = policy.RoleWorker
	if _, err := v.ValidateSubset(root, cs, now); err != nil {
		t.Fatalf("valid context+role subset rejected: %v", err)
	}
	child := mustAttenuate(t, root, cs)

	// Grandchild further narrows ports to 443 only.
	gs := cs
	gs.Ports = []uint16{443}
	gs.NotAfter = now.Add(2 * time.Minute)
	if _, err := v.ValidateSubset(child, gs, now); err != nil {
		t.Fatalf("valid grandchild rejected: %v", err)
	}
	grandchild := mustAttenuate(t, child, gs)

	// Legitimate child and grandchild succeed under matching context + worker role.
	req := scan("192.168.56.110", now, 443)
	req.ContextID = "ctx_task_01"
	req.CallerRole = policy.RoleWorker
	childInfo, err := v.Authorize(child, req)
	if err != nil {
		t.Fatalf("child failed in valid context+role: %v", err)
	}
	gcInfo, err := v.Authorize(grandchild, req)
	if err != nil {
		t.Fatalf("grandchild failed in valid context+role: %v", err)
	}
	// Cascading revocation invariant: every descendant shares Block 0's exact RevocationID.
	if len(childInfo.RevocationIDs) != 2 || childInfo.RevocationIDs[0] != rootInfo.RevocationIDs[0] {
		t.Fatalf("child revocation IDs missing root ID: %v vs %v", childInfo.RevocationIDs, rootInfo.RevocationIDs)
	}
	if len(gcInfo.RevocationIDs) != 3 || gcInfo.RevocationIDs[0] != rootInfo.RevocationIDs[0] || gcInfo.RevocationIDs[1] != childInfo.RevocationIDs[1] {
		t.Fatalf("grandchild revocation IDs broken: %v", gcInfo.RevocationIDs)
	}

	// Unrelated context is rejected cryptographically.
	wrongCtx := req
	wrongCtx.ContextID = "ctx_other_99"
	if _, err := v.Authorize(child, wrongCtx); KindOf(err) != KindScope {
		t.Fatalf("unrelated context accepted: %v", err)
	}
	noCtx := req
	noCtx.ContextID = ""
	if _, err := v.Authorize(child, noCtx); KindOf(err) != KindScope {
		t.Fatalf("missing context accepted: %v", err)
	}

	// Wrong caller role is rejected cryptographically.
	wrongRole := req
	wrongRole.CallerRole = policy.RoleOrchestrator
	if _, err := v.Authorize(child, wrongRole); KindOf(err) != KindScope {
		t.Fatalf("orchestrator role accepted on worker-bound child: %v", err)
	}

	// Injected context/role facts in an adversarial block cannot spoof gateway facts.
	spoofed := appendRaw(t, child, `context("ctx_task_01"); caller_role("worker");`)
	if _, err := v.Authorize(spoofed, wrongCtx); KindOf(err) != KindScope {
		t.Fatalf("spoofed context fact bypassed root context check: %v", err)
	}
	if _, err := v.Authorize(spoofed, wrongRole); KindOf(err) != KindScope {
		t.Fatalf("spoofed caller_role fact bypassed child role check: %v", err)
	}
}

func TestDelegationDepthEnforcementAndZeroTimestampRejection(t *testing.T) {
	f := newFixture(t)

	// 1. MaxDelegationDepth = 0 (allow_delegation = false): root works, child MUST be rejected!
	d0 := 0
	s0 := rootScope(f.now)
	s0.MaxDelegationDepth = &d0
	root0, err := Issue(f.priv, testAudience, s0)
	if err != nil {
		t.Fatal(err)
	}
	req := scan("192.168.56.110", f.now, 80)
	if _, err := f.v.Authorize(root0, req); err != nil {
		t.Fatalf("root with max_depth=0 should work directly: %v", err)
	}
	if _, err := f.v.ValidateSubset(root0, childScope(f.now), f.now); KindOf(err) != KindScope {
		t.Fatalf("ValidateSubset must reject delegation on max_depth=0 root, got %v", err)
	}
	// Even offline attenuation MUST be rejected by Biscuit Datalog delegation_depth check!
	offlineChild := mustAttenuate(t, root0, childScope(f.now))
	if _, err := f.v.Authorize(offlineChild, req); KindOf(err) != KindScope {
		t.Fatalf("offline child of max_depth=0 root MUST be rejected, got %v", err)
	}

	// 2. MaxDelegationDepth = 1: depth 1 works, depth 2 MUST be rejected!
	d1 := 1
	s1 := rootScope(f.now)
	s1.MaxDelegationDepth = &d1
	root1, err := Issue(f.priv, testAudience, s1)
	if err != nil {
		t.Fatal(err)
	}
	child1 := mustAttenuate(t, root1, childScope(f.now))
	if _, err := f.v.Authorize(child1, req); err != nil {
		t.Fatalf("depth 1 child should be allowed for max_depth=1: %v", err)
	}
	child2 := mustAttenuate(t, child1, childScope(f.now))
	if _, err := f.v.Authorize(child2, req); KindOf(err) != KindScope {
		t.Fatalf("depth 2 grandchild MUST be rejected for max_depth=1, got %v", err)
	}

	// 3. Zero timestamp MUST be rejected (never bypasses expiration checks!).
	zeroReq := req
	zeroReq.Now = time.Time{}
	if _, err := f.v.Authorize(root1, zeroReq); KindOf(err) != KindInvalid {
		t.Fatalf("expected KindInvalid on zero req.Now, got %v", err)
	}
	// 4. Padding-only base64 Decode("====") MUST return KindInvalid.
	if _, err := Decode("===="); KindOf(err) != KindInvalid {
		t.Fatalf("expected KindInvalid on padding-only Decode, got %v", err)
	}
}
