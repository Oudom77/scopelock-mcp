package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/testcap"
)

const testAudience = "scopelock-lab-gateway"

type fixture struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	v    *Verifier
	now  time.Time
	root []byte
}

func rootScope(now time.Time) policy.ScopeV2 {
	return labpolicy.ScopeV2(testAudience, now.Add(30*time.Minute), []string{"192.168.56.0/24"}, []int{22, 80, 443, 8080}, []string{"auth-log-01", "web-access-01"})
}

func childScope(now time.Time) policy.ScopeV2 {
	return labpolicy.ScopeV2(testAudience, now.Add(5*time.Minute), []string{"192.168.56.110/32"}, []int{80, 443}, nil)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(pub, testAudience, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root, err := Issue(priv, testAudience, rootScope(now), labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{pub: pub, priv: priv, v: v, now: now, root: root}
}

func scan(ip string, now time.Time, ports ...uint16) policy.Request {
	return testcap.Request(policy.OpScanTCP, map[string]any{"target": ip, "ports": ports}, now)
}
func artifact(id string, now time.Time) policy.Request {
	return testcap.Request(policy.OpReadLabArtifact, map[string]string{"artifact_id": id}, now)
}

func mustAttenuate(t *testing.T, token []byte, s policy.ScopeV2) []byte {
	t.Helper()
	return testcap.Append(t, token, s, 0)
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
		{"artifact granted", artifact("auth-log-01", f.now), 0},
		{"ip outside network", scan("192.168.57.110", f.now, 80), KindScope},
		{"public ip", scan("8.8.8.8", f.now, 80), KindScope},
		{"ipv6 target", scan("fd00::1", f.now, 80), KindScope},
		{"one forbidden port poisons the request", scan("192.168.56.110", f.now, 80, 3389), KindScope},
		{"artifact not granted", artifact("secret-keys", f.now), KindScope},
		{"unknown operation", policy.Request{Tool: policy.ToolKey{Tool: "exec_shell"}, Now: f.now}, KindScope},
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
	if _, err := f.v.Authorize(f.root, scan(addr.String(), f.now, 80)); KindOf(err) != KindScope {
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
		{"forbidden operation (in parent, not child)", artifact("auth-log-01", f.now), KindScope},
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
	wide := func(mod func(*policy.ScopeV2)) []byte {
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
			wide(func(s *policy.ScopeV2) { testcap.Set(s, "target", "192.168.0.0/16") }),
			scan("192.168.57.1", f.now, 80), KindScope,
		},
		{
			"widen to a different network",
			wide(func(s *policy.ScopeV2) { testcap.Set(s, "target", "192.168.56.0/24", "8.8.8.8/32") }),
			scan("8.8.8.8", f.now, 80), KindScope,
		},
		{
			"widen ports",
			wide(func(s *policy.ScopeV2) { testcap.Set(s, "ports", "22", "80", "443", "8080", "3389", "5900") }),
			scan("192.168.56.110", f.now, 3389), KindScope,
		},
		{
			"extend expiration",
			wide(func(s *policy.ScopeV2) { s.NotAfter = f.now.Add(24 * time.Hour) }),
			scan("192.168.56.110", f.now.Add(2*time.Hour), 80), KindExpired,
		},
		{
			"add artifact",
			wide(func(s *policy.ScopeV2) { testcap.Set(s, "artifact_id", "auth-log-01", "web-access-01", "secret-keys") }),
			artifact("secret-keys", f.now), KindScope,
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
				{Tool: policy.ToolKey{Tool: "exec_shell"}, Now: f.now},
				artifact("secret-keys", f.now),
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
	if _, err := f.v.Authorize(tok, artifact("auth-log-01", f.now)); err == nil {
		t.Fatal("forged facts re-enabled an operation the child block removed")
	}
}

func TestInvalidTokens(t *testing.T) {
	f := newFixture(t)
	child := mustAttenuate(t, f.root, childScope(f.now))
	req := scan("192.168.56.110", f.now, 80)

	t.Run("signed by a different issuer", func(t *testing.T) {
		_, otherPriv, _ := GenerateIssuerKey()
		forged, err := Issue(otherPriv, testAudience, rootScope(f.now), labpolicy.Profiles())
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
		other, err := NewVerifier(f.pub, "some-other-service", labpolicy.Profiles())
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
		if _, err := f.v.Authorize(ser, req); KindOf(err) != KindInvalid {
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
		mod  func(*policy.ScopeV2)
	}{
		{"wider subnet", func(s *policy.ScopeV2) { testcap.Set(s, "target", "192.168.0.0/16") }},
		{"sibling subnet", func(s *policy.ScopeV2) { testcap.Set(s, "target", "192.168.57.0/24") }},
		{"one network out of two outside", func(s *policy.ScopeV2) {
			testcap.Set(s, "target", "192.168.56.110/32", "10.0.0.1/32")
		}},
		{"extra port", func(s *policy.ScopeV2) { testcap.Set(s, "ports", "80", "443", "3389") }},
		{"longer expiry", func(s *policy.ScopeV2) { s.NotAfter = f.now.Add(31 * time.Minute) }},
		{"expiry in the past", func(s *policy.ScopeV2) { s.NotAfter = f.now.Add(-time.Minute) }},
		{"unknown artifact", func(s *policy.ScopeV2) {
			s.Grants = append(s.Grants, labpolicy.Grants(nil, nil, []string{"secret-keys"})...)
		}},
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
		testcap.Set(&g, "ports", "80")
		g.NotAfter = f.now.Add(time.Minute)
		if _, err := f.v.ValidateSubset(child, g, f.now); err != nil {
			t.Fatalf("narrower grandchild rejected: %v", err)
		}
		testcap.Set(&g, "ports", "22") // in root, not in child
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
	if _, err := f.v.Attenuate(tok, childScope(f.now)); KindOf(err) != KindInvalid {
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
	if len(inf.ID) != 16 || inf.Depth != 0 || len(inf.Attenuations) != 0 || !strings.Contains(inf.Dump, `right("lab/scan_tcp")`) {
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
	v, err := NewVerifier(pub, testAudience, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok, err := Issue(priv, testAudience, labpolicy.ScopeV2(testAudience, now.Add(10*time.Minute), []string{"fd00:1234::/64"}, []int{443}, nil), labpolicy.Profiles())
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
	v, err := NewVerifier(pub, testAudience, labpolicy.Profiles())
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
	v, err := NewVerifier(pub, testAudience, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// Root capability bound to stable task context "ctx_task_01", without a
	// conflicting per-session equality check.
	rootScope := rootScope(now)
	rootScope.ContextID = "ctx_task_01"
	root, err := Issue(priv, testAudience, rootScope, labpolicy.Profiles())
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
	gs := cs.Clone()
	testcap.Set(&gs, "ports", "443")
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
	if _, err := v.Authorize(spoofed, wrongCtx); KindOf(err) != KindInvalid {
		t.Fatalf("spoofed context fact bypassed root context check: %v", err)
	}
	if _, err := v.Authorize(spoofed, wrongRole); KindOf(err) != KindInvalid {
		t.Fatalf("spoofed caller_role fact bypassed child role check: %v", err)
	}
}

func TestDelegationDepthEnforcementAndZeroTimestampRejection(t *testing.T) {
	f := newFixture(t)

	// 1. MaxDelegationDepth = 0 (allow_delegation = false): root works, child MUST be rejected!
	d0 := 0
	s0 := rootScope(f.now)
	s0.MaxDelegationDepth = &d0
	root0, err := Issue(f.priv, testAudience, s0, labpolicy.Profiles())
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
	root1, err := Issue(f.priv, testAudience, s1, labpolicy.Profiles())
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

func TestIndependentHalvesAndDelegation(t *testing.T) {
	f := newFixture(t)
	for _, pair := range [][4]string{{"0.0.0.0/1", "128.0.0.0/1", "1.2.3.4", "192.0.2.1"}, {"::/1", "8000::/1", "::1", "ffff::1"}} {
		sc := labpolicy.ScopeV2(testAudience, f.now.Add(time.Hour), []string{pair[0]}, []int{80}, nil)
		sc.Grants = append(sc.Grants, labpolicy.Grants([]string{pair[1]}, []int{443}, nil)...)
		root, err := Issue(f.priv, testAudience, sc, labpolicy.Profiles())
		if err != nil {
			t.Fatal(err)
		}
		for i, ip := range pair[2:] {
			for j, ports := range [][]uint16{{80}, {443}, {80, 443}} {
				_, err := f.v.Authorize(root, scan(ip, f.now, ports...))
				if (i == j) != (err == nil) {
					t.Fatalf("%s %v: %v", ip, ports, err)
				}
			}
		}
		for _, ports := range [][]int{{80, 443}, {80}} {
			child := labpolicy.ScopeV2(testAudience, sc.NotAfter, pair[:2], ports, nil)
			if _, err = f.v.Attenuate(root, child); KindOf(err) != KindScope {
				t.Fatalf("combined grants: %v", err)
			}
		}
		// Even when every individual address/port pair is allowed, a single
		// child grant cannot take coverage from two different parents.
		sc.Grants = append(sc.Grants, labpolicy.Grants([]string{pair[1]}, []int{80}, nil)...)
		root, err = Issue(f.priv, testAudience, sc, labpolicy.Profiles())
		if err != nil {
			t.Fatal(err)
		}
		union := labpolicy.ScopeV2(testAudience, sc.NotAfter, pair[:2], []int{80}, nil)
		if _, err = f.v.ValidateSubset(root, union, f.now); KindOf(err) != KindScope {
			t.Fatalf("union preflight: %v", err)
		}
		if _, err = f.v.Inspect(testcap.Append(t, root, union, 0)); KindOf(err) != KindScope {
			t.Fatalf("union parent: %v", err)
		}
	}
}

func TestBlockContextAndSemantics(t *testing.T) {
	f := newFixture(t)
	sc, err := rootScope(f.now).Normalize(labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	parsed, ctx, err := compileBlock(sc, testAudience, labpolicy.Profiles(), true)
	if err != nil {
		t.Fatal(err)
	}
	altered := sc.Clone()
	altered.NotAfter = altered.NotAfter.Add(time.Hour)
	alt, err := altered.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := GenerateIssuerKey()
	for _, tc := range []struct {
		name, ctx string
		key       ed25519.PrivateKey
		source    string
	}{
		{"wrong signing key", string(alt), other, ""},
		{"different checks", string(alt), f.priv, ""},
		{"absent", "", f.priv, ""},
		{"unsupported version", strings.Replace(ctx, `"version":2`, `"version":3`, 1), f.priv, ""},
		{"duplicate", `{"version":2,` + ctx[1:], f.priv, ""},
		{"noncanonical", ctx + " ", f.priv, ""},
		{"v1", "", f.priv, `right("lab/scan_tcp");`},
		{"missing semantics", ctx, f.priv, `right("lab/scan_tcp");`},
		{"unsupported semantics", ctx, f.priv, `right("lab/scan_tcp"); check if semantics("scopelock-v3");`},
		{"ambiguous semantics", ctx, f.priv, `right("lab/scan_tcp"); check if semantics("scopelock-v2") or semantics("other");`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			block := parsed
			if tc.source != "" {
				var err error
				block, err = parser.FromStringBlock(tc.source)
				if err != nil {
					t.Fatal(err)
				}
			}
			b, err := buildBlock(tc.key, nil, block, tc.ctx)
			if err != nil {
				t.Fatal(err)
			}
			token, err := b.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.v.Inspect(token); err == nil {
				t.Fatal("accepted invalid preflight")
			}
			if _, err = f.v.Authorize(token, scan("192.168.56.110", f.now, 80)); err == nil {
				t.Fatal("accepted invalid authorization")
			}
		})
	}
	parent, _ := biscuit.Unmarshal(f.root)
	bb := parent.CreateBlock()
	child, _, err := compileBlock(sc, sc.Audience, labpolicy.Profiles(), false)
	if err != nil {
		t.Fatal(err)
	}
	bb.SetContext(string(alt))
	if err = bb.AddBlock(child); err != nil {
		t.Fatal(err)
	}
	forged, err := parent.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := forged.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.v.Authorize(raw, scan("192.168.56.110", f.now, 80)); err == nil {
		t.Fatal("mismatched attenuation checks")
	}
}

func TestUniversalPrefixRejectedAtIssuance(t *testing.T) {
	f := newFixture(t)
	for _, prefix := range []string{"0.0.0.0/0", "::/0"} {
		sc := labpolicy.ScopeV2(testAudience, f.now.Add(time.Hour), []string{prefix}, []int{80}, nil)
		if token, err := Issue(f.priv, testAudience, sc, labpolicy.Profiles()); err == nil || len(token) != 0 || !strings.Contains(err.Error(), "/0 prefix is forbidden") {
			t.Fatalf("unexpected issuance result for %s: %v", prefix, err)
		}
	}
}

// A replacement block can be internally consistent and have its own valid
// proof, yet be signed by a key the preceding block never authorized.
func TestForgedAttenuationContextSignedByDifferentKey(t *testing.T) {
	f := newFixture(t)
	original := testcap.Append(t, f.root, childScope(f.now), 0)
	_, other, err := GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	otherRoot, err := Issue(other, testAudience, rootScope(f.now), labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	changed := childScope(f.now)
	testcap.Set(&changed, "ports", "22", "80")
	replacement := testcap.Append(t, otherRoot, changed, 0)
	var valid, foreign pb.Biscuit
	if err := proto.Unmarshal(original, &valid); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(replacement, &foreign); err != nil {
		t.Fatal(err)
	}
	valid.Blocks[0] = foreign.Blocks[0]
	valid.Proof = foreign.Proof
	forged, err := proto.Marshal(&valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifiedScopes(forged, labpolicy.Profiles(), true); err != nil {
		t.Fatalf("fixture must have matching context and checks: %v", err)
	}
	if _, err := f.v.Inspect(forged); KindOf(err) != KindInvalid {
		t.Fatalf("foreign signing key accepted for preflight: %v", err)
	}
	if _, err := f.v.Authorize(forged, scan("192.168.56.110", f.now, 22)); KindOf(err) != KindInvalid {
		t.Fatalf("foreign signing key accepted: %v", err)
	}
}

func TestPreflightRejectsScalarWideningAtAnyBlock(t *testing.T) {
	f := newFixture(t)
	child := childScope(f.now)
	d := 2
	child.MaxDelegationDepth = &d
	parent, err := f.v.Attenuate(f.root, child)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"expiry", "depth", "removed depth"} {
		t.Run(name, func(t *testing.T) {
			next := child.Clone()
			switch name {
			case "expiry":
				next.NotAfter = next.NotAfter.Add(time.Second)
			case "depth":
				*next.MaxDelegationDepth++
			case "removed depth":
				next.MaxDelegationDepth = nil
			}
			if _, err := f.v.Attenuate(parent, next); KindOf(err) != KindScope {
				t.Fatalf("attenuation accepted: %v", err)
			}
			chain := testcap.Append(t, parent, next, 0)
			chain = testcap.Append(t, chain, child, 0)
			if _, err := f.v.Inspect(chain); KindOf(err) != KindScope {
				t.Fatalf("invalid intermediate scope passed: %v", err)
			}
		})
	}
}

func TestDispatchRequiresVerifiedToken(t *testing.T) {
	f := newFixture(t)
	req := scan("192.168.56.110", f.now, 80)
	_, recheck, err := f.v.AuthorizeForDispatch(f.root, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := recheck(f.now, strings.Repeat("0", 64)); KindOf(err) != KindScope {
		t.Fatalf("changed live contract: %v", err)
	}
	if err := recheck(time.Time{}, req.Contract); KindOf(err) != KindInvalid {
		t.Fatalf("missing timestamp: %v", err)
	}
	// A valid Biscuit signature alone cannot authorize unexpected syntax.
	extra := appendRaw(t, f.root, "check if true;")
	var wire pb.Biscuit
	if err := proto.Unmarshal(f.root, &wire); err != nil {
		t.Fatal(err)
	}
	wire.Authority.Signature[0] ^= 1
	forged, err := proto.Marshal(&wire)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range [][]byte{extra, forged} {
		if _, check, err := f.v.AuthorizeForDispatch(tok, req); check != nil || KindOf(err) != KindInvalid {
			t.Fatalf("expected invalid token without dispatch callback, got %v", err)
		}
	}
}
