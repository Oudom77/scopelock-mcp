package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/policy"
)

// Small enough to exhaustively probe every resource in the issuer ceiling.
func reviewCeiling() *approval.Ceiling {
	return &approval.Ceiling{
		Networks:  []string{"192.0.2.0/30", "198.51.100.1/32", "2001:db8::1/128"},
		Ports:     []int{80, 443},
		Artifacts: []string{"auth-log-01", "web-access-01"},
	}
}

type resources struct {
	Targets   []netip.Prefix
	Ports     []uint16
	Artifacts []string
}

// Expand only explicit pairs for comparison. A port with no target in
// diff.add identifies no individual host. The UI can also hint at current
// networks. Never infer the signed grant from this presentation.
func (r resources) probes() []policy.Request {
	var requests []policy.Request
	for _, n := range r.Targets {
		if n.Addr().BitLen()-n.Bits() > 4 {
			panic("unbounded review fixture")
		}
		for ip := n.Masked().Addr(); n.Contains(ip); ip = ip.Next() {
			for _, port := range r.Ports {
				requests = append(requests, policy.ScanRequest(ip, []uint16{port}, epoch))
			}
		}
	}
	for _, id := range r.Artifacts {
		requests = append(requests, policy.ArtifactRequest(id, epoch))
	}
	return requests
}

func tuple(req policy.Request) string {
	if req.Operation == policy.OpScanTCP {
		return fmt.Sprintf("%s(%s)", req.Operation, netip.AddrPortFrom(req.Target.Addr(), req.Ports[0]))
	}
	return fmt.Sprintf("%s(%s)", req.Operation, req.Artifact)
}

func (r resources) tuples() []string {
	var out []string
	for _, req := range r.probes() {
		out = append(out, tuple(req))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type authority struct {
	tuples []string
	expiry time.Time
	depth  int
}

func (l *lab) authority(t *testing.T, g broker.GrantView) authority {
	owner, err := l.br.Sessions.Get(g.OwnerSessionID)
	check(t, err)
	token, _, err := l.br.ResolveForCaller(owner, g.GrantID)
	check(t, err)
	ceiling, err := reviewCeilingScope()
	check(t, err)
	candidates := resources{ceiling.Networks, ceiling.Ports, ceiling.Artifacts}
	var a authority
	var witness policy.Request
	verify := func(token []byte, req policy.Request) error {
		_, err := l.br.Verifier.Authorize(token, req)
		return err
	}
	for _, req := range candidates.probes() {
		req.ContextID, req.CallerRole = g.ContextID, owner.Role
		err := verify(token, req)
		if auth.KindOf(err) == auth.KindScope {
			continue
		}
		check(t, err)
		a.tuples = append(a.tuples, tuple(req))
		witness = req
	}
	if len(a.tuples) == 0 {
		t.Fatal("no authorized witness")
	}
	slices.Sort(a.tuples)
	// Verify both edges of the claimed deadline and measure the signed depth
	// bound with real, otherwise nonrestrictive holder blocks.
	a.expiry = g.ExpiresAt
	witness.Now = a.expiry
	check(t, verify(token, witness))
	witness.Now = a.expiry.Add(time.Second)
	if auth.KindOf(verify(token, witness)) != auth.KindExpired {
		t.Fatal("incorrect signed expiry")
	}
	witness.Now, witness.CallerRole = l.now, policy.RoleWorker
	a.depth = g.DelegationDepth
	for a.depth < auth.MaxBlocks-1 {
		token, err = auth.Attenuate(token, ceiling)
		check(t, err)
		err = verify(token, witness)
		if auth.KindOf(err) == auth.KindScope {
			break
		}
		check(t, err)
		a.depth++
	}
	if g.DelegationDepth == 0 && (g.Scope.MaxDelegationDepth == nil || a.depth != *g.Scope.MaxDelegationDepth) {
		t.Fatal("depth metadata differs from signed checks")
	}
	return a
}

func reviewCeilingScope() (policy.Scope, error) {
	c := reviewCeiling()
	all := approval.CanonicalScope{
		Targets: c.Networks, Ports: c.Ports, ArtifactIDs: c.Artifacts,
		AllowDelegation: true, MaxDelegationDepth: 7,
	}
	return all.ToPolicyScope("", "", epoch.Add(time.Hour))
}

func compareReview(t *testing.T, before, after authority, card approval.CanonicalScope, raw json.RawMessage) outcome {
	diff := decode[struct{ Current, Add resources }](t, raw)
	if !slices.Equal(diff.Current.tuples(), before.tuples) {
		t.Fatal("current panel differs from prior grant")
	}
	edit, err := card.ToPolicyScope("", "", after.expiry)
	check(t, err)
	fields := resources{edit.Networks, edit.Ports, edit.Artifacts}
	if !slices.Equal(fields.tuples(), after.tuples) {
		t.Fatal("editable fields differ from replacement")
	}
	if !after.expiry.Equal(epoch.Add(time.Duration(card.TTLSeconds)*time.Second)) || after.depth != card.MaxDelegationDepth {
		t.Fatal("proposal metadata differs from replacement")
	}
	if !before.expiry.Equal(after.expiry) {
		t.Fatal("unexpected expiry change")
	}
	var added []string
	for _, v := range before.tuples {
		if !slices.Contains(after.tuples, v) {
			t.Fatalf("lost %s", v)
		}
	}
	for _, v := range after.tuples {
		if !slices.Contains(before.tuples, v) {
			added = append(added, v)
		}
	}
	shown := diff.Add.tuples()
	if slices.Equal(added, shown) && before.depth == after.depth {
		return outcome{"allow", "complete diff"}
	}
	return outcome{"allow", fmt.Sprintf("added %v, diff.add targets %v ports %v artifacts %v, depth %d -> %d", added, diff.Add.Targets, diff.Add.Ports, diff.Add.Artifacts, before.depth, after.depth)}
}
