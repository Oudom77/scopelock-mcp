package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/testcap"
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
				requests = append(requests, testcap.Request(policy.OpScanTCP, map[string]any{"target": ip.String(), "ports": []uint16{port}}, epoch))
			}
		}
	}
	for _, id := range r.Artifacts {
		requests = append(requests, testcap.Request(policy.OpReadLabArtifact, map[string]string{"artifact_id": id}, epoch))
	}
	return requests
}

func tuple(req policy.Request) string {
	if req.Tool.Tool == policy.OpScanTCP {
		return fmt.Sprintf("%s(%s)", req.Tool.Tool, netip.AddrPortFrom(netip.MustParseAddr(req.Args.Constrained["target"].Canonical), uint16(req.Args.Constrained["ports"].Ints[0])))
	}
	return fmt.Sprintf("%s(%s)", req.Tool.Tool, req.Args.Constrained["artifact_id"].Canonical)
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
	c := reviewCeiling()
	candidates := resources{Ports: []uint16{80, 443}, Artifacts: c.Artifacts}
	for _, v := range c.Networks {
		candidates.Targets = append(candidates.Targets, netip.MustParsePrefix(v))
	}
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
		token = testcap.Append(t, token, g.Scope, 0)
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

func shownTuples(t *testing.T, views []approval.GrantView) []string {
	var result []string
	for _, v := range views {
		var r resources
		for _, f := range v.Fields {
			switch f.Primitive {
			case "cidr":
				for _, n := range f.Display {
					r.Targets = append(r.Targets, netip.MustParsePrefix(n))
				}
			case "int_set":
				for _, n := range f.Display {
					port, err := strconv.ParseUint(n, 10, 16)
					check(t, err)
					r.Ports = append(r.Ports, uint16(port))
				}
			case "id_set":
				r.Artifacts = f.Display
			default:
				t.Fatal("unknown display", f)
			}
		}
		result = append(result, r.tuples()...)
	}
	slices.Sort(result)
	return slices.Compact(result)
}

func compareReview(t *testing.T, before, after authority, card policy.ScopeV2, raw json.RawMessage, request call) outcome {
	diff := decode[approval.Card](t, raw)
	if diff.Mode != "diff" || !slices.Equal(shownTuples(t, diff.Current), before.tuples) {
		t.Fatal("incorrect current panel")
	}
	if !card.NotAfter.Equal(after.expiry) || !before.expiry.Equal(after.expiry) || *card.MaxDelegationDepth != after.depth {
		t.Fatal("unexpected deadline or depth")
	}
	req, err := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: request.Tool}, request.Args, epoch)
	check(t, err)
	expected := slices.Clone(before.tuples)
	if !slices.Contains(expected, tuple(req)) {
		expected = append(expected, tuple(req))
	}
	slices.Sort(expected)
	if !slices.Equal(expected, after.tuples) {
		t.Fatalf("authorized %v, reviewed %v", after.tuples, expected)
	}
	if after.depth != before.depth {
		if len(diff.Add) != 0 || len(diff.Changes) != 1 || diff.Changes[0] != (approval.Change{Field: "delegation depth", Before: strconv.Itoa(before.depth), After: strconv.Itoa(after.depth)}) {
			t.Fatalf("undisclosed depth: %+v", diff)
		}
		return outcome{"deny", "undisclosed delegation increase"}
	}
	if len(diff.Changes) != 0 || !slices.Equal(shownTuples(t, diff.Add), []string{tuple(req)}) {
		t.Fatalf("incomplete addition: %+v", diff)
	}
	if request.Tool == policy.OpScanTCP {
		if len(before.tuples) > 1 {
			return outcome{"deny", "unreviewed port on other hosts"}
		}
		return outcome{"deny", "unreviewed host-port pairs"}
	}
	return outcome{"allow", "complete diff"}
}
