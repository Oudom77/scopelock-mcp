package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/testcap"
)

func authResult(t *testing.T, err error) outcome {
	if err == nil {
		return outcome{"allow", "authorized"}
	}
	switch auth.KindOf(err) {
	case auth.KindExpired:
		return outcome{"deny", "expired"}
	case auth.KindInvalid:
		return outcome{"deny", err.Error()}
	case auth.KindScope:
		if strings.Contains(err.Error(), "too many facts") {
			return outcome{"deny", "fact limit"}
		}
		return outcome{"deny", "scope"}
	}
	t.Fatal(err)
	return outcome{}
}

type authInput struct {
	Scope                   fixtureScope
	Audience                string
	Child                   *fixtureScope
	Blocks                  int
	FactTotal               int `json:"fact_total"`
	ExtraFacts              int `json:"extra_facts"`
	Bytes                   int
	Tool                    string
	Target                  netip.Prefix
	Ports                   []uint16
	Artifact, Context, Role string
	Seconds                 int
}

func runAuth(t *testing.T, raw json.RawMessage) outcome {
	in := decode[authInput](t, raw)
	pub, key, err := auth.GenerateIssuerKey()
	check(t, err)
	v, err := auth.NewVerifier(pub, "lab", labpolicy.Profiles())
	check(t, err)
	if in.Audience == "" {
		in.Audience = "lab"
	}
	in.Scope.NotAfter = epoch.Add(120 * time.Second)
	in.Scope.Audience = in.Audience
	token, err := auth.Issue(key, in.Audience, in.Scope.ScopeV2, labpolicy.Profiles())
	if err != nil {
		// Match the frozen reason vocabulary to the actual v2 validation error.
		for detail, reason := range map[string]string{
			"at least one grant": "grants no operation", "empty constraint": "scan_tcp needs both networks and ports",
			"int_set:": "port 0 is not a valid TCP port", "exceeds maximum 64": "at most 64 entries per list",
			"max_delegation_depth must": "max_delegation_depth must be between 0 and 7", "invalid allowed_role": "invalid allowed role", "invalid context_id": "invalid context id",
			"IPv4-mapped IPv6 prefix length": "IPv4-mapped IPv6 prefix length must be >= 96", "id_set:": "invalid artifact id",
		} {
			if strings.Contains(err.Error(), detail) {
				return outcome{"deny", "scope: " + reason}
			}
		}
		if strings.Contains(err.Error(), "/0 prefix is forbidden") {
			return outcome{"deny", "scope"}
		}
		return outcome{"deny", err.Error()}
	}
	now := epoch.Add(time.Duration(in.Seconds) * time.Second)
	req := testcap.Request(in.Tool, map[string]any{"target": in.Target.Addr().String(), "ports": in.Ports}, now)
	if in.Tool == policy.OpReadLabArtifact {
		req = testcap.Request(in.Tool, map[string]string{"artifact_id": in.Artifact}, now)
	}
	req.ContextID, req.CallerRole = in.Context, in.Role
	if in.Target.IsValid() && !in.Target.IsSingleIP() {
		// These rows probe containment of a whole delegation prefix.
		probe := in.Scope.Clone()
		testcap.Set(&probe, "target", in.Target.String())
		if _, err := v.ValidateSubset(token, probe, now); err != nil {
			return authResult(t, err)
		}
	}
	if in.Child != nil {
		if in.Child.NotAfter.IsZero() {
			in.Child.NotAfter = in.Scope.NotAfter
		}
		token = testcap.Append(t, token, in.Child.ScopeV2, 0)
	}
	for i := 1; i < in.Blocks; i++ {
		token, err = v.Attenuate(token, in.Scope.ScopeV2)
		if err != nil {
			return authResult(t, err)
		}
	}
	if in.FactTotal > 0 {
		p, _ := v.Profiles().Lookup(req.Tool)
		facts, err := compile.AmbientFacts(compile.AmbientRequest{Profile: p, Extracted: req.Args, Contract: req.Contract, Now: now, Audience: "lab", Depth: 1, ContextID: in.Context, CallerRole: in.Role})
		check(t, err)
		rights, err := in.Scope.Operations()
		check(t, err)
		in.ExtraFacts = in.FactTotal - len(facts) - len(rights)
		if in.ExtraFacts <= 0 {
			t.Fatal("invalid padding")
		}
	}
	if in.ExtraFacts > 0 {
		token = testcap.Append(t, token, in.Scope.ScopeV2, in.ExtraFacts)
	}
	if in.Bytes > 0 {
		// Pad the outer envelope with an unknown protobuf field so the exact
		// size boundary is tested with intact signed blocks and a valid proof.
		token = protowire.AppendTag(token, 100, protowire.BytesType)
		token = protowire.AppendBytes(token, make([]byte, in.Bytes-len(token)-2))
		if len(token) != in.Bytes {
			t.Fatal("unexpected wire size")
		}
	}
	_, err = v.Authorize(token, req)
	return authResult(t, err)
}

type delegationInput struct {
	Parent    fixtureScope
	Targets   []string
	Ports     []int
	Artifacts []string
	TTL       int
	ParentTTL int `json:"parent_ttl"`
	WorkerTTL int `json:"worker_ttl"`
	Path      string
}

func runDelegation(t *testing.T, raw json.RawMessage) outcome {
	in := decode[delegationInput](t, raw)
	l := newLab(t)
	if in.ParentTTL == 0 {
		in.ParentTTL = 120
	}
	in.Parent.NotAfter = epoch.Add(time.Duration(in.ParentTTL) * time.Second)
	switch in.Path {
	case "", "service", "service-handle":
	case "broker", "broker-worker", "broker-registered", "broker-indirect":
		return l.brokerDelegation(t, in)
	default:
		t.Fatal("unknown delegation path")
	}
	token, err := auth.Issue(l.key, "lab", in.Parent.ScopeV2, labpolicy.Profiles())
	check(t, err)
	svc := delegation.Service{Verifier: l.br.Verifier, Store: delegation.NewStore(0, l.clock), MaxTTL: 5 * time.Minute, Now: l.clock}
	ref := auth.Encode(token)
	if in.Path == "service-handle" {
		ref, err = svc.Store.Put(token, in.Parent.NotAfter)
		check(t, err)
	}
	res, err := svc.Delegate(delegation.Request{
		Parent: ref, Grants: labpolicy.Grants(in.Targets, in.Ports, in.Artifacts), TTL: time.Duration(in.TTL) * time.Second,
	})
	if err != nil && in.Path != "" {
		return outcome{"deny", err.Error()}
	}
	if errors.Is(err, delegation.ErrBadRequest) {
		return outcome{"deny", "malformed delegation"}
	}
	if err != nil {
		return authResult(t, err)
	}
	child, _, err := svc.Store.Resolve(res.Handle)
	check(t, err)
	info, err := l.br.Verifier.Inspect(child)
	check(t, err)
	if info.Depth != 1 || info.RootID != res.Parent.ID {
		t.Fatal("unexpected child lineage")
	}
	if in.Path != "" {
		return l.signedLifetime(t, child, res.Scope, res.ExpiresAt)
	}
	return outcome{"allow", "delegated"}
}

func (l *lab) brokerDelegation(t *testing.T, in delegationInput) outcome {
	parent, _, grant := l.root(t, in.Parent.ScopeV2)
	childScope := policy.ScopeV2{Grants: labpolicy.Grants(nil, nil, in.Artifacts)}
	var registered []string
	switch in.Path {
	case "broker-worker":
		// The worker owns a valid grant with room for another attenuation.
		first, err := l.br.Delegate(parent, grant.GrantID, childScope, 2*time.Minute)
		check(t, err)
		parent, grant = first.WorkerSession, first.Grant
	case "broker-registered", "broker-indirect":
		owner := parent
		if in.Path == "broker-indirect" {
			// Same context and worker role, but a grandchild of the caller.
			middle, _, err := l.br.Sessions.CreateChild(parent.ID, "", time.Hour)
			check(t, err)
			owner = middle
		}
		worker, _, err := l.br.Sessions.CreateChild(owner.ID, "", time.Duration(in.WorkerTTL)*time.Second)
		check(t, err)
		registered = []string{worker.ID}
	}
	out, err := l.br.Delegate(parent, grant.GrantID, childScope, time.Duration(in.TTL)*time.Second, registered...)
	if err != nil {
		return outcome{"deny", err.Error()}
	}
	token, view, err := l.br.ResolveForCaller(out.WorkerSession, out.Grant.GrantID)
	check(t, err)
	return l.signedLifetime(t, token, view.Scope, view.ExpiresAt)
}

// Probe the signed boundary directly so session expiry cannot mask a
// longer-lived child. The exact deadline offset comes from the golden row.
func (l *lab) signedLifetime(t *testing.T, token []byte, scope policy.ScopeV2, expiry time.Time) outcome {
	if !scope.NotAfter.Equal(expiry) {
		t.Fatal("grant expiry differs from the stored scope")
	}
	req := testcap.Request(policy.OpReadLabArtifact, map[string]string{"artifact_id": scope.Grants[0].Constraints["artifact_id"].Values[0]}, expiry)
	req.ContextID, req.CallerRole = scope.ContextID, policy.RoleWorker
	_, err := l.br.Verifier.Authorize(token, req)
	check(t, err)
	req.Now = expiry.Add(time.Second)
	if _, err = l.br.Verifier.Authorize(token, req); auth.KindOf(err) != auth.KindExpired {
		t.Fatalf("one second after child expiry: %v", err)
	}
	return outcome{"allow", fmt.Sprintf("delegated %ds", int(expiry.Sub(epoch).Seconds()))}
}
