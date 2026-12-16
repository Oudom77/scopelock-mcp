package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"google.golang.org/protobuf/encoding/protowire"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/policy"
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
	Scope                   policy.Scope
	Audience                string
	Child                   *policy.Scope
	Blocks                  int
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
	v, err := auth.NewVerifier(pub, "lab")
	check(t, err)
	if in.Audience == "" {
		in.Audience = "lab"
	}
	in.Scope.NotAfter = epoch.Add(120 * time.Second)
	token, err := auth.Issue(key, in.Audience, in.Scope)
	if err != nil {
		return outcome{"deny", err.Error()}
	}
	if in.Child != nil {
		if in.Child.NotAfter.IsZero() {
			in.Child.NotAfter = in.Scope.NotAfter
		}
		token, err = auth.Attenuate(token, *in.Child)
		check(t, err)
	}
	for i := 1; i < in.Blocks; i++ {
		token, err = auth.Attenuate(token, in.Scope)
		if err != nil {
			return authResult(t, err)
		}
	}
	if in.ExtraFacts > 0 {
		// Holder facts are local to the appended block. Leave issuer checks,
		// rights and ambient request facts entirely to ScopeLock.
		b, err := biscuit.Unmarshal(token)
		check(t, err)
		block := b.CreateBlock()
		for i := range in.ExtraFacts {
			check(t, block.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "padding", IDs: []biscuit.Term{biscuit.Integer(i)}}}))
		}
		padded, err := b.Append(rand.Reader, block.Build())
		check(t, err)
		token, err = padded.Serialize()
		check(t, err)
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
	req := policy.Request{
		Operation: in.Tool, Target: in.Target, Ports: in.Ports, Artifact: in.Artifact,
		ContextID: in.Context, CallerRole: in.Role, Now: epoch.Add(time.Duration(in.Seconds) * time.Second),
	}
	_, err = v.Authorize(token, req)
	return authResult(t, err)
}

type delegationInput struct {
	Parent    policy.Scope
	Targets   []string
	Ports     []int64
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
	token, err := auth.Issue(l.key, "lab", in.Parent)
	check(t, err)
	svc := delegation.Service{Verifier: l.br.Verifier, Store: delegation.NewStore(0, l.clock), MaxTTL: 5 * time.Minute, Now: l.clock}
	ref := auth.Encode(token)
	if in.Path == "service-handle" {
		ref, err = svc.Store.Put(token, in.Parent.NotAfter)
		check(t, err)
	}
	res, err := svc.Delegate(delegation.Request{
		Parent: ref, Targets: in.Targets, Ports: in.Ports, Artifacts: in.Artifacts, TTL: time.Duration(in.TTL) * time.Second,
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
	parent, _, grant := l.root(t, in.Parent)
	childScope := policy.Scope{Artifacts: in.Artifacts}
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
func (l *lab) signedLifetime(t *testing.T, token []byte, scope policy.Scope, expiry time.Time) outcome {
	if !scope.NotAfter.Equal(expiry) {
		t.Fatal("grant expiry differs from the stored scope")
	}
	req := policy.ArtifactRequest(scope.Artifacts[0], expiry)
	req.ContextID, req.CallerRole = scope.ContextID, policy.RoleWorker
	_, err := l.br.Verifier.Authorize(token, req)
	check(t, err)
	req.Now = expiry.Add(time.Second)
	if _, err = l.br.Verifier.Authorize(token, req); auth.KindOf(err) != auth.KindExpired {
		t.Fatalf("one second after child expiry: %v", err)
	}
	return outcome{"allow", fmt.Sprintf("delegated %ds", int(expiry.Sub(epoch).Seconds()))}
}
