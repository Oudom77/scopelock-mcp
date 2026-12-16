package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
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

func runDelegation(t *testing.T, raw json.RawMessage) outcome {
	in := decode[struct {
		Parent    policy.Scope
		Targets   []string
		Ports     []int64
		Artifacts []string
		TTL       int
	}](t, raw)
	pub, key, err := auth.GenerateIssuerKey()
	check(t, err)
	v, err := auth.NewVerifier(pub, "lab")
	check(t, err)
	in.Parent.NotAfter = epoch.Add(120 * time.Second)
	token, err := auth.Issue(key, "lab", in.Parent)
	check(t, err)
	now := func() time.Time { return epoch }
	svc := delegation.Service{Verifier: v, Store: delegation.NewStore(0, now), MaxTTL: 5 * time.Minute, Now: now}
	res, err := svc.Delegate(delegation.Request{Parent: auth.Encode(token), Targets: in.Targets, Ports: in.Ports, Artifacts: in.Artifacts, TTL: time.Duration(in.TTL) * time.Second})
	if errors.Is(err, delegation.ErrBadRequest) {
		return outcome{"deny", "malformed delegation"}
	}
	if err != nil {
		return authResult(t, err)
	}
	child, _, err := svc.Store.Resolve(res.Handle)
	check(t, err)
	info, err := v.Inspect(child)
	check(t, err)
	if info.Depth != 1 || info.RootID != res.Parent.ID {
		t.Fatal("unexpected child lineage")
	}
	return outcome{"allow", "delegated"}
}
