// Package testcap simulates a holder using Biscuit directly, without
// ScopeLock's delegation preflight.
package testcap

import (
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/policy"
)

func Append(t testing.TB, token []byte, scope policy.ScopeV2, padding int) []byte {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	b, err := biscuit.Unmarshal(token)
	must(err)
	norm, err := scope.Normalize(labpolicy.Profiles())
	must(err)
	c, err := compile.Attenuation(norm, norm.Audience, labpolicy.Profiles())
	must(err)
	parsed, err := c.ToBiscuit()
	must(err)
	ctx, err := norm.CanonicalJSON()
	must(err)
	block := b.CreateBlock()
	block.SetContext(string(ctx))
	must(block.AddBlock(parsed))
	for i := range padding {
		must(block.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "padding", IDs: []biscuit.Term{biscuit.Integer(i)}}}))
	}
	child, err := b.Append(rand.Reader, block.Build())
	must(err)
	raw, err := child.Serialize()
	must(err)
	return raw
}

func Set(s *policy.ScopeV2, field string, values ...string) {
	for _, g := range s.Grants {
		if c, ok := g.Constraints[field]; ok {
			c.Values = values
			g.Constraints[field] = c
			return
		}
	}
	panic("missing test constraint " + field)
}

// Request keeps the partially extracted request for negative authorization tests.
func Request(tool string, args any, now time.Time) policy.Request {
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	req, _ := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: tool}, raw, now)
	return req
}
