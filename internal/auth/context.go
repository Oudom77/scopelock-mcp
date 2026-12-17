package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"

	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/strictjson"
)

func compileBlock(scope policy.ScopeV2, audience string, profiles *policy.ProfileMap, authority bool) (biscuit.ParsedBlock, string, error) {
	build := compile.Attenuation
	if authority {
		build = compile.Authority
	}
	c, err := build(scope, audience, profiles)
	if err != nil {
		return biscuit.ParsedBlock{}, "", err
	}
	ctx, err := scope.CanonicalJSON()
	if err != nil {
		return biscuit.ParsedBlock{}, "", err
	}
	parsed, err := c.ToBiscuit()
	return parsed, string(ctx), err
}

// Issue signs a normalized v2 authority and its canonical block context.
func Issue(priv ed25519.PrivateKey, audience string, scope policy.ScopeV2, profiles *policy.ProfileMap) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, &Error{KindInvalid, "issuer signing key has the wrong size"}
	}
	norm, err := scope.Normalize(profiles)
	if err != nil {
		return nil, err
	}
	parsed, ctx, err := compileBlock(norm, audience, profiles, true)
	if err != nil {
		return nil, err
	}
	b, err := buildBlock(priv, nil, parsed, ctx)
	if err != nil {
		return nil, err
	}
	return serialize(b)
}

func serialize(b *biscuit.Biscuit) ([]byte, error) {
	raw, err := b.Serialize()
	if len(raw) > MaxTokenBytes {
		return nil, &Error{KindInvalid, "capability is empty or too large"}
	}
	return raw, err
}

func buildBlock(key ed25519.PrivateKey, symbols *datalog.SymbolTable, parsed biscuit.ParsedBlock, ctx string) (*biscuit.Biscuit, error) {
	b := biscuit.NewBuilder(key)
	if symbols != nil {
		b = biscuit.NewBuilder(key, biscuit.WithSymbols(symbols))
	}
	b.SetContext(ctx)
	if err := b.AddBlock(parsed); err != nil {
		return nil, err
	}
	return b.Build()
}

// biscuit-go exposes the block encoder only through a token builder.
// This process-local key is only for encoding expected blocks. Its signatures
// are discarded and it is never used for issuance or verification.
var encodingKey = sync.OnceValues(func() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	return key, err
})

func encodedBlock(symbols *datalog.SymbolTable, parsed biscuit.ParsedBlock, ctx string) ([]byte, error) {
	key, err := encodingKey()
	if err != nil {
		return nil, err
	}
	b, err := buildBlock(key, symbols, parsed, ctx)
	if err != nil {
		return nil, err
	}
	raw, err := b.Serialize()
	if err != nil {
		return nil, err
	}
	var wire pb.Biscuit
	if err := proto.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}
	return wire.Authority.Block, nil
}

// verifiedScopes checks the entire signed syntax, including the symbol
// table, rights and semantics check. A matching predicate number alone
// would not bind its meaning. The caller verifies signatures separately.
func verifiedScopes(token []byte, profiles *policy.ProfileMap, preflight bool) ([]policy.ScopeV2, error) {
	var wire pb.Biscuit
	if err := proto.Unmarshal(token, &wire); err != nil {
		return nil, err
	}
	var symbols datalog.SymbolTable
	scopes := make([]policy.ScopeV2, 0, len(wire.Blocks)+1)
	invalid := &Error{KindInvalid, "missing or inconsistent v2 block context or checks"}
	for i, signed := range append([]*pb.SignedBlock{wire.Authority}, wire.Blocks...) {
		var block pb.Block
		var sc policy.ScopeV2
		if proto.Unmarshal(signed.Block, &block) != nil || strictjson.Decode([]byte(block.GetContext()), &sc) != nil {
			return nil, invalid
		}
		norm, err := sc.NormalizeSignedBlock(profiles)
		if err != nil {
			return nil, invalid
		}
		audience := norm.Audience
		if i > 0 {
			audience = scopes[i-1].Audience
		}
		compiled, err := compile.Reconstruct(norm, audience, profiles, i == 0)
		if err != nil {
			return nil, invalid
		}
		parsed, err := compiled.ToBiscuit()
		if err != nil {
			return nil, invalid
		}
		raw, err := norm.CanonicalJSON()
		ctx := string(raw)
		if err != nil || ctx != block.GetContext() {
			return nil, invalid
		}
		expected, err := encodedBlock(&symbols, parsed, ctx)
		if err != nil {
			return nil, invalid
		}
		if !bytes.Equal(expected, signed.Block) {
			if i == 0 || !onlyInertFacts(&symbols, &block, signed.Block, expected) {
				return nil, invalid
			}
		}
		if preflight && i > 0 && !norm.SubsetOf(scopes[i-1]) {
			return nil, &Error{KindScope, "delegation block exceeds its parent"}
		}
		symbols = append(symbols, block.Symbols...)
		scopes = append(scopes, norm)
	}
	return scopes, nil
}

// A holder may append local facts. Accept only fresh predicate symbols
// unused by any compiled check, with integer arguments. Check bytes, rules,
// context and every referenced symbol must still match the compiler.
func onlyInertFacts(previous *datalog.SymbolTable, got *pb.Block, raw, expected []byte) bool {
	var want pb.Block
	if proto.Unmarshal(expected, &want) != nil || len(got.FactsV2) == 0 || len(got.Symbols) <= len(want.Symbols) {
		return false
	}
	reencoded, err := proto.Marshal(got)
	if err != nil || !bytes.Equal(raw, reencoded) {
		return false
	}
	all := previous.Clone()
	for _, name := range got.Symbols {
		if all.Sym(name) != nil {
			return false
		}
		all.Insert(name)
	}
	start := uint64(datalog.OFFSET + previous.Len() + len(want.Symbols))
	for _, f := range got.FactsV2 {
		p := f.GetPredicate()
		if p.GetName() < start || p.GetName() >= uint64(datalog.OFFSET+all.Len()) {
			return false
		}
		for _, t := range p.Terms {
			if _, ok := t.Content.(*pb.TermV2_Integer); !ok {
				return false
			}
		}
	}
	stripped := proto.Clone(got).(*pb.Block)
	stripped.FactsV2 = nil
	stripped.Symbols = stripped.Symbols[:len(want.Symbols)]
	data, err := proto.Marshal(stripped)
	return err == nil && bytes.Equal(data, expected)
}

// Attenuate needs only the public key and the holder's token.
func (v *Verifier) Attenuate(token []byte, scope policy.ScopeV2) ([]byte, error) {
	b, err := unmarshal(token)
	if err != nil {
		return nil, err
	}
	if blockCount(b) >= MaxBlocks {
		return nil, &Error{KindInvalid, "delegation chain is too long"}
	}
	child, err := scope.Normalize(v.profiles)
	if err != nil {
		return nil, err
	}
	if _, err := v.ValidateSubset(token, child, time.Time{}); err != nil {
		return nil, err
	}
	parsed, ctx, err := compileBlock(child, v.audience, v.profiles, false)
	if err != nil {
		return nil, err
	}
	bb := b.CreateBlock()
	bb.SetContext(ctx)
	if err := bb.AddBlock(parsed); err != nil {
		return nil, err
	}
	next, err := b.Append(rand.Reader, bb.Build())
	if err != nil {
		return nil, err
	}
	return serialize(next)
}

// ValidateSubset rejects a chain unless each block is covered by its
// immediate parent. This makes the leaf sufficient for preflight. Biscuit
// still checks all blocks independently on every use.
func (v *Verifier) ValidateSubset(token []byte, child policy.ScopeV2, now time.Time) (Info, error) {
	inf, err := v.Inspect(token)
	if err != nil {
		return inf, err
	}
	parent := inf.Scope
	if !now.IsZero() && now.Unix() > parent.NotAfter.Unix() {
		return inf, &Error{KindExpired, "capability has expired"}
	}
	child, err = child.Normalize(v.profiles)
	if err != nil {
		return inf, &Error{KindScope, err.Error()}
	}
	if child.NotAfter.After(parent.NotAfter) {
		return inf, &Error{KindScope, "requested expiration exceeds the parent capability's expiration"}
	}
	if !child.NotAfter.After(now) {
		return inf, &Error{KindScope, "requested expiration is not in the future"}
	}
	if child.Audience != v.audience || !child.SubsetOf(parent) || inf.Depth+1 >= MaxBlocks || (child.MaxDelegationDepth != nil && inf.Depth+1 > *child.MaxDelegationDepth) {
		return inf, &Error{KindScope, "requested delegation exceeds the parent capability's scope"}
	}
	return inf, nil
}
