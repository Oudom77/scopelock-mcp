// Package auth implements ScopeLock's cryptographic authorization on top of
// Biscuit: root capability issuance, offline attenuation, and verification.
package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"

	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/policy"
)

const (
	// MaxTokenBytes bounds the size of a serialized capability.
	MaxTokenBytes = 16 << 10
	// MaxBlocks bounds the delegation chain length (authority + attenuations).
	MaxBlocks = 8

	// Datalog execution limits bound CPU and memory on untrusted tokens.
	// 256 facts accommodates IPv6's 129 containing CIDR prefixes plus ambient
	// and authority facts while preventing Datalog blowup.
	maxDatalogDuration   = 100 * time.Millisecond
	maxDatalogFacts      = 256
	maxDatalogIterations = 64
)

// Kind classifies why a capability was not accepted.
type Kind int

const (
	// KindInvalid: not a Biscuit, wrong issuer key, or broken signature chain.
	KindInvalid Kind = iota + 1
	// KindExpired: cryptographically valid but past an expiry check.
	KindExpired
	// KindScope: valid, unexpired, but the request is outside its scope.
	KindScope
)

// Error is returned for every rejected capability.
type Error struct {
	Kind   Kind
	Detail string
}

func (e *Error) Error() string { return e.Detail }

// KindOf extracts the rejection kind from err (0 if err is not an *Error).
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return 0
}

// Encode renders a serialized Biscuit as unpadded URL-safe base64.
func Encode(token []byte) string { return base64.RawURLEncoding.EncodeToString(token) }

// Decode parses the text form produced by Encode.
func Decode(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, &Error{Kind: KindInvalid, Detail: "capability is empty"}
	}
	trimmed := strings.TrimRight(s, "=")
	if trimmed == "" {
		return nil, &Error{Kind: KindInvalid, Detail: "capability is empty"}
	}
	if base64.RawURLEncoding.DecodedLen(len(trimmed)) > MaxTokenBytes {
		return nil, &Error{Kind: KindInvalid, Detail: "capability is too large"}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return nil, &Error{Kind: KindInvalid, Detail: "capability is not valid base64url"}
	}
	return b, nil
}

func unmarshal(token []byte) (*biscuit.Biscuit, error) {
	if len(token) == 0 || len(token) > MaxTokenBytes {
		return nil, &Error{Kind: KindInvalid, Detail: "capability is empty or too large"}
	}
	if err := validateWire(token); err != nil {
		return nil, &Error{Kind: KindInvalid, Detail: err.Error()}
	}
	b, err := safeUnmarshal(token)
	if err != nil {
		return nil, &Error{Kind: KindInvalid, Detail: "capability is not a well-formed Biscuit token"}
	}
	if blockCount(b) > MaxBlocks {
		return nil, &Error{Kind: KindInvalid, Detail: "delegation chain is too long"}
	}
	return b, nil
}

// validateWire checks untrusted protobuf structure before passing bytes into
// biscuit-go/v2. Notably, biscuit-go v2.2.2's Authorizer passes Proof.NextSecret
// directly to ed25519.NewKeyFromSeed without checking its length, which panics
// on any non-32-byte seed.
func validateWire(raw []byte) error {
	var wire pb.Biscuit
	if err := proto.Unmarshal(raw, &wire); err != nil {
		return errors.New("capability is not a valid Biscuit protobuf")
	}
	if wire.Authority == nil || wire.Proof == nil {
		return errors.New("capability is missing authority block or proof")
	}
	if len(wire.Blocks)+1 > MaxBlocks {
		return errors.New("delegation chain is too long")
	}
	signed := make([]*pb.SignedBlock, 0, len(wire.Blocks)+1)
	signed = append(signed, wire.Authority)
	signed = append(signed, wire.Blocks...)
	for _, blk := range signed {
		if blk == nil || blk.NextKey == nil || blk.NextKey.Algorithm == nil ||
			*blk.NextKey.Algorithm != pb.PublicKey_Ed25519 ||
			len(blk.NextKey.Key) != ed25519.PublicKeySize ||
			len(blk.Signature) != ed25519.SignatureSize ||
			len(blk.Block) == 0 {
			return errors.New("capability has malformed signed block structure")
		}
	}
	switch proof := wire.Proof.Content.(type) {
	case *pb.Proof_NextSecret:
		if len(proof.NextSecret) != ed25519.SeedSize {
			return errors.New("capability has invalid proof seed length")
		}
	case *pb.Proof_FinalSignature:
		if len(proof.FinalSignature) != ed25519.SignatureSize {
			return errors.New("capability has invalid sealed signature length")
		}
	default:
		return errors.New("capability has missing or unsupported proof")
	}
	return nil
}

// Panic-safe wrappers keep any third-party parser or Datalog panics inside the
// authorization boundary, converting them into fail-closed denials.
func safeUnmarshal(raw []byte) (b *biscuit.Biscuit, err error) {
	defer func() {
		if recover() != nil {
			b = nil
			err = errors.New("capability unmarshal panic")
		}
	}()
	return biscuit.Unmarshal(raw)
}

func safeAuthorizer(b *biscuit.Biscuit, pub ed25519.PublicKey) (a biscuit.Authorizer, err error) {
	defer func() {
		if recover() != nil {
			a = nil
			err = errors.New("capability signature verification panic")
		}
	}()
	return b.Authorizer(pub, worldLimits())
}

func worldLimits() biscuit.AuthorizerOption {
	return biscuit.WithWorldOptions(
		datalog.WithMaxDuration(maxDatalogDuration),
		datalog.WithMaxFacts(maxDatalogFacts),
		datalog.WithMaxIterations(maxDatalogIterations),
	)
}

func safeAuthorize(a biscuit.Authorizer) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("capability Datalog evaluation panic")
		}
	}()
	return a.Authorize()
}

// blockCount is the total number of blocks. Biscuit's BlockCount reports
// attenuation blocks only, so the authority block is added here.
func blockCount(b *biscuit.Biscuit) int { return b.BlockCount() + 1 }

// Info is non-secret metadata about a verified capability, safe to log.
type Info struct {
	Scope policy.ScopeV2 `json:"-"`
	// ID identifies this exact capability (short hex prefix of the last block's
	// Biscuit revocation identifier, i.e. its signature). It is not a secret
	// and cannot be used to reconstruct the token.
	ID string `json:"id"`
	// RootID identifies the authority block, shared by every capability
	// derived from the same root.
	RootID string `json:"root_id"`
	// RevocationIDs holds the full hex-encoded Biscuit revocation identifier
	// for every block in the token (index 0 = root authority block, last = leaf).
	// Checking every entry against a revocation store gives cascading revocation.
	RevocationIDs []string `json:"-"`
	// Depth is the number of attenuation blocks (0 for a root capability).
	Depth int `json:"depth"`
	// Attenuations is the Datalog source of each attenuation block, oldest
	// first.
	Attenuations []string `json:"attenuations,omitempty"`
	// Dump is Biscuit's own rendering of the whole token (authority block
	// included). It contains checks and facts, never signatures or keys.
	Dump string `json:"-"`
}

// Verifier checks capabilities against the trusted issuer public key.
// It holds no private key material and is safe for concurrent use.
type Verifier struct {
	profiles *policy.ProfileMap
	pub      ed25519.PublicKey
	audience string
	policy   biscuit.Policy
}

// NewVerifier builds a Verifier for one issuer key and one audience.
func NewVerifier(pub ed25519.PublicKey, audience string, profiles *policy.ProfileMap) (*Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("issuer public key has the wrong size")
	}
	if profiles == nil {
		return nil, errors.New("verified profiles required")
	}
	if audience == "" {
		return nil, errors.New("audience is required")
	}
	pol, err := parser.FromStringPolicy(compile.AllowPolicySource)
	if err != nil {
		return nil, err
	}
	return &Verifier{profiles: profiles, pub: append(ed25519.PublicKey(nil), pub...), audience: audience, policy: pol}, nil
}

// Audience returns the audience this verifier asserts.
func (v *Verifier) Audience() string { return v.audience }

func (v *Verifier) Profiles() *policy.ProfileMap { return v.profiles }

// Inspect verifies the signature chain, block contexts and preflight invariants.
// It makes no statement about whether any request would be authorized.
func (v *Verifier) Inspect(token []byte) (Info, error) {
	b, err := unmarshal(token)
	if err != nil {
		return Info{}, err
	}
	if _, err := safeAuthorizer(b, v.pub); err != nil {
		return Info{}, &Error{Kind: KindInvalid, Detail: "capability signature verification failed"}
	}
	scopes, err := verifiedScopes(token, v.profiles, true)
	if err != nil {
		return Info{}, err
	}
	inf := info(b)
	inf.Scope = scopes[len(scopes)-1]
	return inf, nil
}

func info(b *biscuit.Biscuit) Info {
	out := Info{Depth: b.BlockCount(), Dump: strings.TrimSpace(b.String())}
	ids := b.RevocationIds()
	if len(ids) > 0 {
		out.RootID = shortID(ids[0])
		out.ID = shortID(ids[len(ids)-1])
		out.RevocationIDs = make([]string, len(ids))
		for i, id := range ids {
			out.RevocationIDs[i] = hex.EncodeToString(id)
		}
	}
	for _, code := range b.Code() {
		out.Attenuations = append(out.Attenuations, strings.Join(strings.Fields(code), " "))
	}
	return out
}

func shortID(b []byte) string {
	if len(b) > 8 {
		b = b[:8]
	}
	return hex.EncodeToString(b)
}

// Authorize verifies the capability's signatures and evaluates every block's
// checks plus the deny-by-default policy against req. A nil error is the only
// outcome that permits the operation.
func (v *Verifier) Authorize(token []byte, req policy.Request) (Info, error) {
	inf, _, err := v.AuthorizeForDispatch(token, req)
	return inf, err
}

// AuthorizeForDispatch returns a call-local recheck only after both signature
// and syntax verification and a successful authorization. The caller must
// still check revocation and the live tool definition before dispatch.
func (v *Verifier) AuthorizeForDispatch(token []byte, req policy.Request) (Info, func(time.Time, string) error, error) {
	if req.Now.IsZero() || req.Now.Unix() <= 0 {
		return Info{}, nil, &Error{Kind: KindInvalid, Detail: "request timestamp is required"}
	}
	b, err := unmarshal(token)
	if err != nil {
		return Info{}, nil, err
	}
	a, err := safeAuthorizer(b, v.pub)
	if err != nil {
		return Info{}, nil, &Error{KindInvalid, "capability signature verification failed"}
	}
	scopes, err := verifiedScopes(token, v.profiles, false)
	if err != nil {
		return Info{}, nil, err
	}
	inf := info(b)
	if err := v.evaluateRequest(b, a, req); err != nil {
		if KindOf(err) == KindScope && policyChanged(scopes, req) {
			err = ErrPolicyChanged
		}
		return inf, nil, err
	}

	// biscuit.NewVerifier skips signature verification. Use it only on the
	// exact parsed token verified above. Reset would retain old ambient facts.
	recheck := func(now time.Time, contract string) (err error) {
		defer func() {
			if recover() != nil {
				err = &Error{KindInvalid, "capability dispatch verification failed"}
			}
		}()
		if now.IsZero() || now.Unix() <= 0 {
			return &Error{KindInvalid, "request timestamp is required"}
		}
		fresh, err := biscuit.NewVerifier(b, worldLimits())
		if err != nil {
			return &Error{KindInvalid, "capability dispatch verification failed"}
		}
		current := req
		current.Now, current.Contract = now, contract
		return v.evaluateRequest(b, fresh, current)
	}
	return inf, recheck, nil
}

func (v *Verifier) evaluateRequest(b *biscuit.Biscuit, a biscuit.Authorizer, req policy.Request) error {
	err := v.evaluate(a, b.BlockCount(), req)
	if KindOf(err) == KindScope {
		// Diagnose expiry using the real verifier: every time check ScopeLock
		// writes is an upper bound, so a token that passes at the epoch but
		// not now failed only because it expired.
		past := req
		past.Now = time.Unix(1, 0)
		if retry, e := safeAuthorizer(b, v.pub); e == nil && v.evaluate(retry, b.BlockCount(), past) == nil {
			return &Error{Kind: KindExpired, Detail: "capability has expired"}
		}
	}
	return err
}

// ErrPolicyChanged is a scope denial with a non-secret diagnostic.
var ErrPolicyChanged = &Error{KindScope, "The tool's policy changed and needs re-approval"}

// Each block must independently grant the operation. Diagnose drift only
// after denial, when a block names the tool but has no current alternative.
func policyChanged(scopes []policy.ScopeV2, req policy.Request) bool {
	if req.Args == nil {
		return false
	}
	for _, sc := range scopes {
		stale := false
		for _, g := range sc.Grants {
			if g.Tool != req.Tool {
				continue
			}
			if g.Contract == req.Contract && g.Profile == req.Args.ProfileDigest {
				stale = false
				break
			}
			stale = true
		}
		if stale {
			return true
		}
	}
	return false
}

func (v *Verifier) evaluate(a biscuit.Authorizer, depth int, req policy.Request) error {
	p, ok := v.profiles.Lookup(req.Tool)
	if !ok || req.Contract != p.Contract {
		return &Error{KindScope, "unknown operation or contract"}
	}
	facts, err := compile.AmbientFacts(compile.AmbientRequest{Profile: p, Extracted: req.Args, Contract: req.Contract, Now: req.Now, Audience: v.audience, Depth: depth, ContextID: req.ContextID, CallerRole: req.CallerRole})
	if err != nil {
		return &Error{KindScope, err.Error()}
	}
	for _, fact := range facts {
		a.AddFact(fact)
	}
	a.AddPolicy(v.policy)
	if err := safeAuthorize(a); err != nil {
		if errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) {
			return fmt.Errorf("%w: %w", &Error{KindScope, "fact limit"}, err)
		}
		return &Error{KindScope, describeFailure(err)}
	}
	return nil
}

// describeFailure turns a Biscuit authorization error into a denial reason.
// The failed checks are part of the token the caller already holds, so
// echoing them discloses nothing new and makes denials explainable.
func describeFailure(err error) string {
	switch {
	case errors.Is(err, biscuit.ErrNoMatchingPolicy), errors.Is(err, biscuit.ErrPolicyDenied):
		return "capability does not grant this operation (no allow policy matched)"
	}
	msg := strings.TrimPrefix(err.Error(), "biscuit: verification failed: ")
	if len(msg) > 600 {
		msg = msg[:600] + "..."
	}
	return "request is outside the capability's scope: " + msg
}

// DenialReason is the stable, non-Datalog diagnostic for a rejected token.
func DenialReason(err error) string {
	if errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) {
		return "fact limit"
	}
	switch KindOf(err) {
	case KindExpired:
		return "expired"
	case KindScope:
		return "scope"
	}
	return err.Error()
}
