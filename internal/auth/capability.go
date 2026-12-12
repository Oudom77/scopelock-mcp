// Package auth implements ScopeLock's cryptographic authorization on top of
// Biscuit: root capability issuance, offline attenuation, and verification.
//
// # How scopes map to Biscuit
//
// The authority block (signed with the issuer key) carries
//
//	right("<operation>");                      // one fact per granted operation
//	check if audience("<gateway audience>");
//	check if time($t), $t <= <expiry>;
//	check if <scope alternatives>;             // see scopeChecks
//
// An attenuation block carries only an expiry check and a scope check. Biscuit
// requires every check in every block to succeed, so a block can only narrow
// what earlier blocks allow; it can never remove or relax an earlier check.
//
// The verifier's only allow policy is
//
//	allow if operation($op), right($op);
//
// Biscuit evaluates policies and authority checks against authority and
// authorizer facts only. Facts placed in an attenuation block are visible to
// that block's own checks and nothing else, so a delegate cannot mint a
// right(...) fact or forge target_within(...)/time(...) facts to satisfy the
// issuer's checks. internal/auth tests assert this against the real library.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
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

// Issue creates a root capability: an authority block signed with the
// issuer's private key. Only the trusted administrator calls this.
func Issue(priv ed25519.PrivateKey, audience string, scope policy.Scope) ([]byte, error) {
	scope, err := scope.Normalize()
	if err != nil {
		return nil, err
	}
	if audience == "" {
		return nil, errors.New("audience is required")
	}
	src, params := scopeChecks(scope)
	for _, op := range scope.Operations() {
		src += fmt.Sprintf("right(%q);\n", op)
	}
	src += "check if audience({aud});\n"
	params["aud"] = biscuit.String(audience)

	block, err := parser.FromStringBlockWithParams(src, params)
	if err != nil {
		return nil, fmt.Errorf("building authority block: %w", err)
	}
	builder := biscuit.NewBuilder(priv)
	if err := builder.AddBlock(block); err != nil {
		return nil, err
	}
	b, err := builder.Build()
	if err != nil {
		return nil, err
	}
	return b.Serialize()
}

// Attenuate appends a restriction block to an existing capability using
// Biscuit's offline attenuation. It needs no issuer key and contacts nobody:
// any holder of a capability can do this.
//
// Attenuate does not check that scope is a subset of the parent. It does not
// need to for safety — the parent's checks stay in the token and still have
// to pass — but a block wider than its parent produces a child that is merely
// as limited as the parent, which is confusing. Verifier.ValidateSubset
// exists so a delegation service can refuse such requests up front.
func Attenuate(token []byte, scope policy.Scope) ([]byte, error) {
	scope, err := scope.Normalize()
	if err != nil {
		return nil, err
	}
	b, err := unmarshal(token)
	if err != nil {
		return nil, err
	}
	if blockCount(b) >= MaxBlocks {
		return nil, &Error{Kind: KindInvalid, Detail: "delegation chain is too long"}
	}
	src, params := scopeChecks(scope)
	block, err := parser.FromStringBlockWithParams(src, params)
	if err != nil {
		return nil, fmt.Errorf("building attenuation block: %w", err)
	}
	bb := b.CreateBlock()
	if err := bb.AddBlock(block); err != nil {
		return nil, err
	}
	child, err := b.Append(rand.Reader, bb.Build())
	if err != nil {
		return nil, err
	}
	return child.Serialize()
}

// scopeChecks renders the expiry check and the scope check for one block.
//
// The scope check is a disjunction with one alternative per (operation,
// network) pair plus one for artifacts, e.g.
//
//	check if operation("scan_tcp"), target_within("192.168.56.0/24"),
//	             ports($p), [22, 80, 443].contains($p)
//	      or operation("read_lab_artifact"), artifact($a), ["auth-log-01"].contains($a);
//
// ports($p) binds the whole set of requested ports, and set.contains(set) is
// Biscuit's subset test, so a single forbidden port fails the entire request.
func scopeChecks(s policy.Scope) (string, parser.ParametersMap) {
	params := parser.ParametersMap{"exp": biscuit.Date(s.NotAfter)}
	var alts []string
	if s.GrantsScan() {
		ports := make(biscuit.Set, 0, len(s.Ports))
		for _, p := range s.Ports {
			ports = append(ports, biscuit.Integer(p))
		}
		params["ports"] = ports
		for i, n := range s.Networks {
			key := fmt.Sprintf("net%d", i)
			params[key] = biscuit.String(n.String())
			alts = append(alts, fmt.Sprintf(
				`operation(%q), target_within({%s}), ports($p), {ports}.contains($p)`, policy.OpScanTCP, key))
		}
	}
	if s.GrantsArtifacts() {
		arts := make(biscuit.Set, 0, len(s.Artifacts))
		for _, a := range s.Artifacts {
			arts = append(arts, biscuit.String(a))
		}
		params["arts"] = arts
		alts = append(alts, fmt.Sprintf(
			`operation(%q), artifact($a), {arts}.contains($a)`, policy.OpReadLabArtifact))
	}
	src := "check if time($t), $t <= {exp};\n" +
		"check if " + strings.Join(alts, " or ") + ";\n"
	if s.ContextID != "" {
		params["ctx"] = biscuit.String(s.ContextID)
		src += "check if context({ctx});\n"
	}
	if s.AllowedRole != "" {
		params["role"] = biscuit.String(s.AllowedRole)
		src += "check if caller_role({role});\n"
	}
	if s.MaxDelegationDepth != nil {
		params["max_depth"] = biscuit.Integer(*s.MaxDelegationDepth)
		src += "check if delegation_depth($d), $d <= {max_depth};\n"
	}
	return src, params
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
	return b.Authorizer(pub, biscuit.WithWorldOptions(
		datalog.WithMaxDuration(maxDatalogDuration),
		datalog.WithMaxFacts(maxDatalogFacts),
		datalog.WithMaxIterations(maxDatalogIterations),
	))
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
	pub      ed25519.PublicKey
	audience string
	policy   biscuit.Policy
}

// NewVerifier builds a Verifier for one issuer key and one audience.
func NewVerifier(pub ed25519.PublicKey, audience string) (*Verifier, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("issuer public key has the wrong size")
	}
	if audience == "" {
		return nil, errors.New("audience is required")
	}
	pol, err := parser.FromStringPolicy(`allow if operation($op), right($op)`)
	if err != nil {
		return nil, err
	}
	return &Verifier{pub: pub, audience: audience, policy: pol}, nil
}

// Audience returns the audience this verifier asserts.
func (v *Verifier) Audience() string { return v.audience }

// Inspect verifies only the signature chain and returns capability metadata.
// It makes no statement about whether any request would be authorized.
func (v *Verifier) Inspect(token []byte) (Info, error) {
	b, err := unmarshal(token)
	if err != nil {
		return Info{}, err
	}
	if _, err := safeAuthorizer(b, v.pub); err != nil {
		return Info{}, &Error{Kind: KindInvalid, Detail: "capability signature verification failed"}
	}
	return info(b), nil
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
	if req.Now.IsZero() || req.Now.Unix() <= 0 {
		return Info{}, &Error{Kind: KindInvalid, Detail: "request timestamp is required"}
	}
	b, err := unmarshal(token)
	if err != nil {
		return Info{}, err
	}
	inf, err := v.authorizeWithDepth(b, req, -1)
	if err == nil {
		return inf, nil
	}
	if KindOf(err) == KindScope {
		// Diagnose expiry using the real verifier: every time check ScopeLock
		// writes is an upper bound, so a token that passes at the epoch but
		// not now failed only because it expired.
		past := req
		past.Now = time.Unix(0, 0)
		if _, perr := v.authorizeWithDepth(b, past, -1); perr == nil {
			return inf, &Error{Kind: KindExpired, Detail: "capability has expired"}
		}
	}
	return inf, err
}

func (v *Verifier) authorizeWithDepth(b *biscuit.Biscuit, req policy.Request, depthOverride int) (Info, error) {
	// Authorizer() verifies the full signature chain against the issuer key.
	a, err := safeAuthorizer(b, v.pub)
	if err != nil {
		return Info{}, &Error{Kind: KindInvalid, Detail: "capability signature verification failed"}
	}
	inf := info(b)

	// Ambient facts. Every one of these comes from the gateway: its clock,
	// its configured audience, verified delegation depth, and the typed
	// arguments it parsed itself.
	add := func(name string, terms ...biscuit.Term) {
		a.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: name, IDs: terms}})
	}
	depth := inf.Depth
	if depthOverride >= 0 {
		depth = depthOverride
	}
	add("time", biscuit.Date(req.Now))
	add("audience", biscuit.String(v.audience))
	add("delegation_depth", biscuit.Integer(depth))
	add("operation", biscuit.String(req.Operation))
	if req.ContextID != "" {
		add("context", biscuit.String(req.ContextID))
	}
	if req.CallerRole != "" {
		add("caller_role", biscuit.String(req.CallerRole))
	}
	switch req.Operation {
	case policy.OpScanTCP:
		if !req.Target.IsValid() || len(req.Ports) == 0 {
			return inf, &Error{Kind: KindScope, Detail: "scan request has no target or ports"}
		}
		for _, p := range policy.ContainingPrefixes(req.Target) {
			add("target_within", biscuit.String(p.String()))
		}
		ports := make(biscuit.Set, 0, len(req.Ports))
		for _, p := range req.Ports {
			ports = append(ports, biscuit.Integer(p))
		}
		add("ports", ports)
	case policy.OpReadLabArtifact:
		if req.Artifact == "" {
			return inf, &Error{Kind: KindScope, Detail: "artifact request has no identifier"}
		}
		add("artifact", biscuit.String(req.Artifact))
	default:
		return inf, &Error{Kind: KindScope, Detail: "unknown operation"}
	}
	a.AddPolicy(v.policy)

	if err := safeAuthorize(a); err != nil {
		return inf, &Error{Kind: KindScope, Detail: describeFailure(err)}
	}
	return inf, nil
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

// ValidateSubset reports whether child is entirely inside what the parent
// capability currently allows, by running the real verifier over the extreme
// points of the requested scope:
//
//   - each requested network is authorized as a whole prefix (the gateway
//     asserts only prefixes that contain the entire requested network);
//   - the full requested port set is authorized at once;
//   - each requested artifact is authorized;
//   - all of it is evaluated at the requested expiry instant, so a child that
//     would outlive its parent fails the parent's own time check.
//
// This is a courtesy check for the delegation interface. The security
// property does not rest on it: see Attenuate.
func (v *Verifier) ValidateSubset(parent []byte, child policy.Scope, now time.Time) (Info, error) {
	child, err := child.Normalize()
	if err != nil {
		return Info{}, &Error{Kind: KindScope, Detail: err.Error()}
	}
	if !child.NotAfter.After(now) {
		return Info{}, &Error{Kind: KindScope, Detail: "requested expiration is not in the future"}
	}
	var probes []policy.Request
	for _, n := range child.Networks {
		probes = append(probes, policy.Request{
			Operation:  policy.OpScanTCP,
			Target:     n,
			Ports:      child.Ports,
			ContextID:  child.ContextID,
			CallerRole: child.AllowedRole,
		})
	}
	for _, a := range child.Artifacts {
		probes = append(probes, policy.Request{
			Operation:  policy.OpReadLabArtifact,
			Artifact:   a,
			ContextID:  child.ContextID,
			CallerRole: child.AllowedRole,
		})
	}
	parentBiscuit, err := unmarshal(parent)
	if err != nil {
		return Info{}, err
	}
	childDepth := info(parentBiscuit).Depth + 1
	if childDepth >= MaxBlocks {
		return info(parentBiscuit), &Error{Kind: KindScope, Detail: "delegation chain exceeds maximum allowed depth"}
	}
	var inf Info
	for _, at := range []time.Time{now, child.NotAfter} {
		for _, p := range probes {
			p.Now = at
			inf, err = v.authorizeWithDepth(parentBiscuit, p, childDepth)
			if err == nil {
				continue
			}
			if KindOf(err) == KindScope {
				past := p
				past.Now = time.Unix(0, 0)
				if _, perr := v.authorizeWithDepth(parentBiscuit, past, childDepth); perr == nil {
					if at.Equal(child.NotAfter) {
						return inf, &Error{Kind: KindScope, Detail: "requested expiration exceeds the parent capability's expiration"}
					}
					return inf, &Error{Kind: KindExpired, Detail: "capability has expired"}
				}
			}
			return inf, err
		}
	}
	return inf, nil
}
