package policy

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/toolcontract"
)

const (
	// ScopeV2Version is the only accepted ScopeV2.Version.
	ScopeV2Version = 2

	// ScopeV2DigestDomain domain-separates ScopeV2 SHA-256 digests.
	ScopeV2DigestDomain = "scopelock-grant-v2\n"

	// MaxGrantsV2 is the maximum number of grants permitted in one ScopeV2.
	MaxGrantsV2 = 32
)

// ToolKey identifies an authorizable MCP tool on a specific upstream server.
type ToolKey struct {
	Upstream string `json:"upstream"`
	Tool     string `json:"tool"`
}

// OperationID validates k and returns "<upstream>/<tool>" (charset
// [a-z0-9_.-] plus uppercase in tool names, '/', max 128 bytes).
func (k ToolKey) OperationID() (string, error) {
	return profile.ToolRef{Upstream: k.Upstream, Name: k.Tool}.OperationID()
}

// Constraint binds one constrained field of a grant to a non-empty canonical
// allow-set interpreted by Primitive.
type Constraint struct {
	Primitive string   `json:"primitive"`
	Values    []string `json:"values"`
}

// Grant authorizes calls to one tool pinned to a specific contract and profile
// digest when EVERY constrained field of that profile is covered by its
// corresponding constraint. Grants never combine across one another.
type Grant struct {
	Tool        ToolKey               `json:"tool"`
	Contract    string                `json:"contract"`
	Profile     string                `json:"profile"`
	Constraints map[string]Constraint `json:"constraints"`
}

// ScopeV2 is the version-2 clause-based capability scope.
// Audience is required and bound into CanonicalJSON and Digest so the approved
// digest covers everything that gets signed into the capability.
type ScopeV2 struct {
	Version            int       `json:"version"`
	Audience           string    `json:"audience"`
	Grants             []Grant   `json:"grants"`
	NotAfter           time.Time `json:"not_after"`
	ContextID          string    `json:"context_id,omitempty"`
	AllowedRole        string    `json:"allowed_role,omitempty"`
	MaxDelegationDepth *int      `json:"max_delegation_depth,omitempty"`
}

// ProfileLookup resolves a ToolKey to its reviewed Profile.
type ProfileLookup interface {
	Lookup(key ToolKey) (*profile.Profile, bool)
}

// ProfileMap is an immutable, opaque registry of verified tool profiles keyed
// strictly by each profile's own ToolKey. It can only be populated through
// NewProfileMap; callers cannot construct map literals, convert maps, or mutate
// entries. Lookup returns an independent deep clone.
type ProfileMap struct {
	byKey map[ToolKey]*profile.Profile
}

// Lookup implements ProfileLookup, returning a fresh deep copy of the verified
// profile registered under key, or (nil, false) on any missing or inconsistent
// entry.
func (m *ProfileMap) Lookup(key ToolKey) (*profile.Profile, bool) {
	if m == nil || m.byKey == nil {
		return nil, false
	}
	p, ok := m.byKey[key]
	if !ok || p == nil || !p.Verified() {
		return nil, false
	}
	if p.Tool.Upstream != key.Upstream || p.Tool.Name != key.Tool {
		return nil, false
	}
	return p.Clone(), true
}

// NewProfileMap indexes verified profiles by each profile's own ToolKey,
// deep-copying every profile on registration and rejecting nil, unverified,
// invalid, or duplicate entries.
func NewProfileMap(profiles ...*profile.Profile) (*ProfileMap, error) {
	byKey := make(map[ToolKey]*profile.Profile, len(profiles))
	for _, p := range profiles {
		if p == nil {
			return nil, errors.New("scopev2: nil profile")
		}
		cp := p.Clone()
		if !cp.Verified() {
			return nil, fmt.Errorf("scopev2: profile %s/%s is not verified via LoadForTool", cp.Tool.Upstream, cp.Tool.Name)
		}
		if err := cp.Validate(); err != nil {
			return nil, err
		}
		key := ToolKey{Upstream: cp.Tool.Upstream, Tool: cp.Tool.Name}
		if _, err := key.OperationID(); err != nil {
			return nil, err
		}
		if _, dup := byKey[key]; dup {
			return nil, fmt.Errorf("scopev2: duplicate profile for %s/%s", key.Upstream, key.Tool)
		}
		byKey[key] = cp
	}
	return &ProfileMap{byKey: byKey}, nil
}

// Normalize validates s against profiles and returns a canonical copy:
//   - every constraint value canonicalized via its primitive, sorted, de-duplicated;
//   - grants sorted by their canonical JSON;
//   - exact-duplicate grants removed (different grants are NEVER merged);
//   - NotAfter truncated to UTC seconds.
//
// Rejects: nil profiles, version != 2, zero grants, >32 grants, unknown tool,
// contract/profile digest mismatch, missing profile field, unknown field,
// primitive mismatch, unknown primitive, empty constraint, or >64 values per
// constraint.
func (s ScopeV2) Normalize(profiles ProfileLookup) (ScopeV2, error) {
	return s.normalize(profiles, false)
}

// NormalizeSignedBlock is only for reconstructing already signed checks.
// A stale alternative cannot match the live (operation, contract, profile)
// facts. Preserve its exact typed checks for byte comparison, even when
// the old profile no longer exists. Issue and attenuation require Normalize.
func (s ScopeV2) NormalizeSignedBlock(profiles ProfileLookup) (ScopeV2, error) {
	return s.normalize(profiles, true)
}

func (s ScopeV2) normalize(profiles ProfileLookup, signed bool) (ScopeV2, error) {
	if profiles == nil {
		return ScopeV2{}, errors.New("scopev2: profile lookup is required")
	}
	if s.Version != ScopeV2Version {
		return ScopeV2{}, fmt.Errorf("scopev2: unsupported version %d (want %d)", s.Version, ScopeV2Version)
	}
	if !validAudience(s.Audience) {
		return ScopeV2{}, errors.New("scopev2: audience is required and must be printable non-whitespace ASCII (1..128 bytes)")
	}
	if s.NotAfter.IsZero() {
		return ScopeV2{}, errors.New("scopev2: expiration is required")
	}
	out := ScopeV2{
		Version:     ScopeV2Version,
		Audience:    s.Audience,
		NotAfter:    s.NotAfter.UTC().Truncate(time.Second),
		ContextID:   s.ContextID,
		AllowedRole: s.AllowedRole,
	}
	if out.ContextID != "" && !ValidIdentifier(out.ContextID) {
		return ScopeV2{}, ErrContext
	}
	if out.AllowedRole != "" && out.AllowedRole != RoleOrchestrator && out.AllowedRole != RoleWorker {
		return ScopeV2{}, ErrRole
	}
	if s.MaxDelegationDepth != nil {
		if *s.MaxDelegationDepth < 0 || *s.MaxDelegationDepth > 7 {
			return ScopeV2{}, ErrDepth
		}
		d := *s.MaxDelegationDepth
		out.MaxDelegationDepth = &d
	}
	if len(s.Grants) == 0 {
		return ScopeV2{}, ErrNoGrants
	}
	if len(s.Grants) > MaxGrantsV2 {
		return ScopeV2{}, fmt.Errorf("scopev2: at most %d grants allowed", MaxGrantsV2)
	}

	type keyedGrant struct {
		grant Grant
		canon []byte
	}
	keyed := make([]keyedGrant, 0, len(s.Grants))

	for i, g := range s.Grants {
		ng, canon, err := normalizeGrant(g, profiles, signed)
		if err != nil {
			return ScopeV2{}, fmt.Errorf("scopev2: grant[%d]: %w", i, err)
		}
		keyed = append(keyed, keyedGrant{grant: ng, canon: canon})
	}

	sort.Slice(keyed, func(i, j int) bool {
		return bytes.Compare(keyed[i].canon, keyed[j].canon) < 0
	})

	// Deduplicate exact-duplicate grants only; never merge distinct grants.
	out.Grants = make([]Grant, 0, len(keyed))
	for i, kg := range keyed {
		if i > 0 && bytes.Equal(keyed[i-1].canon, kg.canon) {
			continue
		}
		out.Grants = append(out.Grants, kg.grant)
	}
	if len(out.Grants) == 0 || len(out.Grants) > MaxGrantsV2 {
		return ScopeV2{}, errors.New("scopev2: invalid grant count after normalization")
	}
	return out, nil
}

func normalizeGrant(g Grant, profiles ProfileLookup, signed bool) (Grant, []byte, error) {
	if _, err := g.Tool.OperationID(); err != nil {
		return Grant{}, nil, err
	}
	prof, err := liveProfile(g, profiles)
	var expectedFields map[string]string
	if err != nil {
		if !signed || !profile.ValidSHA256Digest(g.Contract) || !profile.ValidSHA256Digest(g.Profile) {
			return Grant{}, nil, err
		}
		expectedFields = make(map[string]string)
		for field, c := range g.Constraints {
			if !profile.ValidFieldName(field) {
				return Grant{}, nil, errors.New("invalid signed field")
			}
			expectedFields[field] = c.Primitive
		}
	} else {
		expectedFields = prof.ConstrainedFields()
	}
	// Reject any field not in the profile.
	for field := range g.Constraints {
		if _, ok := expectedFields[field]; !ok {
			return Grant{}, nil, fmt.Errorf("field %q is not a constrained field of profile %s/%s", field, g.Tool.Upstream, g.Tool.Tool)
		}
	}
	// Require every constrained field of the profile to be present.
	normConstraints := make(map[string]Constraint, len(expectedFields))
	for _, field := range slices.Sorted(maps.Keys(expectedFields)) {
		wantPrimName := expectedFields[field]
		c, present := g.Constraints[field]
		if !present {
			return Grant{}, nil, fmt.Errorf("missing required constraint for field %q", field)
		}
		prim, ok := primitive.Lookup(c.Primitive)
		if !ok {
			return Grant{}, nil, fmt.Errorf("field %q uses unknown primitive %q", field, c.Primitive)
		}
		if c.Primitive != wantPrimName {
			return Grant{}, nil, fmt.Errorf("field %q primitive %q does not match profile primitive %q", field, c.Primitive, wantPrimName)
		}
		if len(c.Values) == 0 {
			return Grant{}, nil, fmt.Errorf("field %q: %w", field, ErrEmptyConstraint)
		}
		if len(c.Values) > MaxScopeEntries {
			return Grant{}, nil, fmt.Errorf("field %q: %w", field, ErrConstraintLimit)
		}
		if ports, ok := prim.(primitive.PortList); ok {
			values, err := ports.CanonicalValues(c.Values)
			if err != nil {
				return Grant{}, nil, fmt.Errorf("field %q: %w", field, err)
			}
			normConstraints[field] = Constraint{Primitive: c.Primitive, Values: values}
			continue
		}
		seen := make(map[string]struct{}, len(c.Values))
		vals := make([]string, 0, len(c.Values))
		for _, raw := range c.Values {
			canonVal, err := prim.Canonical(raw)
			if err != nil {
				return Grant{}, nil, fmt.Errorf("field %q value %q: %w", field, raw, err)
			}
			if prof != nil && c.Primitive == "enum" && !slices.Contains(prof.Arguments[field].Enum, canonVal) {
				return Grant{}, nil, fmt.Errorf("field %q value outside declared enum", field)
			}
			if _, dup := seen[canonVal]; !dup {
				seen[canonVal] = struct{}{}
				vals = append(vals, canonVal)
			}
		}
		slices.Sort(vals)
		normConstraints[field] = Constraint{
			Primitive: c.Primitive,
			Values:    vals,
		}
	}

	ng := Grant{
		Tool:        g.Tool,
		Contract:    g.Contract,
		Profile:     g.Profile,
		Constraints: normConstraints,
	}
	raw, err := json.Marshal(ng)
	if err != nil {
		return Grant{}, nil, err
	}
	canon, err := toolcontract.Canonicalize(raw)
	if err != nil {
		return Grant{}, nil, err
	}
	return ng, canon, nil
}

// canonicalScopeV2Wire guarantees RFC 3339 UTC seconds formatting for NotAfter
// and non-nil maps/slices in canonical JSON, including Audience.
type canonicalScopeV2Wire struct {
	Version            int     `json:"version"`
	Audience           string  `json:"audience"`
	Grants             []Grant `json:"grants"`
	NotAfter           string  `json:"not_after"`
	ContextID          string  `json:"context_id,omitempty"`
	AllowedRole        string  `json:"allowed_role,omitempty"`
	MaxDelegationDepth *int    `json:"max_delegation_depth,omitempty"`
}

func validAudience(aud string) bool {
	if len(aud) == 0 || len(aud) > 128 {
		return false
	}
	for i := 0; i < len(aud); i++ {
		if aud[i] <= 0x20 || aud[i] >= 0x7f {
			return false
		}
	}
	return true
}

// CanonicalJSON renders the deterministic canonical JSON representation of a
// normalized ScopeV2 (sorted object keys, no insignificant whitespace, times in
// RFC 3339 UTC seconds, audience bound).
func (s ScopeV2) CanonicalJSON() ([]byte, error) {
	if s.Version != ScopeV2Version {
		return nil, fmt.Errorf("scopev2: unsupported version %d", s.Version)
	}
	if !validAudience(s.Audience) {
		return nil, errors.New("scopev2: audience is required")
	}
	if s.NotAfter.IsZero() {
		return nil, errors.New("scopev2: expiration is required")
	}
	if len(s.Grants) == 0 || len(s.Grants) > MaxGrantsV2 {
		return nil, errors.New("scopev2: invalid grant count")
	}
	wire := canonicalScopeV2Wire{
		Version:            s.Version,
		Audience:           s.Audience,
		Grants:             s.Grants,
		NotAfter:           s.NotAfter.UTC().Truncate(time.Second).Format(time.RFC3339),
		ContextID:          s.ContextID,
		AllowedRole:        s.AllowedRole,
		MaxDelegationDepth: s.MaxDelegationDepth,
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return nil, err
	}
	return toolcontract.Canonicalize(raw)
}

// Digest returns SHA-256("scopelock-grant-v2\n" || CanonicalJSON(s)) formatted
// as "sha256:<hex>". Callers should normalize s first so the digest is over
// canonical form.
func (s ScopeV2) Digest() (string, error) {
	canon, err := s.CanonicalJSON()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(ScopeV2DigestDomain))
	h.Write(canon)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Operations returns the sorted, deduplicated Biscuit operation IDs granted by s.
func (s ScopeV2) Operations() ([]string, error) {
	seen := make(map[string]struct{}, len(s.Grants))
	ops := make([]string, 0, len(s.Grants))
	for _, g := range s.Grants {
		op, err := g.Tool.OperationID()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[op]; !dup {
			seen[op] = struct{}{}
			ops = append(ops, op)
		}
	}
	slices.Sort(ops)
	return ops, nil
}

// SubsetOf reports conservatively whether every request covered by child g is
// covered by single parent grant parent. Fails closed on any mismatch or
// unknown primitive.
func (g Grant) SubsetOf(parent Grant) bool {
	if g.Tool != parent.Tool || g.Contract != parent.Contract || g.Profile != parent.Profile {
		return false
	}
	if len(g.Constraints) != len(parent.Constraints) {
		return false
	}
	for field, cc := range g.Constraints {
		pc, ok := parent.Constraints[field]
		if !ok || cc.Primitive != pc.Primitive {
			return false
		}
		prim, ok := primitive.Lookup(cc.Primitive)
		if !ok {
			return false
		}
		if !prim.SubsetOf(cc.Values, pc.Values) {
			return false
		}
	}
	return true
}

// SubsetOf reports conservatively whether every grant in child s is covered by
// at least one SINGLE grant in parent (grants never combine), and all scalar
// restrictions of child are at least as narrow as parent.
func (s ScopeV2) SubsetOf(parent ScopeV2) bool {
	if s.Version != ScopeV2Version || parent.Version != ScopeV2Version {
		return false
	}
	if !validAudience(s.Audience) || s.Audience != parent.Audience {
		return false
	}
	if s.NotAfter.IsZero() || parent.NotAfter.IsZero() {
		return false
	}
	if s.NotAfter.UTC().Truncate(time.Second).After(parent.NotAfter.UTC().Truncate(time.Second)) {
		return false
	}
	if parent.ContextID != "" && s.ContextID != parent.ContextID {
		return false
	}
	if parent.AllowedRole != "" && s.AllowedRole != parent.AllowedRole {
		return false
	}
	if parent.MaxDelegationDepth != nil {
		if s.MaxDelegationDepth == nil || *s.MaxDelegationDepth > *parent.MaxDelegationDepth {
			return false
		}
	}
	if len(s.Grants) == 0 || len(parent.Grants) == 0 {
		return false
	}
	for _, cg := range s.Grants {
		covered := false
		for _, pg := range parent.Grants {
			if cg.SubsetOf(pg) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func liveProfile(g Grant, profiles ProfileLookup) (*profile.Profile, error) {
	prof, ok := profiles.Lookup(g.Tool)
	if !ok || prof == nil {
		return nil, fmt.Errorf("unknown tool %s/%s", g.Tool.Upstream, g.Tool.Tool)
	}
	prof = prof.Clone()
	if !prof.Verified() {
		return nil, fmt.Errorf("profile for %s/%s is not verified via LoadForTool", g.Tool.Upstream, g.Tool.Tool)
	}
	if prof.Tool.Upstream != g.Tool.Upstream || prof.Tool.Name != g.Tool.Tool {
		return nil, fmt.Errorf("profile tool mismatch: lookup returned %s/%s for grant %s/%s",
			prof.Tool.Upstream, prof.Tool.Name, g.Tool.Upstream, g.Tool.Tool)
	}
	if err := prof.Validate(); err != nil {
		return nil, fmt.Errorf("invalid profile for %s/%s: %w", g.Tool.Upstream, g.Tool.Tool, err)
	}
	if !profile.ValidSHA256Digest(g.Contract) || subtle.ConstantTimeCompare([]byte(g.Contract), []byte(prof.Contract)) != 1 {
		return nil, errors.New("contract digest missing or does not match profile")
	}
	profDigest, err := prof.Digest()
	if err != nil {
		return nil, err
	}
	if !profile.ValidSHA256Digest(g.Profile) || subtle.ConstantTimeCompare([]byte(g.Profile), []byte(profDigest)) != 1 {
		return nil, errors.New("profile digest missing or does not match profile")
	}

	return prof, nil
}

var ErrContext = errors.New("scopev2: invalid context_id")

var ErrRole = errors.New("scopev2: invalid allowed_role")

var ErrDepth = errors.New("scopev2: max_delegation_depth must be between 0 and 7")

var ErrNoGrants = errors.New("scopev2: at least one grant is required")
var ErrEmptyConstraint = errors.New("empty constraint")
var ErrConstraintLimit = fmt.Errorf("exceeds maximum %d constraint values", MaxScopeEntries)
