package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/strictjson"
)

// Validation errors.
var (
	ErrInvalidProposal = errors.New("approval: invalid proposal")
	ErrExceedsCeiling  = errors.New("approval: requested scope exceeds administrator ceiling")
)

// LoadCeiling reads an administrator maximum-policy JSON file (compatible with
// configs/root-policy.json).
func LoadCeiling(path string) (*Ceiling, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Ceiling
	if err := strictjson.Decode(b, &c); err != nil {
		return nil, fmt.Errorf("approval: decode ceiling %s: %w", path, err)
	}
	if strings.TrimSpace(c.Audience) == "" {
		return nil, errors.New("approval: ceiling audience is required")
	}
	if c.MaxTTLString != "" {
		d, err := time.ParseDuration(c.MaxTTLString)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("approval: invalid ceiling ttl %q", c.MaxTTLString)
		}
		c.MaxTTL = d
	}
	if c.MaxTTL <= 0 {
		c.MaxTTL = DefaultMaxGrantTTL
	}
	if c.MaxDelegationDepth == nil {
		c.MaxDelegationDepth = IntPtr(2)
	} else if *c.MaxDelegationDepth < 0 {
		return nil, errors.New("approval: ceiling max_delegation_depth must be >= 0")
	} else if *c.MaxDelegationDepth > MaxDelegationDepthCap {
		c.MaxDelegationDepth = IntPtr(MaxDelegationDepthCap)
	}
	// Validate ceiling syntax using parsePolicyScope.
	if _, err := parsePolicyScope(c.Networks, c.Ports, c.Artifacts, "", "", c.MaxDelegationDepth, time.Now().Add(c.MaxTTL)); err != nil {
		return nil, fmt.Errorf("approval: invalid ceiling scope: %w", err)
	}
	return &c, nil
}

// ValidateCeiling ensures an in-memory Ceiling has sensible defaults and valid
// syntax.
func (c *Ceiling) parsed() (policy.Scope, time.Duration, int, error) {
	if c == nil {
		return policy.Scope{}, DefaultMaxGrantTTL, MaxDelegationDepthCap, nil
	}
	maxTTL := c.MaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxGrantTTL
	}
	maxDepth := 2
	if c.MaxDelegationDepth != nil {
		if *c.MaxDelegationDepth < 0 {
			return policy.Scope{}, 0, 0, errors.New("approval: ceiling max_delegation_depth must be >= 0")
		}
		maxDepth = *c.MaxDelegationDepth
	}
	if maxDepth > MaxDelegationDepthCap {
		maxDepth = MaxDelegationDepthCap
	}
	sc, err := parsePolicyScope(c.Networks, c.Ports, c.Artifacts, "", "", &maxDepth, time.Now().Add(maxTTL))
	if err != nil {
		return policy.Scope{}, 0, 0, fmt.Errorf("approval: invalid ceiling: %w", err)
	}
	return sc, maxTTL, maxDepth, nil
}

func parsePolicyScope(targets []string, ports []int, artifacts []string, contextID, allowedRole string, maxDepth *int, expiresAt time.Time) (policy.Scope, error) {
	sc := policy.Scope{
		Artifacts:          artifacts,
		NotAfter:           expiresAt,
		ContextID:          contextID,
		AllowedRole:        allowedRole,
		MaxDelegationDepth: maxDepth,
	}
	for _, t := range targets {
		p, err := policy.ParseNetwork(t)
		if err != nil {
			return policy.Scope{}, err
		}
		sc.Networks = append(sc.Networks, p)
	}
	if len(ports) > 0 {
		p64 := make([]int64, len(ports))
		for i, p := range ports {
			p64[i] = int64(p)
		}
		validPorts, err := policy.ValidatePorts(p64)
		if err != nil {
			return policy.Scope{}, err
		}
		sc.Ports = validPorts
	}
	return sc.Normalize()
}

// NormalizeAndValidate deterministically validates a scope request and checks
// it against the optional administrator ceiling.
func NormalizeAndValidate(targets []string, ports []int, artifacts []string, ttlSeconds int, allowDelegation bool, maxDepth int, ceiling *Ceiling) (CanonicalScope, error) {
	ceilScope, maxTTL, ceilMaxDepth, err := ceiling.parsed()
	if err != nil {
		return CanonicalScope{}, err
	}

	minSec := int64(MinGrantTTL / time.Second)
	maxSec := int64(maxTTL / time.Second)
	if ttlSeconds == 0 {
		ttlSeconds = int(minDuration(10*time.Minute, maxTTL) / time.Second)
	}
	if int64(ttlSeconds) < minSec {
		return CanonicalScope{}, fmt.Errorf("%w: ttl_seconds must be at least %d", ErrInvalidProposal, minSec)
	}
	if int64(ttlSeconds) > maxSec {
		return CanonicalScope{}, fmt.Errorf("%w: requested ttl %ds exceeds administrator maximum %ds", ErrExceedsCeiling, ttlSeconds, maxSec)
	}
	ttl := time.Duration(ttlSeconds) * time.Second

	if !allowDelegation {
		maxDepth = 0
	} else {
		if maxDepth <= 0 {
			maxDepth = 1
		}
		if maxDepth > ceilMaxDepth {
			return CanonicalScope{}, fmt.Errorf("%w: requested delegation depth %d exceeds administrator maximum %d", ErrExceedsCeiling, maxDepth, ceilMaxDepth)
		}
	}

	parsed, err := parsePolicyScope(targets, ports, artifacts, "", "", &maxDepth, time.Now().Add(ttl))
	if err != nil {
		return CanonicalScope{}, fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}

	if ceiling != nil {
		if err := checkWithinCeiling(parsed, ceilScope); err != nil {
			return CanonicalScope{}, err
		}
	}

	normTargets := make([]string, len(parsed.Networks))
	for i, p := range parsed.Networks {
		normTargets[i] = p.String()
	}
	slices.Sort(normTargets)

	ops := parsed.Operations()
	slices.Sort(ops)

	normPorts := make([]int, len(parsed.Ports))
	for i, p := range parsed.Ports {
		normPorts[i] = int(p)
	}
	slices.Sort(normPorts)

	normArtifacts := make([]string, len(parsed.Artifacts))
	copy(normArtifacts, parsed.Artifacts)
	slices.Sort(normArtifacts)

	return CanonicalScope{
		Operations:         ops,
		Targets:            normTargets,
		Ports:              normPorts,
		ArtifactIDs:        normArtifacts,
		TTLSeconds:         ttlSeconds,
		AllowDelegation:    allowDelegation,
		MaxDelegationDepth: maxDepth,
	}, nil
}

func checkWithinCeiling(req, ceil policy.Scope) error {
	ceilOps := ceil.Operations()
	for _, op := range req.Operations() {
		if !slices.Contains(ceilOps, op) {
			return fmt.Errorf("%w: operation %q is not permitted by administrator policy", ErrExceedsCeiling, op)
		}
	}
	for _, p := range req.Networks {
		if !prefixWithinAny(p, ceil.Networks) {
			return fmt.Errorf("%w: target %s is outside administrator allowed networks", ErrExceedsCeiling, p.String())
		}
	}
	for _, port := range req.Ports {
		if !slices.Contains(ceil.Ports, port) {
			return fmt.Errorf("%w: port %d is not permitted by administrator policy", ErrExceedsCeiling, port)
		}
	}
	for _, art := range req.Artifacts {
		if !slices.Contains(ceil.Artifacts, art) {
			return fmt.Errorf("%w: artifact %q is not permitted by administrator policy", ErrExceedsCeiling, art)
		}
	}
	return nil
}

// prefixWithinAny reports whether child is completely contained within at
// least one parent prefix (same IP family, parent.Bits() <= child.Bits(), and
// parent.Contains(child.Addr())).
func prefixWithinAny(child netip.Prefix, parents []netip.Prefix) bool {
	child = child.Masked()
	for _, parent := range parents {
		parent = parent.Masked()
		if child.Addr().Is4() != parent.Addr().Is4() {
			continue
		}
		if parent.Bits() <= child.Bits() && parent.Contains(child.Addr()) {
			return true
		}
	}
	return false
}

// HashCanonicalScope returns the domain-separated SHA-256 hex digest of a
// CanonicalScope so approved scopes can be verified against tampering before
// issuance or consumption.
func HashCanonicalScope(s CanonicalScope) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("scopelock-approved-scope-v1\n"))
	h.Write(b)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func sanitizeSummary(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("%w: task_summary is required", ErrInvalidProposal)
	}
	if len(s) > MaxSummaryLen {
		return "", fmt.Errorf("%w: task_summary exceeds %d characters", ErrInvalidProposal, MaxSummaryLen)
	}
	return s, nil
}

func sanitizeNotes(items []string, field string) ([]string, error) {
	if len(items) > MaxNoteItems {
		return nil, fmt.Errorf("%w: %s exceeds %d items", ErrInvalidProposal, field, MaxNoteItems)
	}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if len(v) > MaxNoteItemLen {
			return nil, fmt.Errorf("%w: %s item exceeds %d characters", ErrInvalidProposal, field, MaxNoteItemLen)
		}
		out = append(out, v)
	}
	return out, nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
