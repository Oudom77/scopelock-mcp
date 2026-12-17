package approval

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/strictjson"
)

// Validation errors.
var (
	ErrInvalidProposal = errors.New("approval: invalid proposal")
	ErrExceedsCeiling  = errors.New("approval: requested scope exceeds administrator ceiling")
)

// DecisionDenialReason gives the operator a stable reason without echoing
// untrusted argument values from a rejected scope edit.
func DecisionDenialReason(err error) string {
	switch {
	case errors.Is(err, ErrInvalidProposal):
		return "invalid edit"
	case errors.Is(err, ErrExceedsCeiling):
		return "ceiling"
	default:
		return err.Error()
	}
}

// LoadCeiling reads an administrator maximum-policy JSON file (compatible with
// configs/root-policy.json).
func LoadCeiling(path string) (*Ceiling, error) { return LoadCeilingFor(path, labpolicy.Profiles()) }
func LoadCeilingFor(path string, pm *policy.ProfileMap) (*Ceiling, error) {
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
	// Validate all configured constraints against the reviewed profiles.
	if _, _, _, err := c.parsed(pm); err != nil {
		return nil, fmt.Errorf("approval: invalid ceiling scope: %w", err)
	}
	return &c, nil
}

// ValidateCeiling ensures an in-memory Ceiling has sensible defaults and valid
// syntax.
func (c *Ceiling) parsed(pm *policy.ProfileMap) (policy.ScopeV2, time.Duration, int, error) {
	if c == nil {
		return policy.ScopeV2{}, DefaultMaxGrantTTL, MaxDelegationDepthCap, nil
	}
	maxTTL := c.MaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxGrantTTL
	}
	maxDepth := 2
	if c.MaxDelegationDepth != nil {
		if *c.MaxDelegationDepth < 0 {
			return policy.ScopeV2{}, 0, 0, errors.New("approval: ceiling max_delegation_depth must be >= 0")
		}
		maxDepth = *c.MaxDelegationDepth
	}
	if maxDepth > MaxDelegationDepthCap {
		maxDepth = MaxDelegationDepthCap
	}
	selection := labpolicy.BindSelection(pm, labpolicy.Grants(c.Networks, c.Ports, c.Artifacts))
	sc, err := (policy.ScopeV2{Version: 2, Audience: "ceiling", NotAfter: time.Now().Add(maxTTL), Grants: append(selection, c.Grants...)}).Normalize(pm)
	if err != nil {
		return policy.ScopeV2{}, 0, 0, fmt.Errorf("approval: invalid ceiling: %w", err)
	}
	return sc, maxTTL, maxDepth, nil
}

func validateScope(sc policy.ScopeV2, now time.Time, ceiling *Ceiling, pm *policy.ProfileMap) (policy.ScopeV2, error) {
	parent, maxTTL, maxDepth, err := ceiling.parsed(pm)
	if err != nil {
		return policy.ScopeV2{}, err
	}
	norm, err := sc.Normalize(pm)
	if err != nil {
		return policy.ScopeV2{}, fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	ttl := norm.NotAfter.Sub(now.UTC().Truncate(time.Second))
	if ttl < MinGrantTTL {
		return policy.ScopeV2{}, fmt.Errorf("%w: lifetime too short", ErrInvalidProposal)
	}
	if ttl > maxTTL || norm.MaxDelegationDepth == nil || *norm.MaxDelegationDepth > maxDepth {
		return policy.ScopeV2{}, ErrExceedsCeiling
	}
	if ceiling != nil {
		for _, g := range norm.Grants {
			if !g.CoveredBy(parent.Grants) {
				return policy.ScopeV2{}, ErrExceedsCeiling
			}
		}
	}
	return norm, nil
}

func proposed(audience, context string, grants []policy.Grant, seconds, depth int, now time.Time, ceiling *Ceiling, pm *policy.ProfileMap) (policy.ScopeV2, error) {
	_, limit, _, err := ceiling.parsed(pm)
	if err != nil {
		return policy.ScopeV2{}, err
	}
	if seconds == 0 {
		seconds = int(minDuration(10*time.Minute, limit) / time.Second)
	}
	if seconds > int(limit/time.Second) {
		return policy.ScopeV2{}, ErrExceedsCeiling
	}
	if seconds < 0 {
		return policy.ScopeV2{}, ErrInvalidProposal
	}
	sc := policy.ScopeV2{Version: 2, Audience: audience, ContextID: context, Grants: grants, MaxDelegationDepth: &depth, NotAfter: now.Add(time.Duration(seconds) * time.Second)}
	return validateScope(sc, now, ceiling, pm)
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
