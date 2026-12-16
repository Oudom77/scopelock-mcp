// Package policy defines ScopeLock's application-level authorization
// vocabulary: the scope a capability grants and the concrete request a tool
// call makes. It contains no cryptography; internal/auth turns these values
// into Biscuit Datalog and evaluates them.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
)

// Operation names and caller roles.
const (
	OpScanTCP          = "scan_tcp"
	OpReadLabArtifact  = "read_lab_artifact"
	RoleOrchestrator   = "orchestrator"
	RoleWorker         = "worker"
	MaxPortsPerRequest = 64
	MaxScopeEntries    = 64
)

// ValidArtifactID accepts only short lowercase identifiers. Anything that
// could be read as a path (slashes, dots, backslashes) is rejected here, long
// before an identifier reaches the backend.
func ValidArtifactID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case (r == '-' || r == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}

// ValidIdentifier validates short opaque IDs (such as context IDs or session IDs).
func ValidIdentifier(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case (r == '-' || r == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}

// Request holds the canonical arguments extracted from a verified profile.
type Request struct {
	Tool                  ToolKey
	Args                  *profile.ExtractedArgs
	Contract              string
	ContextID, CallerRole string
	Now                   time.Time
}

func Extract(profiles *ProfileMap, key ToolKey, raw json.RawMessage, now time.Time) (Request, error) {
	r := Request{Tool: key, Now: now}
	p, ok := profiles.Lookup(key)
	if !ok {
		return r, errors.New("unknown operation")
	}
	r.Contract = p.Contract
	var err error
	r.Args, err = p.Extract(raw)
	return r, err
}

// Grant is the narrowest constraint expressible for this request. Only
// extracted arguments enter proposal generation or delegation planning.
func (r Request) Grant() Grant {
	g := Grant{Tool: r.Tool, Contract: r.Contract, Profile: r.Args.ProfileDigest, Constraints: map[string]Constraint{}}
	for name, a := range r.Args.Constrained {
		vals := []string{a.Canonical}
		if a.Primitive == "int_set" {
			vals = nil
			for _, i := range a.Ints {
				vals = append(vals, strconv.FormatInt(i, 10))
			}
		} else if a.Primitive == "cidr" {
			addr := netip.MustParseAddr(a.Canonical)
			vals[0] = netip.PrefixFrom(addr, addr.BitLen()).String()
		}
		g.Constraints[name] = Constraint{Primitive: a.Primitive, Values: vals}
	}
	return g
}

func (g Grant) CoveredBy(grants []Grant) bool {
	return slices.ContainsFunc(grants, g.SubsetOf)
}

func (s ScopeV2) Clone() ScopeV2 {
	out := s
	out.Grants = slices.Clone(s.Grants)
	for i, g := range s.Grants {
		out.Grants[i].Constraints = map[string]Constraint{}
		for k, v := range g.Constraints {
			v.Values = slices.Clone(v.Values)
			out.Grants[i].Constraints[k] = v
		}
	}
	if s.MaxDelegationDepth != nil {
		d := *s.MaxDelegationDepth
		out.MaxDelegationDepth = &d
	}
	return out
}

func ParseNetwork(s string) (netip.Prefix, error) {
	v, err := (primitive.CIDR{}).Canonical(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.ParsePrefix(v)
}

// ParseTarget parses a scan target: a literal IPv4/IPv6 address, no zone, no
// hostname, no CIDR. IPv4-mapped IPv6 is unmapped so ::ffff:10.0.0.1 cannot
// be used to dodge an IPv4 restriction.
func ParseTarget(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errors.New("target must be a literal IPv4 or IPv6 address")
	}
	if addr.Zone() != "" {
		return netip.Addr{}, errors.New("target must not carry an IPv6 zone")
	}
	return addr.Unmap(), nil
}

// ValidatePorts converts untrusted integers to TCP ports, rejecting anything
// out of range, empty lists, and oversized lists. Duplicates are collapsed.
func ValidatePorts(in []int64) ([]uint16, error) {
	if len(in) == 0 {
		return nil, errors.New("ports must contain at least one TCP port")
	}
	if len(in) > MaxPortsPerRequest {
		return nil, fmt.Errorf("ports must contain at most %d entries", MaxPortsPerRequest)
	}
	out := make([]uint16, 0, len(in))
	for _, p := range in {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d is outside 1-65535", p)
		}
		if !slices.Contains(out, uint16(p)) {
			out = append(out, uint16(p))
		}
	}
	slices.Sort(out)
	return out, nil
}
