// Package policy defines ScopeLock's application-level authorization
// vocabulary: the scope a capability grants and the concrete request a tool
// call makes. It contains no cryptography; internal/auth turns these values
// into Biscuit Datalog and evaluates them.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"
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

// Scope is the set of permissions a capability block grants (authority block)
// or restricts to (attenuation block).
//
// A nil/empty Networks+Ports pair means scan_tcp is not granted; an empty
// Artifacts slice means read_lab_artifact is not granted.
//
// ContextID is the stable root authorization context (task/root-session ID)
// shared across a delegation tree. Setting ContextID on a root capability binds
// the entire tree to that context without conflicting across child sessions.
// AllowedRole, when set on an attenuation block (e.g., "worker"), restricts
// exercise of that capability to callers authenticated with that role.
type Scope struct {
	Networks    []netip.Prefix `json:"networks,omitempty"`
	Ports       []uint16       `json:"ports,omitempty"`
	Artifacts   []string       `json:"artifacts,omitempty"`
	NotAfter    time.Time      `json:"not_after"`
	ContextID   string         `json:"context_id,omitempty"`
	AllowedRole string         `json:"allowed_role,omitempty"`
	// MaxDelegationDepth, when non-nil, cryptographically bounds the number of
	// Biscuit attenuation blocks allowed (0 = no delegation permitted).
	MaxDelegationDepth *int `json:"max_delegation_depth,omitempty"`
}

// GrantsScan reports whether the scope includes the scan_tcp operation.
func (s Scope) GrantsScan() bool { return len(s.Networks) > 0 && len(s.Ports) > 0 }

// GrantsArtifacts reports whether the scope includes read_lab_artifact.
func (s Scope) GrantsArtifacts() bool { return len(s.Artifacts) > 0 }

// Operations lists the operations the scope grants.
func (s Scope) Operations() []string {
	var ops []string
	if s.GrantsScan() {
		ops = append(ops, OpScanTCP)
	}
	if s.GrantsArtifacts() {
		ops = append(ops, OpReadLabArtifact)
	}
	return ops
}

// Normalize validates the scope and returns a canonical copy: prefixes
// masked, ports and artifacts sorted and de-duplicated.
func (s Scope) Normalize() (Scope, error) {
	out := Scope{
		NotAfter:    s.NotAfter.UTC().Truncate(time.Second),
		ContextID:   s.ContextID,
		AllowedRole: s.AllowedRole,
	}
	if s.MaxDelegationDepth != nil {
		if *s.MaxDelegationDepth < 0 || *s.MaxDelegationDepth > 7 {
			return Scope{}, errors.New("scope: max_delegation_depth must be between 0 and 7")
		}
		d := *s.MaxDelegationDepth
		out.MaxDelegationDepth = &d
	}
	if out.ContextID != "" && !ValidIdentifier(out.ContextID) {
		return Scope{}, errors.New("scope: invalid context id")
	}
	if out.AllowedRole != "" && out.AllowedRole != RoleOrchestrator && out.AllowedRole != RoleWorker {
		return Scope{}, errors.New("scope: invalid allowed role")
	}
	if s.NotAfter.IsZero() {
		return Scope{}, errors.New("scope: expiration is required")
	}
	if (len(s.Networks) == 0) != (len(s.Ports) == 0) {
		return Scope{}, errors.New("scope: scan_tcp needs both networks and ports")
	}
	if len(s.Networks) > MaxScopeEntries || len(s.Ports) > MaxScopeEntries || len(s.Artifacts) > MaxScopeEntries {
		return Scope{}, fmt.Errorf("scope: at most %d entries per list", MaxScopeEntries)
	}
	for _, p := range s.Networks {
		norm, err := normalizePrefix(p)
		if err != nil {
			return Scope{}, err
		}
		if !slices.Contains(out.Networks, norm) {
			out.Networks = append(out.Networks, norm)
		}
	}
	sort.Slice(out.Networks, func(i, j int) bool { return out.Networks[i].String() < out.Networks[j].String() })
	for _, p := range s.Ports {
		if p == 0 {
			return Scope{}, errors.New("scope: port 0 is not a valid TCP port")
		}
		if !slices.Contains(out.Ports, p) {
			out.Ports = append(out.Ports, p)
		}
	}
	slices.Sort(out.Ports)
	for _, a := range s.Artifacts {
		if !ValidArtifactID(a) {
			return Scope{}, errors.New("scope: invalid artifact id")
		}
		if !slices.Contains(out.Artifacts, a) {
			out.Artifacts = append(out.Artifacts, a)
		}
	}
	slices.Sort(out.Artifacts)
	if !out.GrantsScan() && !out.GrantsArtifacts() {
		return Scope{}, errors.New("scope: grants no operation")
	}
	return out, nil
}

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

// Request is one concrete, already type-checked tool call to authorize.
type Request struct {
	Operation string
	// Target is the single address a scan_tcp call names. For delegation
	// subset probes TargetPrefix is set instead (see ContainingPrefixes).
	Target netip.Prefix
	Ports  []uint16
	// Artifact is the identifier a read_lab_artifact call names.
	Artifact string
	// ContextID is the authenticated root authorization context supplied by
	// the gateway/broker, never by untrusted tool arguments.
	ContextID string
	// CallerRole is the authenticated caller role ("orchestrator" or "worker")
	// supplied by the gateway/broker, never by untrusted tool arguments.
	CallerRole string
	// Now is the evaluation time supplied by the gateway, never the client.
	Now time.Time
}

// ScanRequest builds a Request for scanning a single address.
func ScanRequest(target netip.Addr, ports []uint16, now time.Time) Request {
	target = target.Unmap()
	return Request{
		Operation: OpScanTCP,
		Target:    netip.PrefixFrom(target, target.BitLen()),
		Ports:     ports,
		Now:       now,
	}
}

// ArtifactRequest builds a Request for reading one lab artifact.
func ArtifactRequest(id string, now time.Time) Request {
	return Request{Operation: OpReadLabArtifact, Artifact: id, Now: now}
}

// ContainingPrefixes returns every CIDR prefix that fully contains p, from
// p itself up to the /0 default route, computed with net/netip.
//
// This is how ScopeLock bridges CIDR containment into Biscuit Datalog, which
// has no IP arithmetic: the gateway asserts one target_within("<prefix>")
// fact for each returned prefix, and a capability check such as
//
//	check if target_within("192.168.56.0/24")
//
// succeeds exactly when the request target lies inside 192.168.56.0/24.
// The facts are derived by the gateway from the real tool argument; the
// client never supplies them.
func normalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() {
		return netip.Prefix{}, errors.New("scope: invalid network prefix")
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, errors.New("scope: zoned addresses are not supported")
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, errors.New("scope: IPv4-mapped IPv6 prefix length must be >= 96")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	if !p.IsValid() {
		return netip.Prefix{}, errors.New("scope: invalid network prefix")
	}
	return p, nil
}

func ContainingPrefixes(p netip.Prefix) []netip.Prefix {
	norm, err := normalizePrefix(p)
	if err != nil {
		return nil
	}
	addr := norm.Addr()
	out := make([]netip.Prefix, 0, norm.Bits()+1)
	for bits := norm.Bits(); bits >= 0; bits-- {
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
	}
	return out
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

// ParseNetwork parses "10.0.0.0/24" or a bare address (treated as a host
// route), returning the masked prefix.
func ParseNetwork(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		norm, nerr := normalizePrefix(p)
		if nerr != nil {
			return netip.Prefix{}, errors.New("network must be a valid non-zoned CIDR prefix or IP address")
		}
		return norm, nil
	}
	addr, err := ParseTarget(s)
	if err != nil {
		return netip.Prefix{}, errors.New("network must be a literal CIDR prefix or IP address")
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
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
