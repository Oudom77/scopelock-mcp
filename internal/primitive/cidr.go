package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

// CIDR authorizes literal IPv4/IPv6 addresses against masked CIDR prefixes
// (never /0).
//
// Host-bit masking: Canonical masks non-zero host bits to the canonical network
// prefix (v1 parity, e.g., "192.168.56.10/24" -> "192.168.56.0/24"). Because
// masking widens a host address written with a shorter mask to the full subnet,
// approval cards MUST display the canonical normalized prefix (see
// CanonicalWithMaskInfo to highlight when masking occurred).
//
// Policy note on special addresses: special-purpose IP addresses (loopback such
// as 127.0.0.1 and ::1, link-local, RFC 1918 private ranges, and IPv4-mapped
// IPv6 addresses ::ffff:a.b.c.d which are unmapped to IPv4) are permitted by
// CIDR syntax by policy, not by accident. Excluding sensitive ranges is an
// authorization policy decision, not a parser restriction.
type CIDR struct{}

func (CIDR) Name() string { return "cidr" }

// MaxFacts is 129: an IPv6 address has 129 containing prefixes (/128../0),
// while an IPv4 address has 33 (/32../0).
func (CIDR) MaxFacts() int { return 129 }

func (CIDR) Canonical(raw string) (string, error) {
	p, _, err := parseCanonicalCIDRWithInfo(raw)
	if err != nil {
		return "", err
	}
	return p.String(), nil
}

// CanonicalWithMaskInfo canonicalizes raw and additionally reports whether
// non-zero host bits were masked out (so approval UIs can flag that the input
// was normalized to its enclosing network prefix).
func (CIDR) CanonicalWithMaskInfo(raw string) (canonical string, masked bool, err error) {
	p, hostBitsMasked, err := parseCanonicalCIDRWithInfo(raw)
	if err != nil {
		return "", false, err
	}
	return p.String(), hostBitsMasked, nil
}

func parseCanonicalCIDR(raw string) (netip.Prefix, error) {
	p, _, err := parseCanonicalCIDRWithInfo(raw)
	return p, err
}

func parseCanonicalCIDRWithInfo(raw string) (netip.Prefix, bool, error) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n%") {
		return netip.Prefix{}, false, errors.New("cidr: invalid prefix")
	}
	var p netip.Prefix
	if strings.Contains(raw, "/") {
		parsed, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, false, errors.New("cidr: invalid CIDR prefix")
		}
		p = parsed
	} else {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Prefix{}, false, errors.New("cidr: invalid IP address")
		}
		if addr.Zone() != "" {
			return netip.Prefix{}, false, errors.New("cidr: zoned addresses are not supported")
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if !p.IsValid() || p.Addr().Zone() != "" {
		return netip.Prefix{}, false, errors.New("cidr: invalid prefix")
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false, ErrMappedPrefix
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, false, ErrUniversal
	}
	masked := p.Masked()
	if !masked.IsValid() || masked.Bits() == 0 {
		return netip.Prefix{}, false, errors.New("cidr: invalid masked prefix")
	}
	hostBitsMasked := masked.Addr() != p.Addr()
	return masked, hostBitsMasked, nil
}

func (CIDR) CanonicalArg(arg json.RawMessage) (Arg, error) {
	s, err := decodeStrictString(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("cidr: %w", err)
	}
	if s == "" || strings.ContainsAny(s, " \t\r\n/%") {
		return Arg{}, errors.New("cidr: target must be a literal IP address without prefix or zone")
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return Arg{}, errors.New("cidr: target must be a literal IPv4 or IPv6 address")
	}
	if addr.Zone() != "" {
		return Arg{}, errors.New("cidr: zoned addresses are not supported")
	}
	addr = addr.Unmap()
	return Arg{
		Primitive: "cidr",
		Canonical: addr.String(),
		valid:     true,
	}, nil
}

func (CIDR) Covers(c []string, a Arg) bool {
	if !a.valid || a.Primitive != "cidr" || a.Absent || len(c) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(a.Canonical)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	matched := false
	for _, raw := range c {
		p, err := parseCanonicalCIDR(raw)
		if err != nil {
			return false // fail closed on any invalid constraint entry
		}
		if p.Addr().Is4() == addr.Is4() && p.Contains(addr) {
			matched = true
		}
	}
	return matched
}

func (CIDR) SubsetOf(child, parent []string) bool {
	if len(child) == 0 || len(parent) == 0 {
		return false
	}
	parentPrefixes := make([]netip.Prefix, 0, len(parent))
	for _, raw := range parent {
		p, err := parseCanonicalCIDR(raw)
		if err != nil {
			return false
		}
		parentPrefixes = append(parentPrefixes, p)
	}
	for _, raw := range child {
		cp, err := parseCanonicalCIDR(raw)
		if err != nil {
			return false
		}
		covered := false
		for _, pp := range parentPrefixes {
			if pp.Addr().Is4() == cp.Addr().Is4() && pp.Bits() <= cp.Bits() && pp.Contains(cp.Addr()) {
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

func (CIDR) Facts(field string, a Arg) []Fact {
	if !a.valid || a.Primitive != "cidr" || a.Absent || field == "" {
		return nil
	}
	addr, err := netip.ParseAddr(a.Canonical)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return nil
	}
	bitLen := addr.BitLen()
	facts := make([]Fact, 0, bitLen+1)
	fieldTerm := biscuit.String(field)
	for bits := bitLen; bits >= 0; bits-- {
		p := netip.PrefixFrom(addr, bits).Masked()
		facts = append(facts, Fact{
			Name: "arg_net",
			Args: []biscuit.Term{fieldTerm, biscuit.String(p.String())},
		})
	}
	return facts
}

func (CIDR) Check(field, param string) string {
	return fmt.Sprintf("arg_net({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (p CIDR) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil, err
	}
	return []CheckBranch{singleSetBranch("arg_net", field, param, stringSetTerm(vals))}, nil
}

func (p CIDR) Describe(c []string) []string {
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil
	}
	return vals
}

var ErrMappedPrefix = errors.New("cidr: IPv4-mapped IPv6 prefix length must be >= 96")

var ErrUniversal = errors.New("cidr: /0 prefix is forbidden")
