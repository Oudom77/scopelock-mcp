package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"golang.org/x/net/idna"
)

// The enum universe is profile-specific and checked at both extraction
// and grant normalization. Its authorization relation is exact equality.
type stringPrimitive string

func (p stringPrimitive) Name() string { return string(p) }
func (p stringPrimitive) MaxFacts() int {
	if p == "hostname" {
		return 32
	}
	return 1
}

var dnsProfile = idna.New(idna.MapForLookup(), idna.StrictDomainName(true), idna.BidiRule(), idna.VerifyDNSLength(true))

func (p stringPrimitive) Canonical(s string) (string, error) {
	if !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) || strings.IndexByte(s, 0) >= 0 || len(s) > 4096 {
		return "", errors.New("invalid or oversized string")
	}
	if p != "hostname" {
		return s, nil
	}
	host, wild := strings.CutPrefix(s, "*.")
	name, err := dnsProfile.ToASCII(host)
	if err != nil || name == "" || strings.HasSuffix(name, ".") || strings.Count(name, ".") >= 32 {
		return "", errors.New("invalid DNS name")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", errors.New("IP literal is not a hostname")
	}
	if isNumericHostname(name) {
		return "", errors.New("numeric address is not a hostname")
	}
	if wild {
		return "*." + name, nil
	}
	return name, nil
}

func isNumericHostname(name string) bool {
	// Also reject abbreviated, octal, hex and single-integer address notation.
	for label := range strings.SplitSeq(name, ".") {
		digits := "0123456789"
		if strings.HasPrefix(label, "0x") {
			digits += "abcdef"
			label = label[2:]
		}
		if strings.Trim(label, digits) != "" {
			return false
		}
	}
	return true
}
func (p stringPrimitive) CanonicalArg(raw json.RawMessage) (Arg, error) {
	s, err := decodeStrictString(raw)
	if err != nil {
		return Arg{}, err
	}
	if p == "hostname" && strings.Contains(s, "*") {
		return Arg{}, errors.New("wildcard argument forbidden")
	}
	value, err := p.Canonical(s)
	if err != nil {
		return Arg{}, err
	}
	return Arg{Primitive: p.Name(), Canonical: value, valid: true}, nil
}
func (p stringPrimitive) valid(a Arg) bool {
	if !a.valid || a.Absent || a.Primitive != p.Name() || p == "hostname" && strings.Contains(a.Canonical, "*") {
		return false
	}
	s, err := p.Canonical(a.Canonical)
	return err == nil && s == a.Canonical
}
func (p stringPrimitive) Covers(c []string, a Arg) bool {
	return p.valid(a) && p.SubsetOf([]string{a.Canonical}, c)
}
func (p stringPrimitive) SubsetOf(child, parent []string) bool {
	cv, err := canonicalizeConstraintSlice(p, child)
	if err != nil {
		return false
	}
	pv, err := canonicalizeConstraintSlice(p, parent)
	if err != nil {
		return false
	}
	for _, v := range cv {
		if !slices.ContainsFunc(pv, func(x string) bool {
			return v == x || p == "hostname" && strings.HasPrefix(x, "*.") && strings.HasSuffix(v, x[1:])
		}) {
			return false
		}
	}
	return true
}

// A wildcard may narrow to a name absent from the parent symbol table.
// Encode hostnames as bytes so appended set literals need no symbol remapping.
func (p stringPrimitive) term(s string) biscuit.Term {
	if p == "hostname" {
		return biscuit.Bytes(s)
	}
	return biscuit.String(s)
}
func (p stringPrimitive) Facts(field string, a Arg) []Fact {
	if field == "" || !p.valid(a) {
		return nil
	}
	var out []Fact
	add := func(s string) {
		out = append(out, Fact{Name: "arg_" + p.Name(), Args: []biscuit.Term{biscuit.String(field), p.term(s)}})
	}
	add(a.Canonical)
	if p == "hostname" {
		for i, c := range a.Canonical {
			if c == '.' {
				add("*" + a.Canonical[i:])
			}
		}
	}
	return out
}
func (p stringPrimitive) Check(field, param string) string {
	return fmt.Sprintf("arg_%s({%s_f}, $v_%s), {%s}.contains($v_%s)", p, param, param, param, param)
}
func (p stringPrimitive) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	values, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil, err
	}
	set := make(biscuit.Set, len(values))
	for i, v := range values {
		set[i] = p.term(v)
	}
	return []CheckBranch{singleSetBranch("arg_"+p.Name(), field, param, set)}, nil
}
func (p stringPrimitive) Describe(c []string) []string {
	values, _ := canonicalizeConstraintSlice(p, c)
	return values
}
