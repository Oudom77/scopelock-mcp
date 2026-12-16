package primitive

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

// IDSet authorizes a single short lowercase identifier matching v1
// ValidArtifactID exactly: [a-z0-9] first, then [a-z0-9_-], length 1..64 bytes.
type IDSet struct{}

func (IDSet) Name() string  { return "id_set" }
func (IDSet) MaxFacts() int { return 1 }

func validID(raw string) bool {
	if len(raw) == 0 || len(raw) > 64 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}

func (IDSet) Canonical(raw string) (string, error) {
	if !validID(raw) {
		return "", errors.New("id_set: identifier must match [a-z0-9][a-z0-9_-]{0,63}")
	}
	return raw, nil
}

func (IDSet) CanonicalArg(arg json.RawMessage) (Arg, error) {
	s, err := decodeStrictString(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("id_set: %w", err)
	}
	if !validID(s) {
		return Arg{}, errors.New("id_set: identifier must match [a-z0-9][a-z0-9_-]{0,63}")
	}
	return Arg{
		Primitive: "id_set",
		Canonical: s,
		valid:     true,
	}, nil
}

func (p IDSet) Covers(c []string, a Arg) bool {
	if !a.valid || a.Primitive != "id_set" || a.Absent || !validID(a.Canonical) {
		return false
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return false
	}
	for _, v := range vals {
		if v == a.Canonical {
			return true
		}
	}
	return false
}

func (p IDSet) SubsetOf(child, parent []string) bool {
	cVals, err := canonicalizeConstraintSlice(p, child)
	if err != nil {
		return false
	}
	pVals, err := canonicalizeConstraintSlice(p, parent)
	if err != nil {
		return false
	}
	pSet := make(map[string]struct{}, len(pVals))
	for _, v := range pVals {
		pSet[v] = struct{}{}
	}
	for _, v := range cVals {
		if _, ok := pSet[v]; !ok {
			return false
		}
	}
	return true
}

func (IDSet) Facts(field string, a Arg) []Fact {
	if !a.valid || a.Primitive != "id_set" || a.Absent || !validID(a.Canonical) || field == "" {
		return nil
	}
	return []Fact{{
		Name: "arg_id",
		Args: []biscuit.Term{biscuit.String(field), biscuit.String(a.Canonical)},
	}}
}

func (IDSet) Check(field, param string) string {
	return fmt.Sprintf("arg_id({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (p IDSet) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil, err
	}
	return []CheckBranch{singleSetBranch("arg_id", field, param, stringSetTerm(vals))}, nil
}

func (p IDSet) Describe(c []string) []string {
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil
	}
	return vals
}
