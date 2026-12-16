package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

const maxGitRefLen = 256

// GitRef authorizes unambiguous Git references:
//   - "refs/heads/<name>"
//   - "refs/tags/<name>"
//   - 40-hex commit SHA (canonicalized to lowercase)
//   - "default" (constraint value only; matches only an absent optional ref)
//
// Bare names (such as "main" or literal "default" in a request argument) are
// rejected to prevent branch/tag ambiguity.
type GitRef struct{}

func (GitRef) Name() string  { return "git_ref" }
func (GitRef) MaxFacts() int { return 1 }

func is40Hex(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < 40; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func validGitRefName(name string) bool {
	if len(name) == 0 || name == "@" {
		return false
	}
	if strings.HasPrefix(name, "refs/") {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "@{") {
		return false
	}
	if name[0] == '/' || name[len(name)-1] == '/' || name[len(name)-1] == '.' {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
		switch b {
		case '~', '^', ':', '?', '*', '[', '\\', '%':
			return false
		}
	}
	comps := strings.Split(name, "/")
	for _, comp := range comps {
		if comp == "" || comp[0] == '.' || comp[0] == '-' || comp[len(comp)-1] == '.' || strings.HasSuffix(comp, ".lock") {
			return false
		}
	}
	return true
}

func canonicalGitRef(raw string, allowDefault bool) (string, error) {
	if raw == "" || len(raw) > maxGitRefLen {
		return "", errors.New("git_ref: ref must be non-empty and <= 256 bytes")
	}
	if allowDefault && raw == "default" {
		return "default", nil
	}
	if is40Hex(raw) {
		return strings.ToLower(raw), nil
	}
	if rest, ok := strings.CutPrefix(raw, "refs/heads/"); ok {
		if !validGitRefName(rest) {
			return "", errors.New("git_ref: invalid branch name")
		}
		return raw, nil
	}
	if rest, ok := strings.CutPrefix(raw, "refs/tags/"); ok {
		if !validGitRefName(rest) {
			return "", errors.New("git_ref: invalid tag name")
		}
		return raw, nil
	}
	return "", errors.New("git_ref: must be refs/heads/<n>, refs/tags/<n>, or 40-hex SHA")
}

func (GitRef) Canonical(raw string) (string, error) {
	return canonicalGitRef(raw, true)
}

// CanonicalArg parses one request ref argument. An empty raw slice (len == 0)
// represents an absent optional argument and maps to canonical "default" with
// Absent=true. Explicit JSON null, empty string, or bare names like "default"
// or "main" are rejected.
func (GitRef) CanonicalArg(arg json.RawMessage) (Arg, error) {
	if len(arg) == 0 {
		return Arg{
			Primitive: "git_ref",
			Canonical: "default",
			Absent:    true,
			valid:     true,
		}, nil
	}
	s, err := decodeStrictString(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("git_ref: %w", err)
	}
	canon, err := canonicalGitRef(s, false)
	if err != nil {
		return Arg{}, err
	}
	return Arg{
		Primitive: "git_ref",
		Canonical: canon,
		valid:     true,
	}, nil
}

func (p GitRef) Covers(c []string, a Arg) bool {
	if !a.valid || a.Primitive != "git_ref" {
		return false
	}
	if a.Absent {
		if a.Canonical != "default" {
			return false
		}
	} else {
		if canon, err := canonicalGitRef(a.Canonical, false); err != nil || canon != a.Canonical {
			return false
		}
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

func (p GitRef) SubsetOf(child, parent []string) bool {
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

func (GitRef) Facts(field string, a Arg) []Fact {
	if !a.valid || a.Primitive != "git_ref" || field == "" {
		return nil
	}
	if a.Absent {
		if a.Canonical != "default" {
			return nil
		}
	} else {
		if canon, err := canonicalGitRef(a.Canonical, false); err != nil || canon != a.Canonical {
			return nil
		}
	}
	return []Fact{{
		Name: "arg_ref",
		Args: []biscuit.Term{biscuit.String(field), biscuit.String(a.Canonical)},
	}}
}

func (GitRef) Check(field, param string) string {
	return fmt.Sprintf("arg_ref({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (p GitRef) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil, err
	}
	return []CheckBranch{singleSetBranch("arg_ref", field, param, stringSetTerm(vals))}, nil
}

func (p GitRef) Describe(c []string) []string {
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil
	}
	return vals
}
