package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

const (
	maxPathBytes    = 1024
	maxPathSegments = 32
)

// PathPrefix authorizes case-sensitive relative paths:
//   - printable ASCII only (0x20..0x7e), no '%', no '\'
//   - no leading/trailing '/', no empty/'.'/'..' segments
//   - no leading/trailing whitespace in any segment
//   - <=1024 bytes, <=32 segments; "" represents the repository root / everything
//
// Security note: ".git" is NOT treated specially by PathPrefix. If an upstream
// tool can expose repository internals under ".git", operators must scope grants
// to explicit safe prefixes (e.g. "docs", "src") or enforce repository-specific
// rules via a dedicated validator.
type PathPrefix struct{}

func (PathPrefix) Name() string { return "path_prefix" }

// MaxFacts is 33: up to 32 non-empty path prefixes plus "" (repo root).
func (PathPrefix) MaxFacts() int { return maxPathSegments + 1 }

func validateRelativePath(s string) error {
	if len(s) > maxPathBytes {
		return fmt.Errorf("path_prefix: path exceeds %d bytes", maxPathBytes)
	}
	if s == "" {
		return nil
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b > 0x7e {
			return errors.New("path_prefix: only printable ASCII bytes are allowed")
		}
		if b == '\\' {
			return errors.New("path_prefix: backslashes are forbidden")
		}
		if b == '%' {
			return errors.New("path_prefix: percent characters are forbidden")
		}
	}
	if s[0] == '/' || s[len(s)-1] == '/' {
		return errors.New("path_prefix: leading and trailing slashes are forbidden")
	}
	segs := strings.Split(s, "/")
	if len(segs) > maxPathSegments {
		return fmt.Errorf("path_prefix: path exceeds %d segments", maxPathSegments)
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("path_prefix: empty, '.', and '..' segments are forbidden")
		}
		if seg[0] == ' ' || seg[len(seg)-1] == ' ' {
			return errors.New("path_prefix: leading and trailing whitespace in path segments is forbidden")
		}
	}
	return nil
}

func pathAncestors(p string) []string {
	if p == "" {
		return []string{""}
	}
	segs := strings.Split(p, "/")
	out := make([]string, 0, len(segs)+1)
	for n := len(segs); n >= 1; n-- {
		out = append(out, strings.Join(segs[:n], "/"))
	}
	out = append(out, "")
	return out
}

func pathUnder(prefix, path string) bool {
	if prefix == "" || prefix == path {
		return true
	}
	return strings.HasPrefix(path, prefix+"/")
}

func (PathPrefix) Canonical(raw string) (string, error) {
	if err := validateRelativePath(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func (PathPrefix) CanonicalArg(arg json.RawMessage) (Arg, error) {
	s, err := decodeStrictString(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("path_prefix: %w", err)
	}
	if err := validateRelativePath(s); err != nil {
		return Arg{}, err
	}
	return Arg{
		Primitive: "path_prefix",
		Canonical: s,
		valid:     true,
	}, nil
}

func (p PathPrefix) Covers(c []string, a Arg) bool {
	if !a.valid || a.Primitive != "path_prefix" || a.Absent {
		return false
	}
	if err := validateRelativePath(a.Canonical); err != nil {
		return false
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return false
	}
	for _, prefix := range vals {
		if pathUnder(prefix, a.Canonical) {
			return true
		}
	}
	return false
}

func (p PathPrefix) SubsetOf(child, parent []string) bool {
	cVals, err := canonicalizeConstraintSlice(p, child)
	if err != nil {
		return false
	}
	pVals, err := canonicalizeConstraintSlice(p, parent)
	if err != nil {
		return false
	}
	for _, cp := range cVals {
		covered := false
		for _, pp := range pVals {
			if pathUnder(pp, cp) {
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

func (PathPrefix) Facts(field string, a Arg) []Fact {
	if !a.valid || a.Primitive != "path_prefix" || a.Absent || field == "" {
		return nil
	}
	if err := validateRelativePath(a.Canonical); err != nil {
		return nil
	}
	ancestors := pathAncestors(a.Canonical)
	facts := make([]Fact, 0, len(ancestors))
	fieldTerm := biscuit.String(field)
	for _, anc := range ancestors {
		facts = append(facts, Fact{
			Name: "arg_under",
			Args: []biscuit.Term{fieldTerm, biscuit.String(anc)},
		})
	}
	return facts
}

func (PathPrefix) Check(field, param string) string {
	return fmt.Sprintf("arg_under({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (p PathPrefix) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil, err
	}
	return []CheckBranch{singleSetBranch("arg_under", field, param, stringSetTerm(vals))}, nil
}

func (p PathPrefix) Describe(c []string) []string {
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil
	}
	out := make([]string, len(vals))
	for i, v := range vals {
		if v == "" {
			out[i] = "(repo root / all paths)"
		} else {
			out[i] = v
		}
	}
	return out
}
