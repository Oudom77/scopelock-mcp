package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

// AbsPathPrefix authorizes case-sensitive absolute POSIX path prefixes:
//   - must start with exactly one '/' (root '/' itself is forbidden both as a
//     grant and as a request argument)
//   - printable ASCII only (0x20..0x7e), no '\', no '%', no '~' anywhere
//   - no trailing '/', no '//', no empty/'.'/'..' segments
//   - no leading/trailing spaces in any segment
//   - <=1024 bytes, <=32 segments
//
// Containment is segment-aligned: grant G covers request R iff R == G or R
// starts with G + "/" (so "/lab/ev" does not cover "/lab/evidence").
//
// Security note (name-level claim only): AbsPathPrefix restricts path names
// lexically, not underlying file objects. Symlinks and hard links inside a
// granted folder can reach files outside it. Operators must use a
// trusted-initialised folder without cross-boundary links, and the upstream
// server should also be independently confined (for the filesystem server,
// its own allowed-directories list).
type AbsPathPrefix struct{}

func (AbsPathPrefix) Name() string { return "abs_path_prefix" }

// MaxFacts is 32: up to 32 non-root ancestor prefixes (root "/" is never valid
// and never emitted).
func (AbsPathPrefix) MaxFacts() int { return maxPathSegments }

func validateAbsolutePath(s string) error {
	if len(s) == 0 {
		return errors.New("abs_path_prefix: path must be non-empty")
	}
	if len(s) > maxPathBytes {
		return fmt.Errorf("abs_path_prefix: path exceeds %d bytes", maxPathBytes)
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b > 0x7e {
			return errors.New("abs_path_prefix: only printable ASCII bytes are allowed")
		}
		if b == '\\' {
			return errors.New("abs_path_prefix: backslashes are forbidden")
		}
		if b == '%' {
			return errors.New("abs_path_prefix: percent characters are forbidden")
		}
		if b == '~' {
			return errors.New("abs_path_prefix: tilde characters are forbidden")
		}
	}
	if s[0] != '/' {
		return errors.New("abs_path_prefix: path must start with '/'")
	}
	if s == "/" {
		return errors.New("abs_path_prefix: root path '/' is forbidden")
	}
	if s[len(s)-1] == '/' {
		return errors.New("abs_path_prefix: trailing slash is forbidden")
	}
	segs := strings.Split(s[1:], "/")
	if len(segs) > maxPathSegments {
		return fmt.Errorf("abs_path_prefix: path exceeds %d segments", maxPathSegments)
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("abs_path_prefix: empty, '.', and '..' segments are forbidden")
		}
		if seg[0] == ' ' || seg[len(seg)-1] == ' ' {
			return errors.New("abs_path_prefix: leading and trailing whitespace in path segments is forbidden")
		}
	}
	return nil
}

func absPathAncestors(p string) []string {
	segs := strings.Split(p[1:], "/")
	out := make([]string, 0, len(segs))
	for n := len(segs); n >= 1; n-- {
		out = append(out, "/"+strings.Join(segs[:n], "/"))
	}
	return out
}

func absPathUnder(prefix, path string) bool {
	if prefix == "" || prefix == "/" {
		return false
	}
	if prefix == path {
		return true
	}
	return strings.HasPrefix(path, prefix+"/")
}

func (AbsPathPrefix) Canonical(raw string) (string, error) {
	if err := validateAbsolutePath(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func (AbsPathPrefix) CanonicalArg(arg json.RawMessage) (Arg, error) {
	s, err := decodeStrictString(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("abs_path_prefix: %w", err)
	}
	if err := validateAbsolutePath(s); err != nil {
		return Arg{}, err
	}
	return Arg{
		Primitive: "abs_path_prefix",
		Canonical: s,
		valid:     true,
	}, nil
}

func (p AbsPathPrefix) Covers(c []string, a Arg) bool {
	if !a.valid || a.Primitive != "abs_path_prefix" || a.Absent {
		return false
	}
	if err := validateAbsolutePath(a.Canonical); err != nil {
		return false
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return false
	}
	for _, prefix := range vals {
		if absPathUnder(prefix, a.Canonical) {
			return true
		}
	}
	return false
}

func (p AbsPathPrefix) SubsetOf(child, parent []string) bool {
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
			if absPathUnder(pp, cp) {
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

func (AbsPathPrefix) Facts(field string, a Arg) []Fact {
	if !a.valid || a.Primitive != "abs_path_prefix" || a.Absent || field == "" {
		return nil
	}
	if err := validateAbsolutePath(a.Canonical); err != nil {
		return nil
	}
	ancestors := absPathAncestors(a.Canonical)
	facts := make([]Fact, 0, len(ancestors))
	fieldTerm := biscuit.String(field)
	for _, anc := range ancestors {
		facts = append(facts, Fact{
			Name: "arg_abs_under",
			// Encode paths as bytes so narrowed child grants introducing paths
			// absent from the parent's symbol table need no symbol remapping in
			// appended Biscuit set literals (same pattern as hostname).
			Args: []biscuit.Term{fieldTerm, biscuit.Bytes(anc)},
		})
	}
	return facts
}

func (AbsPathPrefix) Check(field, param string) string {
	return fmt.Sprintf("arg_abs_under({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (p AbsPathPrefix) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil, err
	}
	set := make(biscuit.Set, len(vals))
	for i, v := range vals {
		set[i] = biscuit.Bytes(v)
	}
	return []CheckBranch{singleSetBranch("arg_abs_under", field, param, set)}, nil
}

func (p AbsPathPrefix) Describe(c []string) []string {
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil
	}
	return vals
}
