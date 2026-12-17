package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/eclipse-biscuit/biscuit-go/v2"

	"scopelock-mcp/internal/strictjson"
)

const (
	minPort       = 1
	maxPort       = 65535
	maxIntSetArgs = 64
)

// IntSet authorizes non-empty sets of integers in 1..65535 (up to 64 elements).
// Every requested integer must be covered by the constraint set.
type IntSet struct{}

func (IntSet) Name() string  { return "int_set" }
func (IntSet) MaxFacts() int { return 1 }

func parseStrictPositiveInt(raw string) (int64, error) {
	if len(raw) == 0 || len(raw) > 5 {
		return 0, errors.New("int_set: integer must be between 1 and 65535")
	}
	if raw[0] < '1' || raw[0] > '9' {
		return 0, errors.New("int_set: integer must be canonical base-10 without leading zeros or sign")
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("int_set: integer must contain ASCII digits only")
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < minPort || v > maxPort {
		return 0, errors.New("int_set: integer out of range 1..65535")
	}
	return v, nil
}

var ErrZeroInteger = errors.New("int_set: zero outside 1..65535")

func (IntSet) Canonical(raw string) (string, error) {
	if raw == "0" {
		return "", ErrZeroInteger
	}
	v, err := parseStrictPositiveInt(raw)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(v, 10), nil
}

func (IntSet) CanonicalArg(arg json.RawMessage) (Arg, error) {
	val, err := strictjson.Value(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("int_set: %w", err)
	}
	arr, ok := val.([]any)
	if !ok {
		return Arg{}, errors.New("int_set: expected JSON array of integers")
	}
	if len(arr) == 0 || len(arr) > maxIntSetArgs {
		return Arg{}, fmt.Errorf("int_set: array length must be between 1 and %d", maxIntSetArgs)
	}
	seen := make(map[int64]struct{}, len(arr))
	ints := make([]int64, 0, len(arr))
	for _, elem := range arr {
		num, ok := elem.(json.Number)
		if !ok {
			return Arg{}, errors.New("int_set: every element must be a JSON integer")
		}
		v, err := parseStrictPositiveInt(num.String())
		if err != nil {
			return Arg{}, err
		}
		if _, dup := seen[v]; !dup {
			seen[v] = struct{}{}
			ints = append(ints, v)
		}
	}
	slices.Sort(ints)
	return Arg{
		Primitive: "int_set",
		Ints:      ints,
		valid:     true,
	}, nil
}

func parseConstraintInts(c []string) ([]int64, map[int64]struct{}, error) {
	if len(c) == 0 {
		return nil, nil, errors.New("int_set: empty constraint")
	}
	set := make(map[int64]struct{}, len(c))
	out := make([]int64, 0, len(c))
	for _, raw := range c {
		v, err := parseStrictPositiveInt(raw)
		if err != nil {
			return nil, nil, err
		}
		if _, dup := set[v]; !dup {
			set[v] = struct{}{}
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out, set, nil
}

func (IntSet) Covers(c []string, a Arg) bool {
	if !a.valid || a.Primitive != "int_set" || a.Absent || len(a.Ints) == 0 {
		return false
	}
	_, allowed, err := parseConstraintInts(c)
	if err != nil {
		return false
	}
	for _, v := range a.Ints {
		if v < minPort || v > maxPort {
			return false
		}
		if _, ok := allowed[v]; !ok {
			return false
		}
	}
	return true
}

func (IntSet) SubsetOf(child, parent []string) bool {
	childInts, _, err := parseConstraintInts(child)
	if err != nil {
		return false
	}
	_, parentSet, err := parseConstraintInts(parent)
	if err != nil {
		return false
	}
	for _, v := range childInts {
		if _, ok := parentSet[v]; !ok {
			return false
		}
	}
	return true
}

func (IntSet) Facts(field string, a Arg) []Fact {
	if !a.valid || a.Primitive != "int_set" || a.Absent || len(a.Ints) == 0 || field == "" {
		return nil
	}
	set := make(biscuit.Set, 0, len(a.Ints))
	for _, v := range a.Ints {
		set = append(set, biscuit.Integer(v))
	}
	return []Fact{{
		Name: "arg_ints",
		Args: []biscuit.Term{biscuit.String(field), set},
	}}
}

func (IntSet) Check(field, param string) string {
	return fmt.Sprintf("arg_ints({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (IntSet) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	ints, _, err := parseConstraintInts(c)
	if err != nil {
		return nil, err
	}
	set := make(biscuit.Set, 0, len(ints))
	for _, v := range ints {
		set = append(set, biscuit.Integer(v))
	}
	return []CheckBranch{singleSetBranch("arg_ints", field, param, set)}, nil
}

func (IntSet) Describe(c []string) []string {
	ints, _, err := parseConstraintInts(c)
	if err != nil {
		return nil
	}
	out := make([]string, len(ints))
	for i, v := range ints {
		out[i] = strconv.FormatInt(v, 10)
	}
	return out
}
