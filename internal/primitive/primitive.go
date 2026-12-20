// Package primitive implements ScopeLock's closed set of typed authorization
// primitives. Each primitive defines canonical parsing, containment (Covers),
// conservative subset checking (SubsetOf), bounded Biscuit ambient fact
// emission (Facts / MaxFacts), and parameterized Datalog check generation.
//
// Name-level claim for abs_path_prefix: abs_path_prefix restricts path names
// lexically, not file objects. Symlinks and hard links inside a granted folder
// can reach files outside it; operators must use a trusted-initialised folder
// without cross-boundary links, and the upstream should also be independently
// confined (for the filesystem server, its own allowed-directories list).
package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"

	"scopelock-mcp/internal/strictjson"
)

// Fact is one typed ambient Datalog fact emitted by a primitive for a request
// argument. Predicate names are fixed constants owned by the primitive.
type Fact struct {
	Name string
	Args []biscuit.Term
}

// ToBiscuit converts Fact into a biscuit.Fact for an Authorizer.
func (f Fact) ToBiscuit() biscuit.Fact {
	return biscuit.Fact{
		Predicate: biscuit.Predicate{
			Name: f.Name,
			IDs:  f.Args,
		},
	}
}

// Arg is a canonicalized request argument produced by Primitive.CanonicalArg.
// Zero values are invalid and fail closed in Covers and Facts.
type Arg struct {
	Primitive string
	Canonical string
	Ints      []int64
	Owner     string
	Repo      string
	Absent    bool
	valid     bool
}

// Valid reports whether a was constructed by a primitive's CanonicalArg.
func (a Arg) Valid() bool { return a.valid }

// ForwardValue returns the canonical Go value to serialize when forwarding
// single-field arguments to an upstream tool. Absent optional arguments return
// (nil, false) so the field is omitted from forwarded JSON. Composite
// arguments (repo) return a map[string]string with canonical components.
func (a Arg) ForwardValue() (any, bool) {
	if !a.valid || a.Absent {
		return nil, false
	}
	switch a.Primitive {
	case "int_set":
		out := make([]int64, len(a.Ints))
		copy(out, a.Ints)
		return out, true
	case "repo":
		return map[string]string{"owner": a.Owner, "repo": a.Repo}, true
	default:
		return a.Canonical, true
	}
}

// CheckBranch is one Datalog check conjunction fragment and its bound
// parameters. Every field name and constraint value is passed via Params and
// never interpolated into Datalog source.
type CheckBranch struct {
	Datalog string
	Params  parser.ParametersMap
}

// Primitive defines one closed, trusted argument authorization type.
type Primitive interface {
	Name() string
	Canonical(raw string) (string, error)
	CanonicalArg(arg json.RawMessage) (Arg, error)
	Covers(c []string, a Arg) bool
	SubsetOf(child, parent []string) bool
	Facts(field string, a Arg) []Fact
	MaxFacts() int
	Check(field, param string) string
	Describe(c []string) []string
	CompileConstraint(field, param string, c []string) ([]CheckBranch, error)
}

var registry = map[string]Primitive{
	"enum":            stringPrimitive("enum"),
	"hostname":        stringPrimitive("hostname"),
	"exact":           stringPrimitive("exact"),
	"cidr":            CIDR{},
	"int_set":         IntSet{},
	"port_list":       PortList{},
	"id_set":          IDSet{},
	"repo":            Repo{},
	"path_prefix":     PathPrefix{},
	"abs_path_prefix": AbsPathPrefix{},
	"url_prefix":      URLPrefix{},
	"git_ref":         GitRef{},
}

// Lookup returns the registered Primitive by name.
func Lookup(name string) (Primitive, bool) {
	p, ok := registry[name]
	return p, ok
}

// Names returns all registered primitive names in sorted order.
func Names() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ValidParamName reports whether param is a safe, valid Biscuit parameter and
// variable suffix ([a-zA-Z0-9_], 1..128 bytes).
func ValidParamName(param string) bool {
	if len(param) == 0 || len(param) > 128 {
		return false
	}
	for i := 0; i < len(param); i++ {
		c := param[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func decodeStrictString(raw json.RawMessage) (string, error) {
	val, err := strictjson.Value(raw)
	if err != nil {
		return "", err
	}
	s, ok := val.(string)
	if !ok {
		return "", errors.New("expected JSON string")
	}
	return s, nil
}

func canonicalizeConstraintSlice(p Primitive, c []string) ([]string, error) {
	if len(c) == 0 {
		return nil, fmt.Errorf("%s: empty constraint", p.Name())
	}
	seen := make(map[string]struct{}, len(c))
	out := make([]string, 0, len(c))
	for _, raw := range c {
		canon, err := p.Canonical(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	slices.Sort(out)
	return out, nil
}

func stringSetTerm(vals []string) biscuit.Set {
	set := make(biscuit.Set, 0, len(vals))
	for _, v := range vals {
		set = append(set, biscuit.String(v))
	}
	return set
}

func validateFieldAndParam(field, param string) error {
	if field == "" {
		return errors.New("primitive: field name is required")
	}
	if !ValidParamName(param) {
		return fmt.Errorf("primitive: invalid parameter name %q", param)
	}
	return nil
}

func singleSetBranch(predicate, field, param string, set biscuit.Set) CheckBranch {
	fieldParam := param + "_f"
	varName := "$v_" + param
	return CheckBranch{
		Datalog: fmt.Sprintf("%s({%s}, %s), {%s}.contains(%s)", predicate, fieldParam, varName, param, varName),
		Params: parser.ParametersMap{
			fieldParam: biscuit.String(field),
			param:      set,
		},
	}
}
