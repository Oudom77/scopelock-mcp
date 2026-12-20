package profile

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/strictjson"
	"scopelock-mcp/internal/toolcontract"
)

// ExtractedArgs holds the strictly parsed, canonicalized arguments of one tool
// call together with the digest of the Profile used to extract them. Only
// CanonicalJSON (re-serialized from canonical values) is ever forwarded to an
// upstream tool; raw request bytes are never forwarded.
type ExtractedArgs struct {
	ProfileDigest string
	Constrained   map[string]primitive.Arg
	Forward       map[string]any
	CanonicalJSON []byte
}

// Extract strictly validates raw JSON tool arguments against p, canonicalizes
// every constrained and composite argument through its primitive, enforces
// passthrough bounds and forbidden bindings, and produces canonical forwarded
// JSON bytes bound to p.Digest(). Refuses unverified profiles.
func (p *Profile) Extract(raw json.RawMessage) (*ExtractedArgs, error) {
	if !p.Verified() {
		return nil, errors.New("extract: profile must be verified via LoadForTool")
	}
	profDigest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	// 1. Strict JSON validation: UTF-8, size limit, depth limit, no duplicate
	// or case-variant keys, no trailing tokens.
	val, err := strictjson.Value(raw)
	if err != nil {
		return nil, fmt.Errorf("extract: %w", err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("extract: arguments must be a JSON object")
	}

	// Now safe to decode exact top-level member slices without losing original
	// numeric representation (e.g. 80.0 vs 80).
	var rawMembers map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMembers); err != nil {
		return nil, fmt.Errorf("extract: %w", err)
	}

	// Build allowed property set and reject unknown or forbidden keys.
	allowedProps := make(map[string]string, len(p.Arguments)+len(p.Composites)*2)
	for name, spec := range p.Arguments {
		allowedProps[name] = spec.Bind
	}
	for _, cspec := range p.Composites {
		for _, f := range cspec.Fields {
			allowedProps[f] = "composite"
		}
	}
	for k := range rawMembers {
		bind, ok := allowedProps[k]
		if !ok {
			return nil, fmt.Errorf("extract: unknown argument %q", k)
		}
		if bind == "forbidden" {
			return nil, fmt.Errorf("extract: argument %q is forbidden by profile", k)
		}
	}

	out := &ExtractedArgs{
		ProfileDigest: profDigest,
		Constrained:   make(map[string]primitive.Arg),
		Forward:       make(map[string]any),
	}

	// 2. Direct arguments (sorted for deterministic error reporting).
	argNames := make([]string, 0, len(p.Arguments))
	for name := range p.Arguments {
		argNames = append(argNames, name)
	}
	slices.Sort(argNames)

	for _, name := range argNames {
		spec := p.Arguments[name]
		rawVal, present := rawMembers[name]
		switch spec.Bind {
		case "forbidden":
			continue
		case "constrained":
			prim, ok := primitive.Lookup(spec.Primitive)
			if !ok {
				return nil, fmt.Errorf("extract: unknown primitive %q", spec.Primitive)
			}
			if !present {
				if spec.Required {
					return nil, fmt.Errorf("extract: missing required argument %q", name)
				}
				// Optional constrained arg (only git_ref supports absent -> "default").
				arg, err := prim.CanonicalArg(nil)
				if err != nil {
					return nil, fmt.Errorf("extract: argument %q: %w", name, err)
				}
				out.Constrained[name] = arg
				continue
			}
			if spec.Type == "int" {
				if _, ok := obj[name].(json.Number); !ok {
					return nil, fmt.Errorf("extract: %q expects integer", name)
				}
				rawVal = json.RawMessage("[" + string(rawVal) + "]")
			}
			arg, err := prim.CanonicalArg(rawVal)
			if err != nil {
				return nil, fmt.Errorf("extract: argument %q: %w", name, err)
			}
			if spec.Primitive == "enum" && !slices.Contains(spec.Enum, arg.Canonical) {
				return nil, fmt.Errorf("extract: undeclared enum for %q", name)
			}
			if minLen, constrained := p.schemaMinLengths[name]; constrained {
				s, ok := obj[name].(string)
				if !ok || int64(utf8.RuneCountInString(s)) < minLen ||
					int64(utf8.RuneCountInString(arg.Canonical)) < minLen {
					return nil, fmt.Errorf("extract: argument %q requires at least %d characters (schema minLength)", name, minLen)
				}
			}
			out.Constrained[name] = arg
			if spec.Type == "int" {
				out.Forward[name] = arg.Ints[0]
			} else if fv, ok := arg.ForwardValue(); ok {
				out.Forward[name] = fv
			}
		case "passthrough":
			if !present {
				if spec.Required {
					return nil, fmt.Errorf("extract: missing required argument %q", name)
				}
				continue
			}
			fv, err := extractPassthrough(name, spec, rawVal)
			if err != nil {
				return nil, err
			}
			out.Forward[name] = fv
		}
	}

	// 3. Composite arguments (sorted for determinism).
	compNames := make([]string, 0, len(p.Composites))
	for name := range p.Composites {
		compNames = append(compNames, name)
	}
	slices.Sort(compNames)

	for _, name := range compNames {
		cspec := p.Composites[name]
		prim, ok := primitive.Lookup(cspec.Primitive)
		if !ok {
			return nil, fmt.Errorf("extract: unknown composite primitive %q", cspec.Primitive)
		}
		f0, f1 := cspec.Fields[0], cspec.Fields[1]
		r0, ok0 := rawMembers[f0]
		r1, ok1 := rawMembers[f1]
		if !ok0 || !ok1 {
			return nil, fmt.Errorf("extract: missing required composite fields for %q", name)
		}
		// Build a strict JSON object with the exact raw slices for owner and repo.
		compRaw := json.RawMessage(`{"owner":` + string(r0) + `,"repo":` + string(r1) + `}`)
		arg, err := prim.CanonicalArg(compRaw)
		if err != nil {
			return nil, fmt.Errorf("extract: composite %q: %w", name, err)
		}
		out.Constrained[name] = arg
		out.Forward[f0] = arg.Owner
		out.Forward[f1] = arg.Repo
	}

	// 4. Re-serialize canonical forwarded arguments only.
	marshaled, err := json.Marshal(out.Forward)
	if err != nil {
		return nil, fmt.Errorf("extract: marshal canonical args: %w", err)
	}
	canon, err := toolcontract.Canonicalize(marshaled)
	if err != nil {
		return nil, fmt.Errorf("extract: canonicalize args: %w", err)
	}
	out.CanonicalJSON = canon
	return out, nil
}

func extractPassthrough(name string, spec ArgSpec, raw json.RawMessage) (any, error) {
	val, err := strictjson.Value(raw)
	if err != nil {
		return nil, fmt.Errorf("extract: passthrough %q: %w", name, err)
	}
	switch spec.Type {
	case "string":
		s, ok := val.(string)
		if !ok {
			return nil, fmt.Errorf("extract: passthrough %q expects string", name)
		}
		if hasLoneSurrogateEscape(raw) {
			return nil, fmt.Errorf("extract: passthrough %q contains lone UTF-16 surrogate escape", name)
		}
		if !utf8.ValidString(s) || strings.ContainsRune(s, utf8.RuneError) {
			return nil, fmt.Errorf("extract: passthrough %q contains invalid UTF-8 or U+FFFD replacement character", name)
		}
		if strings.ContainsRune(s, 0) {
			return nil, fmt.Errorf("extract: passthrough %q contains NUL byte", name)
		}
		if len(s) > *spec.MaxLen {
			return nil, fmt.Errorf("extract: passthrough %q exceeds max_len %d", name, *spec.MaxLen)
		}
		if len(spec.Enum) > 0 && !slices.Contains(spec.Enum, s) {
			return nil, fmt.Errorf("extract: passthrough %q value not in allowed enum", name)
		}
		return s, nil
	case "int":
		num, ok := val.(json.Number)
		if !ok {
			return nil, fmt.Errorf("extract: passthrough %q expects integer", name)
		}
		ns := num.String()
		if !isStrictIntLiteral(ns) {
			return nil, fmt.Errorf("extract: passthrough %q expects exact JSON integer", name)
		}
		v, err := strconv.ParseInt(ns, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("extract: passthrough %q integer out of range", name)
		}
		if v < *spec.Min || v > *spec.Max {
			return nil, fmt.Errorf("extract: passthrough %q value %d outside [%d,%d]", name, v, *spec.Min, *spec.Max)
		}
		return v, nil
	case "bool":
		b, ok := val.(bool)
		if !ok {
			return nil, fmt.Errorf("extract: passthrough %q expects bool", name)
		}
		return b, nil
	default:
		return nil, fmt.Errorf("extract: unsupported passthrough type %q", spec.Type)
	}
}

func isStrictIntLiteral(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[0] == '-' {
		i = 1
		if len(s) == 1 {
			return false
		}
	}
	if s[i] == '0' {
		return len(s) == i+1 && i == 0 // allow "0", reject "-0" and "01"
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// hasLoneSurrogateEscape reports whether a raw JSON string token contains any
// unpaired UTF-16 surrogate escape (\uD800..\uDFFF). Go's encoding/json
// silently replaces lone surrogates with U+FFFD; checking raw escapes catches
// them explicitly.
func hasLoneSurrogateEscape(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	body := s[1 : len(s)-1]
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		if i+1 >= len(body) {
			return true
		}
		if body[i+1] != 'u' {
			i++
			continue
		}
		if i+6 > len(body) {
			return true
		}
		code, err := strconv.ParseUint(body[i+2:i+6], 16, 16)
		if err != nil {
			return true
		}
		switch {
		case code >= 0xD800 && code <= 0xDBFF:
			// High surrogate must be immediately followed by \uDC00..\uDFFF.
			if i+12 > len(body) || body[i+6] != '\\' || body[i+7] != 'u' {
				return true
			}
			low, err := strconv.ParseUint(body[i+8:i+12], 16, 16)
			if err != nil || low < 0xDC00 || low > 0xDFFF {
				return true
			}
			i += 11
		case code >= 0xDC00 && code <= 0xDFFF:
			// Unpaired low surrogate.
			return true
		default:
			i += 5
		}
	}
	return false
}

// Facts emits all primitive ambient facts for e under profile p in
// deterministic sorted field order. Fails closed if p is unverified or if
// e.ProfileDigest does not match p.Digest().
func (e *ExtractedArgs) Facts(p *Profile) ([]primitive.Fact, error) {
	if e == nil || p == nil {
		return nil, errors.New("extract: nil args or profile")
	}
	if !p.Verified() {
		return nil, errors.New("extract: profile must be verified via LoadForTool")
	}
	profDigest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	if !ValidSHA256Digest(e.ProfileDigest) || subtle.ConstantTimeCompare([]byte(e.ProfileDigest), []byte(profDigest)) != 1 {
		return nil, errors.New("extract: extracted arguments profile digest does not match profile")
	}
	cf := p.ConstrainedFields()
	var facts []primitive.Fact
	for _, field := range p.SortedConstrainedFields() {
		arg, ok := e.Constrained[field]
		if !ok || !arg.Valid() {
			return nil, fmt.Errorf("extract: missing canonical argument for field %q", field)
		}
		prim, ok := primitive.Lookup(cf[field])
		if !ok {
			return nil, fmt.Errorf("extract: unknown primitive %q", cf[field])
		}
		ff := prim.Facts(field, arg)
		if len(ff) == 0 || len(ff) > prim.MaxFacts() {
			return nil, fmt.Errorf("extract: field %q emitted %d facts (allowed 1..%d)", field, len(ff), prim.MaxFacts())
		}
		facts = append(facts, ff...)
	}
	if len(facts)+FixedAmbientFacts > MaxFactBudget {
		return nil, fmt.Errorf("extract: ambient fact count %d exceeds budget %d", len(facts)+FixedAmbientFacts, MaxFactBudget)
	}
	return facts, nil
}
