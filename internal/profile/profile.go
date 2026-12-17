// Package profile implements ScopeLock's declarative, reviewed per-tool
// profiles: strict loading, schema binding validation, compile-time fact budget
// enforcement, canonical digest calculation, and strict argument extraction.
package profile

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/strictjson"
	"scopelock-mcp/internal/toolcontract"
)

const (
	// ProfileVersion is the only profile schema version accepted.
	ProfileVersion = 1

	// ProfileDigestDomain domain-separates profile SHA-256 digests.
	ProfileDigestDomain = "scopelock-profile-v1\n"

	// FixedAmbientFacts counts the fixed gateway ambient facts asserted on every
	// v2 call: operation, semantics, tool_contract, tool_profile, time, audience,
	// context, caller_role, delegation_depth.
	FixedAmbientFacts = 9

	// MaxFactBudget is the compile-time ceiling on FixedAmbientFacts + sum of
	// MaxFacts across a profile's constrained fields (Biscuit world limit is 256).
	MaxFactBudget = 200

	maxOutputBytes     = 16 << 20
	maxPassthroughLen  = 65536
	maxOpIDLen         = 128
	maxFieldNameLen    = 64
	maxCardVerbLen     = 128
	maxPassthroughEnum = 64
)

// ToolRef identifies one MCP tool on one upstream server.
type ToolRef struct {
	Upstream string `json:"upstream"`
	Name     string `json:"name"`
}

// OperationID returns "<upstream>/<tool>" after strict validation.
func (t ToolRef) OperationID() (string, error) {
	if err := ValidateOpPart(t.Upstream); err != nil {
		return "", fmt.Errorf("profile: invalid upstream %q: %w", t.Upstream, err)
	}
	if err := validatePart(t.Name, true); err != nil {
		return "", fmt.Errorf("profile: invalid tool name %q: %w", t.Name, err)
	}
	op := t.Upstream + "/" + t.Name
	if len(op) > maxOpIDLen {
		return "", fmt.Errorf("profile: operation id exceeds %d bytes", maxOpIDLen)
	}
	return op, nil
}

// ArgSpec binds one top-level MCP tool argument.
type ArgSpec struct {
	Bind      string   `json:"bind"`
	Primitive string   `json:"primitive,omitempty"`
	Required  bool     `json:"required,omitempty"`
	Type      string   `json:"type,omitempty"`
	MaxLen    *int     `json:"max_len,omitempty"`
	Min       *int64   `json:"min,omitempty"`
	Max       *int64   `json:"max,omitempty"`
	Enum      []string `json:"enum,omitempty"`
}

// CompositeSpec binds multiple raw tool arguments into one composite primitive
// (e.g., ["owner", "repo"] -> "repo").
type CompositeSpec struct {
	Primitive string   `json:"primitive"`
	Fields    []string `json:"fields"`
	Required  bool     `json:"required"`
}

// OutputSpec bounds tool output size.
type OutputSpec struct {
	MaxBytes int `json:"max_bytes"`
}

// CardSpec describes how approval UIs render this tool generically from data.
type CardSpec struct {
	Verb   string   `json:"verb"`
	Fields []string `json:"fields"`
}

// Profile is a reviewed, versioned authorization profile for one MCP tool.
//
// A Profile is usable for authorization (Extract, Facts, NewProfileMap,
// ScopeV2.Normalize, compile.Authority/Attenuation/AmbientFacts) ONLY after
// being loaded through LoadForTool or LoadFileForTool, which sets the
// unexported verifiedDigest after verifying upstream identity, tool name,
// contract fingerprint, and complete inputSchema binding. Any subsequent
// mutation invalidates Verified().
type Profile struct {
	// RegistryBinding commits the signed upstream reference and per-tool
	// policy revision to the same digest used by extraction and Biscuit.
	RegistryBinding string                   `json:"registry_binding,omitempty"`
	ProfileVersion  int                      `json:"profile_version"`
	Tool            ToolRef                  `json:"tool"`
	Contract        string                   `json:"contract"`
	Effect          string                   `json:"effect"`
	Arguments       map[string]ArgSpec       `json:"arguments"`
	Composites      map[string]CompositeSpec `json:"composites"`
	Output          OutputSpec               `json:"output"`
	Card            CardSpec                 `json:"card"`

	// verifiedDigest is set exclusively by LoadForTool / LoadFileForTool to
	// the profile's canonical Digest() after all verification checks pass.
	verifiedDigest string
}

// Clone returns an independent deep copy of p (deep-copying all maps, slices,
// and pointer bounds) so mutating either copy cannot affect the other.
func (p *Profile) Clone() *Profile {
	if p == nil {
		return nil
	}
	cp := &Profile{
		RegistryBinding: p.RegistryBinding,
		ProfileVersion:  p.ProfileVersion,
		Tool:            p.Tool,
		Contract:        p.Contract,
		Effect:          p.Effect,
		Output:          p.Output,
		Card: CardSpec{
			Verb:   p.Card.Verb,
			Fields: slices.Clone(p.Card.Fields),
		},
		verifiedDigest: p.verifiedDigest,
	}
	if cp.Card.Fields == nil {
		cp.Card.Fields = []string{}
	}
	cp.Arguments = make(map[string]ArgSpec, len(p.Arguments))
	for k, spec := range p.Arguments {
		sc := spec
		if spec.MaxLen != nil {
			v := *spec.MaxLen
			sc.MaxLen = &v
		}
		if spec.Min != nil {
			v := *spec.Min
			sc.Min = &v
		}
		if spec.Max != nil {
			v := *spec.Max
			sc.Max = &v
		}
		if spec.Enum != nil {
			sc.Enum = slices.Clone(spec.Enum)
		}
		cp.Arguments[k] = sc
	}
	cp.Composites = make(map[string]CompositeSpec, len(p.Composites))
	for k, cspec := range p.Composites {
		cc := cspec
		if cspec.Fields != nil {
			cc.Fields = slices.Clone(cspec.Fields)
		}
		cp.Composites[k] = cc
	}
	return cp
}

// Verified reports whether p was verified by LoadForTool / LoadFileForTool and
// has not been mutated since verification.
func (p *Profile) Verified() bool {
	if p == nil || !ValidSHA256Digest(p.verifiedDigest) {
		return false
	}
	cur, err := p.Digest()
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(cur), []byte(p.verifiedDigest)) == 1
}

// LoadForTool strictly parses and validates a profile JSON document against an
// expected upstream identifier and a concrete upstream MCP tool definition. It
// fails closed unless:
//   - expectedUpstream is valid and matches profile.tool.upstream,
//   - tool is non-nil and tool.Name matches profile.tool.name,
//   - the profile itself is valid (including fact budget <= 200),
//   - profile.contract matches toolcontract.Fingerprint(tool), and
//   - every property of tool.InputSchema is bound and the schema uses only the
//     supported closed subset (ValidateAgainstSchema).
//
// Only profiles returned by LoadForTool or LoadFileForTool are marked Verified.
func LoadForTool(expectedUpstream string, profileJSON []byte, tool *mcp.Tool) (*Profile, error) {
	if err := ValidateOpPart(expectedUpstream); err != nil {
		return nil, fmt.Errorf("profile: invalid expected upstream %q: %w", expectedUpstream, err)
	}
	if tool == nil {
		return nil, errors.New("profile: tool definition is required")
	}
	p, err := loadBytes(profileJSON)
	if err != nil {
		return nil, err
	}
	if p.Tool.Upstream != expectedUpstream {
		return nil, fmt.Errorf("profile: upstream mismatch (profile=%q, expected=%q)", p.Tool.Upstream, expectedUpstream)
	}
	if tool.Name != p.Tool.Name {
		return nil, fmt.Errorf("profile: tool name mismatch (profile=%q, tool=%q)", p.Tool.Name, tool.Name)
	}
	fp, err := toolcontract.Fingerprint(tool)
	if err != nil {
		return nil, fmt.Errorf("profile: fingerprint tool %q: %w", tool.Name, err)
	}
	if subtle.ConstantTimeCompare([]byte(fp), []byte(p.Contract)) != 1 {
		return nil, fmt.Errorf("profile: contract fingerprint mismatch for %q (profile=%s, tool=%s)", tool.Name, p.Contract, fp)
	}
	if err := p.ValidateAgainstSchema(tool.InputSchema); err != nil {
		return nil, err
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	p.verifiedDigest = digest
	return p, nil
}

// LoadFileForTool reads a profile JSON file and validates it against
// expectedUpstream and tool via LoadForTool.
func LoadFileForTool(expectedUpstream, path string, tool *mcp.Tool) (*Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := LoadForTool(expectedUpstream, raw, tool)
	if err != nil {
		return nil, fmt.Errorf("profile %s: %w", path, err)
	}
	return p, nil
}

func loadBytes(raw []byte) (*Profile, error) {
	var p Profile
	if err := strictjson.Decode(raw, &p); err != nil {
		return nil, err
	}
	if p.Arguments == nil {
		p.Arguments = map[string]ArgSpec{}
	}
	if p.Composites == nil {
		p.Composites = map[string]CompositeSpec{}
	}
	if p.Card.Fields == nil {
		p.Card.Fields = []string{}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate enforces all profile invariants, including closed primitive names,
// bounded passthrough specs, non-overlapping bindings, card completeness, and
// the compile-time fact budget (<= 200).
func (p *Profile) Validate() error {
	if p == nil {
		return errors.New("profile: nil profile")
	}
	if p.ProfileVersion != ProfileVersion {
		return fmt.Errorf("profile: unsupported profile_version %d (want %d)", p.ProfileVersion, ProfileVersion)
	}
	if _, err := p.Tool.OperationID(); err != nil {
		return err
	}
	if !ValidSHA256Digest(p.Contract) {
		return errors.New("profile: contract must be a valid sha256:<64-hex> digest")
	}
	switch p.Effect {
	case "read", "write":
	default:
		return fmt.Errorf("profile: invalid effect %q (want read or write)", p.Effect)
	}
	if p.Output.MaxBytes <= 0 || p.Output.MaxBytes > maxOutputBytes {
		return fmt.Errorf("profile: output.max_bytes must be between 1 and %d", maxOutputBytes)
	}
	if err := validateCardVerb(p.Card.Verb); err != nil {
		return err
	}

	boundRawProps := make(map[string]struct{}, len(p.Arguments)+len(p.Composites)*2)
	constrained := make(map[string]string)

	argNames := make([]string, 0, len(p.Arguments))
	for k := range p.Arguments {
		argNames = append(argNames, k)
	}
	slices.Sort(argNames)

	for _, name := range argNames {
		if !ValidFieldName(name) {
			return fmt.Errorf("profile: invalid argument name %q", name)
		}
		boundRawProps[name] = struct{}{}
		spec := p.Arguments[name]
		switch spec.Bind {
		case "constrained":
			if (spec.Type != "" && !(spec.Primitive == "int_set" && spec.Type == "int")) || spec.MaxLen != nil || spec.Min != nil || spec.Max != nil || (len(spec.Enum) > 0 && spec.Primitive != "enum") {
				return fmt.Errorf("profile: constrained argument %q must not set passthrough fields", name)
			}
			if spec.Primitive == "enum" {
				enum, _ := primitive.Lookup("enum")
				if len(spec.Enum) == 0 || len(spec.Enum) > 64 || len(enum.Describe(spec.Enum)) != len(spec.Enum) {
					return fmt.Errorf("profile: %q requires 1..64 unique enum values", name)
				}
			}
			if spec.Primitive == "repo" {
				return fmt.Errorf("profile: argument %q uses composite primitive repo; declare it under composites", name)
			}
			if _, ok := primitive.Lookup(spec.Primitive); !ok {
				return fmt.Errorf("profile: argument %q references unknown primitive %q", name, spec.Primitive)
			}
			if !spec.Required && spec.Primitive != "git_ref" {
				return fmt.Errorf("profile: constrained argument %q (%s) must have required=true", name, spec.Primitive)
			}
			constrained[name] = spec.Primitive
		case "passthrough":
			if spec.Primitive != "" {
				return fmt.Errorf("profile: passthrough argument %q must not set primitive", name)
			}
			if err := validatePassthroughSpec(name, spec); err != nil {
				return err
			}
		case "forbidden":
			if spec.Primitive != "" || spec.Required || spec.Type != "" || spec.MaxLen != nil || spec.Min != nil || spec.Max != nil || len(spec.Enum) > 0 {
				return fmt.Errorf("profile: forbidden argument %q must not set required, primitive, or passthrough fields", name)
			}
		default:
			return fmt.Errorf("profile: argument %q has unknown bind %q", name, spec.Bind)
		}
	}

	compNames := make([]string, 0, len(p.Composites))
	for k := range p.Composites {
		compNames = append(compNames, k)
	}
	slices.Sort(compNames)

	for _, cname := range compNames {
		if !ValidFieldName(cname) {
			return fmt.Errorf("profile: invalid composite name %q", cname)
		}
		if _, exists := p.Arguments[cname]; exists {
			return fmt.Errorf("profile: composite name %q collides with argument name", cname)
		}
		cspec := p.Composites[cname]
		if cspec.Primitive != "repo" {
			return fmt.Errorf("profile: composite %q uses unsupported composite primitive %q", cname, cspec.Primitive)
		}
		if !cspec.Required {
			return fmt.Errorf("profile: composite %q must have required=true", cname)
		}
		if len(cspec.Fields) != 2 {
			return fmt.Errorf("profile: composite %q must bind exactly 2 fields", cname)
		}
		if !ValidFieldName(cspec.Fields[0]) || !ValidFieldName(cspec.Fields[1]) || cspec.Fields[0] == cspec.Fields[1] {
			return fmt.Errorf("profile: composite %q has invalid or duplicate source fields", cname)
		}
		for _, srcField := range cspec.Fields {
			if _, dup := boundRawProps[srcField]; dup {
				return fmt.Errorf("profile: property %q is bound more than once", srcField)
			}
			boundRawProps[srcField] = struct{}{}
		}
		constrained[cname] = cspec.Primitive
	}

	// Verify card.fields lists every constrained field without duplicates or unknowns.
	seenCard := make(map[string]struct{}, len(p.Card.Fields))
	for _, f := range p.Card.Fields {
		if _, ok := constrained[f]; !ok {
			return fmt.Errorf("profile: card field %q is not a constrained field", f)
		}
		if _, dup := seenCard[f]; dup {
			return fmt.Errorf("profile: duplicate card field %q", f)
		}
		seenCard[f] = struct{}{}
	}
	for f := range constrained {
		if _, ok := seenCard[f]; !ok {
			return fmt.Errorf("profile: constrained field %q is missing from card.fields", f)
		}
	}

	// Compile-time fact budget check (reject > 200).
	budget, err := p.EstimateFacts()
	if err != nil {
		return err
	}
	if budget > MaxFactBudget {
		return fmt.Errorf("profile: worst-case ambient fact budget %d exceeds limit %d", budget, MaxFactBudget)
	}
	return nil
}

func validatePassthroughSpec(name string, spec ArgSpec) error {
	switch spec.Type {
	case "string":
		if spec.MaxLen == nil || *spec.MaxLen <= 0 || *spec.MaxLen > maxPassthroughLen {
			return fmt.Errorf("profile: string passthrough %q requires max_len in 1..%d", name, maxPassthroughLen)
		}
		if spec.Min != nil || spec.Max != nil {
			return fmt.Errorf("profile: string passthrough %q must not set min/max", name)
		}
		if len(spec.Enum) > maxPassthroughEnum {
			return fmt.Errorf("profile: string passthrough %q enum exceeds %d entries", name, maxPassthroughEnum)
		}
		seen := make(map[string]struct{}, len(spec.Enum))
		for _, v := range spec.Enum {
			if len(v) > *spec.MaxLen {
				return fmt.Errorf("profile: string passthrough %q enum value exceeds max_len", name)
			}
			if _, dup := seen[v]; dup {
				return fmt.Errorf("profile: string passthrough %q has duplicate enum value", name)
			}
			seen[v] = struct{}{}
		}
	case "int":
		if spec.Min == nil || spec.Max == nil || *spec.Min > *spec.Max {
			return fmt.Errorf("profile: int passthrough %q requires min <= max", name)
		}
		if spec.MaxLen != nil || len(spec.Enum) > 0 {
			return fmt.Errorf("profile: int passthrough %q must not set max_len or enum", name)
		}
	case "bool":
		if spec.MaxLen != nil || spec.Min != nil || spec.Max != nil || len(spec.Enum) > 0 {
			return fmt.Errorf("profile: bool passthrough %q must not set bounds or enum", name)
		}
	default:
		return fmt.Errorf("profile: passthrough %q has invalid type %q (want string, int, or bool)", name, spec.Type)
	}
	return nil
}

func validateCardVerb(verb string) error {
	if len(verb) == 0 || len(verb) > maxCardVerbLen || strings.TrimSpace(verb) != verb {
		return fmt.Errorf("profile: card.verb must be non-empty, trimmed, and <= %d bytes", maxCardVerbLen)
	}
	for i := 0; i < len(verb); i++ {
		if verb[i] < 0x20 || verb[i] > 0x7e {
			return errors.New("profile: card.verb must be printable ASCII")
		}
	}
	return nil
}

// ConstrainedFields returns a map of constrained field name -> primitive name,
// including both direct constrained arguments and composite fields.
func (p *Profile) ConstrainedFields() map[string]string {
	out := make(map[string]string)
	for name, spec := range p.Arguments {
		if spec.Bind == "constrained" {
			out[name] = spec.Primitive
		}
	}
	for name, cspec := range p.Composites {
		out[name] = cspec.Primitive
	}
	return out
}

// SortedConstrainedFields returns all constrained field names in sorted order.
func (p *Profile) SortedConstrainedFields() []string {
	cf := p.ConstrainedFields()
	out := make([]string, 0, len(cf))
	for k := range cf {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// EstimateFacts returns the worst-case ambient fact count for a call to this
// profile: FixedAmbientFacts + sum(MaxFacts) across all constrained fields.
func (p *Profile) EstimateFacts() (int, error) {
	total := FixedAmbientFacts
	for _, field := range p.SortedConstrainedFields() {
		primName := p.ConstrainedFields()[field]
		prim, ok := primitive.Lookup(primName)
		if !ok {
			return 0, fmt.Errorf("profile: unknown primitive %q for field %q", primName, field)
		}
		total += prim.MaxFacts()
	}
	return total, nil
}

// CanonicalJSON returns the deterministic canonical JSON encoding of p.
func (p *Profile) CanonicalJSON() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	cp := *p
	if cp.Arguments == nil {
		cp.Arguments = map[string]ArgSpec{}
	}
	if cp.Composites == nil {
		cp.Composites = map[string]CompositeSpec{}
	}
	if cp.Card.Fields == nil {
		cp.Card.Fields = []string{}
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return toolcontract.Canonicalize(raw)
}

// Digest returns SHA-256("scopelock-profile-v1\n" || CanonicalJSON(p)) as
// "sha256:<hex>".
func (p *Profile) Digest() (string, error) {
	canon, err := p.CanonicalJSON()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(ProfileDigestDomain))
	h.Write(canon)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateAgainstSchema verifies that every property of the tool's pinned MCP
// inputSchema is bound by this profile (as an argument or composite source
// field), and that every bound property in this profile exists in the schema.
func (p *Profile) ValidateAgainstSchema(inputSchema any) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if inputSchema == nil {
		return errors.New("profile: inputSchema is nil")
	}
	var raw []byte
	switch s := inputSchema.(type) {
	case json.RawMessage:
		raw = s
	case []byte:
		raw = s
	default:
		var err error
		raw, err = json.Marshal(s)
		if err != nil {
			return fmt.Errorf("profile: marshal inputSchema: %w", err)
		}
	}
	val, err := strictjson.Value(raw)
	if err != nil {
		return fmt.Errorf("profile: invalid inputSchema JSON: %w", err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return errors.New("profile: inputSchema must be a JSON object")
	}
	if typ, ok := obj["type"]; ok {
		if ts, ok := typ.(string); !ok || ts != "object" {
			return fmt.Errorf("profile: inputSchema type must be \"object\", got %v", typ)
		}
	} else {
		return errors.New("profile: inputSchema missing \"type\": \"object\"")
	}

	if err := checkSchemaKeywords(obj); err != nil {
		return err
	}

	schemaProps := map[string]struct{}{}
	if rawProps, ok := obj["properties"]; ok && rawProps != nil {
		pmap, ok := rawProps.(map[string]any)
		if !ok {
			return errors.New("profile: inputSchema.properties must be a JSON object")
		}
		for k := range pmap {
			schemaProps[k] = struct{}{}
		}
	}

	bound := map[string]string{} // prop -> binding kind ("constrained"|"passthrough"|"forbidden"|"composite")
	compByField := map[string]CompositeSpec{}
	for k, spec := range p.Arguments {
		bound[k] = spec.Bind
	}
	for _, cspec := range p.Composites {
		for _, f := range cspec.Fields {
			bound[f] = "composite"
			compByField[f] = cspec
		}
	}

	// Fail closed if any schema property is unbound.
	for prop := range schemaProps {
		if _, ok := bound[prop]; !ok {
			return fmt.Errorf("profile: inputSchema property %q is not bound", prop)
		}
	}
	// Fail closed if profile binds a property absent from schema.
	for prop := range bound {
		if _, ok := schemaProps[prop]; !ok {
			return fmt.Errorf("profile: bound property %q does not exist in inputSchema", prop)
		}
	}

	// Any schema-required property bound as constrained, passthrough, or
	// composite source field must be marked required.
	if rawReq, ok := obj["required"]; ok && rawReq != nil {
		reqArr, ok := rawReq.([]any)
		if !ok {
			return errors.New("profile: inputSchema.required must be a JSON array")
		}
		for _, elem := range reqArr {
			reqProp, ok := elem.(string)
			if !ok {
				return errors.New("profile: inputSchema.required entry must be a string")
			}
			if _, ok := schemaProps[reqProp]; !ok {
				return fmt.Errorf("profile: inputSchema.required references unknown property %q", reqProp)
			}
			if spec, ok := p.Arguments[reqProp]; ok && spec.Bind != "forbidden" && !spec.Required {
				return fmt.Errorf("profile: schema-required property %q must have required=true", reqProp)
			}
			if cspec, ok := compByField[reqProp]; ok && !cspec.Required {
				return fmt.Errorf("profile: schema-required composite source field %q must belong to a required composite", reqProp)
			}
		}
	}
	return nil
}

// ValidateOpPart checks an upstream identifier. MCP tool names also allow uppercase.
func ValidateOpPart(s string) error { return validatePart(s, false) }
func validatePart(s string, mixed bool) error {
	if len(s) == 0 || len(s) > maxOpIDLen {
		return errors.New("must be non-empty")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(mixed && c >= 'A' && c <= 'Z' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-') {
			if mixed {
				return errors.New("must contain only [a-zA-Z0-9_.-]")
			}
			return errors.New("must contain only [a-z0-9_.-]")
		}
	}
	return nil
}

// ValidFieldName reports whether s is a valid profile field / argument name
// ([a-zA-Z][a-zA-Z0-9_]*, 1..64 bytes).
func ValidFieldName(s string) bool {
	if len(s) == 0 || len(s) > maxFieldNameLen {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// ValidSHA256Digest reports whether d is formatted as "sha256:<64 lowercase hex>".
func ValidSHA256Digest(d string) bool {
	const prefix = "sha256:"
	if len(d) != len(prefix)+64 || !strings.HasPrefix(d, prefix) {
		return false
	}
	for i := len(prefix); i < len(d); i++ {
		c := d[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Visit schema objects only. Keys inside properties are argument names, not
// schema keywords. New constructs need an explicit review before admission.
func checkSchemaKeywords(value any) error {
	obj, ok := value.(map[string]any)
	if !ok {
		return errors.New("profile: expected a schema object")
	}
	for key, item := range obj {
		switch key {
		case "type":
			if _, ok := item.(string); !ok {
				types, ok := item.([]any)
				if !ok || len(types) != 2 || !slices.Contains(types, any("array")) || !slices.Contains(types, any("null")) {
					return errors.New("profile: unsupported schema type union")
				}
			}
		case "title", "description", "format":
			if _, ok := item.(string); !ok {
				return fmt.Errorf("profile: %s must be a string", key)
			}
		case "enum", "required":
			values, ok := item.([]any)
			if !ok || (key == "enum" && len(values) == 0) {
				return fmt.Errorf("profile: invalid %s list", key)
			}
			for _, v := range values {
				if _, ok := v.(string); !ok {
					return fmt.Errorf("profile: %s values must be strings", key)
				}
			}
		case "properties":
			props, ok := item.(map[string]any)
			if !ok {
				return errors.New("profile: properties must be an object")
			}
			for name, prop := range props {
				if err := checkSchemaKeywords(prop); err != nil {
					return fmt.Errorf("property %q: %w", name, err)
				}
			}
		case "items":
			if err := checkSchemaKeywords(item); err != nil {
				return fmt.Errorf("items: %w", err)
			}
		case "additionalProperties":
			if item != false {
				return errors.New("profile: inputSchema additionalProperties must be absent or false")
			}
		default:
			return fmt.Errorf("profile: unsupported inputSchema keyword %q", key)
		}
	}
	return nil
}
