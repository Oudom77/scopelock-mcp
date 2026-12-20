// Package onboard implements guided, fail-closed MCP upstream onboarding on
// top of ScopeLock's signed registry and quarantine workflow.
package onboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

// ArgProposal describes the deterministic rule table's suggestion for one
// argument or composite field. Suggestions are never binding decisions.
type ArgProposal struct {
	Name           string
	IsComposite    bool
	CompositeOf    []string
	Bind           string // "constrained", "passthrough", "forbidden"
	Primitive      string
	Bounds         string
	Required       bool
	SchemaRequired bool
	Reason         string
	Unrestricted   bool // true for passthrough or free-text exact fields
	FreeText       bool // true for exact free-text/command fields
	Unsupported    bool // true when schema/binding cannot be safely enabled
	Blocking       bool // true when proposal cannot be bound as-is
	Note           string
}

// Proposal is the deterministic onboarding proposal for one discovered tool.
type Proposal struct {
	Upstream        string
	Tool            *mcp.Tool
	Contract        string
	Profile         profile.Profile
	EffectReason    string
	Args            []ArgProposal
	BlockingReasons []string
}

// ConstrainedFields returns every constrained field name (direct and composite)
// and its primitive name in sorted order.
func (p *Proposal) ConstrainedFields() []ConstrainedField {
	return ConstrainedFieldsOf(&p.Profile)
}

// ConstrainedField identifies a single constrained field on a profile.
type ConstrainedField struct {
	Name      string
	Primitive string
	Enum      []string
	Composite bool
}

// ConstrainedFieldsOf returns all constrained fields (direct constrained
// arguments and composites) of prof in deterministic sorted order.
func ConstrainedFieldsOf(prof *profile.Profile) []ConstrainedField {
	if prof == nil {
		return nil
	}
	var out []ConstrainedField
	for name, spec := range prof.Arguments {
		if spec.Bind == "constrained" {
			out = append(out, ConstrainedField{
				Name:      name,
				Primitive: spec.Primitive,
				Enum:      slices.Clone(spec.Enum),
			})
		}
	}
	for name, cspec := range prof.Composites {
		out = append(out, ConstrainedField{
			Name:      name,
			Primitive: cspec.Primitive,
			Composite: true,
		})
	}
	slices.SortFunc(out, func(a, b ConstrainedField) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

type parsedSchema struct {
	Props           map[string]parsedProp
	Required        map[string]bool
	RootUnsupported []string
	BadAddlProps    bool
}

type parsedProp struct {
	Raw              map[string]any
	Type             string
	IsArray          bool
	ItemType         string
	Format           string
	Description      string
	Examples         []any
	Enum             []string
	EnumInvalid      bool
	HasDefault       bool
	HasMin           bool
	Min              int64
	HasMax           bool
	Max              int64
	HasMinLen        bool
	HasMaxLen        bool
	MaxLen           int64
	HasMinItems      bool
	MinItems         int64
	HasMaxItems      bool
	MaxItems         int64
	HasInvalidBounds bool
	UnsupportedKeys  []string
}

func parseToolSchema(t *mcp.Tool) (*parsedSchema, error) {
	ps := &parsedSchema{
		Props:    map[string]parsedProp{},
		Required: map[string]bool{},
	}
	if t == nil || t.InputSchema == nil {
		return ps, nil
	}
	raw, err := json.Marshal(t.InputSchema)
	if err != nil {
		return nil, fmt.Errorf("onboard: marshal inputSchema for %q: %w", t.Name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("onboard: decode inputSchema for %q: %w", t.Name, err)
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("onboard: inputSchema for %q is not a JSON object", t.Name)
	}
	for k, v := range obj {
		switch profile.ClassifySchemaKeyword(k) {
		case profile.KeywordUnsupported:
			ps.RootUnsupported = append(ps.RootUnsupported, k)
		case profile.KeywordValidating:
			if k == "additionalProperties" && v != false {
				ps.BadAddlProps = true
			}
			if k == "items" || k == "minLength" {
				ps.RootUnsupported = append(ps.RootUnsupported, k)
			}
		}
	}
	slices.Sort(ps.RootUnsupported)

	if reqList, ok := obj["required"].([]any); ok {
		for _, r := range reqList {
			if s, ok := r.(string); ok {
				ps.Required[s] = true
			}
		}
	}
	propsObj, _ := obj["properties"].(map[string]any)
	for name, pv := range propsObj {
		pmap, ok := pv.(map[string]any)
		if !ok {
			ps.Props[name] = parsedProp{UnsupportedKeys: []string{"non-object-schema"}}
			continue
		}
		ps.Props[name] = parsePropMap(pmap)
	}
	return ps, nil
}

func parsePropMap(m map[string]any) parsedProp {
	pp := parsedProp{Raw: m}
	if typ, ok := m["type"].(string); ok {
		pp.Type = typ
		if typ == "array" {
			pp.IsArray = true
		}
	} else if ts, ok := m["type"].([]any); ok {
		if len(ts) == 2 && slices.Contains(ts, any("array")) && slices.Contains(ts, any("null")) {
			pp.Type = "array"
			pp.IsArray = true
		} else {
			pp.UnsupportedKeys = append(pp.UnsupportedKeys, "type-union")
		}
	}
	if fmtStr, ok := m["format"].(string); ok {
		pp.Format = fmtStr
	}
	if desc, ok := m["description"].(string); ok {
		pp.Description = desc
	}
	if ex, ok := m["examples"].([]any); ok {
		pp.Examples = ex
	}
	if _, ok := m["default"]; ok {
		pp.HasDefault = true
	}
	if enumList, ok := m["enum"].([]any); ok {
		for _, v := range enumList {
			s, ok := v.(string)
			if !ok {
				pp.EnumInvalid = true
				pp.Enum = nil
				break
			}
			pp.Enum = append(pp.Enum, s)
		}
		if len(enumList) == 0 {
			pp.EnumInvalid = true
		}
	}
	if itemsMap, ok := m["items"].(map[string]any); ok {
		if it, ok := itemsMap["type"].(string); ok {
			pp.ItemType = it
		}
		collectUnsupportedNested(itemsMap, &pp.UnsupportedKeys)
	}
	if _, hasProps := m["properties"]; hasProps {
		pp.UnsupportedKeys = append(pp.UnsupportedKeys, "nested-object")
	}

	var minBound, maxBound int64
	var hasMin, hasMax bool
	setMin := func(v int64) {
		if !hasMin || v > minBound {
			minBound = v
			hasMin = true
		}
	}
	setMax := func(v int64) {
		if !hasMax || v < maxBound {
			maxBound = v
			hasMax = true
		}
	}

	for k, v := range m {
		if profile.ClassifySchemaKeyword(k) == profile.KeywordUnsupported {
			pp.UnsupportedKeys = append(pp.UnsupportedKeys, k)
			continue
		}
		switch k {
		case "minimum":
			n, err := strictSafeInt(v)
			if err != nil {
				pp.HasInvalidBounds = true
			} else {
				setMin(n)
			}
		case "exclusiveMinimum":
			n, err := strictSafeInt(v)
			if err != nil || n >= profile.MaxSafeInt {
				pp.HasInvalidBounds = true
			} else {
				setMin(n + 1)
			}
		case "maximum":
			n, err := strictSafeInt(v)
			if err != nil {
				pp.HasInvalidBounds = true
			} else {
				setMax(n)
			}
		case "exclusiveMaximum":
			n, err := strictSafeInt(v)
			if err != nil || n <= profile.MinSafeInt {
				pp.HasInvalidBounds = true
			} else {
				setMax(n - 1)
			}
		case "minLength":
			pp.HasMinLen = true
			n, err := strictSafeInt(v)
			if err != nil || n < 0 || pp.Type != "string" {
				pp.UnsupportedKeys = append(pp.UnsupportedKeys, k)
			}
		case "maxLength":
			n, err := strictSafeInt(v)
			if err != nil || n < 0 {
				pp.HasInvalidBounds = true
			} else {
				pp.HasMaxLen = true
				pp.MaxLen = n
			}
		case "minItems":
			n, err := strictSafeInt(v)
			if err != nil || n < 0 {
				pp.HasInvalidBounds = true
			} else {
				pp.HasMinItems = true
				pp.MinItems = n
			}
		case "maxItems":
			n, err := strictSafeInt(v)
			if err != nil || n < 0 {
				pp.HasInvalidBounds = true
			} else {
				pp.HasMaxItems = true
				pp.MaxItems = n
			}
		}
	}
	pp.HasMin = hasMin
	pp.Min = minBound
	pp.HasMax = hasMax
	pp.Max = maxBound
	slices.Sort(pp.UnsupportedKeys)
	pp.UnsupportedKeys = slices.Compact(pp.UnsupportedKeys)
	return pp
}

func collectUnsupportedNested(m map[string]any, dst *[]string) {
	for k, v := range m {
		if profile.ClassifySchemaKeyword(k) == profile.KeywordUnsupported {
			*dst = append(*dst, k)
			continue
		}
		switch k {
		case "properties", "enum", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength", "minItems", "maxItems":
			*dst = append(*dst, "nested:"+k)
		case "items":
			if sub, ok := v.(map[string]any); ok {
				collectUnsupportedNested(sub, dst)
			}
		}
	}
}

func strictSafeInt(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	s := num.String()
	if s == "" {
		return 0, errors.New("empty number")
	}
	start := 0
	if s[0] == '-' {
		start = 1
	}
	if start >= len(s) {
		return 0, errors.New("invalid int")
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-integer number")
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < profile.MinSafeInt || n > profile.MaxSafeInt {
		return 0, errors.New("outside safe integer range")
	}
	return n, nil
}

// Propose computes a deterministic binding proposal for tool t using the
// ScopeLock onboarding rule table. Anything without a confident rule defaults
// to "forbidden" and is never silently "passthrough".
func Propose(upstream string, t *mcp.Tool, allowRoots []string) (*Proposal, error) {
	if t == nil {
		return nil, errors.New("onboard: nil tool")
	}
	fp, err := toolcontract.Fingerprint(t)
	if err != nil {
		return nil, fmt.Errorf("onboard: fingerprint %q: %w", t.Name, err)
	}
	ps, err := parseToolSchema(t)
	if err != nil {
		return nil, err
	}

	effect, effectReason := suggestEffect(t)
	prof := profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: upstream, Name: t.Name},
		Contract:       fp,
		Effect:         effect,
		Arguments:      map[string]profile.ArgSpec{},
		Composites:     map[string]profile.CompositeSpec{},
		Output:         profile.OutputSpec{MaxBytes: 65536},
		Card:           profile.CardSpec{Verb: "Call " + t.Name, Fields: []string{}},
	}
	prop := &Proposal{
		Upstream:     upstream,
		Tool:         t,
		Contract:     fp,
		EffectReason: effectReason,
	}
	if len(ps.RootUnsupported) > 0 {
		prop.BlockingReasons = append(prop.BlockingReasons,
			fmt.Sprintf("unsupported root inputSchema keyword(s): %s", strings.Join(ps.RootUnsupported, ", ")))
	}
	if ps.BadAddlProps {
		prop.BlockingReasons = append(prop.BlockingReasons,
			"inputSchema additionalProperties must be absent or false")
	}

	consumed := map[string]bool{}
	hasRepoComposite := false

	// Composite rule: owner + repo (both plain strings, supported schema) -> repo composite.
	if ownerProp, okO := ps.Props["owner"]; okO {
		if repoProp, okR := ps.Props["repo"]; okR {
			if _, okPrim := primitive.Lookup("repo"); okPrim &&
				ownerProp.Type == "string" && repoProp.Type == "string" &&
				len(ownerProp.UnsupportedKeys) == 0 && len(repoProp.UnsupportedKeys) == 0 &&
				len(ownerProp.Enum) == 0 && len(repoProp.Enum) == 0 &&
				!ownerProp.HasMinLen && !repoProp.HasMinLen &&
				!ownerProp.HasMaxLen && !repoProp.HasMaxLen {
				hasRepoComposite = true
				consumed["owner"] = true
				consumed["repo"] = true
				prof.Composites["repo"] = profile.CompositeSpec{
					Primitive: "repo",
					Fields:    []string{"owner", "repo"},
					Required:  true,
				}
				prof.Card.Fields = append(prof.Card.Fields, "repo")
				prop.Args = append(prop.Args, ArgProposal{
					Name:           "repo",
					IsComposite:    true,
					CompositeOf:    []string{"owner", "repo"},
					Bind:           "constrained",
					Primitive:      "repo",
					Required:       true,
					SchemaRequired: ps.Required["owner"] || ps.Required["repo"],
					Reason:         "owner + repo strings -> repo composite",
				})
			}
		}
	}

	propNames := make([]string, 0, len(ps.Props))
	for name := range ps.Props {
		if !consumed[name] {
			propNames = append(propNames, name)
		}
	}
	slices.Sort(propNames)

	_, hasAbsPathPrim := primitive.Lookup("abs_path_prefix")

	for _, name := range propNames {
		pp := ps.Props[name]
		req := ps.Required[name]
		spec, ap := proposeProperty(t.Name, name, pp, req, hasRepoComposite, hasAbsPathPrim, len(allowRoots) > 0)
		prof.Arguments[name] = spec
		if spec.Bind == "constrained" {
			prof.Card.Fields = append(prof.Card.Fields, name)
		}
		if ap.Blocking {
			prop.BlockingReasons = append(prop.BlockingReasons,
				fmt.Sprintf("argument %q: %s", name, ap.Note))
		}
		prop.Args = append(prop.Args, ap)
	}

	slices.Sort(prof.Card.Fields)
	slices.SortFunc(prop.Args, func(a, b ArgProposal) int {
		return strings.Compare(a.Name, b.Name)
	})
	prop.Profile = prof

	// Cross-check the proposed profile against the real profile & registry
	// validators so no schema incompatibility slips through undetected.
	if len(prop.BlockingReasons) == 0 {
		raw, err := json.Marshal(prof)
		if err != nil {
			return nil, err
		}
		verified, err := profile.LoadForTool(upstream, raw, t)
		if err != nil {
			prop.BlockingReasons = append(prop.BlockingReasons, err.Error())
		} else if err := registry.CheckBindings(verified, t); err != nil {
			prop.BlockingReasons = append(prop.BlockingReasons, err.Error())
		}
	}

	return prop, nil
}

var filesystemPathTools = map[string]bool{
	"read_text_file":   true,
	"read_file":        true,
	"read_media_file":  true,
	"list_directory":   true,
	"write_file":       true,
	"edit_file":        true,
	"create_directory": true,
	"directory_tree":   true,
	"get_file_info":    true,
	"move_file":        true,
	"search_files":     true,
}

var boundedIntPassthroughLimits = map[string][2]int64{
	"head":          {1, 10000},
	"tail":          {1, 10000},
	"lines":         {1, 10000},
	"max_count":     {1, 1000},
	"limit":         {1, 1000},
	"context_lines": {0, 1000},
}

func proposeProperty(toolName, name string, pp parsedProp, schemaReq, hasRepoComposite, hasAbsPathPrim, hasAllowRoots bool) (profile.ArgSpec, ArgProposal) {
	lower := strings.ToLower(name)
	isCmd := registry.IsCommandField(toolName, name, pp.Type, pp.Description)

	// Helper for the default fail-closed forbidden binding.
	forbidden := func(reason string, unsupported bool) (profile.ArgSpec, ArgProposal) {
		if pp.HasMinLen && !unsupported {
			reason = "unsupported schema (minLength) -> forbidden by default"
			unsupported = true
		}
		ap := ArgProposal{
			Name:           name,
			Bind:           "forbidden",
			Required:       false,
			SchemaRequired: schemaReq,
			Reason:         reason,
			Unsupported:    unsupported,
		}
		if schemaReq {
			ap.Unsupported = true
			ap.Blocking = true
			ap.Note = "required by schema and defaults to forbidden; cannot be bound without an explicit supported rule"
		}
		return profile.ArgSpec{Bind: "forbidden"}, ap
	}

	// 1. Unsupported schema keywords or nested objects/complex arrays -> forbidden.
	if len(pp.UnsupportedKeys) > 0 || pp.EnumInvalid || pp.HasInvalidBounds {
		detail := strings.Join(pp.UnsupportedKeys, ", ")
		if detail == "" {
			detail = "invalid enum or numeric bounds"
		}
		return forbidden("unsupported schema ("+detail+") -> forbidden by default", true)
	}

	// 2. Command/shell/script fields: never passthrough.
	// Optional command fields default to forbidden; required command fields
	// suggest constrained exact with a prominent free-text warning.
	if isCmd && len(pp.Enum) == 0 {
		if !schemaReq {
			return forbidden("optional command/shell field -> forbidden by default (requires exact if enabled)", false)
		}
		if pp.Type == "string" && !pp.HasMaxLen {
			return profile.ArgSpec{
				Bind:      "constrained",
				Primitive: "exact",
				Required:  true,
			}, ArgProposal{
				Name:           name,
				Bind:           "constrained",
				Primitive:      "exact",
				Required:       true,
				SchemaRequired: schemaReq,
				Reason:         "command/shell field -> exact literal (ScopeLock cannot interpret shell semantics)",
				Unrestricted:   true,
				FreeText:       true,
				Note:           "free-text command/shell field; review exact literal value carefully",
			}
		}
		return forbidden("unsupported command field schema -> forbidden by default", true)
	}

	// 3. String enum -> constrained enum.
	if pp.Type == "string" && len(pp.Enum) > 0 && !pp.HasMaxLen {
		enumVals := slices.Clone(pp.Enum)
		return profile.ArgSpec{
			Bind:      "constrained",
			Primitive: "enum",
			Required:  true,
			Enum:      enumVals,
		}, ArgProposal{
			Name:           name,
			Bind:           "constrained",
			Primitive:      "enum",
			Required:       true,
			SchemaRequired: schemaReq,
			Reason:         "string enum -> enum",
		}
	}

	format := strings.ToLower(pp.Format)
	if pp.Type == "string" && !pp.HasMaxLen && (format == "uri" || format == "url" || lower == "url" || lower == "uri") {
		return profile.ArgSpec{
			Bind:      "constrained",
			Primitive: "url_prefix",
			Required:  true,
		}, ArgProposal{
			Name:           name,
			Bind:           "constrained",
			Primitive:      "url_prefix",
			Required:       true,
			SchemaRequired: schemaReq,
			Reason:         "URL/URI string -> HTTP(S) URL prefix",
		}
	}

	// 4. Git ref / revision -> constrained git_ref.
	if pp.Type == "string" && !pp.HasMaxLen && (lower == "revision" || lower == "ref" || lower == "git_ref") {
		if _, ok := primitive.Lookup("git_ref"); ok {
			return profile.ArgSpec{
				Bind:      "constrained",
				Primitive: "git_ref",
				Required:  true,
			}, ArgProposal{
				Name:           name,
				Bind:           "constrained",
				Primitive:      "git_ref",
				Required:       true,
				SchemaRequired: schemaReq,
				Reason:         "revision/ref -> git_ref",
			}
		}
	}

	// 5. Path fields -> abs_path_prefix (when absolute-path-looking and registered) or path_prefix.
	if pp.Type == "string" && !pp.HasMaxLen && isPathArg(lower, pp) {
		prim := "path_prefix"
		reason := "relative path -> path_prefix"
		if hasAbsPathPrim && isAbsolutePathArg(toolName, lower, pp, hasRepoComposite, hasAllowRoots) {
			prim = "abs_path_prefix"
			reason = "absolute path -> abs_path_prefix"
		}
		return profile.ArgSpec{
			Bind:      "constrained",
			Primitive: prim,
			Required:  true,
		}, ArgProposal{
			Name:           name,
			Bind:           "constrained",
			Primitive:      prim,
			Required:       true,
			SchemaRequired: schemaReq,
			Reason:         reason,
		}
	}

	// 6. IP / CIDR target -> constrained cidr.
	if pp.Type == "string" && !pp.HasMaxLen && (pp.Format == "ipv4" || pp.Format == "ipv6" || pp.Format == "cidr" ||
		lower == "target" || lower == "host" || lower == "ip" || lower == "cidr" || lower == "ip_address") {
		return profile.ArgSpec{
			Bind:      "constrained",
			Primitive: "cidr",
			Required:  true,
		}, ArgProposal{
			Name:           name,
			Bind:           "constrained",
			Primitive:      "cidr",
			Required:       true,
			SchemaRequired: schemaReq,
			Reason:         "IP/CIDR target -> cidr",
		}
	}

	// 7. Hostname -> constrained hostname.
	if pp.Type == "string" && !pp.HasMaxLen && (pp.Format == "hostname" || lower == "hostname" || lower == "domain") {
		return profile.ArgSpec{
			Bind:      "constrained",
			Primitive: "hostname",
			Required:  true,
		}, ArgProposal{
			Name:           name,
			Bind:           "constrained",
			Primitive:      "hostname",
			Required:       true,
			SchemaRequired: schemaReq,
			Reason:         "hostname -> hostname",
		}
	}

	// 8. String port lists and integer ports.
	if (lower == "port" || lower == "ports") && pp.Type == "string" && !pp.HasMaxLen {
		return profile.ArgSpec{
			Bind:      "constrained",
			Primitive: "port_list",
			Required:  true,
		}, ArgProposal{
			Name:           name,
			Bind:           "constrained",
			Primitive:      "port_list",
			Required:       true,
			SchemaRequired: schemaReq,
			Reason:         "string ports -> port_list",
		}
	}
	if (lower == "port" || lower == "ports") && (pp.Type == "integer" || (pp.IsArray && pp.ItemType == "integer")) {
		if pp.Type == "integer" && !pp.HasMin && !pp.HasMax {
			return profile.ArgSpec{
				Bind:      "constrained",
				Primitive: "int_set",
				Type:      "int",
				Required:  true,
			}, ArgProposal{
				Name:           name,
				Bind:           "constrained",
				Primitive:      "int_set",
				Required:       true,
				SchemaRequired: schemaReq,
				Reason:         "port integer -> int_set",
			}
		}
		if pp.IsArray && pp.ItemType == "integer" &&
			(!pp.HasMinItems || pp.MinItems <= 1) && (!pp.HasMaxItems || pp.MaxItems >= 64) {
			return profile.ArgSpec{
				Bind:      "constrained",
				Primitive: "int_set",
				Required:  true,
			}, ArgProposal{
				Name:           name,
				Bind:           "constrained",
				Primitive:      "int_set",
				Required:       true,
				SchemaRequired: schemaReq,
				Reason:         "port array -> int_set",
			}
		}
	}

	// 9. Artifact identifier -> constrained id_set.
	if pp.Type == "string" && !pp.HasMaxLen && (lower == "artifact_id" || pp.Format == "id") {
		return profile.ArgSpec{
			Bind:      "constrained",
			Primitive: "id_set",
			Required:  true,
		}, ArgProposal{
			Name:           name,
			Bind:           "constrained",
			Primitive:      "id_set",
			Required:       true,
			SchemaRequired: schemaReq,
			Reason:         "artifact identifier -> id_set",
		}
	}

	// 10. Explicitly whitelisted bounded integer passthrough (head, tail, max_count, ...).
	if pp.Type == "integer" {
		if defRange, ok := boundedIntPassthroughLimits[lower]; ok {
			minV, maxV := defRange[0], defRange[1]
			if pp.HasMin && pp.Min > minV {
				minV = pp.Min
			}
			if pp.HasMax && pp.Max < maxV {
				maxV = pp.Max
			}
			if minV <= maxV && minV >= profile.MinSafeInt && maxV <= profile.MaxSafeInt {
				spec := profile.ArgSpec{
					Bind:     "passthrough",
					Type:     "int",
					Required: schemaReq,
					Min:      &minV,
					Max:      &maxV,
				}
				return spec, ArgProposal{
					Name:           name,
					Bind:           "passthrough",
					Bounds:         registry.FormatPassthroughBounds(spec),
					Required:       schemaReq,
					SchemaRequired: schemaReq,
					Reason:         "bounded count/line limit -> int passthrough (not restricted by ScopeLock)",
					Unrestricted:   true,
					Note:           "not restricted by ScopeLock",
				}
			}
		}
	}

	// 11. Explicitly whitelisted bounded string passthrough (file content body).
	if pp.Type == "string" && lower == "content" && !pp.HasMinLen && len(pp.Enum) == 0 {
		maxLen := 65536
		if pp.HasMaxLen && pp.MaxLen > 0 && pp.MaxLen < int64(maxLen) {
			maxLen = int(pp.MaxLen)
		}
		if !pp.HasMaxLen || pp.MaxLen > 0 {
			spec := profile.ArgSpec{
				Bind:     "passthrough",
				Type:     "string",
				Required: schemaReq,
				MaxLen:   &maxLen,
			}
			return spec, ArgProposal{
				Name:           name,
				Bind:           "passthrough",
				Bounds:         registry.FormatPassthroughBounds(spec),
				Required:       schemaReq,
				SchemaRequired: schemaReq,
				Reason:         "file body text -> bounded string passthrough (not restricted by ScopeLock)",
				Unrestricted:   true,
				Note:           "not restricted by ScopeLock",
			}
		}
	}

	// 12. Default: anything without a confident rule is forbidden, never silently passthrough.
	return forbidden("no confident rule -> forbidden by default", false)
}

func isPathArg(lower string, pp parsedProp) bool {
	if strings.Contains(lower, "path") {
		return true
	}
	f := strings.ToLower(pp.Format)
	return f == "filepath" || f == "posix-path" || strings.Contains(f, "path")
}

func isAbsolutePathArg(toolName, lower string, pp parsedProp, hasRepoComposite, hasAllowRoots bool) bool {
	switch lower {
	case "repo_path", "repopath", "root_path", "dir_path", "directory_path", "workspace_path", "local_path":
		return true
	}
	if strings.Contains(lower, "abs_path") || strings.Contains(lower, "abspath") || strings.Contains(lower, "absolute") {
		return true
	}
	format := strings.ToLower(pp.Format)
	if strings.Contains(format, "abs") || format == "filepath" || format == "posix-path" {
		return true
	}
	desc := strings.ToLower(pp.Description)
	for _, cue := range []string{"absolute", "full path", "starts with /", "starting with /", "leading /", "leading slash"} {
		if strings.Contains(desc, cue) {
			return true
		}
	}
	for _, ex := range pp.Examples {
		if s, ok := ex.(string); ok && strings.HasPrefix(s, "/") {
			return true
		}
	}
	// Repository-scoped tools (owner+repo) or explicitly relative descriptions use path_prefix.
	if hasRepoComposite || strings.Contains(desc, "relative") {
		return false
	}
	if lower == "path" && (filesystemPathTools[strings.ToLower(toolName)] || hasAllowRoots) {
		return true
	}
	return false
}

func suggestEffect(t *mcp.Tool) (string, string) {
	lower := strings.ToLower(t.Name)
	for _, verb := range []string{
		"write", "create", "update", "delete", "remove", "push", "put", "post",
		"patch", "edit", "move", "rename", "exec", "run", "commit", "checkout",
		"reset", "merge", "mkdir", "rm", "apply", "set", "modify",
	} {
		if lower == verb || strings.HasPrefix(lower, verb+"_") || strings.Contains(lower, "_"+verb) {
			return "write", fmt.Sprintf("tool name %q indicates state mutation", t.Name)
		}
	}
	if t.Annotations != nil {
		if t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint {
			return "write", "tool annotation destructiveHint=true"
		}
		if t.Annotations.ReadOnlyHint {
			return "read", "tool annotation readOnlyHint=true"
		}
	}
	for _, verb := range []string{
		"read", "get", "list", "show", "log", "status", "diff", "search",
		"scan", "lookup", "inspect", "describe", "info", "stat", "view", "fetch",
	} {
		if lower == verb || strings.HasPrefix(lower, verb+"_") || strings.Contains(lower, "_"+verb) {
			return "read", fmt.Sprintf("tool name %q indicates read-only query", t.Name)
		}
	}
	return "write", "no read-only hint or read verb; defaulting conservatively to write"
}
