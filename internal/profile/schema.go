package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// SchemaKeywordClass classifies an MCP tool inputSchema JSON Schema keyword.
type SchemaKeywordClass string

const (
	// KeywordDescriptive keywords have no effect on validation and are accepted
	// at any schema nesting level (after basic type checks).
	KeywordDescriptive SchemaKeywordClass = "descriptive"

	// KeywordValidating keywords constrain what the upstream accepts and must
	// be enforced by the gateway itself (with profile bounds at least as strict
	// as the schema's) or refused at load.
	KeywordValidating SchemaKeywordClass = "validating"

	// KeywordDefault marks the JSON Schema "default" keyword. Accepted only as
	// documentation: the gateway never fills defaults in, absent stays absent,
	// and a constrained argument whose schema has a default must be required.
	KeywordDefault SchemaKeywordClass = "default"

	// KeywordUnsupported keywords are refused at load everywhere except inside
	// a top-level property bound as "forbidden".
	KeywordUnsupported SchemaKeywordClass = "unsupported"
)

// MaxSafeInt and MinSafeInt bound all schema and profile integer limits to the
// exact IEEE-754 double-precision safe integer range [-(2^53-1), 2^53-1] so
// float64 JSON parsers cannot silently round bounds.
const (
	MaxSafeInt int64 = (1 << 53) - 1
	MinSafeInt int64 = -MaxSafeInt

	// intSetMinItems and intSetMaxItems mirror primitive.IntSet's enforced
	// array length bounds (1..64).
	intSetMinItems int64 = 1
	intSetMaxItems int64 = 64
)

// schemaKeywordTable is the single authoritative keyword classification table.
// Any keyword absent from this table defaults to KeywordUnsupported.
var schemaKeywordTable = map[string]SchemaKeywordClass{
	// Descriptive (no effect on validation; accepted anywhere):
	"$schema":     KeywordDescriptive,
	"title":       KeywordDescriptive,
	"description": KeywordDescriptive,
	"format":      KeywordDescriptive,
	"examples":    KeywordDescriptive,
	"$comment":    KeywordDescriptive,

	// Validating (enforced by the gateway; otherwise refused at load):
	"type":                 KeywordValidating,
	"properties":           KeywordValidating,
	"items":                KeywordValidating,
	"required":             KeywordValidating,
	"additionalProperties": KeywordValidating,
	"enum":                 KeywordValidating,
	"minimum":              KeywordValidating,
	"maximum":              KeywordValidating,
	"exclusiveMinimum":     KeywordValidating,
	"exclusiveMaximum":     KeywordValidating,
	"minLength":            KeywordValidating,
	"maxLength":            KeywordValidating,
	"minItems":             KeywordValidating,
	"maxItems":             KeywordValidating,

	// Default (documentation only; never filled in):
	"default": KeywordDefault,

	// Explicitly classified unsupported keywords (refused at load except inside
	// a property bound as forbidden; unlisted keywords also fail closed):
	"anyOf":                 KeywordUnsupported,
	"oneOf":                 KeywordUnsupported,
	"allOf":                 KeywordUnsupported,
	"$ref":                  KeywordUnsupported,
	"$dynamicRef":           KeywordUnsupported,
	"$recursiveRef":         KeywordUnsupported,
	"$defs":                 KeywordUnsupported,
	"definitions":           KeywordUnsupported,
	"pattern":               KeywordUnsupported,
	"const":                 KeywordUnsupported,
	"not":                   KeywordUnsupported,
	"if":                    KeywordUnsupported,
	"then":                  KeywordUnsupported,
	"else":                  KeywordUnsupported,
	"multipleOf":            KeywordUnsupported,
	"uniqueItems":           KeywordUnsupported,
	"contains":              KeywordUnsupported,
	"prefixItems":           KeywordUnsupported,
	"minProperties":         KeywordUnsupported,
	"maxProperties":         KeywordUnsupported,
	"propertyNames":         KeywordUnsupported,
	"patternProperties":     KeywordUnsupported,
	"dependencies":          KeywordUnsupported,
	"dependentRequired":     KeywordUnsupported,
	"dependentSchemas":      KeywordUnsupported,
	"unevaluatedProperties": KeywordUnsupported,
	"unevaluatedItems":      KeywordUnsupported,
}

// ClassifySchemaKeyword returns the ScopeLock classification for a JSON Schema
// keyword. Any unlisted keyword defaults to KeywordUnsupported.
func ClassifySchemaKeyword(keyword string) SchemaKeywordClass {
	if class, ok := schemaKeywordTable[keyword]; ok {
		return class
	}
	return KeywordUnsupported
}

type schemaLevel int

const (
	schemaLevelRoot schemaLevel = iota
	schemaLevelProperty
	schemaLevelNested
)

type propBinding struct {
	kind      string // "constrained", "passthrough", "forbidden", "composite"
	spec      ArgSpec
	composite CompositeSpec
}

type schemaContext struct {
	level         schemaLevel
	propName      string
	binding       propBinding
	rejectDefault bool
	bindings      map[string]propBinding // populated only at schemaLevelRoot
	minLengths    map[string]int64       // optional collector for verified constraints
}

func checkSchemaObject(value any, ctx schemaContext) error {
	obj, ok := value.(map[string]any)
	if !ok {
		return errors.New("profile: expected a schema object")
	}

	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, key := range keys {
		item := obj[key]
		switch ClassifySchemaKeyword(key) {
		case KeywordDescriptive:
			if err := checkDescriptiveKeyword(key, item); err != nil {
				return err
			}
		case KeywordDefault:
			if ctx.rejectDefault {
				return fmt.Errorf("profile: constrained argument %q has schema default and must have required=true", ctx.propName)
			}
			// Accepted purely as documentation; the gateway never fills defaults in.
		case KeywordValidating:
			if err := checkValidatingKeyword(obj, key, item, ctx); err != nil {
				return err
			}
		default:
			return fmt.Errorf("profile: unsupported inputSchema keyword %q", key)
		}
	}
	return nil
}

func checkDescriptiveKeyword(key string, item any) error {
	switch key {
	case "$schema", "title", "description", "format", "$comment":
		if _, ok := item.(string); !ok {
			return fmt.Errorf("profile: %s must be a string", key)
		}
	case "examples":
		if _, ok := item.([]any); !ok {
			return errors.New("profile: examples must be a JSON array")
		}
	default:
		return fmt.Errorf("profile: unsupported inputSchema keyword %q", key)
	}
	return nil
}

func checkValidatingKeyword(obj map[string]any, key string, item any, ctx schemaContext) error {
	switch key {
	case "type":
		if err := checkSchemaType(item); err != nil {
			return err
		}
	case "properties":
		props, ok := item.(map[string]any)
		if !ok {
			return errors.New("profile: properties must be an object")
		}
		names := make([]string, 0, len(props))
		for name := range props {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			prop := props[name]
			if ctx.level == schemaLevelRoot {
				b, ok := ctx.bindings[name]
				if !ok {
					return fmt.Errorf("profile: inputSchema property %q is not bound", name)
				}
				if b.kind == "forbidden" {
					// The gateway rejects any call that includes a forbidden
					// property, so unsupported keywords inside its schema do not
					// affect what the gateway accepts.
					if _, ok := prop.(map[string]any); !ok {
						return fmt.Errorf("property %q: profile: expected a schema object", name)
					}
					continue
				}
				childCtx := schemaContext{
					level:         schemaLevelProperty,
					propName:      name,
					binding:       b,
					rejectDefault: (b.kind == "constrained" && !b.spec.Required) || (b.kind == "composite" && !b.composite.Required),
					minLengths:    ctx.minLengths,
				}
				if err := checkSchemaObject(prop, childCtx); err != nil {
					return fmt.Errorf("property %q: %w", name, err)
				}
			} else {
				childCtx := schemaContext{
					level:         schemaLevelNested,
					propName:      ctx.propName,
					rejectDefault: ctx.rejectDefault,
				}
				if err := checkSchemaObject(prop, childCtx); err != nil {
					return fmt.Errorf("property %q: %w", name, err)
				}
			}
		}
	case "items":
		if ctx.level == schemaLevelRoot {
			return fmt.Errorf("profile: unsupported inputSchema keyword %q", key)
		}
		childCtx := schemaContext{
			level:         schemaLevelNested,
			propName:      ctx.propName,
			rejectDefault: ctx.rejectDefault,
		}
		if err := checkSchemaObject(item, childCtx); err != nil {
			return fmt.Errorf("items: %w", err)
		}
	case "required":
		if _, err := validateStringList(item, key, false); err != nil {
			return err
		}
	case "additionalProperties":
		if item != false {
			return errors.New("profile: inputSchema additionalProperties must be absent or false")
		}
	case "enum":
		vals, err := validateStringList(item, key, true)
		if err != nil {
			return err
		}
		if typ, hasType := obj["type"]; hasType {
			if ts, ok := typ.(string); !ok || ts != "string" {
				return fmt.Errorf("profile: unsupported inputSchema keyword %q on non-string property", key)
			}
		}
		if ctx.level != schemaLevelProperty {
			return fmt.Errorf("profile: unsupported inputSchema keyword %q outside top-level property", key)
		}
		var profileEnum []string
		switch {
		case ctx.binding.kind == "constrained" && ctx.binding.spec.Primitive == "enum":
			profileEnum = ctx.binding.spec.Enum
		case ctx.binding.kind == "passthrough" && ctx.binding.spec.Type == "string" && len(ctx.binding.spec.Enum) > 0:
			profileEnum = ctx.binding.spec.Enum
		default:
			return fmt.Errorf("profile: unsupported inputSchema keyword %q (requires constrained enum or passthrough string enum)", key)
		}
		for _, allowed := range profileEnum {
			if !slices.Contains(vals, allowed) {
				return fmt.Errorf("profile: enum value %q is weaker than schema enum", allowed)
			}
		}
	case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
		if ctx.level != schemaLevelProperty ||
			ctx.binding.kind != "passthrough" ||
			ctx.binding.spec.Type != "int" ||
			!schemaTypeIs(obj, "integer") {
			return fmt.Errorf("profile: unsupported inputSchema keyword %q (only enforced on integer passthrough properties)", key)
		}
		v, err := parseSafeInt(key, item)
		if err != nil {
			return err
		}
		spec := ctx.binding.spec
		switch key {
		case "minimum":
			if *spec.Min < v {
				return fmt.Errorf("profile: passthrough min %d is weaker than schema minimum %d", *spec.Min, v)
			}
		case "exclusiveMinimum":
			if *spec.Min < v+1 {
				return fmt.Errorf("profile: passthrough min %d is weaker than schema exclusiveMinimum %d", *spec.Min, v)
			}
		case "maximum":
			if *spec.Max > v {
				return fmt.Errorf("profile: passthrough max %d is weaker than schema maximum %d", *spec.Max, v)
			}
		case "exclusiveMaximum":
			if *spec.Max > v-1 {
				return fmt.Errorf("profile: passthrough max %d is weaker than schema exclusiveMaximum %d", *spec.Max, v)
			}
		}
	case "minLength":
		if ctx.level != schemaLevelProperty ||
			ctx.binding.kind != "constrained" ||
			!schemaTypeIs(obj, "string") {
			return fmt.Errorf("profile: unsupported inputSchema keyword %q (only enforced on constrained string properties)", key)
		}
		v, err := parseNonNegSafeInt(key, item)
		if err != nil {
			return err
		}
		if ctx.minLengths != nil {
			ctx.minLengths[ctx.propName] = v
		}
	case "maxLength":
		if ctx.level != schemaLevelProperty ||
			ctx.binding.kind != "passthrough" ||
			ctx.binding.spec.Type != "string" ||
			!schemaTypeIs(obj, "string") {
			return fmt.Errorf("profile: unsupported inputSchema keyword %q (only enforced on string passthrough properties)", key)
		}
		v, err := parseNonNegSafeInt(key, item)
		if err != nil {
			return err
		}
		if int64(*ctx.binding.spec.MaxLen) > v {
			return fmt.Errorf("profile: passthrough max_len %d is weaker than schema maxLength %d", *ctx.binding.spec.MaxLen, v)
		}
	case "minItems", "maxItems":
		if ctx.level != schemaLevelProperty ||
			ctx.binding.kind != "constrained" ||
			ctx.binding.spec.Primitive != "int_set" ||
			ctx.binding.spec.Type != "" ||
			!schemaTypeIsArray(obj) {
			return fmt.Errorf("profile: unsupported inputSchema keyword %q (only enforced on array int_set properties)", key)
		}
		v, err := parseNonNegSafeInt(key, item)
		if err != nil {
			return err
		}
		if key == "minItems" && v > intSetMinItems {
			return fmt.Errorf("profile: int_set minimum length %d is weaker than schema minItems %d", intSetMinItems, v)
		}
		if key == "maxItems" && v < intSetMaxItems {
			return fmt.Errorf("profile: int_set maximum length %d is weaker than schema maxItems %d", intSetMaxItems, v)
		}
	default:
		return fmt.Errorf("profile: unsupported inputSchema keyword %q", key)
	}
	return nil
}

func checkSchemaType(item any) error {
	if _, ok := item.(string); ok {
		return nil
	}
	types, ok := item.([]any)
	if !ok || len(types) != 2 || !slices.Contains(types, any("array")) || !slices.Contains(types, any("null")) {
		return errors.New("profile: unsupported schema type union")
	}
	return nil
}

func schemaTypeIs(obj map[string]any, want string) bool {
	ts, ok := obj["type"].(string)
	return ok && ts == want
}

func schemaTypeIsArray(obj map[string]any) bool {
	if schemaTypeIs(obj, "array") {
		return true
	}
	types, ok := obj["type"].([]any)
	return ok && len(types) == 2 && slices.Contains(types, any("array")) && slices.Contains(types, any("null"))
}

func validateStringList(item any, key string, nonEmpty bool) ([]string, error) {
	values, ok := item.([]any)
	if !ok || (nonEmpty && len(values) == 0) {
		return nil, fmt.Errorf("profile: invalid %s list", key)
	}
	out := make([]string, len(values))
	for i, v := range values {
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("profile: %s values must be strings", key)
		}
		out[i] = s
	}
	return out, nil
}

func parseSafeInt(key string, item any) (int64, error) {
	num, ok := item.(json.Number)
	if !ok {
		return 0, fmt.Errorf("profile: %s must be an exact JSON integer", key)
	}
	ns := num.String()
	if !isStrictIntLiteral(ns) {
		return 0, fmt.Errorf("profile: %s must be an exact JSON integer, got %q", key, ns)
	}
	v, err := strconv.ParseInt(ns, 10, 64)
	if err != nil || v < MinSafeInt || v > MaxSafeInt {
		return 0, fmt.Errorf("profile: %s value %q outside safe integer range [%d,%d]", key, ns, MinSafeInt, MaxSafeInt)
	}
	return v, nil
}

func parseNonNegSafeInt(key string, item any) (int64, error) {
	v, err := parseSafeInt(key, item)
	if err != nil {
		return 0, err
	}
	if v < 0 {
		return 0, fmt.Errorf("profile: %s must be non-negative, got %d", key, v)
	}
	return v, nil
}
