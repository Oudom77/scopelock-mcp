package profile_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
	"scopelock-mcp/internal/toolcontract"
)

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

func TestClassifySchemaKeyword(t *testing.T) {
	want := map[string]profile.SchemaKeywordClass{
		// Descriptive
		"$schema":     profile.KeywordDescriptive,
		"title":       profile.KeywordDescriptive,
		"description": profile.KeywordDescriptive,
		"format":      profile.KeywordDescriptive,
		"examples":    profile.KeywordDescriptive,
		"$comment":    profile.KeywordDescriptive,
		// Validating
		"type":                 profile.KeywordValidating,
		"properties":           profile.KeywordValidating,
		"items":                profile.KeywordValidating,
		"required":             profile.KeywordValidating,
		"additionalProperties": profile.KeywordValidating,
		"enum":                 profile.KeywordValidating,
		"minimum":              profile.KeywordValidating,
		"maximum":              profile.KeywordValidating,
		"exclusiveMinimum":     profile.KeywordValidating,
		"exclusiveMaximum":     profile.KeywordValidating,
		"minLength":            profile.KeywordValidating,
		"maxLength":            profile.KeywordValidating,
		"minItems":             profile.KeywordValidating,
		"maxItems":             profile.KeywordValidating,
		// Default
		"default": profile.KeywordDefault,
		// Unsupported (explicit and unlisted)
		"anyOf":          profile.KeywordUnsupported,
		"oneOf":          profile.KeywordUnsupported,
		"allOf":          profile.KeywordUnsupported,
		"$ref":           profile.KeywordUnsupported,
		"pattern":        profile.KeywordUnsupported,
		"const":          profile.KeywordUnsupported,
		"multipleOf":     profile.KeywordUnsupported,
		"completelyNewK": profile.KeywordUnsupported,
	}
	for kw, wantClass := range want {
		if got := profile.ClassifySchemaKeyword(kw); got != wantClass {
			t.Errorf("ClassifySchemaKeyword(%q) = %q, want %q", kw, got, wantClass)
		}
	}
}

func TestSchemaDescriptiveKeywordsAllNestingLevels(t *testing.T) {
	p := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "desc_test"},
		Contract:       "sha256:" + strings.Repeat("a", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"ports": {Bind: "constrained", Primitive: "int_set", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Desc test", Fields: []string{"ports"}},
	}

	validDesc := map[string]any{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"title":       "Ports",
		"description": "List of ports",
		"format":      "custom",
		"examples":    []any{[]any{80, 443}},
		"$comment":    "internal note",
	}

	// Accepted at root, property, nested items, and nested object property levels.
	schema := map[string]any{
		"$schema":     validDesc["$schema"],
		"title":       "Root",
		"description": "Root desc",
		"format":      "obj",
		"examples":    []any{map[string]any{"ports": []any{80}}},
		"$comment":    "root comment",
		"type":        "object",
		"properties": map[string]any{
			"ports": map[string]any{
				"$schema":     validDesc["$schema"],
				"title":       validDesc["title"],
				"description": validDesc["description"],
				"format":      validDesc["format"],
				"examples":    validDesc["examples"],
				"$comment":    validDesc["$comment"],
				"type":        "array",
				"items": map[string]any{
					"$schema":     validDesc["$schema"],
					"title":       "PortItem",
					"description": "Single port",
					"format":      "int32",
					"examples":    []any{80},
					"$comment":    "item comment",
					"type":        "object",
					"properties": map[string]any{
						"nested": map[string]any{
							"$schema":     validDesc["$schema"],
							"title":       "Nested",
							"description": "Nested desc",
							"format":      "plain",
							"examples":    []any{},
							"$comment":    "nested comment",
							"type":        "integer",
						},
					},
				},
			},
		},
		"required": []any{"ports"},
	}
	if err := p.ValidateAgainstSchema(schema); err != nil {
		t.Fatalf("descriptive keywords at all nesting levels should pass: %v", err)
	}

	// Wrong types for descriptive keywords must fail at every nesting level.
	badDesc := map[string]any{
		"$schema":     123,
		"title":       true,
		"description": []any{"nope"},
		"format":      42,
		"examples":    "not-an-array",
		"$comment":    map[string]any{"a": 1},
	}
	for kw, badVal := range badDesc {
		levels := map[string]map[string]any{
			"root": {
				"type":       "object",
				kw:           badVal,
				"properties": map[string]any{"ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}},
				"required":   []any{"ports"},
			},
			"property": {
				"type": "object",
				"properties": map[string]any{
					"ports": map[string]any{"type": "array", kw: badVal, "items": map[string]any{"type": "integer"}},
				},
				"required": []any{"ports"},
			},
			"items": {
				"type": "object",
				"properties": map[string]any{
					"ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer", kw: badVal}},
				},
				"required": []any{"ports"},
			},
			"nested_property": {
				"type": "object",
				"properties": map[string]any{
					"ports": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type":       "object",
							"properties": map[string]any{"nested": map[string]any{"type": "integer", kw: badVal}},
						},
					},
				},
				"required": []any{"ports"},
			},
		}
		for lvl, s := range levels {
			if err := p.ValidateAgainstSchema(s); err == nil {
				t.Errorf("invalid %s type at %s must fail", kw, lvl)
			}
		}
	}
}

func TestSchemaValidatingIntegerBounds(t *testing.T) {
	makeProfile := func(minV, maxV int64) *profile.Profile {
		return &profile.Profile{
			ProfileVersion: 1,
			Tool:           profile.ToolRef{Upstream: "lab", Name: "int_bounds"},
			Contract:       "sha256:" + strings.Repeat("a", 64),
			Effect:         "read",
			Arguments: map[string]profile.ArgSpec{
				"id":    {Bind: "constrained", Primitive: "id_set", Required: true},
				"count": {Bind: "passthrough", Type: "int", Min: int64Ptr(minV), Max: int64Ptr(maxV)},
				"skip":  {Bind: "forbidden"},
			},
			Composites: map[string]profile.CompositeSpec{},
			Output:     profile.OutputSpec{MaxBytes: 1024},
			Card:       profile.CardSpec{Verb: "Test ints", Fields: []string{"id"}},
		}
	}

	makeSchema := func(countProp string) json.RawMessage {
		return json.RawMessage(`{
			"type": "object",
			"properties": {
				"id": {"type": "string"},
				"count": ` + countProp + `,
				"skip": {"type": "integer", "minimum": -99999999999999999, "maximum": 99999999999999999}
			},
			"required": ["id"]
		}`)
	}

	// Accepted cases: profile bounds at least as strict as schema bounds.
	accepted := []struct {
		name      string
		minV      int64
		maxV      int64
		countProp string
	}{
		{"schema maximum weaker than profile", 0, 100, `{"type":"integer","minimum":0,"maximum":9007199254740991}`},
		{"schema maximum equal to profile", 1, 100, `{"type":"integer","minimum":1,"maximum":100}`},
		{"schema minimum weaker than profile", 5, 50, `{"type":"integer","minimum":0,"maximum":100}`},
		{"exclusiveMinimum satisfied", 1, 100, `{"type":"integer","exclusiveMinimum":0,"maximum":100}`},
		{"exclusiveMaximum satisfied", 1, 99, `{"type":"integer","minimum":1,"exclusiveMaximum":100}`},
		{"both inclusive and exclusive satisfied", 10, 20, `{"type":"integer","minimum":5,"exclusiveMinimum":9,"maximum":25,"exclusiveMaximum":21}`},
		{"exact safe integer boundaries", profile.MinSafeInt, profile.MaxSafeInt, `{"type":"integer","minimum":-9007199254740991,"maximum":9007199254740991}`},
		{"only minimum in schema", 1, 500, `{"type":"integer","minimum":1}`},
	}
	for _, tc := range accepted {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			p := makeProfile(tc.minV, tc.maxV)
			if err := p.ValidateAgainstSchema(makeSchema(tc.countProp)); err != nil {
				t.Fatalf("expected accept, got %v", err)
			}
		})
	}

	// Refused cases: profile weaker than schema, unsafe integer bounds, wrong types.
	refused := []struct {
		name      string
		minV      int64
		maxV      int64
		countProp string
	}{
		{"schema maximum stricter than profile", 0, 101, `{"type":"integer","minimum":0,"maximum":100}`},
		{"schema minimum stricter than profile", 0, 100, `{"type":"integer","minimum":1,"maximum":100}`},
		{"exclusiveMinimum violated at boundary", 0, 100, `{"type":"integer","exclusiveMinimum":0,"maximum":100}`},
		{"exclusiveMaximum violated at boundary", 1, 100, `{"type":"integer","minimum":1,"exclusiveMaximum":100}`},
		{"exclusiveMinimum at MaxSafeInt impossible", profile.MaxSafeInt, profile.MaxSafeInt, `{"type":"integer","exclusiveMinimum":9007199254740991}`},
		{"exclusiveMaximum at MinSafeInt impossible", profile.MinSafeInt, profile.MinSafeInt, `{"type":"integer","exclusiveMaximum":-9007199254740991}`},
		{"schema maximum above 2^53-1", 0, 100, `{"type":"integer","maximum":9007199254740992}`},
		{"schema maximum 2^53+1 no float rounding", 0, 100, `{"type":"integer","maximum":9007199254740993}`},
		{"schema minimum below -(2^53-1)", 0, 100, `{"type":"integer","minimum":-9007199254740992}`},
		{"schema bound scientific notation", 0, 100, `{"type":"integer","maximum":1e16}`},
		{"schema bound float fraction", 0, 100, `{"type":"integer","minimum":1.5}`},
		{"schema bound float integer literal", 0, 100, `{"type":"integer","minimum":1.0}`},
		{"schema bound boolean (draft-04)", 0, 100, `{"type":"integer","exclusiveMinimum":true}`},
		{"schema bound string", 0, 100, `{"type":"integer","maximum":"100"}`},
		{"schema type number rejected", 0, 100, `{"type":"number","minimum":0,"maximum":100}`},
		{"schema type missing rejected", 0, 100, `{"minimum":0,"maximum":100}`},
		{"profile max above 2^53-1", 0, profile.MaxSafeInt + 1, `{"type":"integer"}`},
		{"profile min below -(2^53-1)", profile.MinSafeInt - 1, 0, `{"type":"integer"}`},
	}
	for _, tc := range refused {
		t.Run("refuse/"+tc.name, func(t *testing.T) {
			p := makeProfile(tc.minV, tc.maxV)
			if err := p.ValidateAgainstSchema(makeSchema(tc.countProp)); err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
		})
	}

	// Refused at root, nested items, nested properties, and non-passthrough-int properties.
	for _, kw := range []string{"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"} {
		p := makeProfile(1, 10)
		// Root level
		if err := p.ValidateAgainstSchema(json.RawMessage(`{"type":"object","` + kw + `":1,"properties":{"id":{"type":"string"},"count":{"type":"integer"},"skip":{"type":"string"}},"required":["id"]}`)); err == nil {
			t.Errorf("root-level %q must be refused", kw)
		}
		// Constrained string property
		if err := p.ValidateAgainstSchema(json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","` + kw + `":1},"count":{"type":"integer"},"skip":{"type":"string"}},"required":["id"]}`)); err == nil {
			t.Errorf("constrained property %q must be refused", kw)
		}
		// Nested items & nested properties
		pArr := &profile.Profile{
			ProfileVersion: 1,
			Tool:           profile.ToolRef{Upstream: "lab", Name: "arr"},
			Contract:       "sha256:" + strings.Repeat("a", 64),
			Effect:         "read",
			Arguments:      map[string]profile.ArgSpec{"ports": {Bind: "constrained", Primitive: "int_set", Required: true}},
			Composites:     map[string]profile.CompositeSpec{},
			Output:         profile.OutputSpec{MaxBytes: 1024},
			Card:           profile.CardSpec{Verb: "Arr", Fields: []string{"ports"}},
		}
		if err := pArr.ValidateAgainstSchema(json.RawMessage(`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer","` + kw + `":1}}},"required":["ports"]}`)); err == nil {
			t.Errorf("items-level %q must be refused", kw)
		}
		if err := pArr.ValidateAgainstSchema(json.RawMessage(`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"object","properties":{"x":{"type":"integer","` + kw + `":1}}}}},"required":["ports"]}`)); err == nil {
			t.Errorf("nested property %q must be refused", kw)
		}
		// Scalar constrained int_set (must contain unsupported keyword error)
		pScalar := &profile.Profile{
			ProfileVersion: 1,
			Tool:           profile.ToolRef{Upstream: "lab", Name: "scalar"},
			Contract:       "sha256:" + strings.Repeat("a", 64),
			Effect:         "read",
			Arguments:      map[string]profile.ArgSpec{"port": {Bind: "constrained", Primitive: "int_set", Type: "int", Required: true}},
			Composites:     map[string]profile.CompositeSpec{},
			Output:         profile.OutputSpec{MaxBytes: 1024},
			Card:           profile.CardSpec{Verb: "Scalar", Fields: []string{"port"}},
		}
		err := pScalar.ValidateAgainstSchema(json.RawMessage(`{"type":"object","properties":{"port":{"type":"integer","` + kw + `":100}},"required":["port"]}`))
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("unsupported inputSchema keyword %q", kw)) {
			t.Errorf("constrained int_set %q: got %v, want unsupported keyword error", kw, err)
		}
	}
}

func TestSchemaValidatingMaxLength(t *testing.T) {
	makeProfile := func(maxLen int) *profile.Profile {
		return &profile.Profile{
			ProfileVersion: 1,
			Tool:           profile.ToolRef{Upstream: "lab", Name: "len_test"},
			Contract:       "sha256:" + strings.Repeat("a", 64),
			Effect:         "read",
			Arguments: map[string]profile.ArgSpec{
				"id":   {Bind: "constrained", Primitive: "id_set", Required: true},
				"note": {Bind: "passthrough", Type: "string", MaxLen: intPtr(maxLen)},
				"skip": {Bind: "forbidden"},
			},
			Composites: map[string]profile.CompositeSpec{},
			Output:     profile.OutputSpec{MaxBytes: 1024},
			Card:       profile.CardSpec{Verb: "Len test", Fields: []string{"id"}},
		}
	}

	// Profile stricter or equal -> accepted (including inside forbidden property).
	for _, s := range []string{
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":100},"skip":{"type":"string","maxLength":0}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":64},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":9007199254740991},"skip":{"type":"string"}},"required":["id"]}`,
	} {
		if err := makeProfile(64).ValidateAgainstSchema(json.RawMessage(s)); err != nil {
			t.Errorf("expected accept for %s, got %v", s, err)
		}
	}

	// Profile weaker, bad value, wrong binding, wrong nesting -> refused.
	for _, s := range []string{
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":63},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":0},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":-1},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":9007199254740992},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"string","maxLength":10.5},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string","maxLength":64},"note":{"type":"string"},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","maxLength":64,"properties":{"id":{"type":"string"},"note":{"type":"string"},"skip":{"type":"string"}},"required":["id"]}`,
		`{"type":"object","properties":{"id":{"type":"string"},"note":{"type":"array","items":{"type":"string","maxLength":64}},"skip":{"type":"string"}},"required":["id"]}`,
	} {
		if err := makeProfile(64).ValidateAgainstSchema(json.RawMessage(s)); err == nil {
			t.Errorf("expected refusal for %s", s)
		}
	}
}

func TestSchemaValidatingEnum(t *testing.T) {
	// Constrained enum: subset/equal accepted, superset refused.
	pConstrained := func(vals []string) *profile.Profile {
		return &profile.Profile{
			ProfileVersion: 1,
			Tool:           profile.ToolRef{Upstream: "lab", Name: "enum_c"},
			Contract:       "sha256:" + strings.Repeat("a", 64),
			Effect:         "read",
			Arguments: map[string]profile.ArgSpec{
				"mode": {Bind: "constrained", Primitive: "enum", Required: true, Enum: vals},
				"skip": {Bind: "forbidden"},
			},
			Composites: map[string]profile.CompositeSpec{},
			Output:     profile.OutputSpec{MaxBytes: 1024},
			Card:       profile.CardSpec{Verb: "Enum", Fields: []string{"mode"}},
		}
	}
	enumSchema := json.RawMessage(`{"type":"object","properties":{"mode":{"type":"string","enum":["fast","slow"]},"skip":{"enum":[1,2,3]}},"required":["mode"]}`)
	if err := pConstrained([]string{"fast"}).ValidateAgainstSchema(enumSchema); err != nil {
		t.Fatalf("subset constrained enum should pass: %v", err)
	}
	if err := pConstrained([]string{"fast", "slow"}).ValidateAgainstSchema(enumSchema); err != nil {
		t.Fatalf("equal constrained enum should pass: %v", err)
	}
	if err := pConstrained([]string{"fast", "other"}).ValidateAgainstSchema(enumSchema); err == nil {
		t.Fatal("superset constrained enum must fail")
	}

	// Passthrough string enum: non-empty subset accepted, empty or superset refused.
	pPass := func(vals []string) *profile.Profile {
		return &profile.Profile{
			ProfileVersion: 1,
			Tool:           profile.ToolRef{Upstream: "lab", Name: "enum_p"},
			Contract:       "sha256:" + strings.Repeat("a", 64),
			Effect:         "read",
			Arguments: map[string]profile.ArgSpec{
				"id":   {Bind: "constrained", Primitive: "id_set", Required: true},
				"sort": {Bind: "passthrough", Type: "string", MaxLen: intPtr(16), Enum: vals},
			},
			Composites: map[string]profile.CompositeSpec{},
			Output:     profile.OutputSpec{MaxBytes: 1024},
			Card:       profile.CardSpec{Verb: "Sort", Fields: []string{"id"}},
		}
	}
	passSchema := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"},"sort":{"type":"string","enum":["name","size"]}},"required":["id"]}`)
	if err := pPass([]string{"name"}).ValidateAgainstSchema(passSchema); err != nil {
		t.Fatalf("subset passthrough enum should pass: %v", err)
	}
	if err := pPass(nil).ValidateAgainstSchema(passSchema); err == nil {
		t.Fatal("passthrough string without enum must fail when schema has enum")
	}
	if err := pPass([]string{"name", "date"}).ValidateAgainstSchema(passSchema); err == nil {
		t.Fatal("passthrough string enum weaker than schema must fail")
	}

	// Refused on exact constrained primitive, root level, nested items, nested properties.
	pExact := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "enum_bad"},
		Contract:       "sha256:" + strings.Repeat("a", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"mode": {Bind: "constrained", Primitive: "exact", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Exact", Fields: []string{"mode"}},
	}
	for _, s := range []string{
		`{"type":"object","properties":{"mode":{"type":"string","enum":["a","b"]}},"required":["mode"]}`,
		`{"type":"object","enum":["a"],"properties":{"mode":{"type":"string"}},"required":["mode"]}`,
		`{"type":"object","properties":{"mode":{"type":"array","items":{"type":"string","enum":["a"]}}},"required":["mode"]}`,
		`{"type":"object","properties":{"mode":{"type":"object","properties":{"x":{"type":"string","enum":["a"]}}}},"required":["mode"]}`,
	} {
		if err := pExact.ValidateAgainstSchema(json.RawMessage(s)); err == nil {
			t.Errorf("expected enum refusal for %s", s)
		}
	}
}

func TestSchemaValidatingMinMaxItems(t *testing.T) {
	pArray := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "items_test"},
		Contract:       "sha256:" + strings.Repeat("a", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"ports": {Bind: "constrained", Primitive: "int_set", Required: true},
			"skip":  {Bind: "forbidden"},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Scan", Fields: []string{"ports"}},
	}

	// Accepted: int_set enforces len in [1, 64], so minItems <= 1 and maxItems >= 64 pass.
	for _, s := range []string{
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer"},"minItems":0,"maxItems":64},"skip":{"type":"array","minItems":10,"maxItems":2}},"required":["ports"]}`,
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer"},"minItems":1,"maxItems":100},"skip":{"type":"string"}},"required":["ports"]}`,
		`{"type":"object","properties":{"ports":{"type":["array","null"],"items":{"type":"integer"},"minItems":1,"maxItems":9007199254740991},"skip":{"type":"string"}},"required":["ports"]}`,
	} {
		if err := pArray.ValidateAgainstSchema(json.RawMessage(s)); err != nil {
			t.Errorf("expected accept for %s, got %v", s, err)
		}
	}

	// Verify int_set actually enforces [1, 64] at Extract time.
	verified, _ := profiletest.MustVerify(t, *pArray, json.RawMessage(`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer"},"minItems":1,"maxItems":64},"skip":{"type":"string"}},"required":["ports"]}`))
	if _, err := verified.Extract(json.RawMessage(`{"ports":[]}`)); err == nil {
		t.Fatal("int_set must reject empty array")
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = strconv.Itoa(i + 1)
	}
	if _, err := verified.Extract(json.RawMessage(`{"ports":[` + strings.Join(many, ",") + `]}`)); err == nil {
		t.Fatal("int_set must reject >64 items")
	}

	// Refused: schema stricter than int_set [1, 64], bad values, wrong nesting, wrong binding.
	for _, s := range []string{
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer"},"minItems":2},"skip":{"type":"string"}},"required":["ports"]}`,
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer"},"maxItems":63},"skip":{"type":"string"}},"required":["ports"]}`,
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer"},"minItems":-1},"skip":{"type":"string"}},"required":["ports"]}`,
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"integer"},"maxItems":9007199254740992},"skip":{"type":"string"}},"required":["ports"]}`,
		`{"type":"object","minItems":1,"properties":{"ports":{"type":"array","items":{"type":"integer"}},"skip":{"type":"string"}},"required":["ports"]}`,
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"array","items":{"type":"integer"},"minItems":1}},"skip":{"type":"string"}},"required":["ports"]}`,
		`{"type":"object","properties":{"ports":{"type":"array","items":{"type":"object","properties":{"nested":{"type":"array","minItems":1}}}},"skip":{"type":"string"}},"required":["ports"]}`,
	} {
		if err := pArray.ValidateAgainstSchema(json.RawMessage(s)); err == nil {
			t.Errorf("expected minItems/maxItems refusal for %s", s)
		}
	}

	// Refused on non-int_set array property.
	pOther := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "non_intset"},
		Contract:       "sha256:" + strings.Repeat("a", 64),
		Effect:         "read",
		Arguments:      map[string]profile.ArgSpec{"paths": {Bind: "constrained", Primitive: "path_prefix", Required: true}},
		Composites:     map[string]profile.CompositeSpec{},
		Output:         profile.OutputSpec{MaxBytes: 1024},
		Card:           profile.CardSpec{Verb: "Paths", Fields: []string{"paths"}},
	}
	if err := pOther.ValidateAgainstSchema(json.RawMessage(`{"type":"object","properties":{"paths":{"type":"array","items":{"type":"string"},"minItems":1}},"required":["paths"]}`)); err == nil {
		t.Fatal("minItems on non-int_set property must be refused")
	}
}

func TestSchemaDefaultKeyword(t *testing.T) {
	// Optional constrained argument (git_ref with required=false) MUST be refused if schema has default.
	schemaWithRefDefault := json.RawMessage(`{
		"type": "object",
		"properties": {
			"path": {"type": "string"},
			"ref": {"type": "string", "default": "refs/heads/main"},
			"limit": {"type": "integer", "minimum": 1, "default": 10},
			"flag": {"type": "boolean", "default": false}
		},
		"required": ["path"]
	}`)
	pOptionalRef := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "git", Name: "show"},
		Contract:       "sha256:" + strings.Repeat("a", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":  {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"ref":   {Bind: "constrained", Primitive: "git_ref", Required: false},
			"limit": {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(100)},
			"flag":  {Bind: "passthrough", Type: "bool"},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Show", Fields: []string{"path", "ref"}},
	}
	if err := pOptionalRef.ValidateAgainstSchema(schemaWithRefDefault); err == nil {
		t.Fatal("optional constrained argument with schema default must be refused")
	}

	// Making constrained argument required=true makes the schema loadable;
	// optional passthrough arguments with default remain allowed and never filled in.
	pRequiredRef := pOptionalRef.Clone()
	refSpec := pRequiredRef.Arguments["ref"]
	refSpec.Required = true
	pRequiredRef.Arguments["ref"] = refSpec

	verified, _ := profiletest.MustVerify(t, *pRequiredRef, schemaWithRefDefault)

	// Absent default-bearing passthrough fields stay absent in forwarded JSON.
	ext, err := verified.Extract(json.RawMessage(`{"path":"docs/a.md","ref":"refs/heads/main"}`))
	if err != nil {
		t.Fatalf("Extract with omitted default-bearing passthroughs failed: %v", err)
	}
	if _, ok := ext.Forward["limit"]; ok {
		t.Fatal("gateway must never fill in schema default for limit")
	}
	if _, ok := ext.Forward["flag"]; ok {
		t.Fatal("gateway must never fill in schema default for flag")
	}
	if got, want := string(ext.CanonicalJSON), `{"path":"docs/a.md","ref":"refs/heads/main"}`; got != want {
		t.Fatalf("CanonicalJSON = %s, want %s", got, want)
	}
	// Sending null for default-bearing optional passthrough must be rejected.
	if _, err := verified.Extract(json.RawMessage(`{"path":"docs/a.md","ref":"refs/heads/main","limit":null}`)); err == nil {
		t.Fatal("null for default-bearing int passthrough must be rejected")
	}
	if _, err := verified.Extract(json.RawMessage(`{"path":"docs/a.md","ref":"refs/heads/main","flag":null}`)); err == nil {
		t.Fatal("null for default-bearing bool passthrough must be rejected")
	}
}

func TestSchemaMinLengthOnConstrainedStrings(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"s":{"type":"string","minLength":2}},"required":["s"]}`)
	p := profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "length"},
		Effect:         "read",
		Arguments:      map[string]profile.ArgSpec{"s": {Bind: "constrained", Primitive: "exact", Required: true}},
		Output:         profile.OutputSpec{MaxBytes: 1024},
		Card:           profile.CardSpec{Verb: "Read", Fields: []string{"s"}},
	}
	verified, _ := profiletest.MustVerify(t, p, schema)
	cloned := verified.Clone()
	if _, err := cloned.Extract(json.RawMessage(`{"s":"éa"}`)); err != nil {
		t.Fatalf("two characters should be accepted: %v", err)
	}
	if _, err := cloned.Extract(json.RawMessage(`{"s":"é"}`)); err == nil || !strings.Contains(err.Error(), "minLength") {
		t.Fatalf("one character should violate minLength: %v", err)
	}
	for _, invalid := range []string{"-1", "1.5", `"2"`} {
		bad := strings.Replace(string(schema), `"minLength":2`, `"minLength":`+invalid, 1)
		if err := verified.ValidateAgainstSchema(json.RawMessage(bad)); err == nil || !strings.Contains(err.Error(), "minLength") {
			t.Errorf("invalid minLength %s should be rejected: %v", invalid, err)
		}
	}
	p.Contract = verified.Contract
	p.Arguments["s"] = profile.ArgSpec{Bind: "passthrough", Type: "string", MaxLen: intPtr(10), Required: true}
	p.Card.Fields = []string{}
	if err := p.ValidateAgainstSchema(schema); err == nil || !strings.Contains(err.Error(), "minLength") {
		t.Fatalf("minLength on passthrough should be rejected: %v", err)
	}
}

func TestSchemaUnsupportedKeywordsAndForbiddenException(t *testing.T) {
	p := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "unsup"},
		Contract:       "sha256:" + strings.Repeat("a", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"ports":   {Bind: "constrained", Primitive: "int_set", Required: true},
			"blocked": {Bind: "forbidden"},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Unsup", Fields: []string{"ports"}},
	}

	unsupported := map[string]any{
		"anyOf":      []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}},
		"oneOf":      []any{map[string]any{"type": "string"}},
		"allOf":      []any{map[string]any{"type": "string"}},
		"$ref":       "#/$defs/foo",
		"pattern":    "^[a-z]+$",
		"const":      "fixed",
		"minLength":  1,
		"multipleOf": 2,
		"unknownKw":  true,
	}

	for kw, val := range unsupported {
		// Refused at root, non-forbidden property, nested items, nested properties.
		levels := map[string]map[string]any{
			"root": {
				"type": "object",
				kw:     val,
				"properties": map[string]any{
					"ports":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
					"blocked": map[string]any{"type": "string"},
				},
				"required": []any{"ports"},
			},
			"property": {
				"type": "object",
				"properties": map[string]any{
					"ports":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, kw: val},
					"blocked": map[string]any{"type": "string"},
				},
				"required": []any{"ports"},
			},
			"items": {
				"type": "object",
				"properties": map[string]any{
					"ports":   map[string]any{"type": "array", "items": map[string]any{"type": "integer", kw: val}},
					"blocked": map[string]any{"type": "string"},
				},
				"required": []any{"ports"},
			},
			"nested_property": {
				"type": "object",
				"properties": map[string]any{
					"ports": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type":       "object",
							"properties": map[string]any{"x": map[string]any{"type": "integer", kw: val}},
						},
					},
					"blocked": map[string]any{"type": "string"},
				},
				"required": []any{"ports"},
			},
		}
		for lvl, s := range levels {
			if err := p.ValidateAgainstSchema(s); err == nil {
				t.Errorf("unsupported keyword %q at %s must be refused", kw, lvl)
			}
		}

		// ACCEPTED inside a forbidden property (direct and nested).
		forbiddenDirect := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ports":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
				"blocked": map[string]any{kw: val, "default": nil},
			},
			"required": []any{"ports"},
		}
		if err := p.ValidateAgainstSchema(forbiddenDirect); err != nil {
			t.Errorf("unsupported keyword %q inside forbidden property should be accepted: %v", kw, err)
		}

		forbiddenNested := map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
				"blocked": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"deep": map[string]any{kw: val},
					},
				},
			},
			"required": []any{"ports"},
		}
		if err := p.ValidateAgainstSchema(forbiddenNested); err != nil {
			t.Errorf("nested unsupported keyword %q inside forbidden property should be accepted: %v", kw, err)
		}
	}

	// Verify Extract always rejects any call that includes the forbidden property.
	verified, _ := profiletest.MustVerify(t, *p, map[string]any{
		"type": "object",
		"properties": map[string]any{
			"ports":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"blocked": map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}, "default": nil},
		},
		"required": []any{"ports"},
	})
	if _, err := verified.Extract(json.RawMessage(`{"ports":[80],"blocked":"2026-01-01"}`)); err == nil {
		t.Fatal("Extract must reject call with forbidden property")
	}
	if _, err := verified.Extract(json.RawMessage(`{"ports":[80],"blocked":null}`)); err == nil {
		t.Fatal("Extract must reject call with null forbidden property")
	}
	if _, err := verified.Extract(json.RawMessage(`{"ports":[80]}`)); err != nil {
		t.Fatalf("Extract omitting forbidden property failed: %v", err)
	}
}

type targetFixture struct {
	name           string
	fixtureFile    string
	profile        profile.Profile
	defaultBearers []string // top-level properties whose schema declares "default"
}

func targetToolFixtures() []targetFixture {
	return []targetFixture{
		{
			name:        "filesystem/read_text_file",
			fixtureFile: "filesystem_read_text_file.json",
			profile: profile.Profile{
				ProfileVersion: 1,
				Tool:           profile.ToolRef{Upstream: "filesystem", Name: "read_text_file"},
				Effect:         "read",
				Arguments: map[string]profile.ArgSpec{
					"path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
					"head": {Bind: "passthrough", Type: "int", Min: int64Ptr(0), Max: int64Ptr(10000)},
					"tail": {Bind: "passthrough", Type: "int", Min: int64Ptr(0), Max: int64Ptr(10000)},
				},
				Composites: map[string]profile.CompositeSpec{},
				Output:     profile.OutputSpec{MaxBytes: 262144},
				Card:       profile.CardSpec{Verb: "Read text file", Fields: []string{"path"}},
			},
		},
		{
			name:        "filesystem/list_directory",
			fixtureFile: "filesystem_list_directory.json",
			profile: profile.Profile{
				ProfileVersion: 1,
				Tool:           profile.ToolRef{Upstream: "filesystem", Name: "list_directory"},
				Effect:         "read",
				Arguments: map[string]profile.ArgSpec{
					"path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
				},
				Composites: map[string]profile.CompositeSpec{},
				Output:     profile.OutputSpec{MaxBytes: 65536},
				Card:       profile.CardSpec{Verb: "List directory", Fields: []string{"path"}},
			},
		},
		{
			name:        "filesystem/write_file",
			fixtureFile: "filesystem_write_file.json",
			profile: profile.Profile{
				ProfileVersion: 1,
				Tool:           profile.ToolRef{Upstream: "filesystem", Name: "write_file"},
				Effect:         "write",
				Arguments: map[string]profile.ArgSpec{
					"path":    {Bind: "constrained", Primitive: "path_prefix", Required: true},
					"content": {Bind: "passthrough", Type: "string", Required: true, MaxLen: intPtr(65536)},
				},
				Composites: map[string]profile.CompositeSpec{},
				Output:     profile.OutputSpec{MaxBytes: 65536},
				Card:       profile.CardSpec{Verb: "Write file", Fields: []string{"path"}},
			},
		},
		{
			name:        "git/git_log",
			fixtureFile: "git_git_log.json",
			profile: profile.Profile{
				ProfileVersion: 1,
				Tool:           profile.ToolRef{Upstream: "git", Name: "git_log"},
				Effect:         "read",
				Arguments: map[string]profile.ArgSpec{
					"repo_path":       {Bind: "constrained", Primitive: "path_prefix", Required: true},
					"max_count":       {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(100)},
					"start_timestamp": {Bind: "forbidden"},
					"end_timestamp":   {Bind: "forbidden"},
				},
				Composites: map[string]profile.CompositeSpec{},
				Output:     profile.OutputSpec{MaxBytes: 131072},
				Card:       profile.CardSpec{Verb: "Read git log", Fields: []string{"repo_path"}},
			},
			defaultBearers: []string{"max_count", "start_timestamp", "end_timestamp"},
		},
		{
			name:        "git/git_show",
			fixtureFile: "git_git_show.json",
			profile: profile.Profile{
				ProfileVersion: 1,
				Tool:           profile.ToolRef{Upstream: "git", Name: "git_show"},
				Effect:         "read",
				Arguments: map[string]profile.ArgSpec{
					"repo_path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
					"revision":  {Bind: "constrained", Primitive: "git_ref", Required: true},
				},
				Composites: map[string]profile.CompositeSpec{},
				Output:     profile.OutputSpec{MaxBytes: 262144},
				Card:       profile.CardSpec{Verb: "Show git commit", Fields: []string{"repo_path", "revision"}},
			},
		},
	}
}

func readRealMCPSchema(t *testing.T, fixtureFile string) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "real-mcp", fixtureFile))
	if err != nil {
		t.Fatalf("read fixture %s: %v", fixtureFile, err)
	}
	return json.RawMessage(raw)
}

func TestRealMCPTargetToolProfiles(t *testing.T) {
	loaded := map[string]*profile.Profile{}
	tools := map[string]*mcp.Tool{}

	for _, fx := range targetToolFixtures() {
		schemaRaw := readRealMCPSchema(t, fx.fixtureFile)
		p, tool := profiletest.MustVerify(t, fx.profile, schemaRaw)
		if !p.Verified() {
			t.Fatalf("%s: expected Verified() == true", fx.name)
		}
		loaded[fx.name] = p
		tools[fx.name] = tool
	}

	// Verify read_text_file enforces passthrough bounds and omits absent head/tail.
	rtf := loaded["filesystem/read_text_file"]
	ext, err := rtf.Extract(json.RawMessage(`{"path":"reports/audit.md"}`))
	if err != nil {
		t.Fatalf("read_text_file extract: %v", err)
	}
	if string(ext.CanonicalJSON) != `{"path":"reports/audit.md"}` {
		t.Fatalf("read_text_file CanonicalJSON = %s", ext.CanonicalJSON)
	}
	if _, err := rtf.Extract(json.RawMessage(`{"path":"reports/audit.md","head":10001}`)); err == nil {
		t.Fatal("read_text_file must reject head > profile max 10000")
	}
	if _, err := rtf.Extract(json.RawMessage(`{"path":"reports/audit.md","tail":-1}`)); err == nil {
		t.Fatal("read_text_file must reject tail < 0")
	}

	// Verify git_log never fills in default max_count=10, rejects forbidden timestamps, enforces min=1.
	glog := loaded["git/git_log"]
	ext, err = glog.Extract(json.RawMessage(`{"repo_path":"repos/app"}`))
	if err != nil {
		t.Fatalf("git_log extract: %v", err)
	}
	if string(ext.CanonicalJSON) != `{"repo_path":"repos/app"}` {
		t.Fatalf("git_log must not fill in default max_count, got %s", ext.CanonicalJSON)
	}
	if _, err := glog.Extract(json.RawMessage(`{"repo_path":"repos/app","max_count":0}`)); err == nil {
		t.Fatal("git_log must reject max_count < 1")
	}
	if _, err := glog.Extract(json.RawMessage(`{"repo_path":"repos/app","start_timestamp":"yesterday"}`)); err == nil {
		t.Fatal("git_log must reject forbidden start_timestamp")
	}
	if _, err := glog.Extract(json.RawMessage(`{"repo_path":"repos/app","end_timestamp":null}`)); err == nil {
		t.Fatal("git_log must reject null forbidden end_timestamp")
	}

	// Verify git_log refuses weaker min (0 < schema minimum 1).
	weakerLog := glog.Clone()
	mc := weakerLog.Arguments["max_count"]
	mc.Min = int64Ptr(0)
	weakerLog.Arguments["max_count"] = mc
	if err := weakerLog.ValidateAgainstSchema(tools["git/git_log"].InputSchema); err == nil {
		t.Fatal("git_log profile with min=0 must be refused against schema minimum=1")
	}

	// Verify contract pinning drift: changing a descriptive keyword in git_log's
	// schema still changes the fingerprint and causes LoadForTool to reject.
	origTool := tools["git/git_log"]
	var schemaObj map[string]any
	if err := json.Unmarshal(origTool.InputSchema.(json.RawMessage), &schemaObj); err != nil {
		t.Fatal(err)
	}
	schemaObj["title"] = "logArgumentsDrifted"
	driftedBytes, err := json.Marshal(schemaObj)
	if err != nil {
		t.Fatal(err)
	}
	driftedTool := *origTool
	driftedTool.InputSchema = json.RawMessage(driftedBytes)
	origFP, err := toolcontract.Fingerprint(origTool)
	if err != nil {
		t.Fatal(err)
	}
	driftedFP, err := toolcontract.Fingerprint(&driftedTool)
	if err != nil {
		t.Fatal(err)
	}
	if driftedFP == origFP {
		t.Fatal("Fingerprint must change when schema descriptive title changes")
	}

	profJSON, err := json.Marshal(glog)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := profile.LoadForTool("git", profJSON, &driftedTool); err == nil {
		t.Fatal("LoadForTool must reject schema with drifted descriptive title")
	}
	// Also verify changing a property description triggers drift.
	schemaObj["title"] = "logArguments"
	schemaObj["properties"].(map[string]any)["repo_path"].(map[string]any)["description"] = "Changed description"
	driftedBytes, _ = json.Marshal(schemaObj)
	driftedTool.InputSchema = json.RawMessage(driftedBytes)
	if _, err := profile.LoadForTool("git", profJSON, &driftedTool); err == nil {
		t.Fatal("LoadForTool must reject schema with drifted property description")
	}
}

func loadAllConfigToolProfiles(t *testing.T) map[string]*profile.Profile {
	t.Helper()
	out := map[string]*profile.Profile{}

	// Lab profiles verified against live mocktool server.
	scanP, artP := profiletest.LoadLabProfiles(t, "../..")
	out["configs/tools/lab/scan_tcp.json"] = scanP
	out["configs/tools/lab/read_lab_artifact.json"] = artP

	// GitHub profile verified against its pinned definition in configs/tools/github/manifest.json.
	manifestRaw, err := os.ReadFile(filepath.Join("..", "..", "configs", "tools", "github", "manifest.json"))
	if err != nil {
		t.Fatalf("read github manifest: %v", err)
	}
	var manifest struct {
		Tools map[string]struct {
			Definition *mcp.Tool `json:"definition"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatalf("unmarshal github manifest: %v", err)
	}
	ghDef := manifest.Tools["github/get_file_contents"].Definition
	if ghDef == nil {
		t.Fatal("github/get_file_contents missing from manifest.json")
	}
	ghPath := filepath.Join("..", "..", "configs", "tools", "github", "get_file_contents.json")
	ghP, err := profile.LoadFileForTool("github", ghPath, ghDef)
	if err != nil {
		t.Fatalf("LoadFileForTool(github/get_file_contents): %v", err)
	}
	out["configs/tools/github/get_file_contents.json"] = ghP

	// Real-MCP filesystem and git profiles verified against full pinned tool
	// definitions captured from the built upstream servers.
	realTools := []struct {
		upstream string
		tool     string
	}{
		{"filesystem", "read_text_file"},
		{"filesystem", "list_directory"},
		{"filesystem", "write_file"},
		{"git", "git_log"},
		{"git", "git_show"},
	}
	for _, rt := range realTools {
		defPath := filepath.Join("testdata", "real-mcp", fmt.Sprintf("%s_%s_tool.json", rt.upstream, rt.tool))
		defRaw, err := os.ReadFile(defPath)
		if err != nil {
			t.Fatalf("read pinned tool definition %s: %v", defPath, err)
		}
		var pinned struct {
			Contract   string    `json:"contract"`
			Definition *mcp.Tool `json:"definition"`
		}
		if err := json.Unmarshal(defRaw, &pinned); err != nil {
			t.Fatalf("unmarshal pinned tool definition %s: %v", defPath, err)
		}
		if pinned.Definition == nil {
			t.Fatalf("pinned tool definition %s missing definition", defPath)
		}
		fp, err := toolcontract.Fingerprint(pinned.Definition)
		if err != nil {
			t.Fatalf("fingerprint %s: %v", defPath, err)
		}
		if fp != pinned.Contract {
			t.Fatalf("pinned tool %s fingerprint mismatch: got %s, want %s", defPath, fp, pinned.Contract)
		}
		profPath := filepath.Join("..", "..", "configs", "tools", rt.upstream, rt.tool+".json")
		p, err := profile.LoadFileForTool(rt.upstream, profPath, pinned.Definition)
		if err != nil {
			t.Fatalf("LoadFileForTool(%s/%s): %v", rt.upstream, rt.tool, err)
		}
		rel := fmt.Sprintf("configs/tools/%s/%s.json", rt.upstream, rt.tool)
		out[rel] = p
	}

	// Sanity check: confirm every profile_version JSON file under configs/tools/ is covered.
	err = filepath.WalkDir(filepath.Join("..", "..", "configs", "tools"), func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || filepath.Ext(path) != ".json" {
			return walkErr
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var probe struct {
			ProfileVersion int `json:"profile_version"`
		}
		if json.Unmarshal(raw, &probe) == nil && probe.ProfileVersion > 0 {
			rel, _ := filepath.Rel(filepath.Join("..", ".."), path)
			rel = filepath.ToSlash(rel)
			if _, ok := out[rel]; !ok {
				t.Errorf("configs/tools profile %s not covered by round-trip property test", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk configs/tools: %v", err)
	}

	return out
}

// TestRoundTripFixedPointProperty verifies finding 5 across every profile in
// configs/tools/, all five real-MCP target tool profiles, and an additional
// multi-default/optional-constrained test profile:
//   - For every accepted call, re-extracting the forwarded JSON (both
//     CanonicalJSON and json.Marshal(Forward)) yields identical canonical
//     arguments, identical facts, identical presence, and identical bytes.
//   - Absent fields stay absent (defaults are never filled in).
//   - Null values for absent/optional/default-bearing/forbidden fields are
//     rejected (never coerced to absent or filled with defaults).
//   - Present default-bearing fields are forwarded byte-identical to what the
//     caller sent.
func TestRoundTripFixedPointProperty(t *testing.T) {
	type suiteEntry struct {
		name           string
		prof           *profile.Profile
		defaultBearers map[string]bool
	}
	var entries []suiteEntry

	// 1. Every profile in configs/tools/.
	cfgProfiles := loadAllConfigToolProfiles(t)
	cfgNames := make([]string, 0, len(cfgProfiles))
	for k := range cfgProfiles {
		cfgNames = append(cfgNames, k)
	}
	slices.Sort(cfgNames)
	cfgDefaultBearers := map[string]map[string]bool{
		"configs/tools/git/git_log.json": {
			"max_count":       true,
			"start_timestamp": true,
			"end_timestamp":   true,
		},
	}
	for _, k := range cfgNames {
		entries = append(entries, suiteEntry{name: k, prof: cfgProfiles[k], defaultBearers: cfgDefaultBearers[k]})
	}

	// 2. All five real-MCP target tool profiles.
	for _, fx := range targetToolFixtures() {
		p, _ := profiletest.MustVerify(t, fx.profile, readRealMCPSchema(t, fx.fixtureFile))
		db := map[string]bool{}
		for _, f := range fx.defaultBearers {
			db[f] = true
		}
		entries = append(entries, suiteEntry{name: "real-mcp/" + fx.name, prof: p, defaultBearers: db})
	}

	// 3. Additional profile exercising optional constrained git_ref (no schema
	// default), default-bearing passthrough string/int/bool/enum, and forbidden.
	extraSchema := json.RawMessage(`{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"owner": {"type": "string"},
			"repo": {"type": "string"},
			"path": {"type": "string"},
			"ref": {"type": "string"},
			"sort_by": {"type": "string", "enum": ["name", "size"], "default": "name"},
			"dry_run": {"type": "boolean", "default": false},
			"depth": {"type": "integer", "exclusiveMinimum": 0, "maximum": 9007199254740991, "default": 3},
			"note": {"type": "string", "maxLength": 128, "default": "none"},
			"banned": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": null}
		},
		"required": ["owner", "repo", "path"]
	}`)
	extraProf, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "test", Name: "defaults_and_opt"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":    {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"ref":     {Bind: "constrained", Primitive: "git_ref", Required: false},
			"sort_by": {Bind: "passthrough", Type: "string", MaxLen: intPtr(16), Enum: []string{"name", "size"}},
			"dry_run": {Bind: "passthrough", Type: "bool"},
			"depth":   {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(50)},
			"note":    {Bind: "passthrough", Type: "string", MaxLen: intPtr(64)},
			"banned":  {Bind: "forbidden"},
		},
		Composites: map[string]profile.CompositeSpec{
			"repo": {Primitive: "repo", Fields: []string{"owner", "repo"}, Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "Test defaults", Fields: []string{"repo", "path", "ref"}},
	}, extraSchema)
	entries = append(entries, suiteEntry{
		name: "synthetic/defaults_and_opt",
		prof: extraProf,
		defaultBearers: map[string]bool{
			"sort_by": true,
			"dry_run": true,
			"depth":   true,
			"note":    true,
			"banned":  true,
		},
	})

	rng := rand.New(rand.NewPCG(0x5c09e10c, 0xfeedface))

	for _, entry := range entries {
		t.Run(entry.name, func(t *testing.T) {
			const trials = 120
			acceptedCount := 0
			for i := 0; i < trials; i++ {
				callRaw, sentMembers := generateValidCall(rng, entry.prof)
				ext1, err := entry.prof.Extract(callRaw)
				if err != nil {
					t.Fatalf("trial %d: Extract(%s) failed: %v", i, callRaw, err)
				}
				acceptedCount++
				facts1, err := ext1.Facts(entry.prof)
				if err != nil {
					t.Fatalf("trial %d: Facts failed: %v", i, err)
				}

				// Parse forwarded raw members from CanonicalJSON.
				var fwdMembers map[string]json.RawMessage
				if err := json.Unmarshal(ext1.CanonicalJSON, &fwdMembers); err != nil {
					t.Fatalf("trial %d: unmarshal CanonicalJSON: %v", i, err)
				}

				// 1. Presence & byte-identity invariants for absent and default-bearing fields.
				for field, spec := range entry.prof.Arguments {
					sentVal, wasSent := sentMembers[field]
					fwdVal, wasFwd := fwdMembers[field]
					_, inForwardMap := ext1.Forward[field]
					if wasFwd != inForwardMap {
						t.Fatalf("trial %d: field %q presence mismatch between CanonicalJSON (%v) and Forward (%v)", i, field, wasFwd, inForwardMap)
					}
					if !wasSent {
						if wasFwd {
							t.Fatalf("trial %d: absent field %q was synthesized into forwarded call: %s", i, field, ext1.CanonicalJSON)
						}
						if spec.Bind == "constrained" && !ext1.Constrained[field].Absent {
							t.Fatalf("trial %d: absent constrained field %q lost Absent=true", i, field)
						}
						continue
					}
					// Present field must be forwarded.
					if !wasFwd {
						t.Fatalf("trial %d: present field %q disappeared from forwarded call", i, field)
					}
					// Default-bearing fields (passthrough) must be byte-identical to caller's token.
					if entry.defaultBearers[field] && spec.Bind == "passthrough" {
						if !bytes.Equal(bytes.TrimSpace(sentVal), bytes.TrimSpace(fwdVal)) {
							t.Fatalf("trial %d: default-bearing field %q mutated: sent=%s forwarded=%s", i, field, sentVal, fwdVal)
						}
					}
				}

				// 2. Fixed point on CanonicalJSON: Extract(ext1.CanonicalJSON) == ext1.
				ext2, err := entry.prof.Extract(ext1.CanonicalJSON)
				if err != nil {
					t.Fatalf("trial %d: round-trip Extract(CanonicalJSON=%s) failed: %v", i, ext1.CanonicalJSON, err)
				}
				facts2, err := ext2.Facts(entry.prof)
				if err != nil {
					t.Fatalf("trial %d: round-trip Facts failed: %v", i, err)
				}
				if !bytes.Equal(ext2.CanonicalJSON, ext1.CanonicalJSON) {
					t.Fatalf("trial %d: CanonicalJSON not a fixed point:\n  1: %s\n  2: %s", i, ext1.CanonicalJSON, ext2.CanonicalJSON)
				}
				if !reflect.DeepEqual(ext2.Constrained, ext1.Constrained) {
					t.Fatalf("trial %d: Constrained mismatch on round-trip:\n  1: %+v\n  2: %+v", i, ext1.Constrained, ext2.Constrained)
				}
				if !reflect.DeepEqual(ext2.Forward, ext1.Forward) {
					t.Fatalf("trial %d: Forward mismatch on round-trip:\n  1: %#v\n  2: %#v", i, ext1.Forward, ext2.Forward)
				}
				if !reflect.DeepEqual(facts2, facts1) {
					t.Fatalf("trial %d: Facts mismatch on round-trip:\n  1: %+v\n  2: %+v", i, facts1, facts2)
				}

				// 3. Fixed point on json.Marshal(ext1.Forward) (exact map handed to MCP SDK).
				fwdMapJSON, err := json.Marshal(ext1.Forward)
				if err != nil {
					t.Fatalf("trial %d: marshal Forward: %v", i, err)
				}
				ext3, err := entry.prof.Extract(fwdMapJSON)
				if err != nil {
					t.Fatalf("trial %d: round-trip Extract(Marshal(Forward)=%s) failed: %v", i, fwdMapJSON, err)
				}
				facts3, err := ext3.Facts(entry.prof)
				if err != nil {
					t.Fatalf("trial %d: round-trip Forward Facts failed: %v", i, err)
				}
				if !bytes.Equal(ext3.CanonicalJSON, ext1.CanonicalJSON) ||
					!reflect.DeepEqual(ext3.Constrained, ext1.Constrained) ||
					!reflect.DeepEqual(ext3.Forward, ext1.Forward) ||
					!reflect.DeepEqual(facts3, facts1) {
					t.Fatalf("trial %d: Marshal(Forward) round-trip diverged", i)
				}
			}
			if acceptedCount != trials {
				t.Fatalf("expected %d accepted trials, got %d", trials, acceptedCount)
			}

			// 4. Null injection: setting ANY declared field (required, optional,
			// default-bearing, or forbidden) to JSON null MUST be rejected.
			baseRaw, _ := generateValidCall(rng, entry.prof)
			var baseObj map[string]json.RawMessage
			if err := json.Unmarshal(baseRaw, &baseObj); err != nil {
				t.Fatal(err)
			}
			allFields := make([]string, 0, len(entry.prof.Arguments)+len(entry.prof.Composites)*2)
			for f := range entry.prof.Arguments {
				allFields = append(allFields, f)
			}
			for _, c := range entry.prof.Composites {
				allFields = append(allFields, c.Fields...)
			}
			slices.Sort(allFields)
			for _, field := range allFields {
				mut := make(map[string]json.RawMessage, len(baseObj)+1)
				for k, v := range baseObj {
					mut[k] = v
				}
				mut[field] = json.RawMessage("null")
				rawNull, err := json.Marshal(mut)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := entry.prof.Extract(rawNull); err == nil {
					t.Errorf("field %q = null must be rejected (raw=%s)", field, rawNull)
				}
			}

			// 5. Invalid abs_path_prefix values MUST be rejected for any
			// profile binding an abs_path_prefix field.
			invalidAbsPaths := []string{
				"",
				"/",
				"relative/path.txt",
				"/lab/evidence/",
				"/lab//evidence/auth.log",
				"/lab/evidence/../private/canary.txt",
				"/lab/./evidence/auth.log",
				"/lab/~/evidence",
				"/lab/%2e%2e/private",
				`/lab\evidence\auth.log`,
				"/lab/ leading-space",
				"/lab/trailing-space ",
				"/lab/evidence\x00auth.log",
			}
			for field, spec := range entry.prof.Arguments {
				if spec.Bind != "constrained" || spec.Primitive != "abs_path_prefix" {
					continue
				}
				for _, bad := range invalidAbsPaths {
					mut := make(map[string]json.RawMessage, len(baseObj)+1)
					for k, v := range baseObj {
						mut[k] = v
					}
					mut[field] = mustMarshalJSON(bad)
					rawBad, err := json.Marshal(mut)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := entry.prof.Extract(rawBad); err == nil {
						t.Errorf("field %q = %q must be rejected as invalid abs_path_prefix (raw=%s)", field, bad, rawBad)
					}
				}
			}
		})
	}
}

func generateValidCall(rng *rand.Rand, p *profile.Profile) (json.RawMessage, map[string]json.RawMessage) {
	members := map[string]json.RawMessage{}

	argNames := make([]string, 0, len(p.Arguments))
	for name := range p.Arguments {
		argNames = append(argNames, name)
	}
	slices.Sort(argNames)

	for _, name := range argNames {
		spec := p.Arguments[name]
		if spec.Bind == "forbidden" {
			continue
		}
		if !spec.Required && rng.IntN(2) == 0 {
			continue // omit optional field half the time
		}
		members[name] = generateValidFieldValue(rng, spec)
	}

	compNames := make([]string, 0, len(p.Composites))
	for name := range p.Composites {
		compNames = append(compNames, name)
	}
	slices.Sort(compNames)
	for _, cname := range compNames {
		cspec := p.Composites[cname]
		owners := []string{"acme", "AcMe", "org-1", "Example_Org"}
		repos := []string{"site", "My-Repo", "app.v2", "DOCS"}
		members[cspec.Fields[0]] = mustMarshalJSON(owners[rng.IntN(len(owners))])
		members[cspec.Fields[1]] = mustMarshalJSON(repos[rng.IntN(len(repos))])
	}

	// Emit object in shuffled key order with optional whitespace to test canonicalization.
	keys := make([]string, 0, len(members))
	for k := range members {
		keys = append(keys, k)
	}
	rng.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })

	var buf bytes.Buffer
	buf.WriteString("{ ")
	for i, k := range keys {
		if i > 0 {
			buf.WriteString(", ")
		}
		buf.Write(mustMarshalJSON(k))
		buf.WriteString(" : ")
		buf.Write(members[k])
	}
	buf.WriteString(" }")
	return json.RawMessage(buf.Bytes()), members
}

func generateValidFieldValue(rng *rand.Rand, spec profile.ArgSpec) json.RawMessage {
	switch spec.Bind {
	case "constrained":
		switch spec.Primitive {
		case "cidr":
			ips := []string{"192.168.56.10", "10.0.0.1", "2001:db8::1", "192.0.2.42"}
			return mustMarshalJSON(ips[rng.IntN(len(ips))])
		case "int_set":
			if spec.Type == "int" {
				ports := []int{22, 80, 443, 8080}
				return json.RawMessage(strconv.Itoa(ports[rng.IntN(len(ports))]))
			}
			pool := []int{443, 80, 22, 8080, 80, 443}
			n := 1 + rng.IntN(len(pool))
			vals := make([]int, n)
			for i := 0; i < n; i++ {
				vals[i] = pool[rng.IntN(len(pool))]
			}
			return mustMarshalJSON(vals)
		case "id_set":
			ids := []string{"auth-log-01", "a", "report_2026", "00-check"}
			return mustMarshalJSON(ids[rng.IntN(len(ids))])
		case "path_prefix":
			paths := []string{"", "docs", "docs/README.md", "reports/2026/finding-1.md", "src/a/b"}
			return mustMarshalJSON(paths[rng.IntN(len(paths))])
		case "abs_path_prefix":
			paths := []string{
				"/lab/evidence",
				"/lab/evidence/auth.log",
				"/lab/evidence/nmap-scan.txt",
				"/lab/reports/2026/finding-1.md",
				"/lab/repos/audit-target",
			}
			return mustMarshalJSON(paths[rng.IntN(len(paths))])
		case "git_ref":
			refs := []string{
				"refs/heads/main",
				"refs/tags/v1.0.0",
				"abcdef0123456789abcdef0123456789abcdef01",
				"ABCDEF0123456789ABCDEF0123456789ABCDEF01",
			}
			return mustMarshalJSON(refs[rng.IntN(len(refs))])
		case "enum":
			return mustMarshalJSON(spec.Enum[rng.IntN(len(spec.Enum))])
		case "hostname":
			hosts := []string{"a.example.org", "B.Example.ORG", "sub.svc.internal"}
			return mustMarshalJSON(hosts[rng.IntN(len(hosts))])
		case "exact":
			vals := []string{"-demo", "hello world", "v1"}
			return mustMarshalJSON(vals[rng.IntN(len(vals))])
		default:
			panic("unhandled primitive " + spec.Primitive)
		}
	case "passthrough":
		switch spec.Type {
		case "string":
			if len(spec.Enum) > 0 {
				return mustMarshalJSON(spec.Enum[rng.IntN(len(spec.Enum))])
			}
			samples := []string{"", "none", "hello world", "line1\nline2", "report: ok"}
			s := samples[rng.IntN(len(samples))]
			if len(s) > *spec.MaxLen {
				s = s[:*spec.MaxLen]
			}
			return mustMarshalJSON(s)
		case "int":
			lo, hi := *spec.Min, *spec.Max
			// Include boundary values and common defaults (e.g. 10, 3, 0, 1).
			candidates := []int64{lo, hi}
			for _, c := range []int64{0, 1, 3, 10, 42} {
				if c >= lo && c <= hi {
					candidates = append(candidates, c)
				}
			}
			if hi > lo && hi-lo < 1<<30 {
				candidates = append(candidates, lo+rng.Int64N(hi-lo+1))
			}
			return json.RawMessage(strconv.FormatInt(candidates[rng.IntN(len(candidates))], 10))
		case "bool":
			if rng.IntN(2) == 0 {
				return json.RawMessage("false")
			}
			return json.RawMessage("true")
		default:
			panic("unhandled passthrough type " + spec.Type)
		}
	default:
		panic("unhandled bind " + spec.Bind)
	}
}

func mustMarshalJSON(v any) json.RawMessage {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n"))
}
