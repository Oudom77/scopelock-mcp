package profile_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
	"scopelock-mcp/internal/toolcontract"
)

func TestLabProfilesMatchMockToolContractsAndSchemas(t *testing.T) {
	live := profiletest.LiveLabTools(t)
	for _, name := range []string{"scan_tcp", "read_lab_artifact"} {
		tool, ok := live[name]
		if !ok {
			t.Fatalf("mocktool did not advertise %q", name)
		}
		path := filepath.Join("..", "..", "configs", "tools", "lab", name+".json")
		p, err := profile.LoadFileForTool("lab", path, tool)
		if err != nil {
			t.Fatalf("LoadFileForTool(%s): %v", path, err)
		}
		if !p.Verified() {
			t.Fatalf("%s should be Verified() after LoadFileForTool", name)
		}
		fp, _ := toolcontract.Fingerprint(tool)
		if p.Contract != fp {
			t.Errorf("%s contract mismatch: profile=%s mocktool=%s", name, p.Contract, fp)
		}
	}

	// int_set deduplicates and forwards canonical sorted array.
	scanP, _ := profiletest.LoadLabProfiles(t, "../..")
	ext, err := scanP.Extract(json.RawMessage(`{"target":"192.168.56.110","ports":[443,80,443,22,80]}`))
	if err != nil {
		t.Fatalf("Extract scan_tcp with duplicate ports: %v", err)
	}
	if got, want := string(ext.CanonicalJSON), `{"ports":[22,80,443],"target":"192.168.56.110"}`; got != want {
		t.Fatalf("CanonicalJSON = %s, want %s", got, want)
	}
}

func TestLoadForToolFailsClosed(t *testing.T) {
	live := profiletest.LiveLabTools(t)
	scanTool := live["scan_tcp"]
	scanPath := filepath.Join("..", "..", "configs", "tools", "lab", "scan_tcp.json")

	// Nil tool rejected.
	if _, err := profile.LoadFileForTool("lab", scanPath, nil); err == nil {
		t.Fatal("LoadFileForTool(nil tool) must fail")
	}
	// F4 regression: wrong, empty, or invalid expectedUpstream rejected.
	for _, badUp := range []string{"", "other", "lab2", "BAD_UPSTREAM", "lab/sub"} {
		if _, err := profile.LoadFileForTool(badUp, scanPath, scanTool); err == nil {
			t.Errorf("LoadFileForTool(expectedUpstream=%q) must fail", badUp)
		}
	}
	// Wrong tool definition rejected.
	if _, err := profile.LoadFileForTool("lab", scanPath, live["read_lab_artifact"]); err == nil {
		t.Fatal("LoadFileForTool with wrong tool must fail")
	}
	// Contract drift (modified description) rejected.
	driftedDesc := *scanTool
	driftedDesc.Description += " injected"
	if _, err := profile.LoadFileForTool("lab", scanPath, &driftedDesc); err == nil {
		t.Fatal("LoadFileForTool with drifted description must fail")
	}
	// Unbound extra schema property (even if contract matches!) MUST fail closed.
	extraSchemaTool := &mcp.Tool{
		Name:        "scan_tcp",
		Description: "test",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target":  map[string]any{"type": "string"},
				"ports":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
				"command": map[string]any{"type": "string"},
			},
			"required": []any{"target", "ports"},
		},
	}
	extraFP, err := toolcontract.Fingerprint(extraSchemaTool)
	if err != nil {
		t.Fatal(err)
	}
	profileWithExtraFP := []byte(`{
		"profile_version": 1,
		"tool": {"upstream": "lab", "name": "scan_tcp"},
		"contract": "` + extraFP + `",
		"effect": "read",
		"arguments": {
			"target": {"bind": "constrained", "primitive": "cidr", "required": true},
			"ports":  {"bind": "constrained", "primitive": "int_set", "required": true}
		},
		"composites": {},
		"output": {"max_bytes": 65536},
		"card": {"verb": "Scan TCP ports", "fields": ["target", "ports"]}
	}`)
	if _, err := profile.LoadForTool("lab", profileWithExtraFP, extraSchemaTool); err == nil {
		t.Fatal("LoadForTool must reject profile with unbound inputSchema property even when contract matches")
	}

	// Composite source field listed in inputSchema.required when composite.required=false must fail.
	compTool := &mcp.Tool{
		Name:        "get_file",
		Description: "test",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"owner": map[string]any{"type": "string"},
				"repo":  map[string]any{"type": "string"},
			},
			"required": []any{"owner", "repo"},
		},
	}
	compFP, _ := toolcontract.Fingerprint(compTool)
	badCompJSON := []byte(`{
		"profile_version": 1,
		"tool": {"upstream": "github", "name": "get_file"},
		"contract": "` + compFP + `",
		"effect": "read",
		"arguments": {},
		"composites": {
			"repo": {"primitive": "repo", "fields": ["owner", "repo"], "required": false}
		},
		"output": {"max_bytes": 65536},
		"card": {"verb": "Get file", "fields": ["repo"]}
	}`)
	if _, err := profile.LoadForTool("github", badCompJSON, compTool); err == nil {
		t.Fatal("LoadForTool must reject non-required composite when schema requires source fields")
	}
}

// TestUnverifiedProfileRefused (F1 regression): a Profile built via
// json.Unmarshal + Validate() (bypassing LoadForTool) or mutated after
// LoadForTool must be refused by Extract and Facts.
func TestUnverifiedProfileRefused(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "tools", "lab", "scan_tcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var unverified profile.Profile
	if err := json.Unmarshal(raw, &unverified); err != nil {
		t.Fatal(err)
	}
	if err := unverified.Validate(); err != nil {
		t.Fatalf("Validate should pass on valid JSON, got %v", err)
	}
	if unverified.Verified() {
		t.Fatal("unmarshaled Profile must NOT report Verified() == true")
	}
	if _, err := unverified.Extract(json.RawMessage(`{"target":"192.168.56.10","ports":[80]}`)); err == nil {
		t.Fatal("Extract must refuse unverified Profile")
	}

	// Obtain legitimate ExtractedArgs from a verified profile, then pass unverified profile to Facts().
	verifiedP, _ := profiletest.LoadLabProfiles(t, "../..")
	ext, err := verifiedP.Extract(json.RawMessage(`{"target":"192.168.56.10","ports":[80]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ext.Facts(&unverified); err == nil {
		t.Fatal("ExtractedArgs.Facts must refuse unverified Profile")
	}

	// Mutating a verified profile after LoadForTool must also invalidate Verified().
	mutated := *verifiedP
	mutated.Output.MaxBytes = 12345
	if mutated.Verified() {
		t.Fatal("mutated Profile must NOT remain Verified()")
	}
	if _, err := mutated.Extract(json.RawMessage(`{"target":"192.168.56.10","ports":[80]}`)); err == nil {
		t.Fatal("Extract must refuse post-verification mutated Profile")
	}
}

// TestValidateAgainstSchemaRejectsForbiddenKeywordsAndAdditionalProperties (F2 regression).
func TestValidateAgainstSchemaRejectsForbiddenKeywordsAndAdditionalProperties(t *testing.T) {
	p := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "scan_tcp"},
		Contract:       "sha256:" + strings.Repeat("c", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"target": {Bind: "constrained", Primitive: "cidr", Required: true},
			"ports":  {Bind: "constrained", Primitive: "int_set", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 65536},
		Card:       profile.CardSpec{Verb: "Scan TCP ports", Fields: []string{"target", "ports"}},
	}

	baseProps := map[string]any{
		"target": map[string]any{"type": "string"},
		"ports":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
	}

	// Allowed: additionalProperties absent, and additionalProperties: false.
	if err := p.ValidateAgainstSchema(map[string]any{
		"type":       "object",
		"properties": baseProps,
		"required":   []any{"target", "ports"},
	}); err != nil {
		t.Fatalf("schema with absent additionalProperties should pass: %v", err)
	}
	if err := p.ValidateAgainstSchema(map[string]any{
		"type":                 "object",
		"properties":           baseProps,
		"required":             []any{"target", "ports"},
		"additionalProperties": false,
	}); err != nil {
		t.Fatalf("schema with additionalProperties=false should pass: %v", err)
	}

	// Reject hidden constructs even under arrays and nested schemas.
	forbidden := map[string]any{
		"contains":              map[string]any{"type": "string"},
		"prefixItems":           []any{},
		"propertyNames":         map[string]any{},
		"$defs":                 map[string]any{},
		"unrecognized":          true,
		"$ref":                  "#/defs/other",
		"$dynamicRef":           "#/defs/other",
		"$recursiveRef":         "#",
		"oneOf":                 []any{map[string]any{"type": "object"}},
		"anyOf":                 []any{map[string]any{"type": "object"}},
		"allOf":                 []any{map[string]any{"type": "object"}},
		"not":                   map[string]any{"type": "null"},
		"patternProperties":     map[string]any{"^x-": map[string]any{"type": "string"}},
		"dependencies":          map[string]any{"target": []any{"ports"}},
		"dependentRequired":     map[string]any{"target": []any{"ports"}},
		"dependentSchemas":      map[string]any{"target": map[string]any{"type": "object"}},
		"unevaluatedProperties": false,
		"unevaluatedItems":      false,
		"if":                    map[string]any{"properties": map[string]any{"target": map[string]any{"const": "1.2.3.4"}}},
		"then":                  map[string]any{"type": "object"},
		"else":                  map[string]any{"type": "object"},
	}
	for kw, val := range forbidden {
		schema := map[string]any{
			"type":       "object",
			"properties": baseProps,
			"required":   []any{"target", "ports"},
			kw:           val,
		}
		if err := p.ValidateAgainstSchema(schema); err == nil {
			t.Errorf("ValidateAgainstSchema must reject top-level %q", kw)
		}
		delete(schema, kw)
		schema["properties"] = map[string]any{
			"target": baseProps["target"],
			"ports":  map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"nested": map[string]any{kw: val}}}},
		}
		if err := p.ValidateAgainstSchema(schema); err == nil {
			t.Errorf("accepted nested %q", kw)
		}
	}

	// Forbidden additionalProperties values (anything other than absent or false).
	badAddProps := map[string]any{
		"true":   true,
		"schema": map[string]any{"type": "string"},
		"null":   nil,
		"string": "false",
	}
	for name, val := range badAddProps {
		schema := map[string]any{
			"type":                 "object",
			"properties":           baseProps,
			"required":             []any{"target", "ports"},
			"additionalProperties": val,
		}
		if err := p.ValidateAgainstSchema(schema); err == nil {
			t.Errorf("ValidateAgainstSchema must reject additionalProperties=%s", name)
		}
	}
}

func TestProfileBudgetRejection(t *testing.T) {
	// 1. Two CIDR fields: 9 + 129 + 129 = 267 > 200 -> MUST reject.
	twoCIDR := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "bad_two_cidr"},
		Contract:       "sha256:" + strings.Repeat("a", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"src": {Bind: "constrained", Primitive: "cidr", Required: true},
			"dst": {Bind: "constrained", Primitive: "cidr", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Bad", Fields: []string{"src", "dst"}},
	}
	if err := twoCIDR.Validate(); err == nil {
		t.Fatal("profile with two CIDR fields (267 facts) must be rejected")
	}

	// 2. Exact boundary: 9 fixed + 129 (cidr) + 33 (path_prefix) + 29 (id_set) = 200 -> ACCEPT.
	makeBoundary := func(idCount int) *profile.Profile {
		args := map[string]profile.ArgSpec{
			"target": {Bind: "constrained", Primitive: "cidr", Required: true},
			"path":   {Bind: "constrained", Primitive: "path_prefix", Required: true},
		}
		fields := []string{"target", "path"}
		for i := 0; i < idCount; i++ {
			f := "id_" + string(rune('a'+(i/26))) + string(rune('a'+(i%26)))
			args[f] = profile.ArgSpec{Bind: "constrained", Primitive: "id_set", Required: true}
			fields = append(fields, f)
		}
		return &profile.Profile{
			ProfileVersion: 1,
			Tool:           profile.ToolRef{Upstream: "lab", Name: "boundary_tool"},
			Contract:       "sha256:" + strings.Repeat("b", 64),
			Effect:         "read",
			Arguments:      args,
			Composites:     map[string]profile.CompositeSpec{},
			Output:         profile.OutputSpec{MaxBytes: 1024},
			Card:           profile.CardSpec{Verb: "Boundary", Fields: fields},
		}
	}

	at200 := makeBoundary(29)
	est, err := at200.EstimateFacts()
	if err != nil || est != 200 {
		t.Fatalf("expected EstimateFacts=200, got %d (%v)", est, err)
	}
	if err := at200.Validate(); err != nil {
		t.Fatalf("profile at exact budget 200 should be accepted, got %v", err)
	}

	at201 := makeBoundary(30)
	est201, err := at201.EstimateFacts()
	if err != nil || est201 != 201 {
		t.Fatalf("expected EstimateFacts=201, got %d (%v)", est201, err)
	}
	if err := at201.Validate(); err == nil {
		t.Fatal("profile at budget 201 (>200) must be rejected")
	}
}

func TestProfileSchemaBindingEnforcement(t *testing.T) {
	p := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "scan_tcp"},
		Contract:       "sha256:" + strings.Repeat("c", 64),
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"target": {Bind: "constrained", Primitive: "cidr", Required: true},
			"ports":  {Bind: "constrained", Primitive: "int_set", Required: true},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 65536},
		Card:       profile.CardSpec{Verb: "Scan TCP ports", Fields: []string{"target", "ports"}},
	}

	// Extra unbound property in inputSchema MUST fail.
	extraSchema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"target": {"type": "string"},
			"ports": {"type": "array", "items": {"type": "integer"}},
			"command": {"type": "string"}
		},
		"required": ["target", "ports"]
	}`)
	if err := p.ValidateAgainstSchema(extraSchema); err == nil {
		t.Fatal("unbound schema property 'command' must fail validation")
	}

	// Missing property in schema that profile binds MUST fail.
	missingSchema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"target": {"type": "string"}
		},
		"required": ["target"]
	}`)
	if err := p.ValidateAgainstSchema(missingSchema); err == nil {
		t.Fatal("profile binding property absent from schema must fail validation")
	}
}

func TestProfileExtractStrictCanonicalAndComposites(t *testing.T) {
	maxLen := 16
	minPage := int64(1)
	maxPage := int64(100)
	schema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"owner": {"type": "string"},
			"repo": {"type": "string"},
			"path": {"type": "string"},
			"ref": {"type": "string"},
			"format": {"type": "string"},
			"page": {"type": "integer"},
			"include": {"type": "boolean"},
			"danger": {"type": "string"}
		},
		"required": ["owner", "repo", "path"]
	}`)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "github", Name: "get_file_contents"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":    {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"ref":     {Bind: "constrained", Primitive: "git_ref", Required: false},
			"format":  {Bind: "passthrough", Type: "string", MaxLen: &maxLen, Enum: []string{"raw", "html"}},
			"page":    {Bind: "passthrough", Type: "int", Min: &minPage, Max: &maxPage},
			"include": {Bind: "passthrough", Type: "bool"},
			"danger":  {Bind: "forbidden"},
		},
		Composites: map[string]profile.CompositeSpec{
			"repo": {Primitive: "repo", Fields: []string{"owner", "repo"}, Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 262144},
		Card:   profile.CardSpec{Verb: "Read repository file", Fields: []string{"repo", "path", "ref"}},
	}, schema)

	// Valid extraction with absent optional git_ref -> ref omitted from forwarded JSON,
	// owner/repo lowercased in forwarded JSON, keys sorted.
	ext, err := p.Extract(json.RawMessage(`{"path":"docs/README.md","repo":"My-Repo","owner":"AcMe","page":5,"format":"raw","include":true}`))
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	wantCanon := `{"format":"raw","include":true,"owner":"acme","page":5,"path":"docs/README.md","repo":"my-repo"}`
	if string(ext.CanonicalJSON) != wantCanon {
		t.Fatalf("CanonicalJSON = %s, want %s", ext.CanonicalJSON, wantCanon)
	}
	if !ext.Constrained["ref"].Absent || ext.Constrained["ref"].Canonical != "default" {
		t.Fatalf("expected absent git_ref -> default, got %+v", ext.Constrained["ref"])
	}
	// ExtractedArgs carries ProfileDigest and Facts rejects mismatch.
	wantDigest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if ext.ProfileDigest != wantDigest {
		t.Fatalf("ExtractedArgs.ProfileDigest = %q, want %q", ext.ProfileDigest, wantDigest)
	}
	tampered := *ext
	tampered.ProfileDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := tampered.Facts(p); err == nil {
		t.Fatal("ExtractedArgs.Facts must reject mismatched ProfileDigest")
	}
	emptyDigest := *ext
	emptyDigest.ProfileDigest = ""
	if _, err := emptyDigest.Facts(p); err == nil {
		t.Fatal("ExtractedArgs.Facts must reject empty ProfileDigest")
	}

	facts, err := ext.Facts(p)
	if err != nil {
		t.Fatalf("Facts: %v", err)
	}
	// path "docs/README.md" (3) + ref (1) + repo (2) = 6 facts
	if len(facts) != 6 {
		t.Fatalf("len(facts) = %d, want 6", len(facts))
	}

	// Reject unknown, forbidden, duplicate/case-variant keys, bad passthrough types/bounds.
	badInputs := []string{
		`{"owner":"acme","repo":"app","path":"docs","unknown":"x"}`,
		`{"owner":"acme","repo":"app","path":"docs","danger":"x"}`,
		`{"owner":"acme","Owner":"evil","repo":"app","path":"docs"}`,
		`{"owner":"acme","repo":"app","path":"docs","format":"xml"}`,
		`{"owner":"acme","repo":"app","path":"docs","page":0}`,
		`{"owner":"acme","repo":"app","path":"docs","page":101}`,
		`{"owner":"acme","repo":"app","path":"docs","page":5.0}`,
		`{"owner":"acme","repo":"app","path":"docs","include":"true"}`,
		`{"owner":"acme","repo":"app","path":"docs","ref":"main"}`,
		`{"owner":"acme","repo":"app","path":"docs","ref":"default"}`,
		`{"owner":"acme","repo":"app","path":"docs","ref":null}`,
		`{"owner":"acme","path":"docs"}`,
		`[]`,
		`null`,
	}
	for _, raw := range badInputs {
		if _, err := p.Extract(json.RawMessage(raw)); err == nil {
			t.Errorf("Extract(%s) should fail", raw)
		}
	}
}

func TestProfileDigestDeterminism(t *testing.T) {
	live := profiletest.LiveLabTools(t)
	artTool := live["read_lab_artifact"]
	fp, err := toolcontract.Fingerprint(artTool)
	if err != nil {
		t.Fatal(err)
	}

	raw1 := []byte(`{
		"profile_version": 1,
		"tool": {"upstream": "lab", "name": "read_lab_artifact"},
		"contract": "` + fp + `",
		"effect": "read",
		"arguments": {
			"artifact_id": {"bind": "constrained", "primitive": "id_set", "required": true}
		},
		"composites": {},
		"output": {"max_bytes": 65536},
		"card": {"verb": "Read lab artifact", "fields": ["artifact_id"]}
	}`)
	// Same logical profile, keys reordered and whitespace changed.
	raw2 := []byte(`{"card":{"fields":["artifact_id"],"verb":"Read lab artifact"},"output":{"max_bytes":65536},"composites":{},"arguments":{"artifact_id":{"required":true,"primitive":"id_set","bind":"constrained"}},"effect":"read","contract":"` + fp + `","tool":{"name":"read_lab_artifact","upstream":"lab"},"profile_version":1}`)

	p1, err := profile.LoadForTool("lab", raw1, artTool)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := profile.LoadForTool("lab", raw2, artTool)
	if err != nil {
		t.Fatal(err)
	}
	d1, err := p1.Digest()
	if err != nil {
		t.Fatal(err)
	}
	d2, err := p2.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 || !profile.ValidSHA256Digest(d1) {
		t.Fatalf("digests differ or invalid: %s vs %s", d1, d2)
	}
}

func TestPassthroughStringRejectsUFFFDAndLoneSurrogates(t *testing.T) {
	maxLen := 64
	schema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"id": {"type": "string"},
			"note": {"type": "string"}
		},
		"required": ["id"]
	}`)
	p, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "echo_note"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"id":   {Bind: "constrained", Primitive: "id_set", Required: true},
			"note": {Bind: "passthrough", Type: "string", MaxLen: &maxLen},
		},
		Composites: map[string]profile.CompositeSpec{},
		Output:     profile.OutputSpec{MaxBytes: 1024},
		Card:       profile.CardSpec{Verb: "Echo note", Fields: []string{"id"}},
	}, schema)

	// Valid UTF-8 and valid surrogate pair (\uD83D\uDE00 = 😀) succeed.
	for _, okRaw := range []string{
		`{"id":"a-1","note":"hello world"}`,
		`{"id":"a-1","note":"emoji \uD83D\uDE00 ok"}`,
	} {
		if _, err := p.Extract(json.RawMessage(okRaw)); err != nil {
			t.Errorf("Extract(%s) should succeed: %v", okRaw, err)
		}
	}

	// Reject U+FFFD (escaped or literal), lone high/low surrogates, reversed pair, invalid raw UTF-8.
	badInputs := [][]byte{
		[]byte(`{"id":"a-1","note":"\ufffd"}`),
		[]byte(`{"id":"a-1","note":"bad ` + "\ufffd" + ` char"}`),
		[]byte(`{"id":"a-1","note":"\uD800"}`),
		[]byte(`{"id":"a-1","note":"\uDC00"}`),
		[]byte(`{"id":"a-1","note":"\uD83Dabc"}`),
		[]byte(`{"id":"a-1","note":"\uDC00\uD800"}`),
		[]byte("{\"id\":\"a-1\",\"note\":\"\xff\xfe\"}"),
	}
	for _, raw := range badInputs {
		if _, err := p.Extract(json.RawMessage(raw)); err == nil {
			t.Errorf("Extract(%q) must reject U+FFFD/surrogate/invalid UTF-8", string(raw))
		}
	}
}

// TestProfileDeepImmutability (F6 regression): Clone and accessors must not
// share maps, slices, or bound pointers with a verified Profile.
func TestProfileDeepImmutability(t *testing.T) {
	maxLen := 16
	minPage := int64(1)
	maxPage := int64(50)
	schema := json.RawMessage(`{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"owner": {"type": "string"},
			"repo": {"type": "string"},
			"path": {"type": "string"},
			"format": {"type": "string"},
			"page": {"type": "integer"}
		},
		"required": ["owner", "repo", "path"]
	}`)
	orig, _ := profiletest.MustVerify(t, profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "github", Name: "get_file"},
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":   {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"format": {Bind: "passthrough", Type: "string", MaxLen: &maxLen, Enum: []string{"raw", "html"}},
			"page":   {Bind: "passthrough", Type: "int", Min: &minPage, Max: &maxPage},
		},
		Composites: map[string]profile.CompositeSpec{
			"repo": {Primitive: "repo", Fields: []string{"owner", "repo"}, Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "Read file", Fields: []string{"repo", "path"}},
	}, schema)

	origDigest, err := orig.Digest()
	if err != nil {
		t.Fatal(err)
	}
	clone := orig.Clone()

	// Mutate every map, slice, and pointer on orig after cloning.
	*orig.Arguments["format"].MaxLen = 9999
	orig.Arguments["format"].Enum[0] = "evil"
	*orig.Arguments["page"].Min = -999
	*orig.Arguments["page"].Max = 999999
	orig.Arguments["injected"] = profile.ArgSpec{Bind: "forbidden"}
	orig.Composites["repo"].Fields[0] = "tampered"
	orig.Card.Fields[0] = "tampered"
	orig.Contract = "sha256:" + strings.Repeat("0", 64)

	if orig.Verified() {
		t.Fatal("mutated orig must fail Verified()")
	}
	if !clone.Verified() {
		t.Fatal("clone must remain Verified() after orig is mutated")
	}
	gotDigest, err := clone.Digest()
	if err != nil || gotDigest != origDigest {
		t.Fatalf("clone Digest = %q (%v), want %q", gotDigest, err, origDigest)
	}

	// Mutate maps/slices returned by accessors on clone.
	cf := clone.ConstrainedFields()
	cf["path"] = "tampered"
	cf["injected"] = "cidr"
	scf := clone.SortedConstrainedFields()
	scf[0] = "tampered"

	if !clone.Verified() {
		t.Fatal("mutating accessor returns must not affect clone.Verified()")
	}
	if clone.ConstrainedFields()["path"] != "path_prefix" {
		t.Fatal("mutating ConstrainedFields return mutated clone")
	}
	if clone.SortedConstrainedFields()[0] != "path" {
		t.Fatal("mutating SortedConstrainedFields return mutated clone")
	}
	// Original bounds still enforced on clone: format="evil" and page=999 must still be rejected.
	if _, err := clone.Extract(json.RawMessage(`{"owner":"acme","repo":"app","path":"docs","format":"evil"}`)); err == nil {
		t.Fatal("clone must still reject mutated enum value")
	}
	if _, err := clone.Extract(json.RawMessage(`{"owner":"acme","repo":"app","path":"docs","page":999}`)); err == nil {
		t.Fatal("clone must still enforce original max page bound")
	}
	if _, err := clone.Extract(json.RawMessage(`{"owner":"acme","repo":"app","path":"docs","format":"raw","page":10}`)); err != nil {
		t.Fatalf("clone must still accept valid input: %v", err)
	}
}
