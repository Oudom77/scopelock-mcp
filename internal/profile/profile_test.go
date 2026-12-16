package profile_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/toolcontract"
)

func liveLabTools(t *testing.T) map[string]struct {
	fingerprint string
	inputSchema any
} {
	t.Helper()
	const secret = "0123456789abcdef0123456789abcdef"
	mock := mocktool.New()
	srv := httptest.NewServer(mock.MCPHandler(secret))
	defer srv.Close()

	c := backend.New(srv.URL, secret, 3*time.Second)
	tools, err := c.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	out := make(map[string]struct {
		fingerprint string
		inputSchema any
	}, len(tools))
	for _, tool := range tools {
		fp, err := toolcontract.Fingerprint(tool)
		if err != nil {
			t.Fatalf("Fingerprint(%s): %v", tool.Name, err)
		}
		out[tool.Name] = struct {
			fingerprint string
			inputSchema any
		}{fingerprint: fp, inputSchema: tool.InputSchema}
	}
	return out
}

func TestLabProfilesMatchMockToolContractsAndSchemas(t *testing.T) {
	live := liveLabTools(t)
	for name, info := range live {
		rawSchema, _ := json.Marshal(info.inputSchema)
		t.Logf("live tool %s: contract=%s schema=%s", name, info.fingerprint, string(rawSchema))
	}

	for _, name := range []string{"scan_tcp", "read_lab_artifact"} {
		path := filepath.Join("..", "..", "configs", "tools", "lab", name+".json")
		p, err := profile.Load(path)
		if err != nil {
			t.Fatalf("Load(%s): %v", path, err)
		}
		info, ok := live[name]
		if !ok {
			t.Fatalf("mocktool did not advertise %q", name)
		}
		if p.Contract != info.fingerprint {
			t.Errorf("%s contract mismatch: profile=%s mocktool=%s", name, p.Contract, info.fingerprint)
		}
		if err := p.ValidateAgainstSchema(info.inputSchema); err != nil {
			t.Errorf("%s ValidateAgainstSchema failed: %v", name, err)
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

	// Extra unbound property in inputSchema (e.g. schema-changed rug pull adding "command") MUST fail.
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
	p := &profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "github", Name: "get_file_contents"},
		Contract:       "sha256:" + strings.Repeat("d", 64),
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
	}

	schema := json.RawMessage(`{
		"type": "object",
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
	if err := p.ValidateAgainstSchema(schema); err != nil {
		t.Fatalf("ValidateAgainstSchema: %v", err)
	}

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
	raw1 := []byte(`{
		"profile_version": 1,
		"tool": {"upstream": "lab", "name": "read_lab_artifact"},
		"contract": "sha256:` + strings.Repeat("e", 64) + `",
		"effect": "read",
		"arguments": {
			"artifact_id": {"bind": "constrained", "primitive": "id_set", "required": true}
		},
		"composites": {},
		"output": {"max_bytes": 65536},
		"card": {"verb": "Read lab artifact", "fields": ["artifact_id"]}
	}`)
	// Same logical profile, keys reordered and whitespace changed.
	raw2 := []byte(`{"card":{"fields":["artifact_id"],"verb":"Read lab artifact"},"output":{"max_bytes":65536},"composites":{},"arguments":{"artifact_id":{"required":true,"primitive":"id_set","bind":"constrained"}},"effect":"read","contract":"sha256:` + strings.Repeat("e", 64) + `","tool":{"name":"read_lab_artifact","upstream":"lab"},"profile_version":1}`)

	p1, err := profile.LoadBytes(raw1)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := profile.LoadBytes(raw2)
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
