package firewall

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

// ProtectedTools must not advertise profile arguments bound as forbidden, while
// the registry's own tool definition stays intact.
func TestProtectedToolsHidesForbiddenSchemaArguments(t *testing.T) {
	const upstreamURL = "http://127.0.0.1/mcp"
	const schemaJSON = `{"type":"object","properties":{"target":{"type":"string"},"scan_type":{"type":"string"},"additional_args":{"type":"string"}},"required":["target"],"additionalProperties":false}`

	up := mcp.NewServer(&mcp.Implementation{Name: "test-kali", Version: "1"}, nil)
	tool := &mcp.Tool{Name: "nmap_scan", InputSchema: json.RawMessage(schemaJSON)}
	up.AddTool(tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	tr := httptest.NewTestServer(t, mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up }, nil)).Client().Transport.(*http.Transport)
	client := backend.NewWithTransport(upstreamURL, "", 5*time.Second, tr)
	client.Anonymous = true

	fp, err := toolcontract.Fingerprint(tool)
	if err != nil {
		t.Fatal(err)
	}
	p := profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "kali", Name: "nmap_scan"},
		Contract:       fp,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"target":          {Bind: "constrained", Primitive: "cidr", Required: true},
			"scan_type":       {Bind: "forbidden"},
			"additional_args": {Bind: "forbidden"},
		},
		Output: profile.OutputSpec{MaxBytes: 1024},
		Card:   profile.CardSpec{Verb: "nmap_scan", Fields: []string{"target"}},
	}
	rawProf, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	m := registry.New()
	if err := m.AddSource("kali", registry.Source{URL: upstreamURL, AllowAnonymous: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Discover("kali", tool); err != nil {
		t.Fatal(err)
	}
	if err := m.Review("kali/nmap_scan", rawProf); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable("kali/nmap_scan"); err != nil {
		t.Fatal(err)
	}
	rt, err := registry.NewRuntime(m, map[string]*backend.Client{"kali": client}, "")
	if err != nil {
		t.Fatal(err)
	}

	pub, _, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := auth.NewVerifier(pub, "test", rt.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{
		Registry:          rt,
		Verifier:          v,
		Delegation:        &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)},
		Audit:             &audit.Recorder{},
		OrchestratorToken: "orch",
	})
	if err != nil {
		t.Fatal(err)
	}

	original, err := rt.Tools(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	listed, err := gw.ProtectedTools(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	find := func(tools []*mcp.Tool) *mcp.Tool {
		for _, tl := range tools {
			if tl.Name == "kali__nmap_scan" {
				return tl
			}
		}
		return nil
	}
	got := find(listed)
	if got == nil {
		t.Fatalf("listed tools missing kali__nmap_scan: %+v", listed)
	}
	raw, err := json.Marshal(got.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var shape struct {
		Properties map[string]any `json:"properties"`
		Required   []string       `json:"required"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		t.Fatalf("listed schema is not an object: %v (%s)", err, raw)
	}
	if _, ok := shape.Properties["scan_type"]; ok {
		t.Fatalf("listed schema still advertises scan_type: %s", raw)
	}
	if _, ok := shape.Properties["additional_args"]; ok {
		t.Fatalf("listed schema still advertises additional_args: %s", raw)
	}
	if _, ok := shape.Properties["target"]; !ok {
		t.Fatalf("listed schema dropped target: %s", raw)
	}

	// The registry's cached tool definition must remain untouched.
	before := find(original)
	if before == nil {
		t.Fatalf("original tools missing kali__nmap_scan")
	}
	origRaw, err := json.Marshal(before.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"scan_type", "additional_args"} {
		if !jsonHasProperty(origRaw, name) {
			t.Fatalf("registry tool was mutated: missing %s in %s", name, origRaw)
		}
	}
	again, err := rt.Tools(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after := find(again)
	if after == nil {
		t.Fatalf("re-listed registry tools missing kali__nmap_scan")
	}
	afterRaw, err := json.Marshal(after.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"scan_type", "additional_args"} {
		if !jsonHasProperty(afterRaw, name) {
			t.Fatalf("registry tool was mutated: missing %s in %s", name, afterRaw)
		}
	}
}

func jsonHasProperty(raw []byte, name string) bool {
	var shape struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(raw, &shape); err != nil {
		return false
	}
	_, ok := shape.Properties[name]
	return ok
}

func TestHideForbiddenSchemaRemovesRequiredEntries(t *testing.T) {
	prof := &profile.Profile{Arguments: map[string]profile.ArgSpec{
		"target": {Bind: "constrained", Primitive: "cidr", Required: true},
		"extra":  {Bind: "forbidden"},
	}}
	raw := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"target": map[string]any{"type": "string"},
			"extra":  map[string]any{"type": "string"},
		},
		"required": []any{"target", "extra"},
	}
	schema, ok := hideForbiddenSchema(raw, prof)
	if !ok {
		t.Fatal("expected schema to be filtered")
	}
	props := schema["properties"].(map[string]any)
	if _, exists := props["extra"]; exists {
		t.Fatal("forbidden property not removed")
	}
	if _, exists := props["target"]; !exists {
		t.Fatal("allowed property was removed")
	}
	required := schema["required"].([]any)
	if len(required) != 1 || required[0] != "target" {
		t.Fatalf("required = %v, want [target]", required)
	}
}
