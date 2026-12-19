package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

func TestBuildServerWiresSignedRegistryToToolsEndpoint(t *testing.T) {
	root := t.TempDir()

	// Provision distinct Biscuit issuer and registry admin key pairs.
	issuerPub, issuerPriv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.WriteKeyPair(filepath.Join(root, "secrets"), issuerPub, issuerPriv); err != nil {
		t.Fatal(err)
	}
	adminPub, adminPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	adminDir := filepath.Join(root, "secrets", "registry-admin")
	if _, _, err := auth.WriteKeyPair(adminDir, adminPub, adminPriv); err != nil {
		t.Fatal(err)
	}

	gwSec := strings.Repeat("a", 64)
	opSec := strings.Repeat("b", 64)
	gwSecFile := filepath.Join(root, "secrets", "gateway-approval.secret")
	opSecFile := filepath.Join(root, "secrets", "approval.secret")
	if err := os.WriteFile(gwSecFile, []byte(gwSec+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opSecFile, []byte(opSec+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Build and publish a signed registry with one enabled tool and one quarantined tool.
	m := registry.New()
	if err := m.AddSource("repo", registry.Source{URL: "https://repo.example.invalid/mcp", Credential: "repo.secret"}); err != nil {
		t.Fatal(err)
	}
	readTool := &mcp.Tool{
		Name:        "read_doc",
		Description: "Read a doc file",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"path":{"type":"string"},
				"limit":{"type":"integer","minimum":1,"maximum":100}
			},
			"required":["path"]
		}`),
	}
	if err := m.Discover("repo", readTool); err != nil {
		t.Fatal(err)
	}
	readFP, err := toolcontract.Fingerprint(readTool)
	if err != nil {
		t.Fatal(err)
	}
	minLim, maxLim := int64(1), int64(50)
	profJSON, err := json.Marshal(profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: "repo", Name: "read_doc"},
		Contract:       readFP,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":  {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"limit": {Bind: "passthrough", Type: "int", Min: &minLim, Max: &maxLim},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "Read doc", Fields: []string{"path"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Review("repo/read_doc", profJSON); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable("repo/read_doc"); err != nil {
		t.Fatal(err)
	}

	quarTool := &mcp.Tool{
		Name:        "write_doc",
		Description: "Write a doc file",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
	}
	if err := m.Discover("repo", quarTool); err != nil {
		t.Fatal(err)
	}

	regPath := filepath.Join(root, "state", "registry.json")
	anchorPath := filepath.Join(adminDir, "latest")
	if err := m.Publish(regPath, anchorPath, adminPriv); err != nil {
		t.Fatal(err)
	}

	// Write a root policy ceiling referencing the enabled tool.
	pm, err := m.Profiles()
	if err != nil {
		t.Fatal(err)
	}
	readProf, ok := pm.Lookup(policy.ToolKey{Upstream: "repo", Tool: "read_doc"})
	if !ok {
		t.Fatal("missing enabled read_doc profile")
	}
	readDigest, err := readProf.Digest()
	if err != nil {
		t.Fatal(err)
	}
	ceilDoc := map[string]any{
		"audience": "scopelock-test",
		"ttl":      "30m",
		"grants": []policy.Grant{{
			Tool:     policy.ToolKey{Upstream: "repo", Tool: "read_doc"},
			Contract: readFP,
			Profile:  readDigest,
			Constraints: map[string]policy.Constraint{
				"path": {Primitive: "path_prefix", Values: []string{"docs"}},
			},
		}},
	}
	ceilRaw, err := json.Marshal(ceilDoc)
	if err != nil {
		t.Fatal(err)
	}
	ceilFile := filepath.Join(root, "configs", "root-policy.json")
	if err := os.MkdirAll(filepath.Dir(ceilFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ceilFile, ceilRaw, 0600); err != nil {
		t.Fatal(err)
	}

	// Ensure env vars do not interfere with secret loading.
	t.Setenv("SCOPELOCK_GATEWAY_APPROVAL_SECRET", "")
	t.Setenv("SCOPELOCK_APPROVAL_SECRET", "")

	srv, _, err := buildServer(
		"127.0.0.1:8095",
		root,
		filepath.Join(root, "secrets", "issuer.key"),
		ceilFile,
		"scopelock-test",
		filepath.Join(root, "state", "proposals.json"),
		filepath.Join(root, "state", "revoked.json"),
		filepath.Join(root, "audit.log"),
		filepath.Join(root, "state", "backend-exec.jsonl"),
		gwSecFile,
		opSecFile,
		"",
	)
	if err != nil {
		t.Fatalf("buildServer: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/tools", nil)
	req.Header.Set("Authorization", "Bearer "+opSec)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /operator/tools status=%d, want 200", resp.StatusCode)
	}

	var out approval.OperatorToolsResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.RegistryLoaded || len(out.Tools) != 2 {
		t.Fatalf("unexpected tools response: loaded=%v count=%d", out.RegistryLoaded, len(out.Tools))
	}

	byOp := map[string]approval.OperatorToolView{}
	for _, tv := range out.Tools {
		byOp[tv.Operation] = tv
	}
	en := byOp["repo/read_doc"]
	if en.Status != "enabled" || en.ProfileDigest != readDigest || en.ContractHash != readFP {
		t.Fatalf("unexpected enabled tool: %+v", en)
	}
	if en.AllowedSource != "root_policy" || !slices.Equal(en.AllowedValues["path"], []string{"docs"}) {
		t.Fatalf("unexpected root policy allowed values: source=%q vals=%+v", en.AllowedSource, en.AllowedValues)
	}
	if q := byOp["repo/write_doc"]; q.Status != "quarantined" {
		t.Fatalf("unexpected quarantined tool: %+v", q)
	}
}
