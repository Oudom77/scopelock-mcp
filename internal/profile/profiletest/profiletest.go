// Package profiletest provides test-only helpers for constructing verified
// *profile.Profile fixtures in tests. It never bypasses LoadForTool: every
// profile it returns is verified against a matching *mcp.Tool and contract
// fingerprint.
package profiletest

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/toolcontract"
)

type bearerRT struct {
	token string
	next  http.RoundTripper
}

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header = r.Header.Clone()
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// MustVerify builds a matching *mcp.Tool with the given inputSchema, pins p's
// Contract to toolcontract.Fingerprint(tool), and loads p through the real
// profile.LoadForTool path.
func MustVerify(t *testing.T, p profile.Profile, inputSchema any) (*profile.Profile, *mcp.Tool) {
	t.Helper()
	tool := &mcp.Tool{
		Name:        p.Tool.Name,
		Description: "test fixture tool " + p.Tool.Name,
		InputSchema: inputSchema,
	}
	fp, err := toolcontract.Fingerprint(tool)
	if err != nil {
		t.Fatalf("Fingerprint(%s): %v", tool.Name, err)
	}
	p.Contract = fp
	if p.Arguments == nil {
		p.Arguments = map[string]profile.ArgSpec{}
	}
	if p.Composites == nil {
		p.Composites = map[string]profile.CompositeSpec{}
	}
	if p.Card.Fields == nil {
		p.Card.Fields = []string{}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal test profile %s: %v", p.Tool.Name, err)
	}
	loaded, err := profile.LoadForTool(p.Tool.Upstream, raw, tool)
	if err != nil {
		t.Fatalf("LoadForTool(%s/%s): %v", p.Tool.Upstream, p.Tool.Name, err)
	}
	return loaded, tool
}

// LiveLabTools queries a fresh in-process mocktool server and returns its
// advertised tool definitions indexed by name.
func LiveLabTools(t *testing.T) map[string]*mcp.Tool {
	t.Helper()
	const secret = "0123456789abcdef0123456789abcdef"
	mock := mocktool.New()
	srv := httptest.NewTestServer(t, mock.MCPHandler(secret))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "profiletest", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: srv.URL,
		HTTPClient: &http.Client{
			Transport: bearerRT{token: secret, next: srv.Client().Transport},
		},
	}, nil)
	if err != nil {
		t.Fatalf("mcp Connect: %v", err)
	}
	defer cs.Close()

	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	out := make(map[string]*mcp.Tool, len(res.Tools))
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

// LoadLabProfiles loads configs/tools/lab/scan_tcp.json and
// configs/tools/lab/read_lab_artifact.json through profile.LoadFileForTool
// against live mocktool definitions. repoRoot is the relative path to the
// repository root (e.g. "../..").
func LoadLabProfiles(t *testing.T, repoRoot string) (scanP, artP *profile.Profile) {
	t.Helper()
	live := LiveLabTools(t)
	var err error
	scanP, err = profile.LoadFileForTool("lab", filepath.Join(repoRoot, "configs", "tools", "lab", "scan_tcp.json"), live["scan_tcp"])
	if err != nil {
		t.Fatalf("LoadFileForTool(scan_tcp): %v", err)
	}
	artP, err = profile.LoadFileForTool("lab", filepath.Join(repoRoot, "configs", "tools", "lab", "read_lab_artifact.json"), live["read_lab_artifact"])
	if err != nil {
		t.Fatalf("LoadFileForTool(read_lab_artifact): %v", err)
	}
	return scanP, artP
}
