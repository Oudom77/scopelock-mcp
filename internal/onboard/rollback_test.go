package onboard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
)

func TestAtomicApplyRollbackOnSecondToolEnableFailure(t *testing.T) {
	root := t.TempDir()
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := auth.WriteKeyPair(filepath.Join(root, "secrets"), pub, priv); err != nil {
		t.Fatal(err)
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: "rollback-fixture", Version: "1.0"}, nil)
	for _, name := range []string{"list_directory", "read_text_file"} {
		n := name
		srv.AddTool(&mcp.Tool{
			Name:        n,
			Description: "Demo tool " + n,
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{"path": map[string]any{"type": "string"}},
				"required":             []any{"path"},
				"additionalProperties": false,
			},
		}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
	})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	origCmd := runRegistryCommand
	t.Cleanup(func() { runRegistryCommand = origCmd })
	runRegistryCommand = func(r string, w io.Writer, args []string) error {
		if len(args) == 3 && args[0] == "tools" && args[1] == "enable" && args[2] == "fs/read_text_file" {
			return errors.New("injected enable failure on second tool")
		}
		return origCmd(r, w, args)
	}

	in := strings.Join([]string{
		"list_directory,read_text_file",
		"yes", // confirm list_directory
		"yes", // confirm read_text_file
	}, "\n") + "\n"

	var out bytes.Buffer
	err = Run(context.Background(), Options{
		Root:           root,
		Upstream:       "fs",
		URL:            ts.URL,
		AllowAnonymous: true,
		AllowRoots:     []string{"/tmp/work"},
		Interactive:    true,
		In:             strings.NewReader(in),
		Out:            &out,
	})
	if err == nil || !strings.Contains(err.Error(), "injected enable failure") {
		t.Fatalf("expected injected enable failure error, got: %v", err)
	}
	if !strings.Contains(out.String(), "Rolling back 1 tool(s)") || !strings.Contains(out.String(), "disabled fs/list_directory") {
		t.Fatalf("expected clear rollback report in output:\n%s", out.String())
	}

	m, err := registry.Load(root, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Tools["fs/list_directory"].State; got != registry.Disabled {
		t.Fatalf("first tool fs/list_directory state=%s, want disabled after rollback", got)
	}
	if got := m.Tools["fs/read_text_file"].State; got == registry.Enabled {
		t.Fatalf("second tool fs/read_text_file must not be enabled")
	}
	pm, err := m.Profiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"list_directory", "read_text_file"} {
		if _, ok := pm.Lookup(policy.ToolKey{Upstream: "fs", Tool: name}); ok {
			t.Fatalf("fs/%s must not be enabled in ProfileMap after rollback", name)
		}
	}
}
