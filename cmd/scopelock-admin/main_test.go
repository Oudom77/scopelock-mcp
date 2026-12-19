package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scopelock-mcp/internal/mocktool"
)

func TestAddCmdDryRunAndNonInteractiveRefusal(t *testing.T) {
	secret := strings.Repeat("b", 64)
	srv := mocktool.New()
	mux := http.NewServeMux()
	mux.Handle("/mcp", srv.MCPHandler(secret))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	root := t.TempDir()
	t.Chdir(root)
	if err := os.MkdirAll("secrets", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("secrets", "backend.secret"), []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Help flag exits cleanly without error.
	if err := addCmd([]string{"-h"}); err != nil {
		t.Fatalf("addCmd -h failed: %v", err)
	}

	// Dry-run works without creating state/registry.json or configs/.
	if err := addCmd([]string{"lab", "--url", ts.URL + "/mcp", "--credential", "backend.secret", "--dry-run"}); err != nil {
		t.Fatalf("addCmd --dry-run failed: %v", err)
	}
	if _, err := os.Stat("state"); !os.IsNotExist(err) {
		t.Fatalf("dry-run created state directory: %v", err)
	}
	if _, err := os.Stat("configs"); !os.IsNotExist(err) {
		t.Fatalf("dry-run created configs directory: %v", err)
	}

	// HTTP upstream with neither --credential nor --allow-anonymous is refused.
	if err := addCmd([]string{"anon", "--url", ts.URL + "/mcp", "--dry-run"}); err == nil {
		t.Fatal("expected addCmd HTTP upstream without --credential or --allow-anonymous to be refused")
	}
}
