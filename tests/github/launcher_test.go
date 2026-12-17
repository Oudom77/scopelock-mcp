package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/launcher"
)

// Exercise the launcher's real builders with the fixture credential also
// present in the parent environment, so the leak check cannot pass by accident.
func TestGitHubLauncherCredentialIsolation(t *testing.T) {
	root := t.TempDir()
	token, err := auth.EnsureSecret(filepath.Join(root, "secrets", "github.secret"))
	check(t, err)
	secret := canary(token)
	base := append(os.Environ(), "SCOPELOCK_GITHUB_TOKEN="+token)
	env := launcher.OpenCodeEnv(base, root, "127.0.0.1:8090", "127.0.0.1:8095")
	secret.grep(t, "agent environment", encode(t, env))
	secret.grep(t, "agent argv", encode(t, launcher.OpenCodeArgs(nil)))
	if !slices.Contains(env, "SCOPELOCK_HOME="+root) {
		t.Fatal("missing OpenCode home")
	}
}
