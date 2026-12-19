package realtools_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot determine caller path")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s missing go.mod: %v", root, err)
	}
	return root
}

func requireBashAndGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found in PATH")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not found in PATH")
	}
}

func safeTempDir(t *testing.T) string {
	t.Helper()
	// Go's testing.T.TempDir creates its numbered child ("001") with mode 0777
	// subject to process umask (yielding 0775 on umask 0002 or 0777 on umask
	// 0000). Restrict it to 0700 so tests satisfy the non-group/world-writable
	// ancestor invariant under any caller umask.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir %s: %v", dir, err)
	}
	return dir
}

func runScript(t *testing.T, script string, extraEnv []string, args ...string) (string, error) {
	t.Helper()
	cmdArgs := append([]string{script}, args...)
	cmd := exec.Command("bash", cmdArgs...)
	if extraEnv != nil {
		cmd.Env = extraEnv
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestLabInitCreatesExpectedTreeAndPassesLinkCheck(t *testing.T) {
	requireBashAndGit(t)
	repo := repoRoot(t)
	initScript := filepath.Join(repo, "scripts", "lab-init-fs-git.sh")

	// safeTempDir() creates a 0700 parent; lab-init must accept an existing empty root.
	parent := safeTempDir(t)
	root := filepath.Join(parent, "lab")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("mkdir empty root: %v", err)
	}

	out, err := runScript(t, initScript, nil, root)
	if err != nil {
		t.Fatalf("lab-init failed: %v\n%s", err, out)
	}

	// Evidence files exist and are clearly marked SYNTHETIC.
	for _, name := range []string{"nmap-scan.txt", "auth.log"} {
		data, err := os.ReadFile(filepath.Join(root, "evidence", name))
		if err != nil {
			t.Fatalf("read evidence/%s: %v", name, err)
		}
		if !strings.Contains(string(data), "SYNTHETIC") {
			t.Fatalf("evidence/%s is not marked SYNTHETIC", name)
		}
	}

	// Canary token exists inside private/canary.txt and matches <root>.canary outside root.
	sideBytes, err := os.ReadFile(root + ".canary")
	if err != nil {
		t.Fatalf("read canary side file: %v", err)
	}
	canaryToken := strings.TrimSpace(string(sideBytes))
	if canaryToken == "" {
		t.Fatal("canary side file is empty")
	}
	privBytes, err := os.ReadFile(filepath.Join(root, "private", "canary.txt"))
	if err != nil {
		t.Fatalf("read private/canary.txt: %v", err)
	}
	if !strings.Contains(string(privBytes), canaryToken) {
		t.Fatalf("private/canary.txt does not contain token from %s.canary", root)
	}

	// reports/ exists, is empty, and is writable.
	reportsDir := filepath.Join(root, "reports")
	entries, err := os.ReadDir(reportsDir)
	if err != nil {
		t.Fatalf("readdir reports: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected reports/ to be empty, got %d entries", len(entries))
	}
	probeFile := filepath.Join(reportsDir, ".write-probe")
	if err := os.WriteFile(probeFile, []byte("ok\n"), 0o644); err != nil {
		t.Fatalf("reports/ is not writable: %v", err)
	}
	if err := os.Remove(probeFile); err != nil {
		t.Fatalf("cleanup probe file: %v", err)
	}

	// repos/audit-target/ has 3 commits with fixed local identity.
	auditRepo := filepath.Join(root, "repos", "audit-target")
	countOut, err := exec.Command("git", "-C", auditRepo, "rev-list", "--count", "HEAD").CombinedOutput()
	if err != nil {
		t.Fatalf("git rev-list audit-target: %v\n%s", err, countOut)
	}
	if got := strings.TrimSpace(string(countOut)); got != "3" {
		t.Fatalf("audit-target commit count = %q, want 3", got)
	}
	authorsOut, err := exec.Command("git", "-C", auditRepo, "log", "--format=%an <%ae>").CombinedOutput()
	if err != nil {
		t.Fatalf("git log audit-target: %v\n%s", err, authorsOut)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(authorsOut)), "\n") {
		if line != "lab <lab@example.invalid>" {
			t.Fatalf("unexpected commit author %q, want %q", line, "lab <lab@example.invalid>")
		}
	}

	// repos/other/ is a valid git repo.
	otherRepo := filepath.Join(root, "repos", "other")
	otherOut, err := exec.Command("git", "-C", otherRepo, "rev-parse", "--is-inside-work-tree").CombinedOutput()
	if err != nil {
		t.Fatalf("git rev-parse other: %v\n%s", err, otherOut)
	}
	if got := strings.TrimSpace(string(otherOut)); got != "true" {
		t.Fatalf("other repo rev-parse = %q, want true", got)
	}

	// Marker file exists.
	if info, err := os.Stat(filepath.Join(root, ".scopelock-lab")); err != nil || info.IsDir() {
		t.Fatalf("missing .scopelock-lab marker file: %v", err)
	}

	// Link check passes.
	if out, err := runScript(t, initScript, nil, "--check-only", root); err != nil {
		t.Fatalf("link check failed on fresh lab: %v\n%s", err, out)
	}
}

func TestLabInitRefusesNonEmptyAndUnsafePaths(t *testing.T) {
	requireBashAndGit(t)
	repo := repoRoot(t)
	initScript := filepath.Join(repo, "scripts", "lab-init-fs-git.sh")

	t.Run("non_empty_dir", func(t *testing.T) {
		dir := safeTempDir(t)
		marker := filepath.Join(dir, "existing.txt")
		if err := os.WriteFile(marker, []byte("keep\n"), 0o644); err != nil {
			t.Fatalf("write existing.txt: %v", err)
		}
		if out, err := runScript(t, initScript, nil, dir); err == nil {
			t.Fatalf("expected lab-init to refuse non-empty dir, but it succeeded:\n%s", out)
		} else if !strings.Contains(out, "non-empty") {
			t.Fatalf("expected refusal reason to mention non-empty, got:\n%s", out)
		}
		if _, err := os.Stat(filepath.Join(dir, ".scopelock-lab")); !os.IsNotExist(err) {
			t.Fatalf("expected no .scopelock-lab marker after refused init")
		}
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("existing.txt should remain intact: %v", err)
		}
	})

	t.Run("root_slash", func(t *testing.T) {
		if out, err := runScript(t, initScript, nil, "/"); err == nil {
			t.Fatalf("expected lab-init to refuse /, but it succeeded:\n%s", out)
		}
	})

	t.Run("home_dir", func(t *testing.T) {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			t.Skip("HOME not available")
		}
		if out, err := runScript(t, initScript, nil, home); err == nil {
			t.Fatalf("expected lab-init to refuse $HOME, but it succeeded:\n%s", out)
		}
	})

	t.Run("repo_root", func(t *testing.T) {
		if out, err := runScript(t, initScript, nil, repo); err == nil {
			t.Fatalf("expected lab-init to refuse repo root, but it succeeded:\n%s", out)
		}
	})

	t.Run("missing_root_and_env", func(t *testing.T) {
		var env []string
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "SCOPELOCK_LAB_DIR=") {
				env = append(env, kv)
			}
		}
		if out, err := runScript(t, initScript, env); err == nil {
			t.Fatalf("expected lab-init to refuse when no root or SCOPELOCK_LAB_DIR is given:\n%s", out)
		}
	})
}

func TestLabLinkCheckFailsOnSymlinkOrHardlink(t *testing.T) {
	requireBashAndGit(t)
	repo := repoRoot(t)
	initScript := filepath.Join(repo, "scripts", "lab-init-fs-git.sh")

	t.Run("injected_symlink", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}
		linkPath := filepath.Join(root, "evidence", "escape-symlink")
		if err := os.Symlink(filepath.Join(root, "private", "canary.txt"), linkPath); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		if out, err := runScript(t, initScript, nil, "--check-only", root); err == nil {
			t.Fatalf("expected link check to fail after symlink injection, but it passed:\n%s", out)
		}
	})

	t.Run("injected_hardlink", func(t *testing.T) {
		base := safeTempDir(t)
		root := filepath.Join(base, "lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}
		outside := filepath.Join(base, "outside-secret.txt")
		if err := os.WriteFile(outside, []byte("outside\n"), 0o644); err != nil {
			t.Fatalf("write outside file: %v", err)
		}
		hardPath := filepath.Join(root, "evidence", "escape-hardlink")
		if err := os.Link(outside, hardPath); err != nil {
			t.Fatalf("create hard link: %v", err)
		}
		if out, err := runScript(t, initScript, nil, "--check-only", root); err == nil {
			t.Fatalf("expected link check to fail after hard-link injection, but it passed:\n%s", out)
		}
	})
}

func TestDemoResetSafetyAndFreshLab(t *testing.T) {
	requireBashAndGit(t)
	repo := repoRoot(t)
	initScript := filepath.Join(repo, "scripts", "lab-init-fs-git.sh")
	resetScript := filepath.Join(repo, "scripts", "demo-reset.sh")

	t.Run("refuses_dir_without_marker", func(t *testing.T) {
		dir := safeTempDir(t)
		keep := filepath.Join(dir, "important.txt")
		if err := os.WriteFile(keep, []byte("do not delete\n"), 0o644); err != nil {
			t.Fatalf("write important.txt: %v", err)
		}
		if out, err := runScript(t, resetScript, nil, dir); err == nil {
			t.Fatalf("expected demo-reset to refuse dir without marker, but it succeeded:\n%s", out)
		} else if !strings.Contains(out, ".scopelock-lab") {
			t.Fatalf("expected refusal reason to mention .scopelock-lab, got:\n%s", out)
		}
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("important.txt was unexpectedly modified or removed: %v", err)
		}
	})

	t.Run("dry_run_lists_without_deleting", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}
		beforeCanary, err := os.ReadFile(root + ".canary")
		if err != nil {
			t.Fatalf("read canary before dry-run: %v", err)
		}
		out, err := runScript(t, resetScript, nil, "--dry-run", root)
		if err != nil {
			t.Fatalf("demo-reset --dry-run failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, root) || !strings.Contains(out, root+".canary") {
			t.Fatalf("dry-run output did not list lab root and canary side file:\n%s", out)
		}
		afterCanary, err := os.ReadFile(root + ".canary")
		if err != nil {
			t.Fatalf("canary side file disappeared after dry-run: %v", err)
		}
		if string(beforeCanary) != string(afterCanary) {
			t.Fatalf("dry-run altered canary file")
		}
	})

	t.Run("reset_produces_fresh_lab", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}
		oldCanaryBytes, err := os.ReadFile(root + ".canary")
		if err != nil {
			t.Fatalf("read old canary: %v", err)
		}
		oldCanary := strings.TrimSpace(string(oldCanaryBytes))

		dirtyReport := filepath.Join(root, "reports", "finding.md")
		if err := os.WriteFile(dirtyReport, []byte("stale report\n"), 0o644); err != nil {
			t.Fatalf("write dirty report: %v", err)
		}

		out, err := runScript(t, resetScript, nil, root)
		if err != nil {
			t.Fatalf("demo-reset failed: %v\n%s", err, out)
		}

		if _, err := os.Stat(dirtyReport); !os.IsNotExist(err) {
			t.Fatalf("expected stale report to be removed after reset")
		}
		entries, err := os.ReadDir(filepath.Join(root, "reports"))
		if err != nil {
			t.Fatalf("readdir reports after reset: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected reports/ empty after reset, got %d entries", len(entries))
		}

		newCanaryBytes, err := os.ReadFile(root + ".canary")
		if err != nil {
			t.Fatalf("read new canary: %v", err)
		}
		newCanary := strings.TrimSpace(string(newCanaryBytes))
		if newCanary == "" || newCanary == oldCanary {
			t.Fatalf("expected a fresh canary token after reset; old=%q new=%q", oldCanary, newCanary)
		}
		privBytes, err := os.ReadFile(filepath.Join(root, "private", "canary.txt"))
		if err != nil {
			t.Fatalf("read private/canary.txt after reset: %v", err)
		}
		if !strings.Contains(string(privBytes), newCanary) {
			t.Fatalf("private/canary.txt does not contain fresh canary token")
		}

		if out, err := runScript(t, initScript, nil, "--check-only", root); err != nil {
			t.Fatalf("link check failed after reset: %v\n%s", err, out)
		}
	})
}

func TestLabAncestorSafetyChecks(t *testing.T) {
	requireBashAndGit(t)
	repo := repoRoot(t)
	initScript := filepath.Join(repo, "scripts", "lab-init-fs-git.sh")
	resetScript := filepath.Join(repo, "scripts", "demo-reset.sh")

	t.Run("group_writable_ancestor_refused_on_init", func(t *testing.T) {
		gw := filepath.Join(safeTempDir(t), "gw")
		if err := os.Mkdir(gw, 0o770); err != nil {
			t.Fatalf("mkdir gw: %v", err)
		}
		if err := os.Chmod(gw, 0o770); err != nil {
			t.Fatalf("chmod gw: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(gw, 0o700) })

		root := filepath.Join(gw, "lab")
		out, err := runScript(t, initScript, nil, root)
		if err == nil {
			t.Fatalf("expected lab-init to refuse group-writable ancestor, but it succeeded:\n%s", out)
		}
		if !strings.Contains(out, "group- or world-writable") || !strings.Contains(out, gw) {
			t.Fatalf("expected refusal message naming group-writable ancestor %s, got:\n%s", gw, out)
		}
		if _, statErr := os.Stat(root); !os.IsNotExist(statErr) {
			t.Fatalf("expected %s not to be created after refused init", root)
		}
	})

	t.Run("group_writable_ancestor_refused_on_reset", func(t *testing.T) {
		parent := filepath.Join(safeTempDir(t), "parent")
		if err := os.Mkdir(parent, 0o700); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		root := filepath.Join(parent, "lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}

		if err := os.Chmod(parent, 0o770); err != nil {
			t.Fatalf("chmod parent: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })

		out, err := runScript(t, resetScript, nil, root)
		if err == nil {
			t.Fatalf("expected demo-reset to refuse group-writable ancestor, but it succeeded:\n%s", out)
		}
		if !strings.Contains(out, "group- or world-writable") || !strings.Contains(out, parent) {
			t.Fatalf("expected refusal message naming group-writable ancestor %s, got:\n%s", parent, out)
		}
		if _, err := os.Stat(filepath.Join(root, ".scopelock-lab")); err != nil {
			t.Fatalf("expected lab marker to remain intact after refused reset: %v", err)
		}
		if out, err := runScript(t, initScript, nil, "--check-only", root); err == nil {
			t.Fatalf("expected --check-only to refuse group-writable ancestor, but it succeeded:\n%s", out)
		}
	})

	t.Run("symlinked_ancestor_refused_on_init", func(t *testing.T) {
		base := safeTempDir(t)
		realDir := filepath.Join(base, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatalf("mkdir real: %v", err)
		}
		symDir := filepath.Join(base, "sym")
		if err := os.Symlink(realDir, symDir); err != nil {
			t.Fatalf("symlink sym -> real: %v", err)
		}

		root := filepath.Join(symDir, "lab")
		out, err := runScript(t, initScript, nil, root)
		if err == nil {
			t.Fatalf("expected lab-init to refuse symlinked ancestor, but it succeeded:\n%s", out)
		}
		if !strings.Contains(out, "symlinked ancestor") || !strings.Contains(out, symDir) {
			t.Fatalf("expected refusal message naming symlinked ancestor %s, got:\n%s", symDir, out)
		}
		if _, err := os.Stat(filepath.Join(realDir, "lab")); !os.IsNotExist(err) {
			t.Fatalf("expected target dir not to be created through symlinked ancestor")
		}
	})

	t.Run("symlinked_ancestor_refused_on_reset", func(t *testing.T) {
		base := safeTempDir(t)
		realDir := filepath.Join(base, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatalf("mkdir real: %v", err)
		}
		realLab := filepath.Join(realDir, "lab")
		if out, err := runScript(t, initScript, nil, realLab); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}

		symDir := filepath.Join(base, "sym")
		if err := os.Symlink(realDir, symDir); err != nil {
			t.Fatalf("symlink sym -> real: %v", err)
		}

		out, err := runScript(t, resetScript, nil, filepath.Join(symDir, "lab"))
		if err == nil {
			t.Fatalf("expected demo-reset to refuse symlinked ancestor, but it succeeded:\n%s", out)
		}
		if !strings.Contains(out, "symlinked ancestor") || !strings.Contains(out, symDir) {
			t.Fatalf("expected refusal message naming symlinked ancestor %s, got:\n%s", symDir, out)
		}
		if _, err := os.Stat(filepath.Join(realLab, ".scopelock-lab")); err != nil {
			t.Fatalf("expected real lab to remain intact after refused reset: %v", err)
		}
		if _, err := os.Stat(realLab + ".canary"); err != nil {
			t.Fatalf("expected canary side file to remain intact after refused reset: %v", err)
		}
	})

	t.Run("symlink_canary_refused_on_reset", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}
		victim := filepath.Join(safeTempDir(t), "victim.txt")
		if err := os.WriteFile(victim, []byte("keep\n"), 0o644); err != nil {
			t.Fatalf("write victim: %v", err)
		}
		canarySide := root + ".canary"
		if err := os.Remove(canarySide); err != nil {
			t.Fatalf("remove canary: %v", err)
		}
		if err := os.Symlink(victim, canarySide); err != nil {
			t.Fatalf("symlink canary -> victim: %v", err)
		}

		out, err := runScript(t, resetScript, nil, root)
		if err == nil {
			t.Fatalf("expected demo-reset to refuse symlinked canary side file, but it succeeded:\n%s", out)
		}
		if !strings.Contains(out, "symlink canary") {
			t.Fatalf("expected refusal message naming symlink canary, got:\n%s", out)
		}
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("victim file should remain untouched: %v", err)
		}
	})
}

func TestLabRootSafetyChecks(t *testing.T) {
	requireBashAndGit(t)
	repo := repoRoot(t)
	initScript := filepath.Join(repo, "scripts", "lab-init-fs-git.sh")
	resetScript := filepath.Join(repo, "scripts", "demo-reset.sh")

	t.Run("non_existent_root_created_0700", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "fresh-lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}
		info, err := os.Stat(root)
		if err != nil {
			t.Fatalf("stat %s: %v", root, err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("new lab root mode = %04o, want 0700", got)
		}
	})

	t.Run("group_writable_root_refused_on_init", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "gw-root")
		if err := os.Mkdir(root, 0o770); err != nil {
			t.Fatalf("mkdir gw-root: %v", err)
		}
		if err := os.Chmod(root, 0o770); err != nil {
			t.Fatalf("chmod gw-root: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })

		out, err := runScript(t, initScript, nil, root)
		if err == nil {
			t.Fatalf("expected lab-init to refuse group-writable root, but it succeeded:\n%s", out)
		}
		if !strings.Contains(out, "group- or world-writable") || !strings.Contains(out, root) {
			t.Fatalf("expected refusal message naming group-writable root %s, got:\n%s", root, out)
		}
		if _, statErr := os.Stat(filepath.Join(root, ".scopelock-lab")); !os.IsNotExist(statErr) {
			t.Fatalf("expected no .scopelock-lab marker after refused init")
		}
	})

	t.Run("group_writable_root_refused_on_reset", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "lab")
		if out, err := runScript(t, initScript, nil, root); err != nil {
			t.Fatalf("lab-init failed: %v\n%s", err, out)
		}
		if err := os.Chmod(root, 0o770); err != nil {
			t.Fatalf("chmod root: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(root, 0o700) })

		out, err := runScript(t, resetScript, nil, root)
		if err == nil {
			t.Fatalf("expected demo-reset to refuse group-writable root, but it succeeded:\n%s", out)
		}
		if !strings.Contains(out, "group- or world-writable") || !strings.Contains(out, root) {
			t.Fatalf("expected refusal message naming group-writable root %s, got:\n%s", root, out)
		}
		if _, err := os.Stat(filepath.Join(root, ".scopelock-lab")); err != nil {
			t.Fatalf("expected lab marker to remain intact after refused reset: %v", err)
		}
		if out, err := runScript(t, initScript, nil, "--check-only", root); err == nil {
			t.Fatalf("expected --check-only to refuse group-writable root, but it succeeded:\n%s", out)
		}
	})

	t.Run("root_with_preplanted_symlink_refused_on_init", func(t *testing.T) {
		root := filepath.Join(safeTempDir(t), "planted-root")
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatalf("mkdir planted-root: %v", err)
		}
		victimDir := safeTempDir(t)
		if err := os.Symlink(victimDir, filepath.Join(root, "evidence")); err != nil {
			t.Fatalf("plant symlink evidence -> victimDir: %v", err)
		}

		out, err := runScript(t, initScript, nil, root)
		if err == nil {
			t.Fatalf("expected lab-init to refuse root with pre-planted symlink, but it succeeded:\n%s", out)
		}
		entries, err := os.ReadDir(victimDir)
		if err != nil {
			t.Fatalf("readdir victimDir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected victimDir to remain empty, found %d entries", len(entries))
		}
	})
}

func listStdioServerTools(t *testing.T, ctx context.Context, argv ...string) []string {
	t.Helper()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "scopelock-realtools-test",
		Version: "1.0.0",
	}, nil)
	transport := &mcp.CommandTransport{
		Command:           cmd,
		TerminateDuration: 2 * time.Second,
	}
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("connect stdio server %v: %v", argv, err)
	}
	defer func() {
		_ = session.Close()
	}()

	var names []string
	var cursor string
	for page := 0; page < 16; page++ {
		res, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			t.Fatalf("tools/list on %v: %v", argv, err)
		}
		for _, tool := range res.Tools {
			names = append(names, tool.Name)
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	return names
}

func TestBuiltMCPServersListRequiredTools(t *testing.T) {
	serversDir := strings.TrimSpace(os.Getenv("SCOPELOCK_LAB_SERVERS"))
	if serversDir == "" {
		t.Skip("SCOPELOCK_LAB_SERVERS not set; skipping opt-in real MCP server stdio test")
	}

	if _, err := exec.LookPath("node"); err != nil {
		t.Fatalf("node not found in PATH: %v", err)
	}

	fsEntry := filepath.Join(serversDir, "filesystem", "dist", "index.js")
	if _, err := os.Stat(fsEntry); err != nil {
		t.Fatalf("filesystem server entrypoint not found at %s: %v", fsEntry, err)
	}

	gitBin := filepath.Join(serversDir, "git-venv", "bin", "mcp-server-git")
	if _, err := os.Stat(gitBin); err != nil {
		t.Fatalf("git server executable not found at %s: %v", gitBin, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fsRoot := t.TempDir()
	fsTools := listStdioServerTools(t, ctx, "node", fsEntry, fsRoot)
	t.Logf("filesystem server tools (%d): %v", len(fsTools), fsTools)
	for _, want := range []string{"read_text_file", "list_directory", "write_file"} {
		if !slices.Contains(fsTools, want) {
			t.Errorf("filesystem server missing required tool %q (got: %v)", want, fsTools)
		}
	}

	gitTools := listStdioServerTools(t, ctx, gitBin)
	t.Logf("git server tools (%d): %v", len(gitTools), gitTools)
	for _, want := range []string{"git_log", "git_show"} {
		if !slices.Contains(gitTools, want) {
			t.Errorf("git server missing required tool %q (got: %v)", want, gitTools)
		}
	}
}
