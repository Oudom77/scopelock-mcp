package auth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHostSecrets(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	for _, override := range []string{"", filepath.Join(dir, "custom")} {
		t.Setenv("SCOPELOCK_HOME", override)
		got, err := HostHome()
		want := override
		if want == "" {
			want = filepath.Join(dir, ".config", "scopelock")
		}
		if err != nil || got != want {
			t.Fatalf("home %q %v", got, err)
		}
		var previous string
		for _, name := range []string{"adapter.secret", "host-ui.secret"} {
			path := filepath.Join(got, name)
			secret, err := EnsureHostSecret(path)
			if err != nil || secret == previous {
				t.Fatal("missing or repeated secret", err)
			}
			previous = secret
			if stat, err := os.Stat(path); err != nil || stat.Mode().Perm() != 0600 {
				t.Fatal("invalid permissions", err)
			}
			if again, err := EnsureHostSecret(path); err != nil || again != secret {
				t.Fatal("secret changed", err)
			}
			if err := os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
			if _, err := EnsureHostSecret(path); err == nil {
				t.Fatal("accepted public secret")
			}
		}
	}
}
