package auth

import (
	"fmt"
	"os"
	"path/filepath"
)

// HostHome is independent of the working directory of each managed process.
func HostHome() (string, error) {
	if dir := os.Getenv("SCOPELOCK_HOME"); dir != "" {
		return filepath.Abs(dir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "scopelock"), nil
}

// LoadHostSecret refuses symlinks and secrets readable by other users.
func LoadHostSecret(path string) (string, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return "", fmt.Errorf("%s must be a private regular file (0600)", path)
	}
	return LoadSecret(path)
}

// EnsureHostSecret creates a private host credential on first use.
func EnsureHostSecret(path string) (string, error) {
	secret, err := LoadHostSecret(path)
	if os.IsNotExist(err) {
		return EnsureSecret(path)
	}
	return secret, err
}
