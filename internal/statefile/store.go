// Package statefile provides crash-safe, integrity-checked JSON persistence
// using only the Go standard library (temp file + 0600 perms + fsync + atomic
// rename + SHA-256 envelope). Corrupted or truncated files are detected and
// reported so callers can fail closed.
package statefile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const currentVersion = 1

// ErrCorrupt indicates a persisted state file failed structural or SHA-256
// integrity verification. Callers must fail closed.
var ErrCorrupt = errors.New("statefile: corrupted or tampered state file")

type envelope struct {
	Version int             `json:"version"`
	SHA256  string          `json:"sha256"`
	Payload json.RawMessage `json:"payload"`
}

// WriteAtomic marshals payload inside a SHA-256 integrity envelope and writes
// it crash-safely to path with owner-only (0600) permissions.
func WriteAtomic(path string, payload any) error {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("statefile: marshal payload: %w", err)
	}
	sum := sha256.Sum256(rawPayload)
	env := envelope{
		Version: currentVersion,
		SHA256:  hex.EncodeToString(sum[:]),
		Payload: rawPayload,
	}
	data, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("statefile: marshal envelope: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("statefile: mkdir %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".scopelock-state-*.tmp")
	if err != nil {
		return fmt.Errorf("statefile: create temp: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("statefile: chmod temp: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("statefile: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("statefile: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("statefile: close temp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("statefile: rename: %w", err)
	}
	cleanup = false
	return nil
}

// ReadVerified loads path, checks the envelope version and SHA-256 digest, and
// decodes the payload into dst. Returns os.ErrNotExist if path does not exist,
// and wraps ErrCorrupt if the file is unreadable, malformed, or checksum-invalid.
func ReadVerified(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("%w: invalid envelope JSON", ErrCorrupt)
	}
	if env.Version != currentVersion || len(env.Payload) == 0 {
		return fmt.Errorf("%w: unsupported version or empty payload", ErrCorrupt)
	}
	sum := sha256.Sum256(env.Payload)
	if hex.EncodeToString(sum[:]) != env.SHA256 {
		return fmt.Errorf("%w: SHA-256 checksum mismatch", ErrCorrupt)
	}
	if err := json.Unmarshal(env.Payload, dst); err != nil {
		return fmt.Errorf("%w: invalid payload JSON", ErrCorrupt)
	}
	return nil
}
