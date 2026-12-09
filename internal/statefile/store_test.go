package statefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAtomicAndReadVerified(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	type sample struct {
		Items []string `json:"items"`
	}
	if err := WriteAtomic(path, sample{Items: []string{"a", "b"}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions = %o, want 0600", info.Mode().Perm())
	}
	var got sample
	if err := ReadVerified(path, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || got.Items[0] != "a" || got.Items[1] != "b" {
		t.Fatalf("unexpected payload: %+v", got)
	}

	// Corrupt a byte inside the file -> must fail closed with ErrCorrupt.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-10] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReadVerified(path, &got); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupted file error = %v, want ErrCorrupt", err)
	}
}
