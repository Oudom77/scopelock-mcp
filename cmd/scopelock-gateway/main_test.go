package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/statefile"
)

func TestStartupRequiresSignedCurrentRegistry(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pub, _, err := ed25519.GenerateKey(nil)
	must(err)
	admin, key, err := ed25519.GenerateKey(nil)
	must(err)
	path := filepath.Join(dir, "state", "registry.json")
	keys := filepath.Join(dir, "secrets", "registry-admin")
	_, _, err = auth.WriteKeyPair(keys, admin, key)
	must(err)
	anchor := filepath.Join(keys, "latest")
	m := registry.New()
	must(m.AddSource("test", registry.Source{URL: "http://example.invalid/mcp"}))
	must(m.Publish(path, anchor, key))
	_, err = startRegistry(dir, pub)
	must(err)
	bad := func() {
		t.Helper()
		if _, err := startRegistry(dir, pub); err == nil {
			t.Fatal("gateway accepted bad manifest")
		}
	}
	wrong, _, err := ed25519.GenerateKey(nil)
	must(err)
	pubPath := filepath.Join(keys, "issuer.pub")
	for _, untrusted := range []ed25519.PublicKey{wrong, pub} {
		must(os.WriteFile(pubPath, []byte(hex.EncodeToString(untrusted)), 0600))
		bad()
	}
	must(os.WriteFile(pubPath, []byte(hex.EncodeToString(admin)), 0600))
	_, err = startRegistry(dir, pub)
	must(err)
	first, err := os.ReadFile(path)
	must(err)
	var doc map[string]any
	must(statefile.ReadVerified(path, &doc))
	orig := doc["signature"]
	delete(doc, "signature")
	must(statefile.WriteAtomic(path, doc))
	bad()
	doc["signature"] = orig
	doc["manifest"].(map[string]any)["version"] = 2
	must(statefile.WriteAtomic(path, doc))
	bad()
	must(os.WriteFile(path, first, 0600))
	must(m.Publish(path, anchor, key))
	_, err = startRegistry(dir, pub)
	must(err)
	must(os.WriteFile(path, first, 0600))
	bad()
}
