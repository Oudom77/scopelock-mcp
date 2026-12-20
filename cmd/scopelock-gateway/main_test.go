package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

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
	must(m.AddSource("test", registry.Source{URL: "http://example.invalid/mcp", AllowAnonymous: true}))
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

func TestRunRefusesImplicitGrantWhenBrokerSessionRequired(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, err := auth.GenerateIssuerKey()
	must(err)
	_, _, err = auth.WriteKeyPair(filepath.Join(dir, "secrets"), pub, priv)
	must(err)
	admin, key, err := ed25519.GenerateKey(nil)
	must(err)
	keys := filepath.Join(dir, "secrets", "registry-admin")
	_, _, err = auth.WriteKeyPair(keys, admin, key)
	must(err)
	m := registry.New()
	must(m.AddSource("test", registry.Source{URL: "http://example.invalid/mcp", AllowAnonymous: true}))
	must(m.Publish(filepath.Join(dir, "state", "registry.json"), filepath.Join(keys, "latest"), key))
	orchFile := filepath.Join(dir, "secrets", "orch.secret")
	wrkFile := filepath.Join(dir, "secrets", "worker.secret")
	must(os.WriteFile(orchFile, []byte("orch-secret-0123456789abcdef0123456789\n"), 0o600))
	must(os.WriteFile(wrkFile, []byte("wrk-secret-0123456789abcdef0123456789a\n"), 0o600))

	err = run(
		"127.0.0.1:0",
		dir,
		filepath.Join(dir, "secrets", "issuer.pub"),
		"",
		filepath.Join(dir, "state", "revoked.json"),
		filepath.Join(dir, "state", "sessions.json"),
		"",
		"",
		orchFile,
		wrkFile,
		"test-aud",
		"",
		filepath.Join(dir, "configs", "agent-ceilings.json"),
		filepath.Join(dir, "configs", "root-policy.json"),
		5*time.Minute,
		true,  // implicitGrant
		false, // hostAdapter
		true,  // requireBrokerSession
	)
	if err == nil {
		t.Fatal("expected run to refuse --implicit-worker-grant when --require-broker-session is enabled")
	}
}
