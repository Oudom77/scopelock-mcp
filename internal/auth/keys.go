package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// GenerateIssuerKey creates a fresh Ed25519 issuer key pair using crypto/rand.
func GenerateIssuerKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// WriteKeyPair stores the private seed and the public key as hex files.
// The private file is created with owner-only permissions and is never
// overwritten: rotating the issuer key is a deliberate act.
func WriteKeyPair(dir string, pub ed25519.PublicKey, priv ed25519.PrivateKey) (privPath, pubPath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	privPath = filepath.Join(dir, "issuer.key")
	pubPath = filepath.Join(dir, "issuer.pub")
	f, err := os.OpenFile(privPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", fmt.Errorf("refusing to overwrite issuer key: %w", err)
	}
	if _, err := f.WriteString(hex.EncodeToString(priv.Seed()) + "\n"); err != nil {
		f.Close()
		return "", "", err
	}
	if err := f.Close(); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return "", "", err
	}
	return privPath, pubPath, nil
}

// LoadPrivateKey reads a hex-encoded Ed25519 seed.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("issuer key file is not a hex-encoded Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadPublicKey reads a hex-encoded Ed25519 public key from a file.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(string(raw))
}

// ParsePublicKey decodes a hex-encoded Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("issuer public key is not a hex-encoded Ed25519 key")
	}
	return ed25519.PublicKey(b), nil
}

// GenerateSecret returns a 256-bit random hex-encoded bearer secret.
func GenerateSecret() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// EnsureSecret creates path with a fresh 256-bit hex secret if it does not yet
// exist, or validates and returns the existing secret without overwriting it.
func EnsureSecret(path string) (string, error) {
	if _, err := os.Stat(path); err == nil {
		return LoadSecret(path)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	}
	secret, err := GenerateSecret()
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(secret + "\n"); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return secret, nil
}

// LoadSecret reads a connection bearer secret from path and validates its shape.
func LoadSecret(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return ValidateSecret(string(raw))
}

// ValidateSecret trims surrounding whitespace and requires 32-128 non-whitespace
// characters so weak or empty credentials are refused.
func ValidateSecret(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) < 32 || len(s) > 128 || strings.ContainsAny(s, "\r\n\t ") {
		return "", errors.New("connection secret must contain 32 to 128 non-whitespace characters")
	}
	return s, nil
}
