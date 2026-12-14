package session

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionLifecycleAndCascadingRevocation(t *testing.T) {
	now := time.Now().UTC()
	clock := func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "sessions.json")

	reg, err := NewRegistry(path, clock)
	if err != nil {
		t.Fatal(err)
	}

	root, rootTok, err := reg.CreateRoot("ctx_lab_1", "opencode-ses-1", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	child1, child1Tok, err := reg.CreateChild(root.ID, "opencode-sub-1", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	child2, child2Tok, err := reg.CreateChild(root.ID, "opencode-sub-2", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if child1.ContextID != root.ContextID || child2.ContextID != root.ContextID {
		t.Fatal("children did not inherit stable root ContextID")
	}
	if child1.ID == child2.ID || child1Tok == child2Tok {
		t.Fatal("sibling sessions must have distinct IDs and auth tokens")
	}

	// Authenticate succeeds with valid token, fails with wrong token.
	if got, err := reg.Authenticate(child1Tok); err != nil || got.ID != child1.ID {
		t.Fatalf("valid child auth failed: %v", err)
	}
	if _, err := reg.Authenticate("slsess_wrong"); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("wrong token accepted: %v", err)
	}

	// Revoking child1 does NOT revoke root or sibling child2.
	if _, err := reg.Revoke(child1.ID, "worker compromised"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Authenticate(child1Tok); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("revoked child1 still authenticated: %v", err)
	}
	if _, err := reg.Authenticate(child2Tok); err != nil {
		t.Fatalf("sibling child2 should remain active: %v", err)
	}

	// Revoking root cascades to child2!
	affected, err := reg.Revoke(root.ID, "task ended")
	if err != nil || len(affected) != 3 {
		t.Fatalf("cascading revoke expected 3 sessions, got %v err=%v", affected, err)
	}
	if _, err := reg.Authenticate(rootTok); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("revoked root still authenticated: %v", err)
	}
	if _, err := reg.Authenticate(child2Tok); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("child2 must be revoked when parent is revoked: %v", err)
	}

	// Reload from disk preserves revocation state.
	reg2, err := NewRegistry(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg2.Authenticate(child2Tok); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("reloaded registry did not preserve revocation: %v", err)
	}
}

func TestRotateTokenPersistsAndPreservesAncestry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	reg, err := NewRegistry(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	root, old, err := reg.CreateRoot("", "root", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	child, childToken, err := reg.CreateChild(root.ID, "helper", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	next, err := reg.RotateToken(root.ID)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewRegistry(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*Registry{reg, reloaded} {
		if _, err := r.Authenticate(old); !errors.Is(err, ErrUnknownSession) {
			t.Fatal("stale token accepted")
		}
		if got, err := r.Authenticate(next); err != nil || got.ID != root.ID || !got.ExpiresAt.Equal(root.ExpiresAt) {
			t.Fatal("identity or expiration changed")
		}
		if got, err := r.Authenticate(childToken); err != nil || got.ParentSessionID != root.ID {
			t.Fatal("child lost")
		}
	}
	if err := reg.Close(root.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.RotateToken(child.ID); !errors.Is(err, ErrSessionClosed) {
		t.Fatal("closed child rotated")
	}
}
