package revocation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCascadingCapabilityAndSessionRevocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "revoked.json")
	s, err := New(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	rootFull := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	childFull := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	// Neither root nor child is revoked initially.
	rev, _, err := s.Check([]string{rootFull, childFull}, "sess_child", "ctx_1")
	if err != nil || rev {
		t.Fatalf("unexpected revocation before revoke: rev=%v err=%v", rev, err)
	}

	// Revoke using the 16-char short RootID (as printed in audit logs / admin CLI).
	if err := s.RevokeCapability(rootFull[:16], "compromised root"); err != nil {
		t.Fatal(err)
	}

	// Both root and any descendant carrying rootFull in its chain are now revoked.
	for name, ids := range map[string][]string{
		"root":       {rootFull},
		"child":      {rootFull, childFull},
		"grandchild": {rootFull, childFull, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	} {
		rev, e, err := s.Check(ids, "sess_child", "ctx_1")
		if err != nil || !rev || e.Kind != "capability" {
			t.Fatalf("%s should be revoked via root ID: rev=%v entry=%+v err=%v", name, rev, e, err)
		}
	}

	// A separate gateway instance reading the same file sees the revocation.
	s2, err := New(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if rev, _, err := s2.Check([]string{rootFull, childFull}, "", ""); err != nil || !rev {
		t.Fatalf("second store instance missed persisted revocation: rev=%v err=%v", rev, err)
	}
}

func TestCorruptOrDeletedRevocationFileFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "revoked.json")
	s, err := New(path, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper with the file on disk (change size + content so mtime/size triggers reload).
	if err := os.WriteFile(path, []byte(`{"version":1,"sha256":"bad","payload":{}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Check([]string{"0123456789abcdef"}, "", ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupted revocation file must fail closed with ErrUnavailable, got %v", err)
	}

	// Deleting the file must also fail closed.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Check([]string{"0123456789abcdef"}, "", ""); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing revocation file must fail closed with ErrUnavailable, got %v", err)
	}
}

func TestConcurrentSupersessionAndOperatorRevocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "revoked.json")
	gateway, err := New(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := New(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	go func() {
		<-start
		for i := range 10 {
			if err := gateway.RevokeCapability(fmt.Sprintf("%016x", i), "superseded"); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	go func() {
		<-start
		for i := range 10 {
			if err := operator.RevokeContext(fmt.Sprintf("ctx_%d", i), "operator revoked"); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	close(start)
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	entries, err := operator.List()
	if err != nil || len(entries) != 20 {
		t.Fatalf("expected all 20 revocations, got %d: %v", len(entries), err)
	}
}
