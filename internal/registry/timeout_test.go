package registry

import (
	"testing"
	"time"
)

func TestSourceCallTimeout(t *testing.T) {
	base := Source{Command: []string{"standin"}}
	if got := base.callTimeout(); got != 10*time.Second {
		t.Fatalf("default call timeout: got %s, want 10s", got)
	}
	zero := base
	zero.CallTimeoutSeconds = 0
	if err := zero.validate("kali"); err != nil {
		t.Fatalf("0 seconds should use the default, got error: %v", err)
	}
	if got := zero.callTimeout(); got != 10*time.Second {
		t.Fatalf("zero call timeout: got %s, want 10s", got)
	}
	long := base
	long.CallTimeoutSeconds = 180
	if err := long.validate("kali"); err != nil {
		t.Fatalf("180 seconds should be accepted, got error: %v", err)
	}
	if got := long.callTimeout(); got != 180*time.Second {
		t.Fatalf("180s call timeout: got %s, want 180s", got)
	}
	for _, seconds := range []int{301, -1} {
		bad := base
		bad.CallTimeoutSeconds = seconds
		if err := bad.validate("kali"); err == nil {
			t.Fatalf("%d seconds should be rejected", seconds)
		}
	}
}
