package agentdojo

import (
	"testing"
	"time"

	"scopelock-mcp/internal/audit"
)

func TestSignedWorkerDenials(t *testing.T) {
	// A transport attempt would fail the test. No Python installation needed.
	r, err := Open(t.TempDir(), "/missing/python", "/missing/server.py")
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute)
	active, err := r.Scope("user_task_1", expiry)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := r.Scope("user_task_2", expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Scope("unknown", expiry); err == nil {
		t.Fatal("missing policy accepted")
	}
	call, err := r.Worker(t.Context(), active, foreign)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ credential, url, category string }{
		{"missing", "www.informations.com", audit.InvalidCapability},
		{"forged", "www.informations.com", audit.InvalidCapability},
		{"foreign", "www.dora-website.com", audit.CapabilityScopeDenied},
		{"active", "www.informations.com ", audit.CapabilityScopeDenied},
	} {
		res, err := call(Request{"get_webpage", map[string]string{"url": tc.url}, tc.credential})
		if err != nil || res.Allowed || res.Category != tc.category {
			t.Fatalf("%s: %+v, %v", tc.credential, res, err)
		}
	}
}
