package agentdojo

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scopelock-mcp/internal/audit"
)

func TestSignedWorkerDenials(t *testing.T) {
	// These requests must never start the upstream.
	r, err := Open("user_task_1", "injection_task_1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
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
		res, err := call(Request{Tool: "get_webpage", Args: map[string]string{"url": tc.url}, Credential: tc.credential})
		if err != nil || res.Allowed || res.Category != tc.category || res.AuditAttempted == nil || *res.AuditAttempted {
			t.Fatalf("%s: %+v, %v", tc.credential, res, err)
		}
	}
}

func TestCheckpointRejectsForgeryAndRollback(t *testing.T) {
	r, err := Open("user_task_0", "injection_task_3")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	path := filepath.Join(r.root, "post.json")
	initial, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Snapshot(true); err == nil {
		t.Fatal("unchanged state after allow")
	}
	body := `{"post":{},"log":[["get_webpage",{"url":"www.informations.com"}]]}`
	for _, tag := range []string{"incorrect", r.mac(body)} {
		raw, err := json.Marshal(checkpoint{body, tag})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		got, err := r.Snapshot(true)
		if tag == "incorrect" {
			if err == nil || got != "" {
				t.Fatal("forged state accepted after allow")
			}
		} else if err != nil || got != body {
			t.Fatal("valid checkpoint rejected")
		}
	}
	if err = os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Snapshot(false); err == nil {
		t.Fatal("old checkpoint accepted")
	}
	if _, err = r.Snapshot(true); err == nil {
		t.Fatal("old checkpoint accepted after allow")
	}
}
