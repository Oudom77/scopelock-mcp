package main

import (
	"slices"
	"strings"
	"testing"
)

func TestFilteredEnvForOpenCodeStripsSensitiveSecrets(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"HOME=/home/user",
		"SCOPELOCK_ORCH_TOKEN=old-token",
		"SCOPELOCK_APPROVAL_SECRET=must-not-leak",
		"SCOPELOCK_GATEWAY_APPROVAL_SECRET=must-not-leak-2",
		"SCOPELOCK_BACKEND_SECRET=must-not-leak-3",
		"SCOPELOCK_CONTROL_SECRET=must-not-leak-4",
		"SCOPELOCK_WORKER_TOKEN=must-not-leak-5",
		"SCOPELOCK_ISSUER_KEY_FILE=/secret/issuer.key",
	}
	got := filteredEnvForOpenCode(base, "fresh-orch-token")

	if !slices.Contains(got, "SCOPELOCK_ORCH_TOKEN=fresh-orch-token") {
		t.Fatalf("expected fresh SCOPELOCK_ORCH_TOKEN, got %v", got)
	}
	if !slices.Contains(got, "PATH=/usr/bin") {
		t.Fatalf("expected PATH preserved, got %v", got)
	}
	for _, kv := range got {
		for _, forbidden := range []string{
			"old-token",
			"SCOPELOCK_APPROVAL_SECRET",
			"SCOPELOCK_GATEWAY_APPROVAL_SECRET",
			"SCOPELOCK_BACKEND_SECRET",
			"SCOPELOCK_CONTROL_SECRET",
			"SCOPELOCK_WORKER_TOKEN",
			"SCOPELOCK_ISSUER_KEY_FILE",
		} {
			if strings.Contains(kv, forbidden) {
				t.Fatalf("environment leaked forbidden entry %q in %q", forbidden, kv)
			}
		}
	}
}

func TestRedactSensitiveLogLineAndArgs(t *testing.T) {
	if got := redactSensitiveLogLine("  One-Click Auto-Login URL (single-use): http://127.0.0.1:8095/auth?token=deadbeef"); strings.Contains(got, "deadbeef") {
		t.Fatalf("magic URL not redacted: %q", got)
	}
	if got := redactSensitiveLogLine("  Fallback Operator PIN: 48291047"); strings.Contains(got, "48291047") {
		t.Fatalf("operator PIN not redacted: %q", got)
	}
	gotArgs := buildOpenCodeArgs([]string{"--", "--model", "bonsai/bonsai2-27b"})
	wantArgs := []string{"--standalone", "--model", "bonsai/bonsai2-27b"}
	if !slices.Equal(gotArgs, wantArgs) {
		t.Fatalf("buildOpenCodeArgs got %v, want %v", gotArgs, wantArgs)
	}
	if helpArgs := buildOpenCodeArgs([]string{"--help"}); !slices.Equal(helpArgs, []string{"--help"}) {
		t.Fatalf("expected --help untouched, got %v", helpArgs)
	}
}
