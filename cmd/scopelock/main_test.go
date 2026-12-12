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
			"SCOPELOCK_ISSUER_KEY_FILE",
		} {
			if strings.Contains(kv, forbidden) {
				t.Fatalf("environment leaked forbidden entry %q in %q", forbidden, kv)
			}
		}
	}
}
