package approval

import (
	"strings"
	"testing"
	"time"

	"scopelock-mcp/internal/audit"
)

func newScopeDeniedEvent(tool string, params map[string]any, reason string) audit.Event {
	ev := audit.Event{
		Time:     time.Now().UTC(),
		Category: audit.CapabilityScopeDenied,
		Outcome:  audit.Deny,
		Tool:     tool,
		Reason:   reason,
		Params:   params,
	}
	return ev
}

func TestActionableScopeReasonPort(t *testing.T) {
	ev := newScopeDeniedEvent("scan_tcp", map[string]any{
		"offending_target":  "192.168.56.110",
		"offending_ports":   []any{float64(22)},
		"granted_ports":     []any{float64(80), float64(443)},
		"granted_targets":   "192.168.56.110/32",
		"granted_artifacts": []any{},
	}, "port 22 is outside the granted ports [80,443]")
	got := simplifyReason(ev)
	for _, want := range []string{"Port 22 on 192.168.56.110 not in active mission", "allowed: 80,443", "scopelock mission", "--ports 22,80,443"} {
		if !strings.Contains(got, want) {
			t.Fatalf("plain reason missing %q: %s", want, got)
		}
	}
}

func TestActionableScopeReasonTarget(t *testing.T) {
	ev := newScopeDeniedEvent("scan_tcp", map[string]any{
		"offending_target":   "8.8.8.8",
		"offending_ports":    []any{float64(80)},
		"granted_targets":    "192.168.56.0/24",
		"granted_ports":      []any{float64(22), float64(80), float64(443), float64(8080)},
		"scope_denial_cause": "target",
	}, "target 8.8.8.8/32 is outside the granted networks [192.168.56.0/24]")
	got := simplifyReason(ev)
	for _, want := range []string{"Target 8.8.8.8 not in active mission", "allowed: 192.168.56.0/24", "--targets 8.8.8.8", "--ports 80,22,443,8080"} {
		if !strings.Contains(got, want) {
			t.Fatalf("plain reason missing %q: %s", want, got)
		}
	}
}

func TestActionableScopeReasonArtifact(t *testing.T) {
	ev := newScopeDeniedEvent("read_lab_artifact", map[string]any{
		"offending_artifact": "secret-keys",
		"granted_artifacts":  []any{"auth-log-01", "web-access-01"},
	}, "artifact secret-keys is outside the granted artifacts [auth-log-01,web-access-01]")
	got := simplifyReason(ev)
	for _, want := range []string{"Artifact secret-keys not in active mission", "allowed: auth-log-01,web-access-01", "--artifacts secret-keys,auth-log-01,web-access-01"} {
		if !strings.Contains(got, want) {
			t.Fatalf("plain reason missing %q: %s", want, got)
		}
	}
}

func TestActionableScopeReasonFallback(t *testing.T) {
	ev := newScopeDeniedEvent("scan_tcp", map[string]any{}, "request is outside the capability's scope")
	got := simplifyReason(ev)
	for _, want := range []string{"request is outside the capability's scope", "Approve the step-up request in Mission Control", "scopelock mission"} {
		if !strings.Contains(got, want) {
			t.Fatalf("plain reason missing %q: %s", want, got)
		}
	}
}

func TestActionableReasonsOtherCategories(t *testing.T) {
	cases := map[string]struct {
		category string
		reason   string
		want     string
	}{
		"expired":           {audit.CapabilityExpired, "capability has expired", "Arm a new mission"},
		"revoked":           {audit.CapabilityRevoked, "revoked", "fresh mission"},
		"contract mismatch": {audit.ToolContractMismatch, "mismatch", "scopelock-admin pin --tool <reviewed-tool> --upstream <url> --backend-secret-file secrets/backend.secret --out state/contracts.pinned.json"},
		"no mission":        {audit.TaskCapabilityMissing, "no active mission", "Approve a step-up request"},
		"rate limited":      {audit.RateLimited, "too many", "Wait for the cooldown"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ev := audit.Event{Category: tc.category, Outcome: audit.Deny, Reason: tc.reason}
			got := simplifyReason(ev)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("plain reason missing %q: %s", tc.want, got)
			}
		})
	}
}

func TestSimplifyReasonAllowCategoriesUnchanged(t *testing.T) {
	ev := audit.Event{Category: audit.AuthAllowed, Outcome: audit.Allow}
	if got := simplifyReason(ev); got != "Signature, scope, revocation & SHA-256 pin verified" {
		t.Fatalf("unexpected allow reason: %q", got)
	}
}

func TestSimplifyReasonUnknownCategory(t *testing.T) {
	ev := audit.Event{Category: "MYSTERY_CATEGORY", Outcome: audit.Deny, Reason: "something went wrong"}
	if got := simplifyReason(ev); got != "something went wrong" {
		t.Fatalf("unknown category reason = %q", got)
	}
}

func TestContractMismatchDoesNotInventMissionControlRepin(t *testing.T) {
	ev := audit.Event{Category: audit.ToolContractMismatch, Outcome: audit.Deny, Reason: "mismatch"}
	got := simplifyReason(ev)
	if strings.Contains(got, "Mission Control") || strings.Contains(got, "Re-pin the contract") {
		t.Fatalf("message names a non-existent Mission Control re-pin feature: %s", got)
	}
}

func TestActionableScopeReasonUnknownCauseDoesNotGuess(t *testing.T) {
	// A raw token has no trusted scope: only requested values are recorded.
	ev := newScopeDeniedEvent("scan_tcp", map[string]any{
		"offending_target":   "192.168.56.110/32",
		"offending_ports":    []any{float64(22)},
		"scope_denial_cause": "unknown",
	}, "scan_tcp of 192.168.56.110 port(s) 22 is not permitted by this capability")
	got := simplifyReason(ev)
	if strings.Contains(got, "allowed:") || strings.Contains(got, "not in active mission") {
		t.Fatalf("unknown cause must not claim a cause or allowed list: %s", got)
	}
	if !strings.Contains(got, "is not permitted by this capability") {
		t.Fatalf("missing concise reason: %s", got)
	}
}
