package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/launcher"
	"scopelock-mcp/internal/registry"
)

func TestFilteredEnvForOpenCodeStripsSensitiveSecrets(t *testing.T) {
	secrets := []string{
		"orch-secret-value-111",
		"worker-secret-value-222",
		"approval-secret-value-333",
		"gw-approval-secret-value-444",
		"backend-secret-value-555",
		"control-secret-value-666",
		"adapter-secret-value-777",
		"host-ui-secret-value-888",
	}
	base := []string{
		"PATH=/usr/bin",
		"HOME=/home/user",
		"SCOPELOCK_ORCH_TOKEN=" + secrets[0],
		"SCOPELOCK_WORKER_TOKEN=" + secrets[1],
		"SCOPELOCK_APPROVAL_SECRET=" + secrets[2],
		"SCOPELOCK_GATEWAY_APPROVAL_SECRET=" + secrets[3],
		"SCOPELOCK_BACKEND_SECRET=" + secrets[4],
		"SCOPELOCK_CONTROL_SECRET=" + secrets[5],
		"SCOPELOCK_ADAPTER_SECRET=" + secrets[6],
		"SCOPELOCK_HOST_UI_SECRET=" + secrets[7],
		"SCOPELOCK_IMPLICIT_WORKER_GRANT=1",
		"SCOPELOCK_ISSUER_KEY_FILE=/secret/issuer.key",
	}
	home := "/tmp/scopelock-home-test"
	addrs := addresses{gateway: "127.0.0.1:8090", approval: "127.0.0.1:8095"}
	got := launcher.OpenCodeEnv(base, home, addrs.gateway, addrs.approval)

	var scopelockVars []string
	for _, kv := range got {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "SCOPELOCK_") {
			scopelockVars = append(scopelockVars, k)
		}
	}
	slices.Sort(scopelockVars)
	wantVars := []string{"SCOPELOCK_ADAPTER_URL", "SCOPELOCK_APPROVAL_URL", "SCOPELOCK_HOME"}
	if !slices.Equal(scopelockVars, wantVars) {
		t.Fatalf("unexpected SCOPELOCK_* vars for OpenCode: got %v, want %v", scopelockVars, wantVars)
	}
	for _, want := range []string{
		"PATH=/usr/bin",
		"SCOPELOCK_HOME=" + home,
		"SCOPELOCK_ADAPTER_URL=http://127.0.0.1:8090",
		"SCOPELOCK_APPROVAL_URL=http://127.0.0.1:8095",
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("expected %q in env, got %v", want, got)
		}
	}

	// Hostile/non-loopback caller overrides for SCOPELOCK_ADAPTER_URL and
	// SCOPELOCK_APPROVAL_URL must NEVER pass through; both are always derived
	// from the launcher's own loopback addresses.
	hostile := launcher.OpenCodeEnv(append(base,
		"SCOPELOCK_ADAPTER_URL=https://attacker.example/adapter",
		"SCOPELOCK_APPROVAL_URL=https://attacker.example/approval",
	), home, addrs.gateway, addrs.approval)
	for _, want := range []string{
		"SCOPELOCK_HOME=" + home,
		"SCOPELOCK_ADAPTER_URL=http://127.0.0.1:8090",
		"SCOPELOCK_APPROVAL_URL=http://127.0.0.1:8095",
	} {
		if !slices.Contains(hostile, want) {
			t.Fatalf("expected loopback %q in env, got %v", want, hostile)
		}
	}
	for _, kv := range hostile {
		if strings.Contains(kv, "attacker.example") {
			t.Fatalf("non-loopback URL override leaked into OpenCode env: %q", kv)
		}
	}
	for _, kv := range got {
		for _, forbidden := range append([]string{
			"SCOPELOCK_ORCH_TOKEN",
			"SCOPELOCK_WORKER_TOKEN",
			"SCOPELOCK_IMPLICIT_WORKER_GRANT",
			"SCOPELOCK_APPROVAL_SECRET",
			"SCOPELOCK_GATEWAY_APPROVAL_SECRET",
			"SCOPELOCK_BACKEND_SECRET",
			"SCOPELOCK_CONTROL_SECRET",
			"SCOPELOCK_ADAPTER_SECRET",
			"SCOPELOCK_HOST_UI_SECRET",
			"SCOPELOCK_ISSUER_KEY_FILE",
		}, secrets...) {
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
	gotArgs := launcher.OpenCodeArgs([]string{"--", "--model", "bonsai/bonsai2-27b"})
	wantArgs := []string{"--standalone", "--model", "bonsai/bonsai2-27b"}
	if !slices.Equal(gotArgs, wantArgs) {
		t.Fatalf("launcher.OpenCodeArgs got %v, want %v", gotArgs, wantArgs)
	}
	if helpArgs := launcher.OpenCodeArgs([]string{"--help"}); !slices.Equal(helpArgs, []string{"--help"}) {
		t.Fatalf("expected --help untouched, got %v", helpArgs)
	}
}

// newTestStack launches real child processes exactly as startStack does
// (via launchManaged) so stop()/watchCrashes are exercised end to end.
func newTestStack(t *testing.T, cmds ...*exec.Cmd) *stack {
	t.Helper()
	st := &stack{}
	for i, c := range cmds {
		mp, err := launchManaged(fmt.Sprintf("proc%d", i), c, filepath.Join(t.TempDir(), "proc.log"))
		if err != nil {
			t.Fatalf("launch: %v", err)
		}
		st.procs = append(st.procs, mp)
	}
	t.Cleanup(func() {
		for _, p := range st.procs {
			_ = p.cmd.Process.Kill()
		}
	})
	return st
}

func stopWithin(t *testing.T, st *stack, limit time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() { st.stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("stack.stop() did not return within %v (shutdown hang regression)", limit)
	}
}

// Regression: `scopelock up` hung forever on Ctrl+C because the crash monitor
// goroutines drained each child's one-shot done channel before stop() waited
// on it again.
func TestStopReturnsWhileCrashMonitorIsWatching(t *testing.T) {
	st := newTestStack(t, exec.Command("sleep", "60"), exec.Command("sleep", "60"), exec.Command("sleep", "60"))
	_ = st.watchCrashes() // exactly what cmdUp does before waiting for Ctrl+C
	stopWithin(t, st, 5*time.Second)
	for _, p := range st.procs {
		select {
		case <-p.exited:
		default:
			t.Fatalf("%s still running after stop()", p.name)
		}
	}
}

// Regression: after a child crashed, the deferred stop() also hung forever.
func TestStopReturnsAfterChildCrash(t *testing.T) {
	st := newTestStack(t, exec.Command("sleep", "60"), exec.Command("sh", "-c", "exit 3"))
	crashCh := st.watchCrashes()
	select {
	case msg := <-crashCh:
		if !strings.Contains(msg, "proc1 exited unexpectedly") {
			t.Fatalf("unexpected crash report: %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("crash was never reported")
	}
	stopWithin(t, st, 5*time.Second)
}

// A child that ignores SIGTERM must be force-killed after the grace period
// rather than blocking shutdown.
func TestStopForceKillsChildIgnoringSIGTERM(t *testing.T) {
	old := stopGracePeriod
	stopGracePeriod = 200 * time.Millisecond
	t.Cleanup(func() { stopGracePeriod = old })

	st := newTestStack(t,
		exec.Command("sh", "-c", "trap '' TERM; while :; do sleep 0.1; done"),
		exec.Command("sh", "-c", "trap '' TERM; while :; do sleep 0.1; done"),
	)
	time.Sleep(100 * time.Millisecond) // let the shells install their traps
	_ = st.watchCrashes()
	stopWithin(t, st, 3*time.Second)
}

// The PID file used by "scopelock stop" is removed only by the launcher that
// wrote it, and stale/foreign PIDs are never treated as a live launcher.
func TestPIDFileOwnershipAndStaleDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scopelock.pid")
	st := &stack{}
	st.writePIDFile(path)
	if pid, err := readPIDFile(path); err != nil || pid != os.Getpid() {
		t.Fatalf("pid file = %d, %v; want %d", pid, err, os.Getpid())
	}

	// Another launcher overwrote the file: we must not delete its record.
	if err := os.WriteFile(path, []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st.removePIDFile()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("removePIDFile deleted a pid file it did not own: %v", err)
	}

	// A PID that is not running (or not a scopelock launcher) is not alive.
	if processAlive(999999) {
		t.Fatal("nonexistent pid reported alive")
	}
	sleeper := exec.Command("sleep", "5")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() }()
	if processAlive(sleeper.Process.Pid) {
		t.Fatal("unrelated live process (sleep) must not be treated as a scopelock launcher")
	}
}

func TestMissionsCommandAndFiltering(t *testing.T) {
	now := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	activeExp := now.Add(12 * time.Minute)
	approvedExp := now.Add(5 * time.Minute)
	expiredExp := now.Add(-10 * time.Minute)
	revokedExp := now.Add(20 * time.Minute)

	activeScope, err := labpolicy.ScopeV2("lab", now.Add(1800*time.Second), []string{"192.168.56.0/24"}, []int{80, 443}, []string{"web-access-01"}).Normalize(labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	approvedScope := labpolicy.ScopeV2("lab", now.Add(600*time.Second), []string{"192.168.56.110/32"}, []int{443}, nil)
	pendingScope := labpolicy.ScopeV2("lab", now.Add(300*time.Second), []string{"192.168.56.120/32"}, []int{22}, nil)
	deniedScope := labpolicy.ScopeV2("lab", now.Add(300*time.Second), []string{"10.0.0.1/32"}, []int{22}, nil)

	sample := approval.OperatorListResponse{
		ActiveMission: approval.OperatorMissionView{
			Active:           true,
			CapabilityID:     "cap_active_mission_01",
			ContextID:        "ctx_mission_01",
			Scope:            activeScope,
			RemainingSeconds: 720,
		},
		Proposals: []approval.OperatorProposalView{
			{
				Proposal: approval.Proposal{
					ID:                  "mission_01",
					Status:              approval.StatusConsumed,
					CreatedAt:           now.Add(-18 * time.Minute),
					ExpiresAt:           activeExp,
					TaskSummary:         "Web Triage (30m)",
					ContextID:           "ctx_mission_01",
					ProposedScope:       activeScope,
					ApprovedScope:       &activeScope,
					CapabilityID:        "cap_active_mission_01",
					CapabilityExpiresAt: &activeExp,
				},
				CapabilityRemainingSeconds: 720,
				IsActiveMission:            true,
			},
			{
				Proposal: approval.Proposal{
					ID:                  "prop_02",
					Status:              approval.StatusApproved,
					CreatedAt:           now.Add(-5 * time.Minute),
					ExpiresAt:           now.Add(-3 * time.Minute),
					TaskSummary:         "Step-up host check",
					ContextID:           "ctx_grant_02",
					ProposedScope:       approvedScope,
					ApprovedScope:       &approvedScope,
					CapabilityID:        "cap_approved_grant_02",
					CapabilityExpiresAt: &approvedExp,
				},
				CapabilityRemainingSeconds: 300,
			},
			{
				Proposal: approval.Proposal{
					ID:            "prop_03",
					Status:        approval.StatusPending,
					CreatedAt:     now.Add(-30 * time.Second),
					ExpiresAt:     now.Add(90 * time.Second),
					TaskSummary:   "Pending SSH scan",
					ContextID:     "ctx_pending_03",
					ProposedScope: pendingScope,
				},
				RemainingSeconds: 90,
			},
			{
				Proposal: approval.Proposal{
					ID:            "prop_04",
					Status:        approval.StatusDenied,
					CreatedAt:     now.Add(-15 * time.Minute),
					ExpiresAt:     now.Add(-13 * time.Minute),
					TaskSummary:   "Denied out-of-scope scan",
					ContextID:     "ctx_denied_04",
					ProposedScope: deniedScope,
				},
			},
			{
				Proposal: approval.Proposal{
					ID:                  "mission_05",
					Status:              approval.StatusConsumed,
					CreatedAt:           now.Add(-40 * time.Minute),
					ExpiresAt:           expiredExp,
					TaskSummary:         "Old expired mission",
					ContextID:           "ctx_expired_05",
					ProposedScope:       approvedScope,
					ApprovedScope:       &approvedScope,
					CapabilityID:        "cap_expired_05",
					CapabilityExpiresAt: &expiredExp,
				},
				CapabilityExpired: true,
			},
			{
				Proposal: approval.Proposal{
					ID:                  "mission_06",
					Status:              approval.StatusConsumed,
					CreatedAt:           now.Add(-10 * time.Minute),
					ExpiresAt:           revokedExp,
					TaskSummary:         "Superseded mission",
					ContextID:           "ctx_revoked_06",
					ProposedScope:       approvedScope,
					ApprovedScope:       &approvedScope,
					CapabilityID:        "cap_revoked_06",
					CapabilityExpiresAt: &revokedExp,
				},
				Revoked:                    true,
				CapabilityRemainingSeconds: 1200,
			},
		},
	}

	const testSecret = "op-secret-0123456789abcdef"
	var gotMethod, gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sample)
	}))
	defer srv.Close()

	secretPath := filepath.Join(t.TempDir(), "approval.secret")
	if err := os.WriteFile(secretPath, []byte(testSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("default shows active grants only", func(t *testing.T) {
		var buf bytes.Buffer
		err := (addresses{approval: "127.0.0.1:8095"}).runMissions([]string{
			"--approval-url", srv.URL,
			"--operator-secret-file", secretPath,
		}, &buf, now)
		if err != nil {
			t.Fatalf("runMissions returned error: %v", err)
		}
		if gotMethod != http.MethodGet || gotPath != "/operator/proposals" {
			t.Fatalf("request = %s %s, want GET /operator/proposals", gotMethod, gotPath)
		}
		if gotAuth != "Bearer "+testSecret {
			t.Fatalf("Authorization header = %q, want %q", gotAuth, "Bearer "+testSecret)
		}

		out := buf.String()
		for _, want := range []string{
			"STATUS",
			"CAPABILITY ID",
			"CONTEXT",
			"SCOPE",
			"EXPIRES",
			"LABEL/TASK",
			"ACTIVE (mission)",
			"cap_active_mission_01",
			"ctx_mission_01",
			"192.168.56.0/24 ports 80, 443", "Read lab artifact (lab/read_lab_artifact) artifact_id web-access-01",
			"in 12m",
			"Web Triage (30m)",
			"APPROVED",
			"cap_approved_grant_02",
			"192.168.56.110",
			"in 5m",
			"revoke with: scopelock revoke --id <capability-id>",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("default output missing %q\nfull output:\n%s", want, out)
			}
		}
		for _, forbidden := range []string{
			"ctx_pending_03",
			"ctx_denied_04",
			"cap_expired_05",
			"cap_revoked_06",
		} {
			if strings.Contains(out, forbidden) {
				t.Errorf("default output should not contain inactive record %q\nfull output:\n%s", forbidden, out)
			}
		}
	})

	t.Run("all flag includes inactive records", func(t *testing.T) {
		var buf bytes.Buffer
		err := (addresses{approval: "127.0.0.1:8095"}).runMissions([]string{
			"--all",
			"--approval-url", srv.URL,
			"--operator-secret-file", secretPath,
		}, &buf, now)
		if err != nil {
			t.Fatalf("runMissions --all returned error: %v", err)
		}
		out := buf.String()
		for _, want := range []string{
			"ACTIVE (mission)",
			"cap_active_mission_01",
			"APPROVED",
			"cap_approved_grant_02",
			"PENDING",
			"ctx_pending_03",
			"DENIED",
			"ctx_denied_04",
			"EXPIRED",
			"cap_expired_05",
			"(expired)",
			"REVOKED",
			"cap_revoked_06",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("--all output missing %q\nfull output:\n%s", want, out)
			}
		}
	})

	t.Run("json flag outputs raw JSON", func(t *testing.T) {
		var buf bytes.Buffer
		err := (addresses{approval: "127.0.0.1:8095"}).runMissions([]string{
			"--json",
			"--approval-url", srv.URL,
			"--operator-secret-file", secretPath,
		}, &buf, now)
		if err != nil {
			t.Fatalf("runMissions --json returned error: %v", err)
		}
		var decoded approval.OperatorListResponse
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("raw JSON output is not valid JSON: %v\noutput: %s", err, buf.String())
		}
		if decoded.ActiveMission.CapabilityID != "cap_active_mission_01" {
			t.Fatalf("decoded active mission = %q, want cap_active_mission_01", decoded.ActiveMission.CapabilityID)
		}
		if len(decoded.Proposals) != len(sample.Proposals) {
			t.Fatalf("decoded proposals count = %d, want %d", len(decoded.Proposals), len(sample.Proposals))
		}
	})
}

func TestMissionsUnauthorizedReturnsReadableError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"OPERATOR_AUTH_REQUIRED","error":"operator authentication required"}`))
	}))
	defer srv.Close()

	const wrongSecret = "wrong-secret-must-not-appear-in-error"
	secretPath := filepath.Join(t.TempDir(), "approval.secret")
	if err := os.WriteFile(secretPath, []byte(wrongSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err := (addresses{approval: "127.0.0.1:8095"}).runMissions([]string{
		"--approval-url", srv.URL,
		"--operator-secret-file", secretPath,
	}, &buf, time.Now())
	if err == nil {
		t.Fatal("expected error on HTTP 401, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "401") || !strings.Contains(msg, "operator authentication required") {
		t.Fatalf("unexpected 401 error message: %q", msg)
	}
	if strings.Contains(msg, wrongSecret) {
		t.Fatalf("401 error leaked secret material: %q", msg)
	}
}

func TestRenderMissionsEmpty(t *testing.T) {
	now := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	expiredAt := now.Add(-5 * time.Minute)
	resp := approval.OperatorListResponse{
		Proposals: []approval.OperatorProposalView{
			{
				Proposal: approval.Proposal{
					ID:                  "prop_old",
					Status:              approval.StatusConsumed,
					CapabilityID:        "cap_old",
					ContextID:           "ctx_old",
					CapabilityExpiresAt: &expiredAt,
				},
				CapabilityExpired: true,
			},
		},
	}

	var buf bytes.Buffer
	if err := renderMissions(&buf, resp, false, now); err != nil {
		t.Fatalf("renderMissions error: %v", err)
	}
	if got := strings.TrimSpace(buf.String()); got != "No active missions." {
		t.Fatalf("empty active output = %q, want %q", got, "No active missions.")
	}
}

func cleanPortEnv(t *testing.T) string {
	t.Helper()
	for _, key := range []string{"SCOPELOCK_BACKEND_PORT", "SCOPELOCK_GATEWAY_PORT", "SCOPELOCK_APPROVAL_PORT", "SCOPELOCK_MOCK_CONTROL_PORT"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	return t.TempDir()
}

func TestResolveAddresses(t *testing.T) {
	root := cleanPortEnv(t)
	want := addresses{backend: "127.0.0.1:9000", control: "127.0.0.1:9001", gateway: "127.0.0.1:8090", approval: "127.0.0.1:8095"}
	check := func() {
		t.Helper()
		got, err := resolveAddresses(root)
		if err != nil || got != want {
			t.Fatalf("got %+v, %v; want %+v", got, err, want)
		}
	}
	check()
	const file = `
   # SCOPELOCK_GATEWAY_PORT=9000

 SCOPELOCK_BACKEND_PORT = "65535" # custom
SCOPELOCK_APPROVAL_PORT='1'
SCOPELOCK_MOCK_CONTROL_PORT=9021
`
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte(file), 0600); err != nil {
		t.Fatal(err)
	}
	want.backend = "127.0.0.1:65535"
	want.approval = "127.0.0.1:1"
	want.control = "127.0.0.1:9021"
	check()
	t.Setenv("SCOPELOCK_BACKEND_PORT", "9123")
	want.backend = "127.0.0.1:9123"
	check()
}

func TestInvalidPorts(t *testing.T) {
	root := cleanPortEnv(t)
	const key = "SCOPELOCK_GATEWAY_PORT"
	for _, value := range []string{"", "0", "65536", "-1", "abc", "0.0.0.0:9002"} {
		t.Setenv(key, value)
		if _, err := resolveAddresses(root); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("value %q: %v", value, err)
		}
	}
	t.Setenv(key, "09001")
	if _, err := resolveAddresses(root); err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "SCOPELOCK_MOCK_CONTROL_PORT") {
		t.Errorf("duplicate: %v", err)
	}
}

func TestOpenCodeURLs(t *testing.T) {
	root := t.TempDir()
	if err := checkOpenCodeURLs(root, "127.0.0.1:8090"); err != nil {
		t.Fatal(err)
	}
	const gateway = "127.0.0.1:8181"

	// Flow plugin config (no legacy MCP servers) works with any gateway port.
	flowCfg := `{"default_agent":"scopelock","plugins":["./integrations/opencode"]}`
	if err := os.WriteFile(filepath.Join(root, "opencode.json"), []byte(flowCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOpenCodeURLs(root, gateway); err != nil {
		t.Fatalf("Flow opencode.json rejected on custom port: %v", err)
	}

	// Legacy MCP config still validates both URLs when port is overridden.
	const orch = "http://" + gateway + "/orchestrator/mcp"
	const worker = "http://" + gateway + "/worker/mcp"
	write := func(o, w string) {
		t.Helper()
		data := fmt.Sprintf(`{"mcp":{"servers":{"scopelock_orch":{"url":%q},"scopelock_tools":{"url":%q}}}}`, o, w)
		if err := os.WriteFile(filepath.Join(root, "opencode.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range [][2]string{{orch, "old"}, {"old", worker}, {worker, orch}} {
		write(pair[0], pair[1])
		err := checkOpenCodeURLs(root, gateway)
		for _, part := range []string{"update", "opencode.json", orch, worker} {
			if err == nil || !strings.Contains(err.Error(), part) {
				t.Fatalf("expected %q in %v", part, err)
			}
		}
	}
	write(orch, worker)
	if err := checkOpenCodeURLs(root, gateway); err != nil {
		t.Fatal(err)
	}
}

func TestOpenCodeHelpAndVersionDoNotStartServices(t *testing.T) {
	// Point to an empty dir (no workspace) and empty PATH (no opencode binary)
	// so any attempt to start services or exec opencode would fail.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv("PATH", "")

	for _, args := range [][]string{
		{"--help"},
		{"-h"},
		{"--version"},
		{"-v"},
		{"--", "--help"},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			var buf bytes.Buffer
			if err := (addresses{}).runOpenCode(args, &buf); err != nil {
				t.Fatalf("runOpenCode(%v) returned error: %v", args, err)
			}
			out := buf.String()
			for _, want := range []string{"scopelock opencode", "opencode --help"} {
				if !strings.Contains(out, want) {
					t.Fatalf("help output missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestCheckHostAdapterAndOpenCodeMissingAdapter(t *testing.T) {
	t.Run("404 without adapter", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				_, _ = w.Write([]byte("ok\n"))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		addr := strings.TrimPrefix(srv.URL, "http://")
		err := checkHostAdapter(addr, "test-secret")
		if err == nil || !strings.Contains(err.Error(), "host adapter") || !strings.Contains(err.Error(), "404") {
			t.Fatalf("unexpected error for 404: %v", err)
		}
	})

	t.Run("401 wrong adapter secret", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer srv.Close()
		addr := strings.TrimPrefix(srv.URL, "http://")
		err := checkHostAdapter(addr, "wrong-secret")
		if err == nil || !strings.Contains(err.Error(), "401") {
			t.Fatalf("unexpected error for 401: %v", err)
		}
	})

	t.Run("200 with adapter", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/adapter/v1/tools" && r.Header.Get("Authorization") == "Bearer test-secret" {
				_, _ = w.Write([]byte(`{"tools":[]}`))
				return
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer srv.Close()
		addr := strings.TrimPrefix(srv.URL, "http://")
		if err := checkHostAdapter(addr, "test-secret"); err != nil {
			t.Fatalf("expected nil for healthy adapter, got %v", err)
		}
	})
}

func TestOpenCodeLaunchEnvContainsNoSecretsAndRejectsLegacyGateway(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "configs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "configs", "root-policy.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "opencode.json"), []byte(`{"plugins":["./integrations/opencode"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed fake workspace secrets that must NEVER enter OpenCode's environment.
	if err := os.MkdirAll(filepath.Join(root, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	orchVal := "super-secret-orch-token-aaaa1111"
	workerVal := "super-secret-worker-token-bbbb2222"
	for name, val := range map[string]string{
		"orch.secret":             orchVal,
		"worker.secret":           workerVal,
		"approval.secret":         "super-secret-approval-cccc3333",
		"backend.secret":          "super-secret-backend-dddd4444",
		"gateway-approval.secret": "super-secret-gwapp-eeee5555",
	} {
		if err := os.WriteFile(filepath.Join(root, "secrets", name), []byte(val+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	home := filepath.Join(t.TempDir(), "scopelock-home")
	t.Setenv("SCOPELOCK_HOME", home)
	t.Setenv("SCOPELOCK_ORCH_TOKEN", orchVal)
	t.Setenv("SCOPELOCK_WORKER_TOKEN", workerVal)

	// Fake opencode binary that records its full environment to envOut.
	binDir := t.TempDir()
	envOut := filepath.Join(t.TempDir(), "opencode.env")
	script := fmt.Sprintf("#!/bin/sh\nenv > %q\n", envOut)
	if err := os.WriteFile(filepath.Join(binDir, "opencode"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. Healthy gateway WITHOUT host adapter (/adapter/v1/tools -> 404) must fail before launching opencode.
	legacyGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer legacyGW.Close()
	legacyAddr := strings.TrimPrefix(legacyGW.URL, "http://")
	var out bytes.Buffer
	err = (addresses{gateway: legacyAddr, approval: "127.0.0.1:8095"}).runOpenCode(nil, &out)
	if err == nil || !strings.Contains(err.Error(), "host adapter") || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected host-adapter 404 error, got: %v", err)
	}
	if _, statErr := os.Stat(envOut); statErr == nil {
		t.Fatal("opencode was launched despite gateway lacking host adapter")
	}

	// 2. Healthy gateway WITH host adapter launches opencode with zero secrets in its env.
	flowGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			_, _ = w.Write([]byte("ok\n"))
		case "/adapter/v1/tools":
			_, _ = w.Write([]byte(`{"tools":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer flowGW.Close()
	flowAddr := strings.TrimPrefix(flowGW.URL, "http://")
	if err := (addresses{gateway: flowAddr, approval: "127.0.0.1:8095"}).runOpenCode(nil, &out); err != nil {
		t.Fatalf("runOpenCode against Flow gateway failed: %v", err)
	}
	captured, err := os.ReadFile(envOut)
	if err != nil {
		t.Fatalf("read captured opencode env: %v", err)
	}
	adapterSecretBytes, err := os.ReadFile(filepath.Join(home, "adapter.secret"))
	if err != nil {
		t.Fatal(err)
	}
	uiSecretBytes, err := os.ReadFile(filepath.Join(home, "host-ui.secret"))
	if err != nil {
		t.Fatal(err)
	}
	envText := string(captured)
	for _, secretVal := range []string{
		orchVal,
		workerVal,
		"super-secret-approval-cccc3333",
		"super-secret-backend-dddd4444",
		"super-secret-gwapp-eeee5555",
		strings.TrimSpace(string(adapterSecretBytes)),
		strings.TrimSpace(string(uiSecretBytes)),
	} {
		if strings.Contains(envText, secretVal) {
			t.Fatalf("OpenCode environment leaked secret value %q", secretVal)
		}
	}
	for _, want := range []string{
		"SCOPELOCK_HOME=" + home,
		"SCOPELOCK_ADAPTER_URL=http://" + flowAddr,
		"SCOPELOCK_APPROVAL_URL=http://127.0.0.1:8095",
	} {
		if !strings.Contains(envText, want) {
			t.Fatalf("OpenCode environment missing %q", want)
		}
	}
}

func TestHostFlags(t *testing.T) {
	home := t.TempDir()
	for _, tc := range []struct {
		name, dir         string
		gateway, approval []string
	}{
		{"up", "", []string{"--require-broker-session=false", "--implicit-worker-grant"}, nil},
		{"opencode", home, []string{"--host-adapter", "--require-broker-session"}, []string{"--host-ui-secret", filepath.Join(home, "host-ui.secret")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gateway, approval := hostFlags(tc.dir)
			if !slices.Equal(gateway, tc.gateway) || !slices.Equal(approval, tc.approval) {
				t.Fatalf("gateway=%v approval=%v", gateway, approval)
			}
		})
	}
}

func TestLocalLabRequiresSignedSource(t *testing.T) {
	root := t.TempDir()
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = auth.WriteKeyPair(filepath.Join(root, "secrets"), pub, priv); err != nil {
		t.Fatal(err)
	}
	a := addresses{backend: "127.0.0.1:9421"}
	check := func(want bool, args ...string) {
		t.Helper()
		if err := registry.Command(root, &bytes.Buffer{}, args); err != nil {
			t.Fatal(err)
		}
		if got, err := a.usesLocalLab(root); err != nil || got != want {
			t.Fatalf("usesLocalLab = %v, %v, want %v", got, err, want)
		}
	}
	check(false, "upstream", "add", "custom", "--stdio", "echo-only")
	check(true, "upstream", "add", "lab", "--url", "http://"+a.backend+"/mcp", "--credential", "backend.secret", "--lab-profiles")
	check(false, "upstream", "remove", "lab")
}
