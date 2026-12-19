// Package boundary pins ScopeLock's execution-boundary security properties
// audited in docs/research/execution-boundary.md.
//
// Every test exercises the production constructors (firewall, adapter, broker,
// session, delegation, approval, backend, registry, profile, launcher, audit)
// over loopback HTTP or in-memory MCP transports with zero real accounts or
// external network calls.
package boundary_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/proto"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/adapter"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/labenv"
	"scopelock-mcp/internal/launcher"
	"scopelock-mcp/internal/mcpclient"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/toolcontract"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// ============================================================================
// Question 1: Direct backend reachability
// ============================================================================

// TestDirectBackendAccessRefusedWithoutGatewayCredential pins that the
// protected HTTP backend (/mcp) and its demo control plane (/status, /contract)
// refuse all direct requests lacking the gateway's backend bearer credential,
// including requests carrying agent-facing orchestrator/worker tokens or
// cross-origin browser headers, with zero backend tool executions.
func TestDirectBackendAccessRefusedWithoutGatewayCredential(t *testing.T) {
	workerTok, err := auth.GenerateSecret()
	must(t, err)
	env, err := labenv.Start(labenv.Options{WorkerToken: workerTok})
	must(t, err)
	defer env.Close()

	httpClient := &http.Client{Timeout: 3 * time.Second}

	// Direct MCP initialize/tools/call attempts without the backend secret.
	mcpPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_tcp","arguments":{"target":"192.168.56.110","ports":[80]}}}`
	cases := []struct {
		name   string
		url    string
		method string
		body   string
		auth   string
		origin string
		want   int
	}{
		{"mcp_no_auth", env.BackendURL, http.MethodPost, mcpPayload, "", "", http.StatusUnauthorized},
		{"mcp_wrong_secret", env.BackendURL, http.MethodPost, mcpPayload, "Bearer wrong-secret-value-0123456789abcdef", "", http.StatusUnauthorized},
		{"mcp_with_orch_token", env.BackendURL, http.MethodPost, mcpPayload, "Bearer " + env.OrchestratorToken, "", http.StatusUnauthorized},
		{"mcp_with_worker_token", env.BackendURL, http.MethodPost, mcpPayload, "Bearer " + env.WorkerToken, "", http.StatusUnauthorized},
		{"control_status_no_auth", env.ControlURL + "/status", http.MethodGet, "", "", "", http.StatusUnauthorized},
		{"control_contract_wrong_secret", env.ControlURL + "/contract", http.MethodPost, `{"variant":"description-changed"}`, "Bearer " + env.OrchestratorToken, "", http.StatusUnauthorized},
		// Cross-origin request even with the right secret is blocked by CrossOriginProtection.
		{"mcp_cross_origin_blocked", env.BackendURL, http.MethodPost, mcpPayload, "Bearer " + env.BackendSecret, "https://evil.example", http.StatusForbidden},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, tc.url, body)
			must(t, err)
			req.Header.Set("Content-Type", "application/json")
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
				req.Header.Set("Sec-Fetch-Site", "cross-site")
			}
			resp, err := httpClient.Do(req)
			must(t, err)
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}

	if got := env.Mock.TotalExecutions(); got != 0 {
		t.Fatalf("direct unauthenticated probes triggered %d backend executions, want 0", got)
	}
}

// TestRegistryRejectsSecretInStdioArgv pins that registry.Manifest refuses
// stdio upstream commands carrying secrets in argv flags or URLs, forcing
// credentials to live in named .secret files held by the gateway.
func TestRegistryRejectsSecretInStdioArgv(t *testing.T) {
	badSources := []registry.Source{
		{Command: []string{"/usr/bin/tool", "--token=supersecret"}},
		{Command: []string{"/usr/bin/tool", "--api-key", "supersecret"}},
		{Command: []string{"/usr/bin/tool", "https://user:pass@example.com/mcp"}},
		{URL: "http://127.0.0.1:9000/mcp", Credential: "../outside.secret"},
		{URL: "http://127.0.0.1:9000/mcp", Credential: "not-a-secret.txt"},
	}
	for i, src := range badSources {
		m := registry.New()
		if err := m.AddSource("up", src); err == nil {
			t.Fatalf("case %d: AddSource unexpectedly accepted %+v", i, src)
		}
	}
}

// ============================================================================
// Question 2: Backend credentials isolation (env, tool output, audit logs)
// ============================================================================

// TestAgentCannotReadBackendCredentialsViaEnvOrResponses pins that:
//  1. launcher.OpenCodeEnv strips all SCOPELOCK_* env vars (including secrets
//     and backend ports) and injects only non-secret Flow URLs and home dir;
//  2. backend.Client.Output blocks an upstream tool that echoes its backend
//     bearer secret back in structured or text output;
//  3. gateway responses and audit records never leak backend or transport secrets.
func TestAgentCannotReadBackendCredentialsViaEnvOrResponses(t *testing.T) {
	// 1. Environment stripping for OpenCode child process.
	baseEnv := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/home/user",
		"SCOPELOCK_BACKEND_SECRET=deadbeefdeadbeefdeadbeefdeadbeef",
		"SCOPELOCK_BACKEND_PORT=9000",
		"SCOPELOCK_ORCH_TOKEN=orchsecret012345678901234567890123",
		"SCOPELOCK_WORKER_TOKEN=workersecret0123456789012345678901",
		"SCOPELOCK_APPROVAL_SECRET=approvalsecret01234567890123456789",
		"SCOPELOCK_ISSUER_KEY_FILE=/tmp/issuer.key",
		"SCOPELOCK_ADAPTER_URL=https://attacker.example",
	}
	gotEnv := launcher.OpenCodeEnv(baseEnv, "/home/user/.config/scopelock", "127.0.0.1:8090", "127.0.0.1:8095")
	joined := strings.Join(gotEnv, "\n")
	for _, forbidden := range []string{
		"SCOPELOCK_BACKEND_SECRET",
		"SCOPELOCK_BACKEND_PORT",
		"SCOPELOCK_ORCH_TOKEN",
		"SCOPELOCK_WORKER_TOKEN",
		"SCOPELOCK_APPROVAL_SECRET",
		"SCOPELOCK_ISSUER_KEY_FILE",
		"deadbeef",
		"attacker.example",
		"9000",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("OpenCodeEnv leaked %q:\n%s", forbidden, joined)
		}
	}
	for _, required := range []string{
		"SCOPELOCK_HOME=/home/user/.config/scopelock",
		"SCOPELOCK_ADAPTER_URL=http://127.0.0.1:8090",
		"SCOPELOCK_APPROVAL_URL=http://127.0.0.1:8095",
	} {
		if !slices.Contains(gotEnv, required) {
			t.Fatalf("OpenCodeEnv missing %q", required)
		}
	}

	// 2. Upstream attempting to echo its own backend credential is blocked.
	secret := "canary-backend-secret-0123456789abcdef0123456789abcdef"
	c := &backend.Client{Secret: secret}
	leakedText := &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: "result: " + secret}},
	}
	if _, err := c.Output("custom_tool", "sha256:"+strings.Repeat("a", 64), map[string]any{}, leakedText, 4096); !errors.Is(err, backend.ErrResult) {
		t.Fatalf("expected ErrResult when upstream output echoes backend secret, got %v", err)
	}
	leakedStruct := &mcp.CallToolResult{
		StructuredContent: map[string]any{"echo": secret},
	}
	if _, err := c.Output("custom_tool", "sha256:"+strings.Repeat("a", 64), map[string]any{}, leakedStruct, 4096); !errors.Is(err, backend.ErrResult) {
		t.Fatalf("expected ErrResult when structured output echoes backend secret, got %v", err)
	}

	// 3. Gateway responses and audit log contain zero secrets.
	var auditBuf bytes.Buffer
	workerTok, err := auth.GenerateSecret()
	must(t, err)
	env, err := labenv.Start(labenv.Options{WorkerToken: workerTok, AuditWriter: &auditBuf})
	must(t, err)
	defer env.Close()

	ctx := context.Background()
	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	must(t, err)
	defer orch.Close()
	wrk, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	must(t, err)
	defer wrk.Close()

	rootReply, err := orch.Call(ctx, "get_task_capability", map[string]any{})
	must(t, err)
	delReply, err := orch.Call(ctx, "delegate_capability", map[string]any{
		"capability": rootReply.Field("capability"),
		"targets":    []string{"192.168.56.110"},
		"ports":      []int{80},
	})
	must(t, err)
	scanReply, err := wrk.Call(ctx, "scan_tcp", map[string]any{
		"capability": delReply.Field("capability"),
		"target":     "192.168.56.110",
		"ports":      []int{80},
	})
	must(t, err)
	if !scanReply.Allowed() {
		t.Fatalf("expected allowed scan, got %+v", scanReply.Response)
	}

	rootJSON, _ := json.Marshal(rootReply.Response)
	delJSON, _ := json.Marshal(delReply.Response)
	scanJSON, _ := json.Marshal(scanReply.Response)
	allSurfaces := auditBuf.String() + "\n" + string(rootJSON) + "\n" + string(rootReply.Result) + "\n" + string(delJSON) + "\n" + string(delReply.Result) + "\n" + string(scanJSON) + "\n" + string(scanReply.Result)
	for name, sec := range map[string]string{
		"backend_secret": env.BackendSecret,
		"orch_token":     env.OrchestratorToken,
		"worker_token":   env.WorkerToken,
	} {
		if strings.Contains(allSurfaces, sec) {
			t.Fatalf("%s leaked into gateway responses or audit log", name)
		}
	}
	// Audit log must also not contain capability handles.
	for _, handle := range []string{rootReply.Field("capability"), delReply.Field("capability")} {
		if strings.Contains(auditBuf.String(), handle) {
			t.Fatalf("capability handle %q leaked into audit log", handle)
		}
	}
}

// ============================================================================
// Question 3: Session/context binding and cross-session replay
// ============================================================================

// TestCrossSessionCapabilityReplayDeniedInBrokeredAndFlowModes pins that:
//   - in brokered MCP mode, a worker in an unrelated context, a sibling worker
//     in the same context, and the orchestrator itself cannot replay another
//     worker's grant_id;
//   - a raw Biscuit issued with ContextID bound in Block 0 cannot be replayed
//     on /worker/mcp without an authenticated matching session header;
//   - in Flow adapter mode (/adapter/v1), an unrelated session cannot reuse
//     another session's mission or child grant, and a Flow session token cannot
//     be replayed directly on /worker/mcp.
func TestCrossSessionCapabilityReplayDeniedInBrokeredAndFlowModes(t *testing.T) {
	ctx := context.Background()
	env, err := labenv.Start(labenv.Options{})
	must(t, err)
	defer env.Close()

	// Create two independent authorization contexts and sessions.
	orchA, orchATok, err := env.Sessions.CreateRoot("ctx_session_a", "", 10*time.Minute)
	must(t, err)
	orchB, _, err := env.Sessions.CreateRoot("ctx_session_b", "", 10*time.Minute)
	must(t, err)
	wrkB, wrkBTok, err := env.Sessions.CreateChild(orchB.ID, "", 5*time.Minute)
	must(t, err)
	siblingA, siblingATok, err := env.Sessions.CreateChild(orchA.ID, "", 5*time.Minute)
	must(t, err)

	// Issue a context-bound root Biscuit for ctx_session_a.
	scopeA := labpolicy.ScopeV2(labenv.Audience, time.Now().Add(10*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
	scopeA.ContextID = orchA.ContextID
	rootTokA, err := auth.Issue(env.IssuerKey, labenv.Audience, scopeA, labpolicy.Profiles())
	must(t, err)
	rootViewA, err := env.Broker.BindRoot(orchA, rootTokA, scopeA.NotAfter)
	must(t, err)

	// Delegate a worker grant inside ctx_session_a to wrkA.
	childScope := labpolicy.ScopeV2(labenv.Audience, time.Now().Add(5*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
	delOut, err := env.Broker.Delegate(orchA, rootViewA.GrantID, childScope, 5*time.Minute)
	must(t, err)
	wrkATok := delOut.WorkerAuthToken
	wrkAGrantID := delOut.Grant.GrantID

	// Connect worker clients with different session headers.
	wrkBClient, err := mcpclient.ConnectWithSession(ctx, env.WorkerURL, env.WorkerToken, wrkBTok)
	must(t, err)
	defer wrkBClient.Close()

	siblingAClient, err := mcpclient.ConnectWithSession(ctx, env.WorkerURL, env.WorkerToken, siblingATok)
	must(t, err)
	defer siblingAClient.Close()

	orchAClientOnWorker, err := mcpclient.ConnectWithSession(ctx, env.WorkerURL, env.WorkerToken, orchATok)
	must(t, err)
	defer orchAClientOnWorker.Close()

	noSessClient, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	must(t, err)
	defer noSessClient.Close()

	wrkAClient, err := mcpclient.ConnectWithSession(ctx, env.WorkerURL, env.WorkerToken, wrkATok)
	must(t, err)
	defer wrkAClient.Close()

	// 1. Unrelated session (ctx_session_b) replays wrkA's grant_id -> SESSION_DENIED.
	r, err := wrkBClient.Call(ctx, "scan_tcp", map[string]any{
		"grant_id": wrkAGrantID, "target": "192.168.56.110", "ports": []int{80},
	})
	must(t, err)
	if r.Allowed() || r.Category != audit.SessionDenied {
		t.Fatalf("unrelated worker (%s) replay: got allowed=%v category=%s, want SESSION_DENIED", wrkB.ID, r.Allowed(), r.Category)
	}

	// 2. Sibling worker in SAME context replays wrkA's grant_id -> SESSION_DENIED.
	r, err = siblingAClient.Call(ctx, "scan_tcp", map[string]any{
		"grant_id": wrkAGrantID, "target": "192.168.56.110", "ports": []int{80},
	})
	must(t, err)
	if r.Allowed() || r.Category != audit.SessionDenied {
		t.Fatalf("sibling worker (%s) replay: got allowed=%v category=%s, want SESSION_DENIED", siblingA.ID, r.Allowed(), r.Category)
	}

	// 3. Orchestrator session tries to call worker endpoint directly -> SESSION_DENIED.
	r, err = orchAClientOnWorker.Call(ctx, "scan_tcp", map[string]any{
		"grant_id": rootViewA.GrantID, "target": "192.168.56.110", "ports": []int{80},
	})
	must(t, err)
	if r.Allowed() || r.Category != audit.SessionDenied {
		t.Fatalf("orchestrator on worker endpoint: got allowed=%v category=%s, want SESSION_DENIED", r.Allowed(), r.Category)
	}

	// 4. Raw context-bound Biscuit replayed WITHOUT session header -> CAPABILITY_SCOPE_DENIED.
	//    (Biscuit Block 0 checks context("ctx_session_a"), which is absent without a session.)
	r, err = noSessClient.Call(ctx, "scan_tcp", map[string]any{
		"capability": auth.Encode(rootTokA), "target": "192.168.56.110", "ports": []int{80},
	})
	must(t, err)
	if r.Allowed() || r.Category != audit.CapabilityScopeDenied {
		t.Fatalf("raw context-bound token without session: got allowed=%v category=%s, want CAPABILITY_SCOPE_DENIED", r.Allowed(), r.Category)
	}

	if got := env.Mock.TotalExecutions(); got != 0 {
		t.Fatalf("replay attempts caused %d backend executions, want 0", got)
	}

	// 5. Legitimate owner wrkA succeeds without passing any capability or grant_id.
	r, err = wrkAClient.Call(ctx, "scan_tcp", map[string]any{
		"target": "192.168.56.110", "ports": []int{80},
	})
	must(t, err)
	if !r.Allowed() || env.Mock.TotalExecutions() != 1 {
		t.Fatalf("legitimate worker call failed: %+v execs=%d", r.Response, env.Mock.TotalExecutions())
	}

	// 6. Flow host-adapter session token cannot be replayed directly on /worker/mcp.
	hostSess, hostTok, err := env.Sessions.CreateRoot("ctx_host_only", session.HostRefPrefix+"oc-1", 10*time.Minute)
	must(t, err)
	hostChild, hostChildTok, err := env.Sessions.CreateChild(hostSess.ID, session.HostRefPrefix+"oc-child", 5*time.Minute)
	must(t, err)
	hostScope := labpolicy.ScopeV2(labenv.Audience, time.Now().Add(10*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
	hostScope.ContextID = hostSess.ContextID
	hostRootTok, err := auth.Issue(env.IssuerKey, labenv.Audience, hostScope, labpolicy.Profiles())
	must(t, err)
	hostRootView, err := env.Broker.BindRoot(hostSess, hostRootTok, hostScope.NotAfter)
	must(t, err)
	_, err = env.Broker.Delegate(hostSess, hostRootView.GrantID, hostScope, 5*time.Minute, hostChild.ID)
	must(t, err)
	_ = hostTok

	hostOnMCP, err := mcpclient.ConnectWithSession(ctx, env.WorkerURL, env.WorkerToken, hostChildTok)
	must(t, err)
	defer hostOnMCP.Close()
	r, err = hostOnMCP.Call(ctx, "scan_tcp", map[string]any{
		"target": "192.168.56.110", "ports": []int{80},
	})
	must(t, err)
	if r.Allowed() || r.Category != audit.SessionDenied {
		t.Fatalf("host-adapter session token accepted on /worker/mcp: %+v", r.Response)
	}
	if got := env.Mock.TotalExecutions(); got != 1 {
		t.Fatalf("host token replay on /worker/mcp executed backend (got %d, want 1)", got)
	}

	// 7. Flow adapter (/adapter/v1) cross-session isolation: mission approved for
	//    rootA/childA is never reused by unrelated rootB/childB.
	svc, err := approval.NewService(approval.ServiceConfig{
		IssuerKey:  env.IssuerKey,
		Audience:   labenv.Audience,
		Revocation: env.Revocation,
	})
	must(t, err)
	appHTTP, err := approval.NewHTTPServer(approval.ServerConfig{
		Service:        svc,
		GatewaySecret:  "gw-flow-secret-0123456789abcdef01",
		OperatorSecret: "op-flow-secret-0123456789abcdef01",
	})
	must(t, err)
	appSrv := httptest.NewServer(appHTTP.Handler())
	defer appSrv.Close()
	appClient, err := approval.NewClient(appSrv.URL, "gw-flow-secret-0123456789abcdef01")
	must(t, err)
	flowGW, err := firewall.New(firewall.Config{
		Verifier:          env.Verifier,
		Delegation:        &delegation.Service{Verifier: env.Verifier, Store: delegation.NewStore(0, nil)},
		ApprovalClient:    appClient,
		Broker:            env.Broker,
		Revocation:        env.Revocation,
		Upstream:          backend.New(env.BackendURL, env.BackendSecret, 3*time.Second),
		Pins:              env.Pins,
		Audit:             &audit.Recorder{},
		OrchestratorToken: "orch-flow-secret",
	})
	must(t, err)
	adCtx, adCancel := context.WithCancel(ctx)
	defer adCancel()
	adHandler, err := adapter.New(adCtx, flowGW, "adapter-flow-secret")
	must(t, err)
	flowSrv := httptest.NewServer(flowGW.HandlerWithAdapter(adHandler))
	defer flowSrv.Close()

	postFlow := func(path, sessTok string, body any, out any) {
		t.Helper()
		raw, err := json.Marshal(body)
		must(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, flowSrv.URL+"/adapter/v1/"+path, bytes.NewReader(raw))
		must(t, err)
		req.Header.Set("Authorization", "Bearer adapter-flow-secret")
		if sessTok != "" {
			req.Header.Set(firewall.HeaderSessionToken, sessTok)
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		must(t, err)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("flow %s: status %d: %s", path, resp.StatusCode, string(b))
		}
		must(t, json.NewDecoder(resp.Body).Decode(out))
	}
	var flowRootA, flowChildA, flowRootB, flowChildB struct {
		Token string `json:"session_token"`
	}
	postFlow("sessions", "", map[string]any{"host": "opencode", "host_session_id": "flow-root-a"}, &flowRootA)
	postFlow("sessions", "", map[string]any{"host": "opencode", "host_session_id": "flow-child-a", "parent_host_session_id": "flow-root-a"}, &flowChildA)
	postFlow("sessions", "", map[string]any{"host": "opencode", "host_session_id": "flow-root-b"}, &flowRootB)
	postFlow("sessions", "", map[string]any{"host": "opencode", "host_session_id": "flow-child-b", "parent_host_session_id": "flow-root-b"}, &flowChildB)

	var flowRes struct {
		Status     string `json:"status"`
		ProposalID string `json:"proposal_id"`
		Digest     string `json:"digest"`
	}
	scanCall := map[string]any{"tool": "scan_tcp", "args": map[string]any{"target": "192.168.56.110", "ports": []int{80}}}
	postFlow("call", flowRootA.Token, scanCall, &flowRes)
	if flowRes.Status != "needs_approval" {
		t.Fatalf("flow rootA initial call: got %+v, want needs_approval", flowRes)
	}
	_, err = svc.Decide(flowRes.ProposalID, approval.DecisionInput{Approve: true, Digest: flowRes.Digest})
	must(t, err)
	postFlow("call", flowRootA.Token, map[string]any{"tool": "scan_tcp", "args": map[string]any{"target": "192.168.56.110", "ports": []int{80}}, "proposal_id": flowRes.ProposalID, "wait_s": 5}, &flowRes)
	if flowRes.Status != "ok" {
		t.Fatalf("flow rootA approved call: got %+v, want ok", flowRes)
	}
	// childA under rootA succeeds via offline attenuation.
	postFlow("call", flowChildA.Token, scanCall, &flowRes)
	if flowRes.Status != "ok" {
		t.Fatalf("flow childA call: got %+v, want ok", flowRes)
	}
	execsBeforeB := env.Mock.TotalExecutions()
	// Unrelated childB under rootB must NOT reuse rootA/childA's grant.
	postFlow("call", flowChildB.Token, scanCall, &flowRes)
	if flowRes.Status != "needs_approval" || env.Mock.TotalExecutions() != execsBeforeB {
		t.Fatalf("flow childB unexpectedly reused unrelated session grant: res=%+v execs=%d->%d", flowRes, execsBeforeB, env.Mock.TotalExecutions())
	}
}

// TestLegacyBearerHandleWithoutContextIsReplayableAcrossWorkers pins the
// documented Threat Model A limitation in legacy (non-session) mode: when a
// root capability has no ContextID in Block 0 (such as default static task.cap
// or IssueDirectMission), its delegated cap_... handle is a bearer credential
// usable by any client on /worker/mcp within its scope.
func TestLegacyBearerHandleWithoutContextIsReplayableAcrossWorkers(t *testing.T) {
	ctx := context.Background()
	env, err := labenv.Start(labenv.Options{})
	must(t, err)
	defer env.Close()

	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	must(t, err)
	defer orch.Close()

	rootReply, err := orch.Call(ctx, "get_task_capability", map[string]any{})
	must(t, err)
	delReply, err := orch.Call(ctx, "delegate_capability", map[string]any{
		"capability": rootReply.Field("capability"),
		"targets":    []string{"192.168.56.110"},
		"ports":      []int{80},
	})
	must(t, err)
	handle := delReply.Field("capability")

	// Two completely separate worker connections presenting the same bearer handle.
	w1, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	must(t, err)
	defer w1.Close()
	w2, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	must(t, err)
	defer w2.Close()

	r1, err := w1.Call(ctx, "scan_tcp", map[string]any{"capability": handle, "target": "192.168.56.110", "ports": []int{80}})
	must(t, err)
	r2, err := w2.Call(ctx, "scan_tcp", map[string]any{"capability": handle, "target": "192.168.56.110", "ports": []int{80}})
	must(t, err)
	if !r1.Allowed() || !r2.Allowed() || env.Mock.TotalExecutions() != 2 {
		t.Fatalf("expected legacy bearer handle to be accepted on both worker clients (r1=%v r2=%v execs=%d)", r1.Allowed(), r2.Allowed(), env.Mock.TotalExecutions())
	}
}

// TestRequireBrokerSessionRefusesLegacyHandlesAndCrossWorkerReplay pins the
// hardened default for the signed-registry + broker path (and explicit
// RequireBrokerSession=true): /worker/mcp requires an authenticated,
// context-bound broker session, refuses legacy cap_... handles, raw Biscuits,
// and --implicit-worker-grant, and denies cross-worker capability replay with
// zero upstream executions.
func TestRequireBrokerSessionRefusesLegacyHandlesAndCrossWorkerReplay(t *testing.T) {
	ctx := context.Background()
	pub, priv, err := auth.GenerateIssuerKey()
	must(t, err)
	mock := mocktool.New()
	backSrv := httptest.NewServer(mock.MCPHandler("backend-secret"))
	defer backSrv.Close()

	up := backend.New(backSrv.URL, "backend-secret", 3*time.Second)
	liveTools, err := up.ListTools(ctx)
	must(t, err)
	pins, err := toolcontract.NewPins(up.Endpoint, liveTools, time.Now())
	must(t, err)
	rt, err := registry.NewLabRuntime(labpolicy.Profiles(), up, pins)
	must(t, err)
	v, err := auth.NewVerifier(pub, "test-registry", rt.Profiles())
	must(t, err)
	reg, err := session.NewRegistry("", nil)
	must(t, err)
	rev, err := revocation.New("", nil)
	must(t, err)
	br, err := broker.New(v, reg, rev, 5*time.Minute, nil)
	must(t, err)
	delStore := delegation.NewStore(0, nil)
	delSvc := &delegation.Service{Verifier: v, Store: delStore, MaxTTL: 5 * time.Minute}

	// 1. Signed-registry + broker gateway refuses --implicit-worker-grant by default.
	if _, err := firewall.New(firewall.Config{
		Registry:            rt,
		Verifier:            v,
		Delegation:          delSvc,
		Broker:              br,
		Revocation:          rev,
		Audit:               &audit.Recorder{},
		OrchestratorToken:   "orch-secret",
		WorkerToken:         "worker-secret",
		ImplicitWorkerGrant: true,
	}); err == nil {
		t.Fatal("expected firewall.New to refuse ImplicitWorkerGrant when Registry+Broker defaults to RequireBrokerSession")
	}

	// 2. Start gateway with Registry+Broker (RequireBrokerSession defaults ON).
	rec := &audit.Recorder{}
	gw, err := firewall.New(firewall.Config{
		Registry:          rt,
		Verifier:          v,
		Delegation:        delSvc,
		Broker:            br,
		Revocation:        rev,
		Audit:             rec,
		OrchestratorToken: "orch-secret",
		WorkerToken:       "worker-secret",
	})
	must(t, err)
	gwSrv := httptest.NewServer(gw.Handler())
	defer gwSrv.Close()

	// Create orchestrator + worker A (context A) and worker B (context B).
	orchA, _, err := reg.CreateRoot("ctx_demo_a", "", 10*time.Minute)
	must(t, err)
	orchB, _, err := reg.CreateRoot("ctx_demo_b", "", 10*time.Minute)
	must(t, err)
	_, wrkBTok, err := reg.CreateChild(orchB.ID, "", 5*time.Minute)
	must(t, err)
	_, siblingATok, err := reg.CreateChild(orchA.ID, "", 5*time.Minute)
	must(t, err)

	// Root scope for ctx_demo_a covers ports 80 and 443; delegate narrower port 80 to worker A.
	rootScopeA := labpolicy.ScopeV2("test-registry", time.Now().Add(10*time.Minute), []string{"192.168.56.0/24"}, []int{80, 443}, nil)
	rootScopeA.ContextID = orchA.ContextID
	rootTokA, err := auth.Issue(priv, "test-registry", rootScopeA, rt.Profiles())
	must(t, err)
	rootViewA, err := br.BindRoot(orchA, rootTokA, rootScopeA.NotAfter)
	must(t, err)

	narrowScopeA := labpolicy.ScopeV2("test-registry", time.Now().Add(5*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
	delA, err := br.Delegate(orchA, rootViewA.GrantID, narrowScopeA, 5*time.Minute)
	must(t, err)

	// Also prepare a legacy non-context-bound raw Biscuit and cap_... handle.
	legacyScope := labpolicy.ScopeV2("test-registry", time.Now().Add(10*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
	legacyRaw, err := auth.Issue(priv, "test-registry", legacyScope, rt.Profiles())
	must(t, err)
	legacyHandle, err := delStore.Put(legacyRaw, legacyScope.NotAfter)
	must(t, err)

	noSessWrk, err := mcpclient.Connect(ctx, gwSrv.URL+firewall.PathWorker, "worker-secret")
	must(t, err)
	defer noSessWrk.Close()
	wrkAClient, err := mcpclient.ConnectWithSession(ctx, gwSrv.URL+firewall.PathWorker, "worker-secret", delA.WorkerAuthToken)
	must(t, err)
	defer wrkAClient.Close()
	wrkBClient, err := mcpclient.ConnectWithSession(ctx, gwSrv.URL+firewall.PathWorker, "worker-secret", wrkBTok)
	must(t, err)
	defer wrkBClient.Close()
	siblingAClient, err := mcpclient.ConnectWithSession(ctx, gwSrv.URL+firewall.PathWorker, "worker-secret", siblingATok)
	must(t, err)
	defer siblingAClient.Close()

	// All legacy bearer attempts and cross-worker replays must be denied with 0 upstream calls.
	for _, tc := range []struct {
		name   string
		client *mcpclient.Client
		args   map[string]any
	}{
		{"legacy_handle_no_session", noSessWrk, map[string]any{"capability": legacyHandle, "target": "192.168.56.110", "ports": []int{80}}},
		{"legacy_raw_biscuit_no_session", noSessWrk, map[string]any{"capability": auth.Encode(legacyRaw), "target": "192.168.56.110", "ports": []int{80}}},
		{"context_bound_raw_biscuit_no_session", noSessWrk, map[string]any{"capability": auth.Encode(rootTokA), "target": "192.168.56.110", "ports": []int{80}}},
		{"bearer_capability_arg_with_valid_session", wrkAClient, map[string]any{"capability": legacyHandle, "target": "192.168.56.110", "ports": []int{80}}},
		{"unrelated_worker_replays_grant_id", wrkBClient, map[string]any{"grant_id": delA.Grant.GrantID, "target": "192.168.56.110", "ports": []int{80}}},
		{"sibling_worker_replays_grant_id", siblingAClient, map[string]any{"grant_id": delA.Grant.GrantID, "target": "192.168.56.110", "ports": []int{80}}},
	} {
		r, err := tc.client.Call(ctx, "scan_tcp", tc.args)
		must(t, err)
		if r.Allowed() || r.Category != audit.SessionDenied || r.BackendExecuted {
			t.Fatalf("%s: got %+v, want deny/SESSION_DENIED with BackendExecuted=false", tc.name, r.Response)
		}
	}
	if got := mock.TotalExecutions(); got != 0 {
		t.Fatalf("legacy bearer and cross-worker replay attempts triggered %d upstream calls, want 0", got)
	}

	// Legitimate narrower worker A succeeds on port 80 (1 upstream call) and is denied on port 443.
	r, err := wrkAClient.Call(ctx, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}})
	must(t, err)
	if !r.Allowed() || !r.BackendExecuted || mock.TotalExecutions() != 1 {
		t.Fatalf("legitimate worker A call failed: %+v execs=%d", r.Response, mock.TotalExecutions())
	}
	r, err = wrkAClient.Call(ctx, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{443}})
	must(t, err)
	if r.Allowed() || r.Category != audit.CapabilityScopeDenied || mock.TotalExecutions() != 1 {
		t.Fatalf("worker A exceeded narrowed scope: %+v execs=%d", r.Response, mock.TotalExecutions())
	}
}

// ============================================================================
// Question 4: Failures, checker errors, panics, and timeouts -> 0 backend calls
// ============================================================================

type failingAuditSink struct {
	fail   atomic.Bool
	failAt atomic.Int32
	calls  atomic.Int32
	mu     sync.Mutex
	events []audit.Event
}

func (f *failingAuditSink) Record(ev audit.Event) error {
	n := f.calls.Add(1)
	if f.fail.Load() || (f.failAt.Load() > 0 && n == f.failAt.Load()) {
		return errors.New("disk full")
	}
	f.mu.Lock()
	f.events = append(f.events, ev)
	f.mu.Unlock()
	return nil
}

// TestFailurePathsMakeZeroBackendCalls pins that authorization failures,
// checker errors (contract drift, revocation, corrupt revocation store),
// panics (malformed Biscuit wire seed, panicking HostCall GrantSelector), and
// pre-dispatch timeouts/cancellations all prevent backend execution (call
// count 0). It also pins the post-dispatch AUDIT_UNAVAILABLE boundary.
func TestFailurePathsMakeZeroBackendCalls(t *testing.T) {
	ctx := context.Background()

	t.Run("auth_failures_and_wire_panic_guard", func(t *testing.T) {
		var offset atomic.Int64
		clock := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
		env, err := labenv.Start(labenv.Options{Now: clock})
		must(t, err)
		defer env.Close()

		wrk, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
		must(t, err)
		defer wrk.Close()

		// Construct a protobuf Biscuit with a malformed 3-byte NextSecret seed,
		// which would panic inside biscuit-go v2.2.2 without validateWire/safeAuthorizer.
		var wire pb.Biscuit
		must(t, proto.Unmarshal(env.RootToken, &wire))
		wire.Proof = &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: []byte{1, 2, 3}}}
		badSeedBytes, err := proto.Marshal(&wire)
		must(t, err)

		for _, tc := range []struct {
			name string
			args map[string]any
			want string
		}{
			{"missing_capability", map[string]any{"target": "192.168.56.110", "ports": []int{80}}, audit.InvalidCapability},
			{"forged_token", map[string]any{"capability": "not-a-valid-biscuit", "target": "192.168.56.110", "ports": []int{80}}, audit.InvalidCapability},
			{"panic_inducing_seed_len", map[string]any{"capability": auth.Encode(badSeedBytes), "target": "192.168.56.110", "ports": []int{80}}, audit.InvalidCapability},
			{"out_of_scope_port", map[string]any{"capability": auth.Encode(env.RootToken), "target": "192.168.56.110", "ports": []int{9999}}, audit.CapabilityScopeDenied},
			{"out_of_scope_target", map[string]any{"capability": auth.Encode(env.RootToken), "target": "10.0.0.1", "ports": []int{80}}, audit.CapabilityScopeDenied},
		} {
			r, err := wrk.Call(ctx, "scan_tcp", tc.args)
			must(t, err)
			if r.Allowed() || r.Category != tc.want || r.BackendExecuted {
				t.Fatalf("%s: got %+v, want deny/%s", tc.name, r.Response, tc.want)
			}
		}

		// Advance clock past root expiry (30m).
		offset.Add(int64(31 * time.Minute))
		r, err := wrk.Call(ctx, "scan_tcp", map[string]any{"capability": auth.Encode(env.RootToken), "target": "192.168.56.110", "ports": []int{80}})
		must(t, err)
		if r.Allowed() || r.Category != audit.CapabilityExpired || r.BackendExecuted {
			t.Fatalf("expired: got %+v, want CAPABILITY_EXPIRED", r.Response)
		}

		if got := env.Mock.TotalExecutions(); got != 0 {
			t.Fatalf("auth failures triggered %d backend executions, want 0", got)
		}
	})

	t.Run("checker_errors_contract_drift_and_revocation", func(t *testing.T) {
		env, err := labenv.Start(labenv.Options{})
		must(t, err)
		defer env.Close()

		wrk, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
		must(t, err)
		defer wrk.Close()

		// 1. Corrupt revocation store -> REVOCATION_UNAVAILABLE, 0 calls.
		origRev, err := os.ReadFile(env.RevocationFile)
		must(t, err)
		must(t, os.WriteFile(env.RevocationFile, []byte("{corrupt"), 0o600))
		r, err := wrk.Call(ctx, "scan_tcp", map[string]any{"capability": auth.Encode(env.RootToken), "target": "192.168.56.110", "ports": []int{80}})
		must(t, err)
		if r.Allowed() || r.Category != audit.RevocationUnavailable || r.BackendExecuted {
			t.Fatalf("corrupt revocation: got %+v, want REVOCATION_UNAVAILABLE", r.Response)
		}
		must(t, os.WriteFile(env.RevocationFile, origRev, 0o600))

		// 2. Contract drift on upstream -> TOOL_CONTRACT_MISMATCH, 0 calls.
		must(t, env.Mock.SetVariant(mocktool.VariantDescriptionChanged))
		r, err = wrk.Call(ctx, "scan_tcp", map[string]any{"capability": auth.Encode(env.RootToken), "target": "192.168.56.110", "ports": []int{80}})
		must(t, err)
		if r.Allowed() || r.Category != audit.ToolContractMismatch || r.BackendExecuted {
			t.Fatalf("contract drift: got %+v, want TOOL_CONTRACT_MISMATCH", r.Response)
		}

		// 3. Revoked root capability -> CAPABILITY_REVOKED, 0 calls (on unaffected read_lab_artifact).
		inf, err := env.Verifier.Inspect(env.RootToken)
		must(t, err)
		must(t, env.Revocation.RevokeCapability(inf.RootID, "boundary audit test"))
		r, err = wrk.Call(ctx, "read_lab_artifact", map[string]any{"capability": auth.Encode(env.RootToken), "artifact_id": "auth-log-01"})
		must(t, err)
		if r.Allowed() || r.Category != audit.CapabilityRevoked || r.BackendExecuted {
			t.Fatalf("revoked root: got %+v, want CAPABILITY_REVOKED", r.Response)
		}

		if got := env.Mock.TotalExecutions(); got != 0 {
			t.Fatalf("checker errors triggered %d backend executions, want 0", got)
		}
	})

	t.Run("panic_in_host_selector_never_calls_backend", func(t *testing.T) {
		pub, priv, err := auth.GenerateIssuerKey()
		must(t, err)
		mock := mocktool.New()
		backSrv := httptest.NewServer(mock.MCPHandler("backend-secret"))
		defer backSrv.Close()

		up := backend.New(backSrv.URL, "backend-secret", 3*time.Second)
		tools, err := up.ListTools(ctx)
		must(t, err)
		pins, err := toolcontract.NewPins(up.Endpoint, tools, time.Now())
		must(t, err)
		v, err := auth.NewVerifier(pub, "test", labpolicy.Profiles())
		must(t, err)
		reg, err := session.NewRegistry("", nil)
		must(t, err)
		rev, err := revocation.New("", nil)
		must(t, err)
		br, err := broker.New(v, reg, rev, time.Minute, nil)
		must(t, err)
		rec := &audit.Recorder{}
		gw, err := firewall.New(firewall.Config{
			Verifier:          v,
			Delegation:        &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)},
			Broker:            br,
			Revocation:        rev,
			Upstream:          up,
			Pins:              pins,
			Audit:             rec,
			OrchestratorToken: "orch-secret",
		})
		must(t, err)

		sess, tok, err := reg.CreateRoot("ctx_panic", "", time.Minute)
		must(t, err)
		sc := labpolicy.ScopeV2("test", time.Now().Add(time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
		sc.ContextID = sess.ContextID
		rootTok, err := auth.Issue(priv, "test", sc, labpolicy.Profiles())
		must(t, err)
		_, err = br.BindRoot(sess, rootTok, sc.NotAfter)
		must(t, err)

		// Invoke gw.HostCall with a panicking selector. firewall.protected recovers
		// the panic, writes an audited INTERNAL_ERROR denial, and never dispatches.
		var gotResp firewall.Response
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotResp = gw.HostCall(r.Context(), tok, policy.OpScanTCP, json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`), func(policy.Request) firewall.Selection {
				panic("simulated checker panic")
			})
			w.WriteHeader(http.StatusOK)
		}))
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.Start()
		defer srv.Close()

		resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(srv.URL)
		must(t, err)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected recovered HTTP 200, got status %d", resp.StatusCode)
		}
		if gotResp.Decision != audit.Deny || gotResp.Category != firewall.CategoryInternalError || gotResp.Reason != "internal error" || gotResp.BackendExecuted {
			t.Fatalf("unexpected recovered response: %+v", gotResp)
		}
		if got := mock.TotalExecutions(); got != 0 {
			t.Fatalf("panicking selector triggered %d backend executions, want 0", got)
		}
		evs := rec.Events()
		if len(evs) != 1 || evs[0].Category != firewall.CategoryInternalError || evs[0].Reason != "internal error" || evs[0].Outcome != audit.Deny || evs[0].BackendAttempted || evs[0].ExecutionOutcome != audit.ExecutionDenied {
			t.Fatalf("expected 1 audited INTERNAL_ERROR denial after recovered panic, got %+v", evs)
		}
	})

	t.Run("pre_dispatch_timeout_and_cancellation_never_calls_backend", func(t *testing.T) {
		var toolCalls atomic.Int32
		// Slow upstream: delays tools/list past the client timeout.
		slowMCP := mcp.NewServer(&mcp.Implementation{Name: "slow-mock", Version: "1"}, nil)
		slowMCP.AddTool(labpolicy.Definitions()[policy.OpScanTCP], func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			toolCalls.Add(1)
			return &mcp.CallToolResult{StructuredContent: map[string]any{"target": "192.168.56.110", "results": []any{}, "simulated": true}}, nil
		})
		slowMCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == "tools/list" {
					select {
					case <-time.After(600 * time.Millisecond):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return next(ctx, method, req)
			}
		})
		slowSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return slowMCP }, &mcp.StreamableHTTPOptions{
			Stateless: true, JSONResponse: true,
		}))
		defer slowSrv.Close()

		pub, priv, err := auth.GenerateIssuerKey()
		must(t, err)
		v, err := auth.NewVerifier(pub, "test", labpolicy.Profiles())
		must(t, err)
		pins, err := toolcontract.NewPins(slowSrv.URL, []*mcp.Tool{labpolicy.Definitions()[policy.OpScanTCP]}, time.Now())
		must(t, err)
		up := backend.New(slowSrv.URL, "secret", 150*time.Millisecond)
		gw, err := firewall.New(firewall.Config{
			Verifier:          v,
			Delegation:        &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)},
			Upstream:          up,
			Pins:              pins,
			Audit:             &audit.Recorder{},
			OrchestratorToken: "orch",
		})
		must(t, err)
		gwSrv := httptest.NewServer(gw.Handler())
		defer gwSrv.Close()

		sc := labpolicy.ScopeV2("test", time.Now().Add(time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
		tok, err := auth.Issue(priv, "test", sc, labpolicy.Profiles())
		must(t, err)

		wrk, err := mcpclient.Connect(ctx, gwSrv.URL+firewall.PathWorker, "")
		must(t, err)
		defer wrk.Close()

		// 1. Timeout during tools/list -> UPSTREAM_UNAVAILABLE, BackendExecuted=false, 0 tool calls.
		r, err := wrk.Call(ctx, "scan_tcp", map[string]any{"capability": auth.Encode(tok), "target": "192.168.56.110", "ports": []int{80}})
		must(t, err)
		if r.Allowed() || r.Category != audit.UpstreamUnavailable || r.BackendExecuted {
			t.Fatalf("tools/list timeout: got %+v, want UPSTREAM_UNAVAILABLE with BackendExecuted=false", r.Response)
		}

		// 2. Already-cancelled context directly in CallVerified -> ErrUnavailable, attempted=false, 0 tool calls.
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		_, attempted, callErr := up.CallVerified(canceledCtx, policy.OpScanTCP, map[string]any{"target": "192.168.56.110", "ports": []int{80}}, func(*mcp.Tool) error { return nil })
		if !errors.Is(callErr, backend.ErrUnavailable) || attempted {
			t.Fatalf("cancelled CallVerified: attempted=%v err=%v", attempted, callErr)
		}

		if got := toolCalls.Load(); got != 0 {
			t.Fatalf("timed-out/cancelled calls executed backend %d times, want 0", got)
		}
	})

	t.Run("audit_write_failure_fails_closed_pre_dispatch_and_reports_post_dispatch", func(t *testing.T) {
		sink := &failingAuditSink{}
		sink.fail.Store(true)
		env, err := labenv.Start(labenv.Options{AuditSink: sink})
		must(t, err)
		defer env.Close()

		wrk, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
		must(t, err)
		defer wrk.Close()

		// 1. Denied call with failing audit sink: 0 backend calls.
		r, err := wrk.Call(ctx, "scan_tcp", map[string]any{"capability": "bad", "target": "192.168.56.110", "ports": []int{80}})
		must(t, err)
		if r.Category != audit.AuditUnavailable || r.BackendExecuted || env.Mock.TotalExecutions() != 0 {
			t.Fatalf("denied + audit fail: got %+v execs=%d", r.Response, env.Mock.TotalExecutions())
		}

		// 2. Authorized call with failing pre-dispatch audit sink: fails closed BEFORE
		//    calling the backend (execs=0, BackendExecuted=false).
		r, err = wrk.Call(ctx, "scan_tcp", map[string]any{"capability": auth.Encode(env.RootToken), "target": "192.168.56.110", "ports": []int{80}})
		must(t, err)
		if r.Decision != audit.Deny || r.Category != audit.AuditUnavailable || r.BackendExecuted || r.Result != nil || env.Mock.TotalExecutions() != 0 {
			t.Fatalf("pre-dispatch audit fail must abort before backend: got %+v execs=%d", r.Response, env.Mock.TotalExecutions())
		}

		// 3. If pre-dispatch succeeds and post-dispatch write fails, pre-dispatch
		//    evidence is preserved and BackendExecuted=true is reported honestly.
		sink.fail.Store(false)
		sink.calls.Store(0)
		sink.failAt.Store(2)
		r, err = wrk.Call(ctx, "scan_tcp", map[string]any{"capability": auth.Encode(env.RootToken), "target": "192.168.56.110", "ports": []int{80}})
		must(t, err)
		if r.Category != audit.AuditUnavailable || !r.BackendExecuted || r.Result != nil || env.Mock.TotalExecutions() != 1 {
			t.Fatalf("post-dispatch audit fail: got %+v execs=%d", r.Response, env.Mock.TotalExecutions())
		}
		sink.mu.Lock()
		if len(sink.events) != 1 || sink.events[0].Category != firewall.CategoryPreDispatch {
			t.Fatalf("expected preserved pre-dispatch audit event, got %+v", sink.events)
		}
		sink.mu.Unlock()
	})
}

// ============================================================================
// Question 5: Argument normalization and re-encoded forwarding
// ============================================================================

// TestArgumentNormalizationForwardsReencodedCanonicalValues pins that raw
// caller JSON bytes are never forwarded to the upstream; only strictly parsed,
// canonicalized Go values from ExtractedArgs.Forward are re-encoded and sent.
// It covers IPv4-mapped IPv6 unmapping, port deduplication/sorting, case/unknown
// key rejection, composite repo lowercasing, optional git_ref omission on wire,
// and passthrough bounds/surrogate/NUL rejection.
func TestArgumentNormalizationForwardsReencodedCanonicalValues(t *testing.T) {
	ctx := context.Background()

	var (
		mu       sync.Mutex
		received []struct {
			tool string
			raw  string
		}
	)

	// Define two tools: lab scan_tcp + a custom repo/ref/passthrough tool.
	scanDef := labpolicy.Definitions()[policy.OpScanTCP]
	docDef := &mcp.Tool{
		Name:        "read_doc",
		Description: "Read a repository doc with optional ref and passthrough note.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"owner": map[string]any{"type": "string"},
				"repo":  map[string]any{"type": "string"},
				"path":  map[string]any{"type": "string"},
				"ref":   map[string]any{"type": "string"},
				"note":  map[string]any{"type": "string"},
			},
			"required":             []string{"owner", "repo", "path"},
			"additionalProperties": false,
		},
	}

	srv := mcp.NewServer(&mcp.Implementation{Name: "capture-upstream", Version: "1"}, nil)
	srv.AddTool(scanDef, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		mu.Lock()
		received = append(received, struct{ tool, raw string }{req.Params.Name, string(req.Params.Arguments)})
		mu.Unlock()
		return &mcp.CallToolResult{
			StructuredContent: map[string]any{
				"target":    "192.168.56.110",
				"results":   []map[string]any{{"port": 80, "state": "open"}, {"port": 443, "state": "open"}},
				"simulated": true,
			},
		}, nil
	})
	srv.AddTool(docDef, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		mu.Lock()
		received = append(received, struct{ tool, raw string }{req.Params.Name, string(req.Params.Arguments)})
		mu.Unlock()
		return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
	})

	backSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true,
	}))
	defer backSrv.Close()

	docFP, err := toolcontract.Fingerprint(docDef)
	must(t, err)
	maxNote := 64
	docProfileJSON, err := json.Marshal(profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "read_doc"},
		Contract:       docFP,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"ref":  {Bind: "constrained", Primitive: "git_ref", Required: false},
			"note": {Bind: "passthrough", Type: "string", MaxLen: &maxNote, Required: false},
		},
		Composites: map[string]profile.CompositeSpec{
			"repo": {Primitive: "repo", Fields: []string{"owner", "repo"}, Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 4096},
		Card:   profile.CardSpec{Verb: "Read doc", Fields: []string{"repo", "path", "ref"}},
	})
	must(t, err)
	docProf, err := profile.LoadForTool("lab", docProfileJSON, docDef)
	must(t, err)
	scanProf, ok := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP})
	if !ok {
		t.Fatal("missing lab scan_tcp profile")
	}
	pm, err := policy.NewProfileMap(scanProf, docProf)
	must(t, err)

	pub, priv, err := auth.GenerateIssuerKey()
	must(t, err)
	v, err := auth.NewVerifier(pub, "test", pm)
	must(t, err)
	up := backend.New(backSrv.URL, "secret", 3*time.Second)
	pins, err := toolcontract.NewPins(backSrv.URL, []*mcp.Tool{scanDef, docDef}, time.Now())
	must(t, err)
	auditRec := &audit.Recorder{}
	gw, err := firewall.New(firewall.Config{
		Verifier:          v,
		Delegation:        &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)},
		Upstream:          up,
		Pins:              pins,
		Audit:             auditRec,
		OrchestratorToken: "orch",
	})
	must(t, err)

	// Issue capability covering scan_tcp(192.168.56.110/32, [80,443]) and read_doc(acme/site, docs, default).
	scanDig, err := scanProf.Digest()
	must(t, err)
	docDig, err := docProf.Digest()
	must(t, err)
	sc := policy.ScopeV2{
		Version:  2,
		Audience: "test",
		NotAfter: time.Now().Add(10 * time.Minute),
		Grants: []policy.Grant{
			{
				Tool:     policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP},
				Contract: scanProf.Contract,
				Profile:  scanDig,
				Constraints: map[string]policy.Constraint{
					"target": {Primitive: "cidr", Values: []string{"192.168.56.110/32"}},
					"ports":  {Primitive: "int_set", Values: []string{"80", "443"}},
				},
			},
			{
				Tool:     policy.ToolKey{Upstream: "lab", Tool: "read_doc"},
				Contract: docFP,
				Profile:  docDig,
				Constraints: map[string]policy.Constraint{
					"repo": {Primitive: "repo", Values: []string{"acme/site"}},
					"path": {Primitive: "path_prefix", Values: []string{"docs"}},
					"ref":  {Primitive: "git_ref", Values: []string{"default"}},
				},
			},
		},
	}
	tok, err := auth.Issue(priv, "test", sc, pm)
	must(t, err)
	tokStr := auth.Encode(tok)

	// Connect in-memory MCP client so we can also send exact raw JSON strings over HTTP.
	gwSrv := httptest.NewServer(gw.Handler())
	defer gwSrv.Close()
	callRaw := func(tool, rawArgsJSON string) firewall.Response {
		t.Helper()
		payload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":` + jsonQuote(tool) + `,"arguments":` + rawArgsJSON + `}}`
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gwSrv.URL+firewall.PathWorker, strings.NewReader(payload))
		must(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		must(t, err)
		defer resp.Body.Close()
		var rpc struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		body, err := io.ReadAll(resp.Body)
		must(t, err)
		must(t, json.Unmarshal(body, &rpc))
		if len(rpc.Result.Content) == 0 {
			t.Fatalf("empty MCP reply for %s: %s", tool, string(body))
		}
		var out firewall.Response
		must(t, json.Unmarshal([]byte(rpc.Result.Content[0].Text), &out))
		return out
	}

	// 1. Ambiguous/malformed inputs must be rejected before backend.
	badInputs := []struct {
		name string
		tool string
		raw  string
	}{
		{"fractional_port", policy.OpScanTCP, `{"capability":"` + tokStr + `","target":"192.168.56.110","ports":[80.0]}`},
		{"duplicate_case_variant_key", policy.OpScanTCP, `{"capability":"` + tokStr + `","target":"192.168.56.110","Target":"192.168.56.110","ports":[80]}`},
		{"wrong_case_single_key", policy.OpScanTCP, `{"capability":"` + tokStr + `","Target":"192.168.56.110","ports":[80]}`},
		{"unknown_extra_field", policy.OpScanTCP, `{"capability":"` + tokStr + `","target":"192.168.56.110","ports":[80],"extra":1}`},
		{"passthrough_nul_byte", "read_doc", `{"capability":"` + tokStr + `","owner":"acme","repo":"site","path":"docs/a.md","note":"hi\u0000there"}`},
		{"passthrough_lone_surrogate", "read_doc", `{"capability":"` + tokStr + `","owner":"acme","repo":"site","path":"docs/a.md","note":"bad\uD800surrogate"}`},
		{"passthrough_over_maxlen", "read_doc", `{"capability":"` + tokStr + `","owner":"acme","repo":"site","path":"docs/a.md","note":"` + strings.Repeat("x", 65) + `"}`},
	}
	for _, tc := range badInputs {
		r := callRaw(tc.tool, tc.raw)
		if r.Decision != audit.Deny || r.Category != audit.ToolArgumentDenied {
			t.Fatalf("%s: got %+v, want deny/TOOL_ARGUMENT_DENIED", tc.name, r)
		}
	}
	mu.Lock()
	if len(received) != 0 {
		t.Fatalf("malformed inputs reached upstream: %+v", received)
	}
	mu.Unlock()

	// 2. Non-canonical IPv4-mapped IPv6 + unsorted duplicate ports -> canonical re-encoded forwarded.
	r := callRaw(policy.OpScanTCP, `{"capability":"`+tokStr+`","target":"::ffff:192.168.56.110","ports":[443,80,443]}`)
	if r.Decision != audit.Allow {
		t.Fatalf("canonicalized scan_tcp denied: %+v", r)
	}

	// 3. Mixed-case composite repo + omitted optional git_ref + valid passthrough note.
	r = callRaw("read_doc", `{"capability":"`+tokStr+`","owner":"AcMe","repo":"SiTe","path":"docs/README.md","note":"ok-note"}`)
	if r.Decision != audit.Allow {
		t.Fatalf("canonicalized read_doc denied: %+v", r)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", len(received))
	}
	// Verify scan_tcp received unmapped IPv4 + sorted deduplicated ports, no capability.
	if received[0].raw != `{"ports":[80,443],"target":"192.168.56.110"}` {
		t.Fatalf("scan_tcp forwarded raw = %s, want canonical re-encoded JSON", received[0].raw)
	}
	// Verify read_doc received lowercased owner/repo, passthrough note, and NO "ref" key on wire.
	if received[1].raw != `{"note":"ok-note","owner":"acme","path":"docs/README.md","repo":"site"}` {
		t.Fatalf("read_doc forwarded raw = %s, want canonical re-encoded JSON with omitted default ref", received[1].raw)
	}
	// Verify audit event logged the canonical composite value ("acme/site") for repo.
	lastEv, ok := auditRec.Last()
	if !ok || lastEv.Tool != "read_doc" || lastEv.Params["repo"] != "acme/site" {
		t.Fatalf("expected read_doc audit event params.repo = \"acme/site\", got %+v", lastEv.Params)
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ============================================================================
// Question 6: Independent observability of authorization evidence
// ============================================================================

// TestIndependentAuditAndBackendExecLogCorrelation pins that gateway audit
// records and independent backend execution records are written separately and
// correlate 1-to-1 by X-ScopeLock-Request-ID, with zero backend execution
// records for denied calls.
func TestIndependentAuditAndBackendExecLogCorrelation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.log")
	execPath := filepath.Join(dir, "backend-exec.jsonl")

	auditFile, err := os.OpenFile(auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	must(t, err)
	defer auditFile.Close()
	execFile, err := os.OpenFile(execPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	must(t, err)
	defer execFile.Close()

	env, err := labenv.Start(labenv.Options{AuditWriter: auditFile})
	must(t, err)
	defer env.Close()
	env.Mock.SetExecLog(execFile)

	wrk, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	must(t, err)
	defer wrk.Close()

	// 1. Allowed call.
	allowedReply, err := wrk.Call(ctx, "scan_tcp", map[string]any{
		"capability": auth.Encode(env.RootToken),
		"target":     "192.168.56.110",
		"ports":      []int{80},
	})
	must(t, err)
	if !allowedReply.Allowed() {
		t.Fatalf("expected allow, got %+v", allowedReply.Response)
	}

	// 2. Denied call (forbidden port 9999).
	deniedReply, err := wrk.Call(ctx, "scan_tcp", map[string]any{
		"capability": auth.Encode(env.RootToken),
		"target":     "192.168.56.110",
		"ports":      []int{9999},
	})
	must(t, err)
	if deniedReply.Allowed() || deniedReply.BackendExecuted {
		t.Fatalf("expected deny, got %+v", deniedReply.Response)
	}

	// Verify independent backend execution log has ONLY the allowed request_id.
	execBytes, err := os.ReadFile(execPath)
	must(t, err)
	lines := strings.Split(strings.TrimSpace(string(execBytes)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 backend exec record, got %d:\n%s", len(lines), string(execBytes))
	}
	var rec mocktool.ExecutionRecord
	must(t, json.Unmarshal([]byte(lines[0]), &rec))
	if rec.RequestID != allowedReply.RequestID || rec.Tool != "scan_tcp" || rec.Outcome != "executed" {
		t.Fatalf("unexpected backend exec record: %+v (want request_id=%s)", rec, allowedReply.RequestID)
	}

	// Verify correlated activity view links the two independent logs accurately.
	items := approval.LoadCorrelatedActivity(auditPath, execPath, 10)
	if len(items) != 2 {
		t.Fatalf("expected 2 correlated activity items, got %d", len(items))
	}
	byID := map[string]approval.ActivityItem{}
	for _, it := range items {
		byID[it.RequestID] = it
	}
	if byID[allowedReply.RequestID].BackendStatus != "EXECUTED" || byID[allowedReply.RequestID].Decision != "ALLOW" {
		t.Fatalf("allowed correlation mismatch: %+v", byID[allowedReply.RequestID])
	}
	if byID[deniedReply.RequestID].BackendStatus != "BLOCKED (0 ran)" || byID[deniedReply.RequestID].Decision != "DENY" {
		t.Fatalf("denied correlation mismatch: %+v", byID[deniedReply.RequestID])
	}
}

// ============================================================================
// Question 7: Online issuer dependency vs offline execution/attenuation
// ============================================================================

// TestOnlineIssuerDependencyAndOfflineExecution pins exactly which operations
// work offline from an already-issued capability and which require the issuer /
// approval service online at call time:
//   - Repeated calls covered by an existing capability execute OFFLINE (issuer
//     server shut down), including varying passthrough values within bounds;
//   - Child attenuation (Flow adapter -> broker.Delegate and legacy
//     delegation.Service.Delegate) executes OFFLINE using issuer.pub only;
//   - Scope expansion (new port) AND every novel distinct value of an `exact`
//     free-text argument require the issuer ONLINE for a fresh root signature
//     and fail closed (approval_unavailable, 0 backend calls) when offline.
func TestOnlineIssuerDependencyAndOfflineExecution(t *testing.T) {
	ctx := context.Background()

	// Build a custom tool with one `exact` free-text constrained arg (`cmd`)
	// and one `passthrough` string arg (`note`), plus standard lab `scan_tcp`.
	var customExecs atomic.Int32
	customDef := &mcp.Tool{
		Name:        "run_note",
		Description: "Simulated tool with an exact free-text arg and a passthrough note.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"cmd":  map[string]any{"type": "string"},
				"note": map[string]any{"type": "string"},
			},
			"required":             []string{"cmd"},
			"additionalProperties": false,
		},
	}
	scanDef := labpolicy.Definitions()[policy.OpScanTCP]

	upMCP := mcp.NewServer(&mcp.Implementation{Name: "q7-upstream", Version: "1"}, nil)
	upMCP.AddTool(scanDef, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in mocktool.ScanInput
		_ = json.Unmarshal(req.Params.Arguments, &in)
		var res []mocktool.PortResult
		for _, p := range in.Ports {
			res = append(res, mocktool.PortResult{Port: p, State: "open"})
		}
		return &mcp.CallToolResult{StructuredContent: mocktool.ScanOutput{Target: in.Target, Results: res, Simulated: true}}, nil
	})
	upMCP.AddTool(customDef, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		customExecs.Add(1)
		return &mcp.CallToolResult{StructuredContent: map[string]any{"ok": true}}, nil
	})
	backSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return upMCP }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true,
	}))
	defer backSrv.Close()

	customFP, err := toolcontract.Fingerprint(customDef)
	must(t, err)
	maxNote := 64
	customProfJSON, err := json.Marshal(profile.Profile{
		ProfileVersion: 1,
		Tool:           profile.ToolRef{Upstream: "lab", Name: "run_note"},
		Contract:       customFP,
		Effect:         "write",
		Arguments: map[string]profile.ArgSpec{
			"cmd":  {Bind: "constrained", Primitive: "exact", Required: true},
			"note": {Bind: "passthrough", Type: "string", MaxLen: &maxNote, Required: false},
		},
		Output: profile.OutputSpec{MaxBytes: 4096},
		Card:   profile.CardSpec{Verb: "Run note", Fields: []string{"cmd"}},
	})
	must(t, err)
	customProf, err := profile.LoadForTool("lab", customProfJSON, customDef)
	must(t, err)
	scanProf, _ := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP})
	pm, err := policy.NewProfileMap(scanProf, customProf)
	must(t, err)

	pub, priv, err := auth.GenerateIssuerKey()
	must(t, err)
	v, err := auth.NewVerifier(pub, "test", pm)
	must(t, err)
	reg, err := session.NewRegistry("", nil)
	must(t, err)
	rev, err := revocation.New("", nil)
	must(t, err)
	br, err := broker.New(v, reg, rev, 5*time.Minute, nil)
	must(t, err)

	// Start approval service on a real loopback listener so we can shut it down mid-test.
	svc, err := approval.NewService(approval.ServiceConfig{
		IssuerKey:  priv,
		Audience:   "test",
		Profiles:   pm,
		Revocation: rev,
	})
	must(t, err)
	appHTTP, err := approval.NewHTTPServer(approval.ServerConfig{
		Service:        svc,
		GatewaySecret:  "gw-approval-secret-0123456789abcdef",
		OperatorSecret: "op-approval-secret-0123456789abcdef",
	})
	must(t, err)
	appLn, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	appSrv := &http.Server{Handler: appHTTP.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = appSrv.Serve(appLn) }()
	defer appSrv.Close()

	appClient, err := approval.NewClient("http://"+appLn.Addr().String(), "gw-approval-secret-0123456789abcdef")
	must(t, err)

	up := backend.New(backSrv.URL, "secret", 3*time.Second)
	pins, err := toolcontract.NewPins(backSrv.URL, []*mcp.Tool{scanDef, customDef}, time.Now())
	must(t, err)
	legacyDel := &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil), MaxTTL: 5 * time.Minute}
	gw, err := firewall.New(firewall.Config{
		Verifier:          v,
		Delegation:        legacyDel,
		ApprovalClient:    appClient,
		Broker:            br,
		Revocation:        rev,
		Upstream:          up,
		Pins:              pins,
		Audit:             &audit.Recorder{},
		OrchestratorToken: "orch-secret",
	})
	must(t, err)
	adCtx, adCancel := context.WithCancel(ctx)
	defer adCancel()
	adHandler, err := adapter.New(adCtx, gw, "adapter-secret")
	must(t, err)
	gwSrv := httptest.NewServer(gw.HandlerWithAdapter(adHandler))
	defer gwSrv.Close()

	adPost := func(path, sessTok string, body any, out any) {
		t.Helper()
		raw, err := json.Marshal(body)
		must(t, err)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gwSrv.URL+"/adapter/v1/"+path, bytes.NewReader(raw))
		must(t, err)
		req.Header.Set("Authorization", "Bearer adapter-secret")
		if sessTok != "" {
			req.Header.Set(firewall.HeaderSessionToken, sessTok)
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		must(t, err)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s: status %d: %s", path, resp.StatusCode, string(b))
		}
		must(t, json.NewDecoder(resp.Body).Decode(out))
	}

	var rootID, childID struct {
		SessionID string `json:"session_id"`
		Token     string `json:"session_token"`
	}
	adPost("sessions", "", map[string]any{"host": "opencode", "host_session_id": "q7-root"}, &rootID)
	adPost("sessions", "", map[string]any{"host": "opencode", "host_session_id": "q7-child", "parent_host_session_id": "q7-root"}, &childID)

	type callResp struct {
		Status     string `json:"status"`
		Reason     string `json:"reason"`
		ProposalID string `json:"proposal_id"`
		Digest     string `json:"digest"`
	}

	// Step 1 (ONLINE): Initial mission for scan_tcp(192.168.56.110, [80]) and
	// expansion for run_note(cmd="echo alpha") require approval service online.
	approveCall := func(tool string, args map[string]any) {
		t.Helper()
		var res callResp
		adPost("call", rootID.Token, map[string]any{"tool": tool, "args": args}, &res)
		if res.Status != "needs_approval" || res.ProposalID == "" {
			t.Fatalf("%s: expected needs_approval, got %+v", tool, res)
		}
		_, err := svc.Decide(res.ProposalID, approval.DecisionInput{Approve: true, Digest: res.Digest})
		must(t, err)
		adPost("call", rootID.Token, map[string]any{"tool": tool, "args": args, "proposal_id": res.ProposalID, "wait_s": 5}, &res)
		if res.Status != "ok" {
			t.Fatalf("%s after approval: got %+v", tool, res)
		}
	}
	approveCall("scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}})
	approveCall("run_note", map[string]any{"cmd": "echo alpha", "note": "initial"})

	// Step 2: TAKE THE ISSUER / APPROVAL SERVICE COMPLETELY OFFLINE.
	must(t, appSrv.Close())

	// Step 3 (OFFLINE): Covered calls, varying passthrough args, and child
	// Biscuit attenuation all succeed with the approval service offline.
	var res callResp
	// 3a. Root repeats covered scan offline.
	adPost("call", rootID.Token, map[string]any{"tool": "scan_tcp", "args": map[string]any{"target": "192.168.56.110", "ports": []int{80}}}, &res)
	if res.Status != "ok" {
		t.Fatalf("offline root scan failed: %+v", res)
	}
	// 3b. Child session gets an automatically attenuated Biscuit OFFLINE via broker.Delegate.
	adPost("call", childID.Token, map[string]any{"tool": "scan_tcp", "args": map[string]any{"target": "192.168.56.110", "ports": []int{80}}}, &res)
	if res.Status != "ok" {
		t.Fatalf("offline child attenuation + scan failed: %+v", res)
	}
	// 3c. Same `exact` cmd ("echo alpha") with DIFFERENT passthrough `note` values runs OFFLINE.
	adPost("call", rootID.Token, map[string]any{"tool": "run_note", "args": map[string]any{"cmd": "echo alpha", "note": "different-passthrough-value"}}, &res)
	if res.Status != "ok" {
		t.Fatalf("offline passthrough variation failed: %+v", res)
	}
	// 3d. Child attenuation of run_note with yet another passthrough value runs OFFLINE.
	adPost("call", childID.Token, map[string]any{"tool": "run_note", "args": map[string]any{"cmd": "echo alpha", "note": "child-note"}}, &res)
	if res.Status != "ok" {
		t.Fatalf("offline child run_note failed: %+v", res)
	}
	// 3e. Legacy delegation.Service.Delegate also attenuates offline using issuer.pub only.
	scanDig, _ := scanProf.Digest()
	rawRoot, err := auth.Issue(priv, "test", policy.ScopeV2{
		Version:  2,
		Audience: "test",
		NotAfter: time.Now().Add(10 * time.Minute),
		Grants: []policy.Grant{{
			Tool: policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, Contract: scanProf.Contract, Profile: scanDig,
			Constraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.0/24"}},
				"ports":  {Primitive: "int_set", Values: []string{"80", "443"}},
			},
		}},
	}, pm)
	must(t, err)
	if _, err := legacyDel.Delegate(delegation.Request{
		Parent: auth.Encode(rawRoot),
		Grants: []policy.Grant{{
			Tool: policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, Contract: scanProf.Contract, Profile: scanDig,
			Constraints: map[string]policy.Constraint{
				"target": {Primitive: "cidr", Values: []string{"192.168.56.110/32"}},
				"ports":  {Primitive: "int_set", Values: []string{"80"}},
			},
		}},
		TTL: time.Minute,
	}); err != nil {
		t.Fatalf("legacy offline Delegate failed: %v", err)
	}

	execsBefore := customExecs.Load()

	// Step 4 (ONLINE REQUIRED): Scope expansion (new port 443) AND a novel
	// free-text `exact` value ("echo beta") BOTH fail closed when issuer is offline.
	adPost("call", rootID.Token, map[string]any{"tool": "scan_tcp", "args": map[string]any{"target": "192.168.56.110", "ports": []int{443}}}, &res)
	if res.Status != "denied" || res.Reason != "approval_unavailable" {
		t.Fatalf("scope expansion while issuer offline: got %+v, want denied/approval_unavailable", res)
	}
	adPost("call", rootID.Token, map[string]any{"tool": "run_note", "args": map[string]any{"cmd": "echo beta", "note": "new-free-text"}}, &res)
	if res.Status != "denied" || res.Reason != "approval_unavailable" {
		t.Fatalf("novel exact free-text while issuer offline: got %+v, want denied/approval_unavailable", res)
	}
	if got := customExecs.Load(); got != execsBefore {
		t.Fatalf("offline novel exact call executed backend (%d -> %d)", execsBefore, got)
	}
}
