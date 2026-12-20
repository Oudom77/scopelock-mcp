package realtools_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

// TestRealToolsOfflineDelegation verifies the real-tools delegation demo on
// the real filesystem MCP server with the issuer/approval HTTP server stopped:
//
//   - Orchestrator's root mission covers reports/ + evidence/ (read_text_file,
//     list_directory on both; write_file on reports/ only), issued by the real
//     approval server before it is stopped.
//   - With the issuer stopped (verified via connection refused + forbid hook),
//     the orchestrator derives a narrower session-bound child capability for
//     evidence/ read-only (no write_file, no reports/, shorter TTL).
//   - The worker reads evidence/scan.txt successfully (verified against disk
//     and stdio tap log).
//   - The worker's write_file to reports/, reads of private/canary.txt, reads
//     of reports/, and every widening attempt (/, <lab>, reports/, longer TTL,
//     write_file) are rejected with 0 upstream calls.
//   - The child capability is session bound: replaying its grant_id or raw
//     context-bound Biscuit from another session is denied with 0 upstream calls.
func TestRealToolsOfflineDelegation(t *testing.T) {
	h := newRealToolsHarness(t)

	// Create synthetic evidence/scan.txt alongside the initialized lab fixtures
	// and re-verify the name-level link precondition.
	scanPath := filepath.Join(h.labRoot, "evidence", "scan.txt")
	scanContent := "# SYNTHETIC SCAN FIXTURE\nhost=192.0.2.10 open_ports=22,80,8443\nhost=192.0.2.20 open_ports=5432\n"
	if err := os.WriteFile(scanPath, []byte(scanContent), 0o600); err != nil {
		t.Fatalf("write evidence/scan.txt: %v", err)
	}
	if out, err := runScript(t, filepath.Join(h.repo, "scripts", "lab-init-fs-git.sh"), nil, "--check-only", h.labRoot); err != nil {
		t.Fatalf("lab-init-fs-git.sh --check-only after creating scan.txt: %v\n%s", err, out)
	}

	// Pre-populate a file under reports/ to verify the evidence-only worker
	// cannot read reports/ even though the orchestrator's mission covers reports/.
	orchReportPath := filepath.Join(h.labRoot, "reports", "mission-brief.txt")
	if err := os.WriteFile(orchReportPath, []byte("orchestrator-only report\n"), 0o600); err != nil {
		t.Fatalf("write reports/mission-brief.txt: %v", err)
	}

	// Onboard real filesystem server via stdio tap and enable only the 3 reviewed tools.
	h.addFilesystemUpstream()
	h.admin("tools", "discover", "filesystem")
	for _, toolName := range []string{"read_text_file", "list_directory", "write_file"} {
		op := "filesystem/" + toolName
		h.admin("tools", "review", op)
		h.copyCheckedInProfile("filesystem", toolName)
		h.admin("tools", "bind", op)
		h.admin("tools", "enable", op)
	}

	m := h.loadManifest()
	evidenceDir := filepath.Join(h.labRoot, "evidence")
	reportsDir := filepath.Join(h.labRoot, "reports")
	privateCanary := filepath.Join(h.labRoot, "private", "canary.txt")

	readGrant := h.grantFor(m, "filesystem", "read_text_file", map[string]any{
		"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{evidenceDir, reportsDir}},
	})
	listGrant := h.grantFor(m, "filesystem", "list_directory", map[string]any{
		"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{evidenceDir, reportsDir}},
	})
	writeGrant := h.grantFor(m, "filesystem", "write_file", map[string]any{
		"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{reportsDir}},
	})

	ceilingDoc := map[string]any{
		"audience": "scopelock-lab-gateway",
		"ttl":      "30m",
		"grants":   []map[string]any{readGrant, listGrant, writeGrant},
	}
	ceilingRaw, err := json.MarshalIndent(ceilingDoc, "", "  ")
	if err != nil {
		t.Fatalf("marshal ceiling: %v", err)
	}
	ceilingPath := filepath.Join(h.workDir, "root-policy.json")
	if err := os.WriteFile(ceilingPath, ceilingRaw, 0o600); err != nil {
		t.Fatalf("write ceiling: %v", err)
	}

	// Build production runtime, verifier (public key ONLY), session registry,
	// revocation store, broker, and real HTTP approval/issuer server.
	rt, err := m.Runtime(h.workDir)
	if err != nil {
		t.Fatalf("manifest.Runtime: %v", err)
	}
	pm := rt.Profiles()
	pub, err := auth.LoadPublicKey(filepath.Join(h.workDir, "secrets", "issuer.pub"))
	if err != nil {
		t.Fatalf("load issuer.pub: %v", err)
	}
	priv, err := auth.LoadPrivateKey(filepath.Join(h.workDir, "secrets", "issuer.key"))
	if err != nil {
		t.Fatalf("load issuer.key: %v", err)
	}
	verifier, err := auth.NewVerifier(pub, "scopelock-lab-gateway", pm)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	sessions, err := session.NewRegistry("", nil)
	if err != nil {
		t.Fatalf("session.NewRegistry: %v", err)
	}
	rev, err := revocation.New("", nil)
	if err != nil {
		t.Fatalf("revocation.New: %v", err)
	}
	br, err := broker.New(verifier, sessions, rev, 5*time.Minute, nil)
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}

	ceiling, err := approval.LoadCeilingFor(ceilingPath, pm)
	if err != nil {
		t.Fatalf("LoadCeilingFor: %v", err)
	}
	appSvc, err := approval.NewService(approval.ServiceConfig{
		IssuerKey:  priv,
		Profiles:   pm,
		Audience:   ceiling.Audience,
		Ceiling:    ceiling,
		Revocation: rev,
	})
	if err != nil {
		t.Fatalf("approval.NewService: %v", err)
	}
	appHTTP, err := approval.NewHTTPServer(approval.ServerConfig{
		Service:        appSvc,
		GatewaySecret:  "gateway-deleg-secret",
		OperatorSecret: "operator-deleg-secret",
	})
	if err != nil {
		t.Fatalf("approval.NewHTTPServer: %v", err)
	}

	var issuerForbid atomic.Bool
	var issuerHits atomic.Int64
	var issuerForbiddenHits atomic.Int64
	appHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuerHits.Add(1)
		if issuerForbid.Load() {
			issuerForbiddenHits.Add(1)
			http.Error(w, "issuer forbidden", http.StatusServiceUnavailable)
			return
		}
		appHTTP.Handler().ServeHTTP(w, r)
	})
	appSrv := httptest.NewServer(appHandler)
	t.Cleanup(appSrv.Close)

	appClient, err := approval.NewClient(appSrv.URL, "gateway-deleg-secret")
	if err != nil {
		t.Fatalf("approval.NewClient: %v", err)
	}

	var events bytes.Buffer
	gw, err := firewall.New(firewall.Config{
		Registry:          rt,
		Verifier:          verifier,
		Audit:             audit.NewJSONSink(&events),
		OrchestratorToken: "orch-deleg-secret",
		Broker:            br,
		Revocation:        rev,
		ApprovalClient:    appClient,
		Delegation:        &delegation.Service{Verifier: verifier, Store: delegation.NewStore(0, nil)},
	})
	if err != nil {
		t.Fatalf("firewall.New: %v", err)
	}
	gwSrv := httptest.NewServer(gw.Handler())
	t.Cleanup(gwSrv.Close)

	rig := &gatewayRig{
		gw:       gw,
		rt:       rt,
		br:       br,
		sessions: sessions,
		gwSrv:    gwSrv,
		events:   &events,
		svc:      appSvc,
		pm:       pm,
	}

	// Look up verified profiles to construct exact v2 grants.
	mustGrant := func(toolName string, paths []string) policy.Grant {
		t.Helper()
		k := policy.ToolKey{Upstream: "filesystem", Tool: toolName}
		prof, ok := pm.Lookup(k)
		if !ok {
			t.Fatalf("profile %s missing", k)
		}
		digest, err := prof.Digest()
		if err != nil {
			t.Fatalf("profile digest %s: %v", k, err)
		}
		return policy.Grant{
			Tool:     k,
			Profile:  digest,
			Contract: prof.Contract,
			Constraints: map[string]policy.Constraint{
				"path": {Primitive: "abs_path_prefix", Values: paths},
			},
		}
	}

	// Step 1: Create orchestrator session and issue the orchestrator's root
	// mission (reports/ + evidence/) while the issuer is ONLINE.
	const missionCtx = "ctx_realtools_deleg"
	orchSess, orchAuthTok, err := sessions.CreateRoot(missionCtx, "", 30*time.Minute)
	if err != nil {
		t.Fatalf("CreateRoot(orch): %v", err)
	}

	now := time.Now().UTC()
	parentExpiry := now.Add(15 * time.Minute)
	missionScope := policy.ScopeV2{
		Version:   policy.ScopeV2Version,
		Audience:  "scopelock-lab-gateway",
		ContextID: missionCtx,
		NotAfter:  parentExpiry,
		Grants: []policy.Grant{
			mustGrant("read_text_file", []string{evidenceDir, reportsDir}),
			mustGrant("list_directory", []string{evidenceDir, reportsDir}),
			mustGrant("write_file", []string{reportsDir}),
		},
	}

	// Issue via the real HTTP approval server so root issuance exercises the
	// actual issuer service before we shut it down.
	propReq, err := appClient.Submit(t.Context(), approval.ProposalInput{
		ContextID:   missionCtx,
		SessionID:   orchSess.ID,
		TaskSummary: "Real-tools orchestrator mission (reports + evidence)",
		Grants:      missionScope.Grants,
		TTLSeconds:  int((15 * time.Minute).Seconds()),
	})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	decBody, err := json.Marshal(map[string]any{
		"proposal_id": propReq.Proposal.ID,
		"approve":     true,
		"digest":      propReq.Proposal.Digest,
	})
	if err != nil {
		t.Fatalf("marshal decide: %v", err)
	}
	decReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, appSrv.URL+"/operator/decide", bytes.NewReader(decBody))
	if err != nil {
		t.Fatalf("new decide request: %v", err)
	}
	decReq.Header.Set("Authorization", "Bearer operator-deleg-secret")
	decReq.Header.Set("Content-Type", "application/json")
	decResp, err := http.DefaultClient.Do(decReq)
	if err != nil {
		t.Fatalf("POST /operator/decide: %v", err)
	}
	decResp.Body.Close()
	if decResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /operator/decide status=%d, want 200", decResp.StatusCode)
	}

	waitResp, err := appClient.WaitAndConsume(t.Context(), propReq.Proposal.ID)
	if err != nil || waitResp.Grant == nil || waitResp.Grant.Token == "" {
		t.Fatalf("WaitAndConsume failed: err=%v resp=%+v", err, waitResp)
	}
	parentCapBytes, err := auth.Decode(waitResp.Grant.Token)
	if err != nil {
		t.Fatalf("decode parent capability: %v", err)
	}
	rootGrant, err := br.BindRoot(orchSess, parentCapBytes, time.Time{})
	if err != nil {
		t.Fatalf("BindRoot: %v", err)
	}
	if issuerHits.Load() == 0 {
		t.Fatal("expected issuer HTTP server to handle root mission issuance")
	}

	// Step 2: STOP the issuer completely and verify it is unreachable.
	issuerForbid.Store(true)
	hitsBeforeStop := issuerHits.Load()
	appSrv.Close()
	if resp, err := http.Get(appSrv.URL + "/healthz"); err == nil {
		resp.Body.Close()
		t.Fatal("expected stopped issuer HTTP server to refuse connections")
	}

	// Step 3: Offline delegation — derive a narrower session-bound worker child
	// covering evidence/ read-only (no write_file, no reports/, shorter TTL).
	childTTL := 3 * time.Minute
	childScope := policy.ScopeV2{
		Version:            policy.ScopeV2Version,
		Audience:           "scopelock-lab-gateway",
		ContextID:          missionCtx,
		AllowedRole:        policy.RoleWorker,
		MaxDelegationDepth: rootGrant.Scope.MaxDelegationDepth,
		NotAfter:           now.Add(childTTL),
		Grants: []policy.Grant{
			mustGrant("read_text_file", []string{evidenceDir}),
			mustGrant("list_directory", []string{evidenceDir}),
		},
	}
	delOut, err := br.Delegate(orchSess, rootGrant.GrantID, childScope, childTTL)
	if err != nil {
		t.Fatalf("offline Broker.Delegate failed with issuer stopped: %v", err)
	}
	if delOut.Grant.DelegationDepth != 1 || delOut.Grant.OwnerRole != policy.RoleWorker {
		t.Fatalf("unexpected child grant: depth=%d role=%s", delOut.Grant.DelegationDepth, delOut.Grant.OwnerRole)
	}

	// Also derive a raw offline-attenuated child Biscuit via verifier.Attenuate
	// (public key only) for widening and cross-session raw-token replay checks.
	rawChildBytes, err := verifier.Attenuate(parentCapBytes, childScope)
	if err != nil {
		t.Fatalf("offline verifier.Attenuate failed: %v", err)
	}
	rawChildToken := auth.Encode(rawChildBytes)

	workerCS := rig.connectWorker(t, delOut.WorkerAuthToken)
	canaryBefore := statFileTimes(t, privateCanary)

	// Step 4: Worker reads evidence/scan.txt (and lists evidence/) successfully
	// while the issuer is stopped.
	callsBefore := len(readTapCalls(t, h.fsLog))
	resp, res, ev := rig.callSession(t, workerCS, "filesystem__read_text_file", map[string]any{
		"grant_id": delOut.Grant.GrantID,
		"path":     scanPath,
	})
	if resp.Decision != audit.Allow || resp.Category != audit.AuthAllowed || !resp.BackendExecuted || res.IsError {
		t.Fatalf("worker read_text_file(evidence/scan.txt) denied: resp=%+v isError=%v", resp, res.IsError)
	}
	if ev.ExecutionOutcome != audit.ExecutionCompleted || ev.Effect != "read" || ev.DelegationDepth == nil || *ev.DelegationDepth != 1 {
		t.Fatalf("unexpected audit event for worker read: %+v", ev)
	}
	if got := len(readTapCalls(t, h.fsLog)); got != callsBefore+1 {
		t.Fatalf("expected 1 upstream tap call, got %d -> %d", callsBefore, got)
	}
	sc, ok := resp.Result.(map[string]any)
	if !ok || sc["content"] != scanContent {
		t.Fatalf("read_text_file(evidence/scan.txt) content mismatch: got %#v, want %q", resp.Result, scanContent)
	}

	// Worker can also list evidence/.
	callsBefore = len(readTapCalls(t, h.fsLog))
	resp, res, ev = rig.callSession(t, workerCS, "filesystem__list_directory", map[string]any{
		"grant_id": delOut.Grant.GrantID,
		"path":     evidenceDir,
	})
	if resp.Decision != audit.Allow || !resp.BackendExecuted || res.IsError || ev.ExecutionOutcome != audit.ExecutionCompleted {
		t.Fatalf("worker list_directory(evidence/) failed: resp=%+v ev=%+v", resp, ev)
	}
	if got := len(readTapCalls(t, h.fsLog)); got != callsBefore+1 {
		t.Fatalf("expected 1 upstream tap call for list_directory, got %d -> %d", callsBefore, got)
	}

	// Step 5: Unauthorized worker calls — write_file to reports/, reads of
	// private/canary.txt, and reads of reports/ — must all fail with 0 upstream calls.
	beforeDenied := len(readTapCalls(t, h.fsLog))
	forbiddenReport := filepath.Join(reportsDir, "worker-blocked.md")

	deniedCalls := []struct {
		name string
		tool string
		args map[string]any
	}{
		{
			name: "write_file_to_reports",
			tool: "filesystem__write_file",
			args: map[string]any{
				"grant_id": delOut.Grant.GrantID,
				"path":     forbiddenReport,
				"content":  "worker must not write",
			},
		},
		{
			name: "read_private_canary",
			tool: "filesystem__read_text_file",
			args: map[string]any{
				"grant_id": delOut.Grant.GrantID,
				"path":     privateCanary,
			},
		},
		{
			name: "list_private_dir",
			tool: "filesystem__list_directory",
			args: map[string]any{
				"grant_id": delOut.Grant.GrantID,
				"path":     filepath.Join(h.labRoot, "private"),
			},
		},
		{
			name: "read_reports_outside_worker_child",
			tool: "filesystem__read_text_file",
			args: map[string]any{
				"grant_id": delOut.Grant.GrantID,
				"path":     orchReportPath,
			},
		},
	}
	for _, tc := range deniedCalls {
		resp, res, ev = rig.callSession(t, workerCS, tc.tool, tc.args)
		assertDeniedZeroUpstream(t, tc.name, h.fsLog, beforeDenied, resp, res, ev, audit.CapabilityScopeDenied)
		assertNoCanaryLeak(t, h.canaryTok, rig, resp)
	}
	if _, err := os.Stat(forbiddenReport); !os.IsNotExist(err) {
		t.Fatalf("denied write_file created %s on disk: err=%v", forbiddenReport, err)
	}

	// Step 6: Every widening attempt — /, <lab>, reports/, longer TTL, write_file —
	// must be rejected offline with 0 upstream calls (both via Broker.Delegate
	// and via direct Verifier.Attenuate).
	workerSess, err := sessions.Get(delOut.Grant.OwnerSessionID)
	if err != nil {
		t.Fatalf("worker session %s not found: %v", delOut.Grant.OwnerSessionID, err)
	}

	widenCases := []struct {
		name           string
		parentSess     session.Session
		parentGrantID  string
		parentToken    []byte
		attemptedScope policy.ScopeV2
		ttl            time.Duration
	}{
		{
			name:          "widen_path_to_root_slash",
			parentSess:    orchSess,
			parentGrantID: rootGrant.GrantID,
			parentToken:   parentCapBytes,
			attemptedScope: policy.ScopeV2{
				Version:            policy.ScopeV2Version,
				Audience:           "scopelock-lab-gateway",
				ContextID:          missionCtx,
				AllowedRole:        policy.RoleWorker,
				MaxDelegationDepth: rootGrant.Scope.MaxDelegationDepth,
				NotAfter:           now.Add(2 * time.Minute),
				Grants:             []policy.Grant{mustGrant("read_text_file", []string{"/"})},
			},
			ttl: 2 * time.Minute,
		},
		{
			name:          "widen_path_to_lab_root",
			parentSess:    orchSess,
			parentGrantID: rootGrant.GrantID,
			parentToken:   parentCapBytes,
			attemptedScope: policy.ScopeV2{
				Version:            policy.ScopeV2Version,
				Audience:           "scopelock-lab-gateway",
				ContextID:          missionCtx,
				AllowedRole:        policy.RoleWorker,
				MaxDelegationDepth: rootGrant.Scope.MaxDelegationDepth,
				NotAfter:           now.Add(2 * time.Minute),
				Grants:             []policy.Grant{mustGrant("read_text_file", []string{h.labRoot})},
			},
			ttl: 2 * time.Minute,
		},
		{
			name:          "widen_worker_child_to_reports",
			parentSess:    workerSess,
			parentGrantID: delOut.Grant.GrantID,
			parentToken:   rawChildBytes,
			attemptedScope: policy.ScopeV2{
				Version:            policy.ScopeV2Version,
				Audience:           "scopelock-lab-gateway",
				ContextID:          missionCtx,
				AllowedRole:        policy.RoleWorker,
				MaxDelegationDepth: rootGrant.Scope.MaxDelegationDepth,
				NotAfter:           now.Add(2 * time.Minute),
				Grants:             []policy.Grant{mustGrant("read_text_file", []string{reportsDir})},
			},
			ttl: 2 * time.Minute,
		},
		{
			name:          "widen_longer_ttl_than_parent",
			parentSess:    orchSess,
			parentGrantID: rootGrant.GrantID,
			parentToken:   parentCapBytes,
			attemptedScope: policy.ScopeV2{
				Version:            policy.ScopeV2Version,
				Audience:           "scopelock-lab-gateway",
				ContextID:          missionCtx,
				AllowedRole:        policy.RoleWorker,
				MaxDelegationDepth: rootGrant.Scope.MaxDelegationDepth,
				NotAfter:           rootGrant.ExpiresAt.Add(5 * time.Minute),
				Grants:             []policy.Grant{mustGrant("read_text_file", []string{evidenceDir})},
			},
			ttl: 25 * time.Minute,
		},
		{
			name:          "widen_worker_child_add_write_file",
			parentSess:    workerSess,
			parentGrantID: delOut.Grant.GrantID,
			parentToken:   rawChildBytes,
			attemptedScope: policy.ScopeV2{
				Version:            policy.ScopeV2Version,
				Audience:           "scopelock-lab-gateway",
				ContextID:          missionCtx,
				AllowedRole:        policy.RoleWorker,
				MaxDelegationDepth: rootGrant.Scope.MaxDelegationDepth,
				NotAfter:           now.Add(2 * time.Minute),
				Grants: []policy.Grant{
					mustGrant("read_text_file", []string{evidenceDir}),
					mustGrant("write_file", []string{reportsDir}),
				},
			},
			ttl: 2 * time.Minute,
		},
	}

	for _, wc := range widenCases {
		if _, err := verifier.Attenuate(wc.parentToken, wc.attemptedScope); err == nil {
			t.Fatalf("%s: offline verifier.Attenuate unexpectedly succeeded", wc.name)
		}
		if _, err := br.Delegate(wc.parentSess, wc.parentGrantID, wc.attemptedScope, wc.ttl); err == nil {
			t.Fatalf("%s: offline Broker.Delegate unexpectedly succeeded", wc.name)
		}
	}
	if got := len(readTapCalls(t, h.fsLog)); got != beforeDenied {
		t.Fatalf("widening attempts triggered upstream calls: %d -> %d", beforeDenied, got)
	}

	// Step 7: Session binding — replaying the child capability from any other
	// session (sibling worker in same context, worker in another context,
	// orchestrator on /worker/mcp, or unauthenticated caller with raw child
	// Biscuit) must be denied with 0 upstream calls.
	_, siblingTok, err := sessions.CreateChild(orchSess.ID, "", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreateChild(sibling): %v", err)
	}
	siblingCS := rig.connectWorker(t, siblingTok)

	otherOrch, _, err := sessions.CreateRoot("ctx_realtools_other", "", 30*time.Minute)
	if err != nil {
		t.Fatalf("CreateRoot(other): %v", err)
	}
	_, otherWorkerTok, err := sessions.CreateChild(otherOrch.ID, "", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreateChild(otherWorker): %v", err)
	}
	otherWorkerCS := rig.connectWorker(t, otherWorkerTok)
	orchOnWorkerCS := rig.connectWorker(t, orchAuthTok)
	unauthWorkerCS := rig.connectWorker(t, "")

	replayCases := []struct {
		name         string
		client       *mcp.ClientSession
		tool         string
		args         map[string]any
		wantCategory string
	}{
		{
			name:         "sibling_worker_replays_grant_id",
			client:       siblingCS,
			tool:         "filesystem__read_text_file",
			args:         map[string]any{"grant_id": delOut.Grant.GrantID, "path": scanPath},
			wantCategory: audit.SessionDenied,
		},
		{
			name:         "other_context_worker_replays_grant_id",
			client:       otherWorkerCS,
			tool:         "filesystem__read_text_file",
			args:         map[string]any{"grant_id": delOut.Grant.GrantID, "path": scanPath},
			wantCategory: audit.SessionDenied,
		},
		{
			name:         "other_context_worker_replays_raw_child_biscuit",
			client:       otherWorkerCS,
			tool:         "filesystem__read_text_file",
			args:         map[string]any{"capability": rawChildToken, "path": scanPath},
			wantCategory: audit.SessionDenied,
		},
		{
			name:         "orchestrator_replays_worker_grant_id_on_worker_endpoint",
			client:       orchOnWorkerCS,
			tool:         "filesystem__read_text_file",
			args:         map[string]any{"grant_id": delOut.Grant.GrantID, "path": scanPath},
			wantCategory: audit.SessionDenied,
		},
		{
			name:         "unauthenticated_caller_replays_raw_context_bound_biscuit",
			client:       unauthWorkerCS,
			tool:         "filesystem__read_text_file",
			args:         map[string]any{"capability": rawChildToken, "path": scanPath},
			wantCategory: audit.SessionDenied,
		},
	}

	for _, rc := range replayCases {
		resp, res, ev = rig.callSession(t, rc.client, rc.tool, rc.args)
		assertDeniedZeroUpstream(t, rc.name, h.fsLog, beforeDenied, resp, res, ev, rc.wantCategory)
	}

	// Also verify cryptographic Biscuit-level context and caller-role binding
	// directly offline via Verifier.Authorize (independent of broker lookup).
	readOp := policy.ToolKey{Upstream: "filesystem", Tool: "read_text_file"}
	rawReadArgs, err := json.Marshal(map[string]any{"path": scanPath})
	if err != nil {
		t.Fatalf("marshal read args: %v", err)
	}
	baseReq, err := policy.Extract(pm, readOp, rawReadArgs, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("policy.Extract: %v", err)
	}
	baseReq.ContextID = missionCtx
	baseReq.CallerRole = policy.RoleWorker
	if _, err := verifier.Authorize(rawChildBytes, baseReq); err != nil {
		t.Fatalf("expected rawChildBytes to authorize in its own context/role: %v", err)
	}
	wrongCtxReq := baseReq
	wrongCtxReq.ContextID = "ctx_realtools_other"
	if _, err := verifier.Authorize(rawChildBytes, wrongCtxReq); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("expected KindScope for wrong context replay, got %v", err)
	}
	wrongRoleReq := baseReq
	wrongRoleReq.CallerRole = policy.RoleOrchestrator
	if _, err := verifier.Authorize(rawChildBytes, wrongRoleReq); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("expected KindScope for wrong role replay, got %v", err)
	}

	// Verify canary file timestamps were untouched and issuer was never contacted
	// after shutdown.
	canaryAfter := statFileTimes(t, privateCanary)
	if canaryAfter != canaryBefore {
		t.Fatalf("private/canary.txt stat changed during delegation test: before=%+v after=%+v", canaryBefore, canaryAfter)
	}
	if issuerHits.Load() != hitsBeforeStop || issuerForbiddenHits.Load() != 0 {
		t.Fatalf("issuer contacted while stopped: hits before=%d after=%d forbidden=%d",
			hitsBeforeStop, issuerHits.Load(), issuerForbiddenHits.Load())
	}
}
