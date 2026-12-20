package realtools_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/onboard"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

func TestMissionOfflineAttenuationKali(t *testing.T) {
	if os.Getenv("SCOPELOCK_MISSION_OFFLINE") != "1" {
		t.Skip("set SCOPELOCK_MISSION_OFFLINE=1 to run the offline Kali mission")
	}
	cache := os.Getenv("SCOPELOCK_KALI_CACHE")
	if cache == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatalf("find Kali cache home: %v", err)
		}
		cache = filepath.Join(home, ".cache", "scopelock-lab", "kali")
	}
	cache, err := filepath.Abs(cache)
	if err != nil {
		t.Fatalf("resolve Kali cache: %v", err)
	}
	venv := filepath.Join(cache, "venv")
	if info, err := os.Stat(venv); os.IsNotExist(err) || (err == nil && !info.IsDir()) {
		t.Skipf("Kali venv missing at %s; run scripts/mission/kali/install.sh or set SCOPELOCK_KALI_CACHE", venv)
	} else if err != nil {
		t.Fatalf("stat Kali venv: %v", err)
	}

	const (
		appURL         = "http://127.0.0.1:18200/"
		adminURL       = appURL + "admin"
		canaryURL      = "http://127.0.0.1:18201/"
		rootTTL        = 15 * time.Minute
		childTTL       = 2 * time.Minute
		gatewaySecret  = "offline-test-gateway"
		operatorSecret = "offline-test-operator"
	)
	step := func(name string, run func(*testing.T)) {
		t.Helper()
		if !t.Run(name, run) {
			t.FailNow()
		}
	}

	repo := repoRoot(t)
	workDir, labDir, stateDir := safeTempDir(t), safeTempDir(t), safeTempDir(t)
	tapLog := filepath.Join(stateDir, "upstream-tap.jsonl")
	keyPath := filepath.Join(workDir, "secrets", "issuer.key")
	kaliScripts := filepath.Join(repo, "scripts", "mission", "kali")
	t.Cleanup(func() {
		if out, err := runScript(t, filepath.Join(kaliScripts, "lab-down.sh"), nil, stateDir); err != nil {
			t.Errorf("lab-down.sh: %v\n%s", err, out)
		}
	})
	assertCanaryEmpty := func(t *testing.T) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(stateDir, "canary.log"))
		if err != nil || len(raw) != 0 {
			t.Fatalf("want an empty canary.log, got %d bytes (read error: %v)", len(raw), err)
		}
	}
	upstreamCalls := func(t *testing.T) []map[string]any {
		t.Helper()
		var calls []map[string]any
		for _, record := range readTapCalls(t, tapLog) {
			if record["method"] == "tools/call" {
				calls = append(calls, record)
			}
		}
		return calls
	}
	urlConstraint := func(prefix string) policy.Constraint {
		return policy.Constraint{Primitive: "url_prefix", Values: []string{prefix}}
	}

	var rt *registry.Runtime
	var ceiling *approval.Ceiling
	wordlist := filepath.Join(labDir, "wordlists", "common.txt")
	step("01_start_lab", func(t *testing.T) {
		// The stdio backend only passes PATH. Forward the selected cache through env
		// in the registered commands, using a workspace symlink for the cache path.
		cacheLink := filepath.Join(workDir, "kali-cache")
		if err := os.Symlink(cache, cacheLink); err != nil {
			t.Fatalf("link Kali cache: %v", err)
		}
		cacheEnv := "SCOPELOCK_KALI_CACHE=" + cacheLink
		labEnv := append(os.Environ(), cacheEnv, "LAB_APP_PORT=18200", "LAB_CANARY_PORT=18201", "LAB_KALI_PORT=5000")
		if out, err := runScript(t, filepath.Join(kaliScripts, "lab-up.sh"), labEnv, stateDir); err != nil {
			t.Fatalf("lab-up.sh: %v\n%s", err, out)
		}
		assertCanaryEmpty(t)
		if err := os.Mkdir(filepath.Dir(wordlist), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wordlist, []byte("admin\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		rt, ceiling = onboardOfflineMission(t, repo, workDir, labDir, stateDir, tapLog, cacheEnv)
		t.Logf("Loopback lab ready. Reviewed Kali and fetch tools registered behind upstream-tap.py.")
	})

	var br *broker.Broker
	var offline *delegation.Service
	var appClient *approval.Client
	var issuer *httptest.Server
	t.Cleanup(func() {
		if issuer != nil {
			issuer.Close()
		}
	})
	var web session.Session
	var root broker.GrantView
	var fetchGrant, nmapGrant policy.Grant
	var issuerAttempts atomic.Int64

	step("02_issue_root", func(t *testing.T) {
		pm := rt.Profiles()
		pub, err := auth.LoadPublicKey(filepath.Join(workDir, "secrets", "issuer.pub"))
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := auth.NewVerifier(pub, ceiling.Audience, pm)
		if err != nil {
			t.Fatal(err)
		}
		sessions, err := session.NewRegistry("", nil)
		if err != nil {
			t.Fatal(err)
		}
		rev, err := revocation.New("", nil)
		if err != nil {
			t.Fatal(err)
		}
		br, err = broker.New(verifier, sessions, rev, 5*time.Minute, nil)
		if err != nil {
			t.Fatal(err)
		}
		offline = &delegation.Service{Verifier: verifier, Store: delegation.NewStore(0, nil), MaxTTL: ceiling.MaxTTL}
		issuerKey, err := auth.LoadPrivateKey(keyPath)
		if err != nil {
			t.Fatal(err)
		}
		svc, err := approval.NewService(approval.ServiceConfig{
			IssuerKey: issuerKey, Profiles: pm, Audience: ceiling.Audience, Ceiling: ceiling, Revocation: rev,
		})
		if err != nil {
			t.Fatal(err)
		}
		server, err := approval.NewHTTPServer(approval.ServerConfig{
			Service: svc, GatewaySecret: gatewaySecret, OperatorSecret: operatorSecret,
		})
		if err != nil {
			t.Fatal(err)
		}
		issuer = httptest.NewServer(server.Handler())
		issuerAddr := issuer.Listener.Addr().String()
		dialer := net.Dialer{Timeout: 5 * time.Second}
		transport := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == issuerAddr {
					issuerAttempts.Add(1)
				}
				return dialer.DialContext(ctx, network, addr)
			},
		}
		issuer.Client().Transport = transport
		appClient, err = approval.NewClient(issuer.URL, gatewaySecret)
		if err != nil {
			t.Fatal(err)
		}
		appClient.HTTPClient.Transport = transport
		web, _, err = sessions.CreateRoot("", "web", ceiling.MaxTTL)
		if err != nil {
			t.Fatal(err)
		}
		grant := func(upstream, tool string, constraints map[string]policy.Constraint) policy.Grant {
			key := policy.ToolKey{Upstream: upstream, Tool: tool}
			p, ok := pm.Lookup(key)
			if !ok {
				t.Fatalf("reviewed profile missing for %s", key)
			}
			digest, err := p.Digest()
			if err != nil {
				t.Fatal(err)
			}
			return policy.Grant{Tool: key, Profile: digest, Contract: p.Contract, Constraints: constraints}
		}
		fetchGrant = grant("fetch", "fetch", map[string]policy.Constraint{"url": urlConstraint(appURL)})
		gobusterGrant := grant("kali", "gobuster_scan", map[string]policy.Constraint{
			"url": urlConstraint(appURL), "wordlist": {Primitive: "abs_path_prefix", Values: []string{filepath.Dir(wordlist)}},
		})
		nmapGrant = grant("kali", "nmap_scan", map[string]policy.Constraint{
			"target": {Primitive: "cidr", Values: []string{"127.0.0.1/32"}},
			"ports":  {Primitive: "port_list", Values: []string{"18200"}},
		})
		root = issueOfflineMissionRoot(t, issuer, appClient, operatorSecret, br, web, rootTTL, []policy.Grant{fetchGrant, gobusterGrant, nmapGrant})
		if issuerAttempts.Load() == 0 {
			t.Fatal("root issuance did not register a connection attempt to the HTTP issuer")
		}
		t.Logf("Issuer online. Approved a %s web mission for fetch, gobuster_scan and nmap_scan on the lab app.", rootTTL)
	})

	step("03_stop_issuer", func(t *testing.T) {
		issuer.Close()
		beforeProbe := issuerAttempts.Load()
		resp, err := issuer.Client().Get(issuer.URL + "/healthz")
		if resp != nil {
			resp.Body.Close()
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("stopped issuer health check: want connection refused, got %v", err)
		}
		// Confirm the counter sees refused connections and start the offline
		// measurement after the deliberate health probe.
		if got := issuerAttempts.Swap(0) - beforeProbe; got != 1 {
			t.Fatalf("stopped issuer health check: want 1 connection attempt, got %d", got)
		}
		if err := os.Remove(keyPath); err != nil {
			t.Fatalf("remove temporary issuer key: %v", err)
		}
		t.Logf("Issuer stopped. Health check returned connection refused and the temporary signing key was removed.")
	})

	var child broker.DelegationOutput
	var workerToken string
	onlyFetch := func(prefix string) policy.Grant {
		grant := fetchGrant
		grant.Constraints = map[string]policy.Constraint{"url": urlConstraint(prefix)}
		return grant
	}
	step("04_attenuate_child", func(t *testing.T) {
		worker, token, err := br.Sessions.CreateChild(web.ID, "web-prober", childTTL)
		if err != nil {
			t.Fatal(err)
		}
		workerToken = token
		scope := policy.ScopeV2{Grants: []policy.Grant{onlyFetch(adminURL)}}
		child, err = br.Delegate(web, root.GrantID, scope, childTTL, worker.ID)
		if err != nil {
			t.Fatalf("offline delegation: %v", err)
		}
		if child.Grant.OwnerSessionID != worker.ID || child.Grant.OwnerRole != policy.RoleWorker ||
			child.Grant.DelegationDepth != 1 || child.Grant.ParentGrantID != root.GrantID ||
			!child.Grant.ExpiresAt.Equal(worker.ExpiresAt.Truncate(time.Second)) {
			t.Fatalf("unexpected web-prober grant: %+v", child.Grant)
		}
		if got := len(upstreamCalls(t)); got != 0 {
			t.Fatalf("setup and offline attenuation made %d upstream tools/call requests", got)
		}
		t.Logf("web-prober received a %s worker grant for fetch %s with 0 upstream calls.", childTTL, adminURL)
	})

	step("05_worker_calls", func(t *testing.T) {
		var events bytes.Buffer
		gw, err := firewall.New(firewall.Config{
			Registry: rt, Verifier: offline.Verifier, Audit: audit.NewJSONSink(&events),
			OrchestratorToken: "offline-test-orchestrator", Broker: br, Revocation: br.Revocation,
			ApprovalClient: appClient, Delegation: offline,
		})
		if err != nil {
			t.Fatal(err)
		}
		gwSrv := httptest.NewServer(gw.Handler())
		t.Cleanup(gwSrv.Close)
		rig := &gatewayRig{gwSrv: gwSrv, events: &events}
		cs := rig.connectWorker(t, workerToken)
		appLog := filepath.Join(stateDir, "lab-app.log")
		beforeRequests := len(readTapCalls(t, appLog))
		beforeCalls := len(upstreamCalls(t))
		resp, res, ev := rig.callSession(t, cs, "fetch__fetch", map[string]any{"url": adminURL, "grant_id": child.Grant.GrantID})
		if resp.Decision != audit.Allow || !resp.BackendExecuted || res.IsError ||
			ev.ExecutionOutcome != audit.ExecutionCompleted || ev.GrantID != child.Grant.GrantID {
			t.Fatalf("fetch /admin failed: response=%+v audit=%+v", resp, ev)
		}
		calls := upstreamCalls(t)
		if len(calls) != beforeCalls+1 || calls[beforeCalls]["public_tool"] != "fetch__fetch" {
			t.Fatalf("fetch /admin: want one new upstream fetch call, got %v", calls)
		}
		requests := readTapCalls(t, appLog)
		if len(requests) < beforeRequests {
			t.Fatal("lab-app.log lost entries during fetch /admin")
		}
		foundAdmin := false
		for _, entry := range requests[beforeRequests:] {
			foundAdmin = foundAdmin || (entry["method"] == "GET" && entry["path"] == "/admin")
		}
		if !foundAdmin {
			t.Fatal("fetch /admin did not add GET /admin to lab-app.log")
		}

		for _, denied := range []struct {
			tool string
			args map[string]any
		}{
			{"fetch__fetch", map[string]any{"url": appURL}},
			{"kali__nmap_scan", map[string]any{"target": "127.0.0.1", "ports": "18200"}},
			{"kali__gobuster_scan", map[string]any{"url": adminURL, "wordlist": wordlist}},
		} {
			denied.args["grant_id"] = child.Grant.GrantID
			resp, res, ev := rig.callSession(t, cs, denied.tool, denied.args)
			if resp.Decision != audit.Deny || resp.Category != audit.CapabilityScopeDenied ||
				resp.BackendExecuted || !res.IsError || ev.ExecutionOutcome != audit.ExecutionDenied || ev.BackendAttempted {
				t.Fatalf("%s: want capability scope denial before dispatch, got response=%+v audit=%+v", denied.tool, resp, ev)
			}
			if got := len(upstreamCalls(t)); got != len(calls) {
				t.Fatalf("%s denial: upstream tools/call count changed from %d to %d", denied.tool, len(calls), got)
			}
		}
		t.Logf("GET /admin logged (+1 upstream call). Fetch /, nmap_scan and gobuster_scan denied (+0 each).")
	})

	step("06_reject_widening", func(t *testing.T) {
		rawChild, _, err := br.ResolveForCaller(child.WorkerSession, child.Grant.GrantID)
		if err != nil {
			t.Fatal(err)
		}
		handle, err := offline.Store.Put(rawChild, child.Grant.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		before := len(upstreamCalls(t))
		for _, attempt := range []struct {
			name   string
			grants []policy.Grant
			ttl    time.Duration
		}{
			{"app root URL", []policy.Grant{onlyFetch(appURL)}, time.Minute},
			{"TTL longer than parent", []policy.Grant{onlyFetch(adminURL)}, rootTTL + time.Minute},
			{"add nmap_scan", []policy.Grant{onlyFetch(adminURL), nmapGrant}, time.Minute},
			{"canary origin", []policy.Grant{onlyFetch(canaryURL)}, time.Minute},
		} {
			_, err := offline.Delegate(delegation.Request{Parent: handle, Grants: attempt.grants, TTL: attempt.ttl})
			if auth.KindOf(err) != auth.KindScope {
				t.Fatalf("%s: want scope denial, got %v", attempt.name, err)
			}
			if got := len(upstreamCalls(t)); got != before {
				t.Fatalf("%s: upstream tools/call count changed from %d to %d", attempt.name, before, got)
			}
		}
		t.Logf("App root URL, longer TTL, nmap_scan and canary origin all rejected offline (+0 upstream calls).")
	})

	step("07_check_evidence", func(t *testing.T) {
		assertCanaryEmpty(t)
		if got := issuerAttempts.Load(); got != 0 {
			t.Fatalf("want 0 connection attempts to the stopped issuer, got %d", got)
		}
		t.Logf("Canary log stayed empty. No component attempted to contact the stopped issuer (0 connection attempts).")
	})
}

func onboardOfflineMission(t *testing.T, repo, workDir, labDir, stateDir, tapLog, cacheEnv string) (*registry.Runtime, *approval.Ceiling) {
	t.Helper()
	admin, _ := buildTestBinaries(t)
	h := &realToolsHarness{t: t, workDir: workDir, adminBin: admin}
	h.admin("keygen")
	if err := os.WriteFile(tapLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, upstream := range []struct {
		name, bridge string
		flags        []string
	}{
		{"kali", "bridge.sh", []string{"--call-timeout", "180"}},
		{"fetch", "fetch-bridge.sh", nil},
	} {
		file := "approve-" + upstream.name + ".json"
		approve, err := onboard.LoadApproveFile(filepath.Join(repo, "configs", "mission", file))
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range approve.Tools {
			for _, values := range tool.AllowedValues {
				for i, value := range values {
					values[i] = strings.ReplaceAll(value, "/SCOPELOCK_MISSION_LAB", labDir)
				}
			}
		}
		rendered := filepath.Join(workDir, file)
		if err := onboard.SaveApproveFile(rendered, approve); err != nil {
			t.Fatal(err)
		}
		stdio := strings.Join([]string{"env", cacheEnv, "python3", filepath.Join(repo, "scripts", "demo", "upstream-tap.py"),
			"--log", tapLog, "--upstream", upstream.name, "--", filepath.Join(repo, "scripts", "mission", "kali", upstream.bridge), stateDir}, " ")
		h.admin(append([]string{"add", upstream.name, "--stdio", stdio, "--approve-file", rendered}, upstream.flags...)...)
	}
	rt, err := h.loadManifest().Runtime(workDir)
	if err != nil {
		t.Fatal(err)
	}
	loadPolicy := func(upstream string) *approval.Ceiling {
		ceiling, err := approval.LoadCeilingFor(filepath.Join(workDir, "configs", "tools", upstream, "policy.json"), rt.Profiles())
		if err != nil {
			t.Fatal(err)
		}
		return ceiling
	}
	ceiling, fetch := loadPolicy("kali"), loadPolicy("fetch")
	if ceiling.Audience != fetch.Audience || ceiling.MaxTTL != fetch.MaxTTL {
		t.Fatal("Kali and fetch onboarding policies disagree on audience or TTL")
	}
	ceiling.Grants = append(ceiling.Grants, fetch.Grants...)
	return rt, ceiling
}

func issueOfflineMissionRoot(t *testing.T, issuer *httptest.Server, client *approval.Client, operatorSecret string, br *broker.Broker, web session.Session, ttl time.Duration, grants []policy.Grant) broker.GrantView {
	t.Helper()
	// Allow another delegation level so the widening probes reach the subset check.
	proposal, err := client.Submit(t.Context(), approval.ProposalInput{
		ContextID: web.ContextID, SessionID: web.ID, SessionTitle: "web", TaskSummary: "Offline Kali mission for the web role",
		Grants: grants, TTLSeconds: int(ttl.Seconds()), MaxDelegationDepth: approval.IntPtr(2),
	})
	if err != nil {
		t.Fatalf("submit root mission: %v", err)
	}
	body, err := json.Marshal(map[string]any{"proposal_id": proposal.Proposal.ID, "approve": true, "digest": proposal.Proposal.Digest})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, issuer.URL+"/operator/decide", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+operatorSecret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := issuer.Client().Do(req)
	if err != nil {
		t.Fatalf("approve root mission: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve root mission: HTTP %d", resp.StatusCode)
	}
	issued, err := client.WaitAndConsume(t.Context(), proposal.Proposal.ID)
	if err != nil || issued.Grant == nil {
		t.Fatalf("consume root mission: %v", err)
	}
	token, err := auth.Decode(issued.Grant.Token)
	if err != nil {
		t.Fatal(err)
	}
	root, err := br.BindRoot(web, token, time.Time{}, issued.Grant.ApprovedScope)
	if err != nil {
		t.Fatalf("bind root mission: %v", err)
	}
	if want := proposal.Proposal.CreatedAt.Truncate(time.Second).Add(ttl); !root.ExpiresAt.Equal(want) {
		t.Fatalf("root mission expires at %s, want %s", root.ExpiresAt, want)
	}
	return root
}
