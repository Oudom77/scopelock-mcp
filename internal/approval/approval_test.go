package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/testcap"
)

func testCeiling() *Ceiling {
	return &Ceiling{
		Audience:           "scopelock-lab-gateway",
		Networks:           []string{"192.168.56.0/24"},
		Ports:              []int{22, 80, 443, 8080},
		Artifacts:          []string{"auth-log-01", "web-access-01"},
		MaxTTL:             30 * time.Minute,
		MaxTTLString:       "30m",
		MaxDelegationDepth: IntPtr(2),
	}
}

func TestLoadAgentCeilings(t *testing.T) {
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "root-policy.json")
	agentPath := filepath.Join(dir, "agent-ceilings.json")
	pm := labpolicy.Profiles()
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if ceilings, err := LoadAgentCeilings(agentPath, rootPath, pm); ceilings != nil || err != nil {
		t.Fatalf("absent config: ceilings=%v err=%v", ceilings, err)
	}
	write(rootPath, `{"audience":"test","networks":["192.168.56.0/24"],"ports":[443]}`)
	grant := labpolicy.Grants([]string{"192.168.56.42/32"}, []int{443}, nil)[0]
	write(agentPath, `{}`)
	ceilings, err := LoadAgentCeilings(agentPath, rootPath, pm)
	if err != nil || ceilings == nil {
		t.Fatalf("empty config must enable enforcement: ceilings=%v err=%v", ceilings, err)
	}
	if known, coverage := ceilings.Check("recon", grant); known || coverage {
		t.Fatal("empty config grants authority")
	}
	for _, tc := range []struct {
		name string
		json string
	}{
		{"malformed", `{"recon":`},
		{"blank agent", `{"":[]}`},
		{"null grant list", `{"recon":null}`},
		{"duplicate agent", `{"recon":[],"RECON":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write(agentPath, tc.json)
			if _, err := LoadAgentCeilings(agentPath, rootPath, pm); err == nil {
				t.Fatal("invalid config loaded")
			}
		})
	}
	data, err := json.Marshal(map[string][]policy.Grant{"recon": {grant}})
	if err != nil {
		t.Fatal(err)
	}
	write(agentPath, string(data))
	ceilings, err = LoadAgentCeilings(agentPath, rootPath, pm)
	if err != nil {
		t.Fatal(err)
	}
	if known, coverage := ceilings.Check("recon", grant); !known || !coverage {
		t.Fatal("valid grant rejected")
	}
	write(rootPath, `{"audience":"test","networks":["192.168.56.0/24"],"ports":[80]}`)
	if _, err := LoadAgentCeilings(agentPath, rootPath, pm); !errors.Is(err, ErrExceedsCeiling) {
		t.Fatalf("expected rejection of widening grant, got %v", err)
	}
}

func TestProposalAgentCeilingsSurviveReload(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-lab-gateway",
		Ceiling:   testCeiling(),
		StatePath: filepath.Join(t.TempDir(), "proposals.json"),
	}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	grants := func(ports ...int) []policy.Grant {
		return labpolicy.Grants([]string{"192.168.56.110"}, ports, nil)
	}
	in := ProposalInput{
		TaskSummary:        "Review helper request",
		Grants:             grants(443),
		AgentGrantCeilings: [][]policy.Grant{grants(80, 443), grants(22, 80)},
	}
	if _, err := svc.Submit(in); !errors.Is(err, ErrExceedsCeiling) {
		t.Fatalf("submit accepted a grant outside an ancestor ceiling: %v", err)
	}
	in.Grants = grants(80)
	proposal, err := svc.Submit(in)
	if err != nil {
		t.Fatal(err)
	}
	svc, err = NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{22, 443} {
		edit := proposal.ProposedScope.Clone()
		edit.Grants = grants(port)
		if _, err := svc.Decide(proposal.ID, DecisionInput{Digest: proposal.Digest, EditedScope: &edit}); !errors.Is(err, ErrExceedsCeiling) {
			t.Fatalf("edit to port %d crossed an agent ceiling: %v", port, err)
		}
	}
	if _, err := svc.Decide(proposal.ID, DecisionInput{Digest: proposal.Digest, Approve: true}); err != nil {
		t.Fatalf("approve original in-ceiling proposal: %v", err)
	}
}

func NormalizeAndValidate(targets []string, ports []int, ids []string, ttl int, allow bool, depth int, ceil *Ceiling) (policy.ScopeV2, error) {
	if !allow {
		depth = 0
	}
	return proposed("lab", "", labpolicy.Grants(targets, ports, ids), ttl, depth, time.Now(), ceil, labpolicy.Profiles())
}

func TestNormalizeAndValidateAndCeilingEnforcement(t *testing.T) {
	ceil := testCeiling()

	sc, err := NormalizeAndValidate([]string{"192.168.56.110"}, []int{443, 80, 80}, []string{"web-access-01"}, 300, true, 1, ceil)
	if err != nil {
		t.Fatalf("expected valid proposal, got %v", err)
	}
	if len(sc.Grants) != 2 {
		t.Fatalf("wrong number of grants: %+v", sc)
	}
	for _, g := range sc.Grants {
		if g.Tool.Tool == policy.OpScanTCP {
			if !slices.Equal(g.Constraints["target"].Values, []string{"192.168.56.110/32"}) || !slices.Equal(g.Constraints["ports"].Values, []string{"443", "80"}) {
				t.Fatalf("unexpected normalized scan: %+v", g)
			}
		}
	}
	cases := []struct {
		name      string
		targets   []string
		ports     []int
		artifacts []string
		ttl       int
		wantErr   error
	}{
		{"outside network", []string{"10.0.0.5"}, []int{80}, nil, 300, ErrExceedsCeiling},
		{"broader cidr", []string{"192.168.0.0/16"}, []int{80}, nil, 300, ErrExceedsCeiling},
		{"disallowed port", []string{"192.168.56.110"}, []int{3389}, nil, 300, ErrExceedsCeiling},
		{"disallowed artifact", nil, nil, []string{"secret-db"}, 300, ErrExceedsCeiling},
		{"excessive ttl", []string{"192.168.56.110"}, []int{80}, nil, 7200, ErrExceedsCeiling},
		{"path traversal artifact", nil, nil, []string{"../etc/passwd"}, 300, ErrInvalidProposal},
		{"empty scope", nil, nil, nil, 300, ErrInvalidProposal},
		{"too short ttl", []string{"192.168.56.110"}, []int{80}, nil, 3, ErrInvalidProposal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizeAndValidate(tc.targets, tc.ports, tc.artifacts, tc.ttl, true, 1, ceil)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestApprovalHumanNarrowingAntiReplayAndVerification(t *testing.T) {
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	svc, err := NewService(ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-lab-gateway",
		Ceiling:   testCeiling(),
		StatePath: filepath.Join(dir, "proposals.json"),
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	prop, err := svc.Submit(ProposalInput{
		TaskSummary:          "Inspect web service on 192.168.56.110",
		Grants:               labpolicy.Grants([]string{"192.168.56.110"}, []int{22, 80, 443}, []string{"auth-log-01"}),
		TTLSeconds:           600,
		ExplicitRequirements: []string{"192.168.56.110"},
		InferredPermissions:  []string{"port 22 SSH", "ports 80/443", "auth-log-01"},
	})
	if err != nil {
		t.Fatalf("submit failed: %v", err)
	}

	// Human edits & narrows the proposal: removes port 22 and auth-log-01.
	edited := prop.ProposedScope.Clone()
	edited.Grants = labpolicy.Grants([]string{"192.168.56.110"}, []int{80, 443}, nil)
	edited.NotAfter = now.Add(300 * time.Second)
	revised, err := svc.Decide(prop.ID, DecisionInput{Digest: prop.Digest, EditedScope: &edited})
	if err != nil || revised.Diff.Mode != "diff" || revised.Digest == prop.Digest || revised.Status != StatusPending || revised.CapabilityID != "" {
		t.Fatalf("expected re-review: %+v %v", revised, err)
	}
	if _, err := svc.Decide(prop.ID, DecisionInput{Digest: prop.Digest, Approve: true}); !errors.Is(err, ErrScopeTampered) {
		t.Fatal("accepted stale approval")
	}
	decided, err := svc.Decide(prop.ID, DecisionInput{Approve: true, Digest: revised.Digest, Reason: "narrowed to HTTP/HTTPS only"})
	if err != nil {
		t.Fatalf("decide failed: %v", err)
	}
	if decided.Status != StatusApproved || decided.ApprovedScope == nil || decided.ApprovedScopeHash == "" {
		t.Fatalf("unexpected decided proposal: %+v", decided)
	}

	// Second decision on same proposal must fail.
	if _, err := svc.Decide(prop.ID, DecisionInput{Approve: false}); !errors.Is(err, ErrNotPending) {
		t.Fatalf("expected ErrNotPending on double decide, got %v", err)
	}

	// Consume single-use grant.
	grant, consumedProp, err := svc.Consume(prop.ID)
	if err != nil {
		t.Fatalf("consume failed: %v", err)
	}
	if consumedProp.Status != StatusConsumed {
		t.Fatalf("expected consumed status, got %s", consumedProp.Status)
	}

	// Replay attempt must fail with ErrAlreadyConsumed.
	if _, _, err := svc.Consume(prop.ID); !errors.Is(err, ErrAlreadyConsumed) {
		t.Fatalf("expected ErrAlreadyConsumed on replay, got %v", err)
	}

	// Verify the minted Biscuit reflects ONLY the human-narrowed scope.
	verifier, err := auth.NewVerifier(pub, "scopelock-lab-gateway", labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	tokBytes, err := auth.Decode(grant.Token)
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}
	ip := "192.168.56.110"
	if _, err := verifier.Authorize(tokBytes, testcap.Request(policy.OpScanTCP, map[string]any{"target": ip, "ports": []uint16{80, 443}}, now.Add(time.Minute))); err != nil {
		t.Fatalf("expected narrowed 80/443 scan to succeed: %v", err)
	}
	if _, err := verifier.Authorize(tokBytes, testcap.Request(policy.OpScanTCP, map[string]any{"target": ip, "ports": []uint16{22}}, now.Add(time.Minute))); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("expected removed port 22 to be denied by Biscuit, got %v", err)
	}
	if _, err := verifier.Authorize(tokBytes, testcap.Request(policy.OpReadLabArtifact, map[string]string{"artifact_id": "auth-log-01"}, now.Add(time.Minute))); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("expected removed artifact auth-log-01 to be denied by Biscuit, got %v", err)
	}
}

func TestProposalExpirationAndDenial(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	cur := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-lab-gateway",
		Ceiling:   testCeiling(),
		Now:       clock,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Denial flow.
	p1, err := svc.Submit(ProposalInput{
		TaskSummary: "Scan host",
		Grants:      labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil),
		TTLSeconds:  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(15 * time.Millisecond)
		_, _ = svc.Decide(p1.ID, DecisionInput{Digest: p1.Digest, Approve: false, Reason: "not needed"})
	}()
	if _, _, err := svc.WaitAndConsume(context.Background(), p1.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied, got %v", err)
	}

	// Expiration flow.
	p2, err := svc.Submit(ProposalInput{
		TaskSummary:        "Scan host",
		Grants:             labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil),
		TTLSeconds:         300,
		ProposalTTLSeconds: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	cur = cur.Add(20 * time.Second)
	mu.Unlock()
	if _, err := svc.Decide(p2.ID, DecisionInput{Approve: true}); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired on late approval, got %v", err)
	}
}

func TestHTTPAuthPlaneSeparationAndOperatorLogin(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rev, err := revocation.New(filepath.Join(dir, "revoked.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey:  priv,
		Audience:   "scopelock-lab-gateway",
		Ceiling:    testCeiling(),
		Revocation: rev,
	})
	if err != nil {
		t.Fatal(err)
	}
	gwSec := strings.Repeat("a", 64)
	opSec := strings.Repeat("b", 64)
	pin := "48291047"

	// Distinct secret check.
	if _, err := NewHTTPServer(ServerConfig{Service: svc, GatewaySecret: gwSec, OperatorSecret: gwSec}); err == nil {
		t.Fatal("expected error when gateway secret equals operator secret")
	}

	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  gwSec,
		OperatorSecret: opSec,
		OperatorPIN:    pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Gateway secret CANNOT access operator endpoints (cannot self-approve!).
	for _, ep := range []struct {
		method string
		path   string
		body   string
	}{
		{"GET", "/operator/proposals", ""},
		{"POST", "/operator/decide", `{"proposal_id":"prop_1","approve":true}`},
		{"POST", "/operator/revoke", `{"capability_id":"abc"}`},
	} {
		req, _ := http.NewRequest(ep.method, ts.URL+ep.path, strings.NewReader(ep.body))
		req.Header.Set("Authorization", "Bearer "+gwSec)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("gateway secret on %s %s returned %d, want 401", ep.method, ep.path, resp.StatusCode)
		}
	}

	// 2. Operator secret CANNOT submit proposals as the gateway.
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/proposals", strings.NewReader(`{"task_summary":"test","targets":["192.168.56.110"],"ports":[80]}`))
	req.Header.Set("Authorization", "Bearer "+opSec)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("operator secret on /api/v1/proposals returned %d, want 401", resp.StatusCode)
	}

	// 3. Operator logs in with PIN cookie and approves a gateway-submitted proposal.
	client, err := NewClient(ts.URL, gwSec)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Submit(context.Background(), ProposalInput{
		TaskSummary: "Check HTTP",
		Grants:      labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil),
		TTLSeconds:  300,
	})
	if err != nil {
		t.Fatalf("gateway submit failed: %v", err)
	}

	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := url.Values{"credential": {pin}}
	loginResp, err := noRedir.PostForm(ts.URL+"/login", form)
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusSeeOther || len(loginResp.Cookies()) == 0 {
		t.Fatalf("expected login redirect with cookie, got status=%d cookies=%d", loginResp.StatusCode, len(loginResp.Cookies()))
	}
	opCookie := loginResp.Cookies()[0]
	if !opCookie.HttpOnly || opCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly + SameSite=Strict cookie, got %+v", opCookie)
	}

	decBody, _ := json.Marshal(map[string]any{"proposal_id": sub.Proposal.ID, "digest": sub.Proposal.Digest, "approve": true})
	decReq, _ := http.NewRequest("POST", ts.URL+"/operator/decide", bytes.NewReader(decBody))
	decReq.Header.Set("Content-Type", "application/json")
	decReq.AddCookie(opCookie)
	decResp, err := http.DefaultClient.Do(decReq)
	if err != nil {
		t.Fatal(err)
	}
	decResp.Body.Close()
	if decResp.StatusCode != http.StatusOK {
		t.Fatalf("operator cookie decide returned %d, want 200", decResp.StatusCode)
	}

	waitResp, err := client.WaitAndConsume(context.Background(), sub.Proposal.ID)
	if err != nil {
		t.Fatalf("wait failed: %v", err)
	}
	if waitResp.Status != StatusApproved || waitResp.Grant == nil || waitResp.Grant.Token == "" {
		t.Fatalf("unexpected wait response: %+v", waitResp)
	}
}

func TestMagicLoginSingleUseAndDirectMissionPreset(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rev, err := revocation.New(filepath.Join(dir, "revoked.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey:  priv,
		Audience:   "scopelock-lab-gateway",
		Ceiling:    testCeiling(),
		Revocation: rev,
	})
	if err != nil {
		t.Fatal(err)
	}
	gwSec := strings.Repeat("c", 64)
	opSec := strings.Repeat("d", 64)
	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  gwSec,
		OperatorSecret: opSec,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	magicPath := strings.TrimPrefix(srv.MagicLoginURL(), "http://127.0.0.1:8095")
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// 1. First visit to magic URL succeeds and issues HttpOnly SameSite=Strict cookie.
	r1, err := noRedir.Get(ts.URL + magicPath)
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusSeeOther || r1.Header.Get("Location") != "/" || len(r1.Cookies()) == 0 {
		t.Fatalf("expected magic login redirect to / with cookie, got status=%d loc=%q cookies=%d", r1.StatusCode, r1.Header.Get("Location"), len(r1.Cookies()))
	}
	cookie := r1.Cookies()[0]

	// 2. Replaying the same magic URL MUST fail (single-use!).
	r2, err := noRedir.Get(ts.URL + magicPath)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r2.Header.Get("Location"), "/login") {
		t.Fatalf("expected magic link replay to redirect to /login, got status=%d loc=%q", r2.StatusCode, r2.Header.Get("Location"))
	}

	// 3. Operator activates a 1-click Mission Preset using cookie -> gateway fetches ActiveMission cleanly.
	mBody := `{"label":"Web Triage","targets":["192.168.56.0/24"],"ports":[80,443],"ttl_seconds":600}`
	mReq, _ := http.NewRequest("POST", ts.URL+"/operator/mission", strings.NewReader(mBody))
	mReq.Header.Set("Content-Type", "application/json")
	mReq.AddCookie(cookie)
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil {
		t.Fatal(err)
	}
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("mission preset activation returned %d, want 200", mResp.StatusCode)
	}

	client, err := NewClient(ts.URL, gwSec)
	if err != nil {
		t.Fatal(err)
	}
	active, err := client.ActiveMission(context.Background())
	if err != nil || active == nil || active.CapabilityID == "" {
		t.Fatalf("expected active mission from gateway client, got err=%v active=%+v", err, active)
	}

	// 4. Revoking the mission clears ActiveMission immediately.
	if err := svc.RevokeCapability(active.CapabilityID, active.ContextID, "done"); err != nil {
		t.Fatal(err)
	}
	after, err := client.ActiveMission(context.Background())
	if err != nil || after != nil {
		t.Fatalf("expected nil active mission after revoke, got err=%v active=%+v", err, after)
	}
}

func TestPINBruteForceLockoutLoopbackHostAndTTLOverflow(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	ceil := testCeiling()
	// Verify int64 duration overflow cannot bypass TTL ceiling!
	if _, err := NormalizeAndValidate([]string{"192.168.56.110"}, []int{80}, nil, 18446744100, true, 1, ceil); !errors.Is(err, ErrExceedsCeiling) {
		t.Fatalf("expected ErrExceedsCeiling on int64 overflow ttl, got %v", err)
	}

	svc, err := NewService(ServiceConfig{IssuerKey: priv, Audience: "scopelock-lab-gateway", Ceiling: ceil})
	if err != nil {
		t.Fatal(err)
	}
	opSec := strings.Repeat("e", 64)
	pin := "91827364"
	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  strings.Repeat("f", 64),
		OperatorSecret: opSec,
		OperatorPIN:    pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Non-loopback Host header (DNS rebinding) must return 403 Forbidden.
	reqHost, _ := http.NewRequest("GET", ts.URL+"/login", nil)
	reqHost.Host = "evil.attacker.example:8095"
	respHost, err := http.DefaultClient.Do(reqHost)
	if err != nil {
		t.Fatal(err)
	}
	respHost.Body.Close()
	if respHost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host header, got %d", respHost.StatusCode)
	}

	// 2. Five failed PIN attempts permanently lock out the PIN while OperatorSecret still works.
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for range maxPINFailures {
		r, err := noRedir.PostForm(ts.URL+"/login", url.Values{"credential": {"00000000"}})
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
	}
	// Correct PIN must now be rejected because PIN was permanently disabled!
	rPin, err := noRedir.PostForm(ts.URL+"/login", url.Values{"credential": {pin}})
	if err != nil {
		t.Fatal(err)
	}
	rPin.Body.Close()
	if rPin.Header.Get("Location") == "/" {
		t.Fatal("expected locked-out PIN to be rejected")
	}
	// 256-bit OperatorSecret still unlocks cleanly.
	rSec, err := noRedir.PostForm(ts.URL+"/login", url.Values{"credential": {opSec}})
	if err != nil {
		t.Fatal(err)
	}
	rSec.Body.Close()
	if rSec.Header.Get("Location") != "/" {
		t.Fatalf("expected 256-bit OperatorSecret to still work after PIN lockout, got loc=%q", rSec.Header.Get("Location"))
	}
}

// An operator locked out of the browser (startup link used/expired, PIN never
// shown) can mint a fresh single-use link with the operator secret; the
// gateway secret and anonymous callers cannot.
func TestOperatorCanRenewMagicLoginLink(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{IssuerKey: priv, Audience: "scopelock-lab-gateway", Ceiling: testCeiling()})
	if err != nil {
		t.Fatal(err)
	}
	gwSec, opSec := strings.Repeat("c", 64), strings.Repeat("d", 64)
	srv, err := NewHTTPServer(ServerConfig{Service: svc, GatewaySecret: gwSec, OperatorSecret: opSec})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	pathOf := func(u string) string { return strings.TrimPrefix(u, "http://127.0.0.1:8095") }

	// Burn the startup link.
	oldPath := pathOf(srv.MagicLoginURL())
	if r, err := noRedir.Get(ts.URL + oldPath); err != nil {
		t.Fatal(err)
	} else {
		r.Body.Close()
	}

	mint := func(bearer string) *http.Response {
		req, _ := http.NewRequest("POST", ts.URL+"/operator/magic-link", nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, bad := range []string{"", gwSec} {
		if r := mint(bad); r.StatusCode != http.StatusUnauthorized {
			r.Body.Close()
			t.Fatalf("magic-link minting with bearer %q: want 401, got %d", bad, r.StatusCode)
		} else {
			r.Body.Close()
		}
	}

	r := mint(opSec)
	var ml MagicLinkResponse
	if err := json.NewDecoder(r.Body).Decode(&ml); err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("mint failed: status=%d err=%v", r.StatusCode, err)
	}
	r.Body.Close()
	if !strings.Contains(ml.URL, "/auth?token=") || pathOf(ml.URL) == oldPath || time.Until(ml.ExpiresAt) <= 0 {
		t.Fatalf("bad renewed link: %+v", ml)
	}

	// Renewed link logs in once, then is single-use like the original.
	r1, err := noRedir.Get(ts.URL + pathOf(ml.URL))
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusSeeOther || r1.Header.Get("Location") != "/" || len(r1.Cookies()) == 0 {
		t.Fatalf("renewed link did not log in: status=%d loc=%q", r1.StatusCode, r1.Header.Get("Location"))
	}
	r2, err := noRedir.Get(ts.URL + pathOf(ml.URL))
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if !strings.HasPrefix(r2.Header.Get("Location"), "/login") {
		t.Fatalf("renewed link was reusable: loc=%q", r2.Header.Get("Location"))
	}
}

func TestWithdrawPendingAndApprovedProposals(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	rev, err := revocation.New("", nil)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey:  priv,
		Audience:   "scopelock-lab-gateway",
		Ceiling:    testCeiling(),
		Revocation: rev,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	gwSec := strings.Repeat("e", 64)
	opSec := strings.Repeat("f", 64)
	uiSec := strings.Repeat("a", 64)
	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  gwSec,
		OperatorSecret: opSec,
		HostUISecret:   uiSec,
		AuditLogPath:   auditPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client, err := NewClient(ts.URL, gwSec)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Submit a pending proposal; verify non-gateway principals cannot withdraw it.
	sub, err := client.Submit(context.Background(), ProposalInput{
		TaskSummary: "Check port 22 on .110",
		Grants:      labpolicy.Grants([]string{"192.168.56.110"}, []int{22}, nil),
		TTLSeconds:  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, badBearer := range []string{"", opSec, uiSec} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/proposals/"+sub.Proposal.ID+"/withdraw", nil)
		if badBearer != "" {
			req.Header.Set("Authorization", "Bearer "+badBearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("withdraw with non-gateway bearer got %d, want 401", resp.StatusCode)
		}
	}

	// 2. Gateway withdraws pending proposal -> status cancelled, audit + activity entry,
	//    disappears from console pending list, and Decide afterwards fails with 409.
	withdrawn, err := client.Withdraw(context.Background(), sub.Proposal.ID, "cancelled by test")
	if err != nil {
		t.Fatalf("Withdraw failed: %v", err)
	}
	if withdrawn.Status != StatusCancelled {
		t.Fatalf("withdrawn status = %q, want %q", withdrawn.Status, StatusCancelled)
	}

	// Decide afterwards must fail with 409 PROPOSAL_NOT_PENDING.
	decBody := bytes.NewBufferString(`{"proposal_id":"` + sub.Proposal.ID + `","approve":true}`)
	decReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/operator/decide", decBody)
	decReq.Header.Set("Authorization", "Bearer "+opSec)
	decResp, err := http.DefaultClient.Do(decReq)
	if err != nil {
		t.Fatal(err)
	}
	decResp.Body.Close()
	if decResp.StatusCode != http.StatusConflict {
		t.Fatalf("decide after withdraw got %d, want 409", decResp.StatusCode)
	}

	// Console list must have zero pending proposals and no active mission.
	listReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/proposals", nil)
	listReq.Header.Set("Authorization", "Bearer "+opSec)
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	var listData OperatorListResponse
	if err := json.NewDecoder(listResp.Body).Decode(&listData); err != nil {
		t.Fatal(err)
	}
	listResp.Body.Close()
	if listData.ActiveMission.Active {
		t.Fatal("withdrawn proposal became active mission")
	}
	for _, p := range listData.Proposals {
		if p.ID == sub.Proposal.ID && p.Status == StatusPending {
			t.Fatalf("withdrawn proposal still pending in console list: %+v", p)
		}
	}

	// Activity endpoint must include the APPROVAL_CANCELLED entry.
	actReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/activity", nil)
	actReq.Header.Set("Authorization", "Bearer "+opSec)
	actResp, err := http.DefaultClient.Do(actReq)
	if err != nil {
		t.Fatal(err)
	}
	var actData struct {
		Items []ActivityItem `json:"items"`
	}
	if err := json.NewDecoder(actResp.Body).Decode(&actData); err != nil {
		t.Fatal(err)
	}
	actResp.Body.Close()
	foundAct := false
	for _, it := range actData.Items {
		if it.Category == "APPROVAL_CANCELLED" && strings.Contains(it.Summary, sub.Proposal.ID) {
			foundAct = true
			break
		}
	}
	if !foundAct {
		t.Fatalf("missing APPROVAL_CANCELLED activity item for %s: %+v", sub.Proposal.ID, actData.Items)
	}

	// 3. Approve-then-withdraw (legacy proposal promoted to activeMission):
	//    Withdraw must revoke the capability AND clear activeMission.
	sub2, err := client.Submit(context.Background(), ProposalInput{
		TaskSummary: "Race test legacy mission",
		Grants:      labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil),
		TTLSeconds:  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := svc.Decide(sub2.Proposal.ID, DecisionInput{Approve: true, Digest: sub2.Proposal.Digest})
	if err != nil {
		t.Fatal(err)
	}
	if approved.CapabilityID == "" {
		t.Fatal("approved proposal missing capability id")
	}
	if _, active := svc.ActiveMission(); !active {
		t.Fatal("expected legacy approved proposal to set activeMission")
	}
	if _, err := client.Withdraw(context.Background(), sub2.Proposal.ID, "race cancel"); err != nil {
		t.Fatalf("Withdraw approved proposal failed: %v", err)
	}
	if _, active := svc.ActiveMission(); active {
		t.Fatal("activeMission was not cleared by Withdraw")
	}
	if !svc.IsRevoked(approved.CapabilityID, approved.ContextID) {
		t.Fatalf("capability %s was not revoked by Withdraw", approved.CapabilityID)
	}
	if _, _, err := svc.Consume(sub2.Proposal.ID); !errors.Is(err, ErrCancelled) {
		t.Fatalf("Consume after Withdraw = %v, want ErrCancelled", err)
	}
}

func TestOperatorDecideEmitsAuditEvent(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	rev, err := revocation.New(filepath.Join(t.TempDir(), "revoked.json"), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey:  priv,
		Audience:   "scopelock-lab-gateway",
		Ceiling:    testCeiling(),
		Revocation: rev,
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	gwSec := strings.Repeat("1", 64)
	opSec := strings.Repeat("2", 64)
	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  gwSec,
		OperatorSecret: opSec,
		AuditLogPath:   auditPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client, err := NewClient(ts.URL, gwSec)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(payload string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/operator/decide", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+opSec)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("decide got %d, want 200", resp.StatusCode)
		}
	}

	// 1. Operator approves proposal -> APPROVAL_GRANTED audit event with principal=operator.
	sub1, err := client.Submit(context.Background(), ProposalInput{
		TaskSummary: "Approve test",
		Grants:      labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil),
		TTLSeconds:  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	decide(`{"proposal_id":"` + sub1.Proposal.ID + `","digest":"` + sub1.Proposal.Digest + `","approve":true}`)

	// 2. Operator denies proposal -> APPROVAL_DENIED audit event with principal=operator.
	sub2, err := client.Submit(context.Background(), ProposalInput{
		TaskSummary: "Deny test",
		Grants:      labpolicy.Grants([]string{"192.168.56.110"}, []int{443}, nil),
		TTLSeconds:  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	decide(`{"proposal_id":"` + sub2.Proposal.ID + `","digest":"` + sub2.Proposal.Digest + `","approve":false,"reason":"not needed"}`)

	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), opSec) || strings.Contains(string(raw), gwSec) {
		t.Fatalf("audit log leaked operator or gateway secret: %s", raw)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 operator decision audit lines, got %d:\n%s", len(lines), raw)
	}
	var ev1, ev2 audit.Event
	if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &ev2); err != nil {
		t.Fatal(err)
	}
	if ev1.Principal != "operator" || ev1.Tool != "operator_decide" || ev1.Category != audit.ApprovalGranted || ev1.Outcome != audit.Allow || ev1.CapabilityID == "" || ev1.Params["proposal_id"] != sub1.Proposal.ID {
		t.Fatalf("unexpected approve audit event: %+v", ev1)
	}
	if ev2.Principal != "operator" || ev2.Tool != "operator_decide" || ev2.Category != audit.ApprovalDenied || ev2.Outcome != audit.Deny || ev2.Params["proposal_id"] != sub2.Proposal.ID {
		t.Fatalf("unexpected deny audit event: %+v", ev2)
	}
}
