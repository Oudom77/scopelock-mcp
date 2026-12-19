// Package delegation_test demonstrates and verifies ScopeLock's decentralised
// capability delegation using real loopback gateways, real approval/issuer
// services, the lab mock backend (scan_tcp, read_lab_artifact), and the GitHub
// stdio stand-in (mock-github-server).
package delegation_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/adapter"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/mcpclient"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/toolcontract"
)

const labAudience = "scopelock-lab-gateway"

type fakeClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC().Truncate(time.Second)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// issuerMonitor wraps the approval/issuer HTTP handler so tests can prove that
// offline operations make zero HTTP requests to the issuer service.
type issuerMonitor struct {
	next          http.Handler
	hits          atomic.Int64
	forbidCalls   atomic.Bool
	forbiddenHits atomic.Int64
}

func (m *issuerMonitor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.hits.Add(1)
	if m.forbidCalls.Load() {
		m.forbiddenHits.Add(1)
		http.Error(w, "issuer call forbidden during offline phase", http.StatusServiceUnavailable)
		return
	}
	m.next.ServeHTTP(w, r)
}

func (m *issuerMonitor) Hits() int64          { return m.hits.Load() }
func (m *issuerMonitor) ForbiddenHits() int64 { return m.forbiddenHits.Load() }
func (m *issuerMonitor) SetForbid(v bool)     { m.forbidCalls.Store(v) }

func serveLoopback(t *testing.T, h http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, "http://" + ln.Addr().String()
}

type labStack struct {
	t   *testing.T
	dir string

	clock      *fakeClock
	pub        ed25519.PublicKey
	priv       ed25519.PrivateKey
	mock       *mocktool.Server
	recorder   *audit.Recorder
	verifier   *auth.Verifier
	pins       *toolcontract.Pins
	revocation *revocation.Store
	sessions   *session.Registry
	broker     *broker.Broker
	delegation *delegation.Service
	approval   *approval.Service
	gateway    *firewall.Gateway

	revocationFile string
	sessionsFile   string
	proposalsFile  string

	orchToken    string
	workerToken  string
	adapterToken string
	backendToken string
	gatewayApp   string
	operatorApp  string

	backendURL  string
	approvalURL string
	gatewayURL  string
	orchURL     string
	workerURL   string

	issuerMon   *issuerMonitor
	approvalSrv *http.Server
	gatewaySrv  *http.Server
	backendSrv  *http.Server

	orch   *mcpclient.Client
	worker *mcpclient.Client
}

type stackOpts struct {
	maxDelegationDepth *int
	start              time.Time
}

func startLabStack(t *testing.T, opts ...stackOpts) *labStack {
	t.Helper()
	var opt stackOpts
	if len(opts) > 0 {
		opt = opts[0]
	}
	start := opt.start
	if start.IsZero() {
		start = time.Now().UTC().Truncate(time.Second)
	}
	dir := t.TempDir()
	clk := newFakeClock(start)

	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	genSecret := func() string {
		s, err := auth.GenerateSecret()
		if err != nil {
			t.Fatalf("generate secret: %v", err)
		}
		return s
	}

	s := &labStack{
		t:              t,
		dir:            dir,
		clock:          clk,
		pub:            pub,
		priv:           priv,
		mock:           mocktool.New(),
		recorder:       &audit.Recorder{},
		revocationFile: filepath.Join(dir, "revoked.json"),
		sessionsFile:   filepath.Join(dir, "sessions.json"),
		proposalsFile:  filepath.Join(dir, "proposals.json"),
		orchToken:      genSecret(),
		workerToken:    genSecret(),
		adapterToken:   genSecret(),
		backendToken:   genSecret(),
		gatewayApp:     genSecret(),
		operatorApp:    genSecret(),
	}

	s.backendSrv, s.backendURL = serveLoopback(t, s.mock.MCPHandler(s.backendToken))

	upstream := backend.New(s.backendURL, s.backendToken, 5*time.Second)
	tools := slices.Collect(maps.Values(labpolicy.Definitions()))
	s.pins, err = toolcontract.NewPins(s.backendURL, tools, clk.Now())
	if err != nil {
		t.Fatalf("new pins: %v", err)
	}

	// Gateway components hold ONLY the issuer public key (pub), never priv.
	s.verifier, err = auth.NewVerifier(pub, labAudience, labpolicy.Profiles())
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	s.revocation, err = revocation.New(s.revocationFile, clk.Now)
	if err != nil {
		t.Fatalf("new revocation store: %v", err)
	}
	s.sessions, err = session.NewRegistry(s.sessionsFile, clk.Now)
	if err != nil {
		t.Fatalf("new session registry: %v", err)
	}
	s.broker, err = broker.New(s.verifier, s.sessions, s.revocation, 5*time.Minute, clk.Now)
	if err != nil {
		t.Fatalf("new broker: %v", err)
	}
	s.delegation = &delegation.Service{
		Verifier: s.verifier,
		Store:    delegation.NewStore(0, clk.Now),
		MaxTTL:   5 * time.Minute,
		Now:      clk.Now,
	}

	// Out-of-process issuer / approval service holds priv.
	maxDepth := approval.IntPtr(2)
	if opt.maxDelegationDepth != nil {
		maxDepth = opt.maxDelegationDepth
	}
	ceil := &approval.Ceiling{
		Audience:           labAudience,
		Networks:           []string{"192.168.56.0/24"},
		Ports:              []int{22, 80, 443, 8080},
		Artifacts:          []string{"auth-log-01", "web-access-01"},
		MaxTTL:             30 * time.Minute,
		MaxTTLString:       "30m",
		MaxDelegationDepth: maxDepth,
	}
	s.approval, err = approval.NewService(approval.ServiceConfig{
		IssuerKey:  priv,
		Audience:   labAudience,
		Ceiling:    ceil,
		StatePath:  s.proposalsFile,
		Revocation: s.revocation,
		Now:        clk.Now,
	})
	if err != nil {
		t.Fatalf("new approval service: %v", err)
	}
	appHTTP, err := approval.NewHTTPServer(approval.ServerConfig{
		Service:        s.approval,
		GatewaySecret:  s.gatewayApp,
		OperatorSecret: s.operatorApp,
	})
	if err != nil {
		t.Fatalf("new approval HTTP server: %v", err)
	}
	s.issuerMon = &issuerMonitor{next: appHTTP.Handler()}
	s.approvalSrv, s.approvalURL = serveLoopback(t, s.issuerMon)

	appClient, err := approval.NewClient(s.approvalURL, s.gatewayApp)
	if err != nil {
		t.Fatalf("new approval client: %v", err)
	}

	s.gateway, err = firewall.New(firewall.Config{
		Verifier:          s.verifier,
		Delegation:        s.delegation,
		ApprovalClient:    appClient,
		Broker:            s.broker,
		Revocation:        s.revocation,
		Limiter:           firewall.NewDenialLimiter(200, 10*time.Second, 15*time.Second, 1024, clk.Now),
		Upstream:          upstream,
		Pins:              s.pins,
		Audit:             s.recorder,
		Now:               clk.Now,
		OrchestratorToken: s.orchToken,
		WorkerToken:       s.workerToken,
	})
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	adapterHandler, err := adapter.New(ctx, s.gateway, s.adapterToken)
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	s.gatewaySrv, s.gatewayURL = serveLoopback(t, s.gateway.HandlerWithAdapter(adapterHandler))
	s.orchURL = s.gatewayURL + firewall.PathOrchestrator
	s.workerURL = s.gatewayURL + firewall.PathWorker

	s.orch, err = mcpclient.Connect(context.Background(), s.orchURL, s.orchToken)
	if err != nil {
		t.Fatalf("connect orchestrator: %v", err)
	}
	t.Cleanup(func() { _ = s.orch.Close() })

	s.worker, err = mcpclient.Connect(context.Background(), s.workerURL, s.workerToken)
	if err != nil {
		t.Fatalf("connect worker: %v", err)
	}
	t.Cleanup(func() { _ = s.worker.Close() })

	return s
}

// stopIssuer closes the loopback issuer/approval HTTP server and verifies that
// TCP requests to its /healthz endpoint fail.
func (s *labStack) stopIssuer() {
	s.t.Helper()
	if s.approvalSrv != nil {
		_ = s.approvalSrv.Close()
		s.approvalSrv = nil
	}
	resp, err := (&http.Client{Timeout: time.Second}).Get(s.approvalURL + "/healthz")
	if err == nil {
		_ = resp.Body.Close()
		s.t.Fatalf("expected issuer %s to be unreachable after Close, got status %d", s.approvalURL, resp.StatusCode)
	}
}

func (s *labStack) postJSON(url, bearer, sessionTok string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(http.MethodPost, url, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if sessionTok != "" {
		req.Header.Set(firewall.HeaderSessionToken, sessionTok)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

// issueMissionViaApproval issues a root mission capability through the real
// loopback approval HTTP server (holding issuer.key) and returns the proposal
// metadata. The active mission token is then retrievable via get_task_capability
// or approval.Service.ActiveMission.
func (s *labStack) issueMissionViaApproval(networks []string, ports []int, artifacts []string, ttlSeconds int) approval.Proposal {
	s.t.Helper()
	status, raw, err := s.postJSON(s.approvalURL+"/operator/mission", s.operatorApp, "", map[string]any{
		"label":        "Lab delegation mission",
		"targets":      networks,
		"ports":        ports,
		"artifact_ids": artifacts,
		"ttl_seconds":  ttlSeconds,
	})
	if err != nil {
		s.t.Fatalf("POST /operator/mission: %v", err)
	}
	if status != http.StatusOK {
		s.t.Fatalf("POST /operator/mission status=%d body=%s", status, raw)
	}
	var prop approval.Proposal
	if err := json.Unmarshal(raw, &prop); err != nil {
		s.t.Fatalf("decode mission proposal: %v (%s)", err, raw)
	}
	if prop.CapabilityID == "" {
		s.t.Fatalf("unexpected mission response (missing capability_id): %s", raw)
	}
	return prop
}

func (s *labStack) revokeViaApproval(capID, ctxID, reason string) (int, []byte, error) {
	body := map[string]any{"reason": reason}
	if capID != "" {
		body["capability_id"] = capID
	}
	if ctxID != "" {
		body["context_id"] = ctxID
	}
	return s.postJSON(s.approvalURL+"/operator/revoke", s.operatorApp, "", body)
}

func (s *labStack) callMCP(c *mcpclient.Client, tool string, args any) mcpclient.Reply {
	s.t.Helper()
	r, err := c.Call(context.Background(), tool, args)
	if err != nil {
		s.t.Fatalf("%s MCP error: %v", tool, err)
	}
	return r
}

func (s *labStack) connectWithSession(url, bearer, sessionTok string) *mcpclient.Client {
	s.t.Helper()
	c, err := mcpclient.ConnectWithSession(context.Background(), url, bearer, sessionTok)
	if err != nil {
		s.t.Fatalf("connect %s with session: %v", url, err)
	}
	s.t.Cleanup(func() { _ = c.Close() })
	return c
}

func (s *labStack) expectDeny(r mcpclient.Reply, wantCategory string, execsBefore int) {
	s.t.Helper()
	if r.Allowed() || r.Decision != audit.Deny || !r.IsError {
		s.t.Fatalf("expected deny (%s), got %+v", wantCategory, r.Response)
	}
	if r.Category != wantCategory {
		s.t.Fatalf("category = %s (reason: %s), want %s", r.Category, r.Reason, wantCategory)
	}
	if r.BackendExecuted {
		s.t.Fatalf("denied call reported backend_executed=true: %+v", r.Response)
	}
	if got := s.mock.TotalExecutions(); got != execsBefore {
		s.t.Fatalf("backend executions changed on deny: before=%d after=%d", execsBefore, got)
	}
}

func (s *labStack) assertCorrelatedRecord(requestID, wantTool string) mocktool.ExecutionRecord {
	s.t.Helper()
	for _, rec := range s.mock.Records() {
		if rec.RequestID == requestID {
			if rec.Tool != wantTool {
				s.t.Fatalf("record tool=%s, want %s", rec.Tool, wantTool)
			}
			return rec
		}
	}
	s.t.Fatalf("no independent backend ExecutionRecord found for request_id=%q", requestID)
	return mocktool.ExecutionRecord{}
}

// buildBinaries builds scopelock-admin and mock-github-server once per test
// process into a temporary directory so GitHub and CLI revocation tests run
// the real binaries without modifying repo bin/.
var (
	binOnce    sync.Once
	binDir     string
	binErr     error
	adminBin   string
	githubBin  string
)

func ensureBinaries(t *testing.T) (string, string) {
	t.Helper()
	binOnce.Do(func() {
		dir, err := os.MkdirTemp("", "scopelock-delegation-bins-")
		if err != nil {
			binErr = err
			return
		}
		cmd := exec.Command("go", "build", "-o", dir+"/", "./cmd/scopelock-admin", "./cmd/mock-github-server")
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "GOPROXY=off")
		if out, err := cmd.CombinedOutput(); err != nil {
			binErr = fmt.Errorf("go build binaries: %w\n%s", err, out)
			return
		}
		binDir = dir
		adminBin = filepath.Join(dir, "scopelock-admin")
		githubBin = filepath.Join(dir, "mock-github-server")
	})
	if binErr != nil {
		t.Fatal(binErr)
	}
	return adminBin, githubBin
}

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
	os.Exit(code)
}
