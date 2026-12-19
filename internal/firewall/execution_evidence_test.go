package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

func (l *lab) readArtifact(ctx context.Context, capRef, artifactID string) (audit.Event, Response) {
	raw, _ := json.Marshal(map[string]any{"capability": capRef, "artifact_id": artifactID})
	resp := l.gw.protected(ctx, EndpointWorker, policy.OpReadLabArtifact, raw, nil)
	ev, _ := l.rec.Last()
	return ev, resp
}

func TestExecutionEvidenceHTTPOnePerOutcome(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"

	t.Run("denied (scope, contract drift, unknown tool)", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		srv := httptest.NewServer(mock.MCPHandler(secret))
		defer srv.Close()
		*l.gw.cfg.Upstream = *backend.New(srv.URL, secret, 3*time.Second)

		handle, _ := l.child(t, []int64{80}, []string{"auth-log-01"})

		// Scope denial.
		ev, _ := l.scan(context.Background(), handle, "192.168.56.110", 22)
		if ev.ExecutionOutcome != audit.ExecutionDenied || ev.BackendAttempted || ev.ToolError {
			t.Fatalf("scope denial evidence = %+v", ev)
		}
		if ev.Effect != audit.EffectRead {
			t.Fatalf("scope denial effect = %q, want read", ev.Effect)
		}
		if ev.CallID == "" || ev.CallID != ev.RequestID {
			t.Fatalf("missing/mismatched call_id: %q vs %q", ev.CallID, ev.RequestID)
		}

		// Contract drift denial.
		if err := mock.SetVariant(mocktool.VariantDescriptionChanged); err != nil {
			t.Fatal(err)
		}
		ev, _ = l.scan(context.Background(), handle, "192.168.56.110", 80)
		if ev.Category != audit.ToolContractMismatch || ev.ExecutionOutcome != audit.ExecutionDenied || ev.BackendAttempted || ev.Effect != audit.EffectRead {
			t.Fatalf("contract drift evidence = %+v", ev)
		}

		// Unknown / quarantined tool denial.
		_ = l.gw.protected(context.Background(), EndpointWorker, "unreviewed_tool", json.RawMessage(`{}`), nil)
		ev, _ = l.rec.Last()
		if ev.Category != audit.UnknownTool || ev.ExecutionOutcome != audit.ExecutionDenied || ev.BackendAttempted || ev.Effect != "" {
			t.Fatalf("unknown tool evidence = %+v", ev)
		}
		if ev.CallID == "" {
			t.Fatal("unknown tool denial missing call_id")
		}
		if mock.TotalExecutions() != 0 {
			t.Fatalf("denied calls executed %d times on mock", mock.TotalExecutions())
		}
	})

	t.Run("not_sent (allowed, upstream closes after tools/list before tools/call)", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		baseHandler := mock.MCPHandler(secret)
		var listDone atomic.Bool
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			baseHandler.ServeHTTP(w, r)
			var rpc struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &rpc) == nil && rpc.Method == "tools/list" {
				listDone.Store(true)
			}
		}))
		defer srv.Close()

		// Close the upstream server right before the tools/call dial so
		// authorization and contract verification both succeed, then zero
		// bytes of tools/call ever reach the upstream.
		var closeOnce sync.Once
		baseRT := http.DefaultTransport.(*http.Transport).Clone()
		origDial := baseRT.DialContext
		baseRT.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if listDone.Load() {
				closeOnce.Do(func() { srv.Close() })
			}
			return origDial(ctx, network, addr)
		}
		*l.gw.cfg.Upstream = *backend.NewWithTransport(srv.URL, secret, 3*time.Second, baseRT)

		handle, _ := l.child(t, []int64{80}, []string{"auth-log-01"})
		ev, resp := l.readArtifact(context.Background(), handle, "auth-log-01")
		if ev.ExecutionOutcome != audit.ExecutionNotSent || ev.BackendAttempted || ev.ToolError {
			t.Fatalf("not_sent evidence = %+v (resp=%+v)", ev, resp)
		}
		if ev.Outcome != audit.Deny || ev.Category != audit.UpstreamUnavailable || ev.Effect != audit.EffectRead {
			t.Fatalf("not_sent fields = %+v", ev)
		}
		if ev.Contract.Status != "match" {
			t.Fatalf("expected contract verification to have passed before pre-send failure, got %+v", ev.Contract)
		}
		if ev.CallID == "" || ev.CallID != ev.RequestID {
			t.Fatalf("not_sent call_id = %q, request_id = %q", ev.CallID, ev.RequestID)
		}
		if mock.TotalExecutions() != 0 {
			t.Fatalf("not_sent executed %d times on mock", mock.TotalExecutions())
		}
	})

	t.Run("unknown (error after partial write on tools/call)", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		baseHandler := mock.MCPHandler(secret)
		var listDone atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			baseHandler.ServeHTTP(w, r)
			var rpc struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &rpc) == nil && rpc.Method == "tools/list" {
				listDone.Store(true)
			}
		}))
		defer srv.Close()

		var wrotePartial atomic.Bool
		baseRT := http.DefaultTransport.(*http.Transport).Clone()
		origDial := baseRT.DialContext
		baseRT.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := origDial(ctx, network, addr)
			if err != nil || !listDone.Load() {
				return conn, err
			}
			return &partialConn{Conn: conn, maxBytes: 8, wrote: &wrotePartial}, nil
		}
		*l.gw.cfg.Upstream = *backend.NewWithTransport(srv.URL, secret, 3*time.Second, baseRT)

		handle, _ := l.child(t, nil, []string{"auth-log-01"})
		ev, _ := l.readArtifact(context.Background(), handle, "auth-log-01")
		if !wrotePartial.Load() {
			t.Fatal("partial write was not triggered")
		}
		if ev.ExecutionOutcome != audit.ExecutionUnknown || !ev.BackendAttempted || ev.ToolError {
			t.Fatalf("partial write must record unknown: %+v", ev)
		}
		if ev.Outcome != audit.Deny || ev.Category != audit.UpstreamUnavailable || ev.Effect != audit.EffectRead {
			t.Fatalf("partial write fields = %+v", ev)
		}
	})

	t.Run("unknown (upstream drops connection mid-call)", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		baseHandler := mock.MCPHandler(secret)
		var sawCallID atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var rpc struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &rpc) == nil && rpc.Method == "tools/call" {
				sawCallID.Store(r.Header.Get(backend.HeaderRequestID))
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			baseHandler.ServeHTTP(w, r)
		}))
		defer srv.Close()
		*l.gw.cfg.Upstream = *backend.New(srv.URL, secret, 3*time.Second)

		handle, _ := l.child(t, nil, []string{"auth-log-01"})
		ev, _ := l.readArtifact(context.Background(), handle, "auth-log-01")
		if ev.ExecutionOutcome != audit.ExecutionUnknown || !ev.BackendAttempted || ev.ToolError {
			t.Fatalf("unknown evidence = %+v", ev)
		}
		if ev.Outcome != audit.Deny || ev.Category != audit.UpstreamUnavailable || ev.Effect != audit.EffectRead {
			t.Fatalf("unknown fields = %+v", ev)
		}
		if got, _ := sawCallID.Load().(string); got == "" || got != ev.CallID {
			t.Fatalf("upstream saw call_id=%q, audit has %q", got, ev.CallID)
		}
	})

	t.Run("completed with tool_error (isError result)", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		srv := httptest.NewServer(mock.MCPHandler(secret))
		defer srv.Close()
		*l.gw.cfg.Upstream = *backend.New(srv.URL, secret, 3*time.Second)

		// Issue a capability authorizing "missing-01", which mocktool's
		// read_lab_artifact rejects at runtime with CallToolResult{IsError: true}.
		sc := labpolicy.ScopeV2("test-gateway", l.now.Add(10*time.Minute), nil, nil, []string{"missing-01"})
		tok, err := auth.Issue(l.priv, "test-gateway", sc, labpolicy.Profiles())
		if err != nil {
			t.Fatal(err)
		}
		ev, resp := l.readArtifact(context.Background(), auth.Encode(tok), "missing-01")
		if ev.ExecutionOutcome != audit.ExecutionCompleted || !ev.ToolError || !ev.BackendAttempted {
			t.Fatalf("tool_error evidence = %+v (resp=%+v)", ev, resp)
		}
		// Gateway still withholds untrusted error bodies from the agent.
		if ev.Outcome != audit.Deny || ev.Category != audit.UpstreamResultDenied {
			t.Fatalf("tool_error release decision = %s/%s, want deny/UPSTREAM_RESULT_DENIED", ev.Outcome, ev.Category)
		}
		if ev.Effect != audit.EffectRead {
			t.Fatalf("tool_error effect = %q, want read", ev.Effect)
		}
		recs := mock.Records()
		if len(recs) != 1 || recs[0].RequestID != ev.CallID || recs[0].Outcome != "error" {
			t.Fatalf("mock records = %+v, want correlated error for %q", recs, ev.CallID)
		}
	})

	t.Run("completed read that changes nothing", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		srv := httptest.NewServer(mock.MCPHandler(secret))
		defer srv.Close()
		*l.gw.cfg.Upstream = *backend.New(srv.URL, secret, 3*time.Second)

		handle, _ := l.child(t, nil, []string{"auth-log-01"})
		ev, resp := l.readArtifact(context.Background(), handle, "auth-log-01")
		if ev.ExecutionOutcome != audit.ExecutionCompleted || ev.ToolError || !ev.BackendAttempted {
			t.Fatalf("completed read evidence = %+v (resp=%+v)", ev, resp)
		}
		if ev.Outcome != audit.Allow || ev.Category != audit.AuthAllowed || ev.Effect != audit.EffectRead {
			t.Fatalf("completed read fields = %+v", ev)
		}
		recs := mock.Records()
		if len(recs) != 1 || recs[0].RequestID != ev.CallID || recs[0].Tool != policy.OpReadLabArtifact || recs[0].Outcome != "executed" {
			t.Fatalf("mock records = %+v, want correlated execution for %q", recs, ev.CallID)
		}
		// Audit record must not claim a mutation happened.
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), "mutat") || strings.Contains(string(raw), "state_changed") {
			t.Fatalf("read audit event must not claim state change: %s", raw)
		}
	})
}

func buildStdioMock(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "mock-security-server")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/mock-security-server")
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building mock-security-server: %v\n%s", err, out)
	}
	return bin
}

// TestExecutionEvidenceStdioMock exercises a real stdio mock upstream
// (cmd/mock-security-server) through the gateway for every outcome, including
// killing the subprocess mid-call (SIGKILL) for unknown, tool isError for
// completed+tool_error, read effect, write effect, and _meta call_id correlation.
func TestExecutionEvidenceStdioMock(t *testing.T) {
	bin := buildStdioMock(t)

	setupGateway := func(t *testing.T, cmd []string, effect string, toolName string) (*Gateway, *audit.Recorder, string) {
		t.Helper()
		client := &backend.Client{Command: cmd, Anonymous: true, Timeout: 5 * time.Second}
		// Discover live tools from a clean instance (without hang) to build reviewed profile.
		discoverClient := &backend.Client{Command: []string{bin}, Anonymous: true, Timeout: 5 * time.Second}
		toolsList, err := discoverClient.ListTools(context.Background())
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		var targetTool *mcp.Tool
		for _, tl := range toolsList {
			if tl.Name == toolName {
				targetTool = tl
				break
			}
		}
		if targetTool == nil {
			t.Fatalf("tool %q not found", toolName)
		}
		fp, err := toolcontract.Fingerprint(targetTool)
		if err != nil {
			t.Fatal(err)
		}
		var argName, prim string
		var argSpec profile.ArgSpec
		switch toolName {
		case "lookup":
			argName, prim = "hostname", "hostname"
			argSpec = profile.ArgSpec{Bind: "constrained", Primitive: prim, Required: true}
		case "mode":
			argName, prim = "mode", "enum"
			argSpec = profile.ArgSpec{Bind: "constrained", Primitive: prim, Required: true, Enum: []string{"fast", "slow"}}
		default:
			t.Fatalf("unsupported test tool %q", toolName)
		}
		p := profile.Profile{
			ProfileVersion: profile.ProfileVersion,
			Tool:           profile.ToolRef{Upstream: "demo", Name: toolName},
			Contract:       fp,
			Effect:         effect,
			Arguments: map[string]profile.ArgSpec{
				argName: argSpec,
			},
			Output: profile.OutputSpec{MaxBytes: 65536},
			Card:   profile.CardSpec{Verb: "Run " + toolName, Fields: []string{argName}},
		}
		rawProf, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := profile.LoadForTool("demo", rawProf, targetTool)
		if err != nil {
			t.Fatal(err)
		}
		manifest := &registry.Manifest{
			Version: 1,
			Upstreams: map[string]registry.Source{
				"demo": {Command: cmd},
			},
			Tools: map[string]*registry.Entry{
				"demo/" + toolName: {
					State:         registry.Enabled,
					Profile:       loaded,
					Definition:    targetTool,
					PolicyVersion: 1,
				},
			},
		}
		rt, err := registry.NewRuntime(manifest, map[string]*backend.Client{"demo": client}, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		boundProf, ok := rt.Profiles().Lookup(policy.ToolKey{Upstream: "demo", Tool: toolName})
		if !ok {
			t.Fatalf("bound profile for %q not found", toolName)
		}
		digest, err := boundProf.Digest()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		clock := func() time.Time { return now }
		pub, priv, err := auth.GenerateIssuerKey()
		if err != nil {
			t.Fatal(err)
		}
		v, err := auth.NewVerifier(pub, "stdio-test", rt.Profiles())
		if err != nil {
			t.Fatal(err)
		}
		var val string
		if toolName == "lookup" {
			val = "example.test"
		} else {
			val = "fast"
		}
		sc := policy.ScopeV2{
			Version:  2,
			Audience: "stdio-test",
			NotAfter: now.Add(10 * time.Minute),
			Grants: []policy.Grant{{
				Tool:     policy.ToolKey{Upstream: "demo", Tool: toolName},
				Profile:  digest,
				Contract: fp,
				Constraints: map[string]policy.Constraint{
					argName: {Primitive: prim, Values: []string{val}},
				},
			}},
		}
		tok, err := auth.Issue(priv, "stdio-test", sc, rt.Profiles())
		if err != nil {
			t.Fatal(err)
		}
		rec := &audit.Recorder{}
		gw, err := New(Config{
			Registry:          rt,
			Verifier:          v,
			Delegation:        &delegation.Service{Verifier: v, Store: delegation.NewStore(0, clock), Now: clock},
			Audit:             rec,
			Now:               clock,
			OrchestratorToken: "orch",
		})
		if err != nil {
			t.Fatal(err)
		}
		return gw, rec, auth.Encode(tok)
	}

	t.Run("completed read with correlated call_id", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "exec.jsonl")
		gw, rec, capTok := setupGateway(t, []string{bin, "-log", logPath}, audit.EffectRead, "lookup")
		raw, _ := json.Marshal(map[string]any{"capability": capTok, "hostname": "example.test"})
		resp := gw.protected(context.Background(), EndpointWorker, "demo__lookup", raw, nil)
		ev, _ := rec.Last()
		if resp.Decision != audit.Allow || ev.ExecutionOutcome != audit.ExecutionCompleted || ev.ToolError || !ev.BackendAttempted || ev.Effect != audit.EffectRead {
			t.Fatalf("unexpected read result: resp=%+v ev=%+v", resp, ev)
		}
		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logBytes), `"call_id":"`+ev.CallID+`"`) {
			t.Fatalf("stdio exec log missing call_id %q: %s", ev.CallID, logBytes)
		}
	})

	t.Run("completed write records write effect from profile", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "exec.jsonl")
		gw, rec, capTok := setupGateway(t, []string{bin, "-log", logPath}, audit.EffectWrite, "mode")
		raw, _ := json.Marshal(map[string]any{"capability": capTok, "mode": "fast"})
		resp := gw.protected(context.Background(), EndpointWorker, "demo__mode", raw, nil)
		ev, _ := rec.Last()
		if resp.Decision != audit.Allow || ev.ExecutionOutcome != audit.ExecutionCompleted || ev.ToolError || !ev.BackendAttempted || ev.Effect != audit.EffectWrite {
			t.Fatalf("unexpected write result: resp=%+v ev=%+v", resp, ev)
		}
		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logBytes), `"call_id":"`+ev.CallID+`"`) {
			t.Fatalf("stdio exec log missing call_id %q: %s", ev.CallID, logBytes)
		}
	})

	t.Run("completed with tool_error", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "exec.jsonl")
		gw, rec, capTok := setupGateway(t, []string{bin, "-log", logPath, "-fail-tool", "lookup"}, audit.EffectRead, "lookup")
		raw, _ := json.Marshal(map[string]any{"capability": capTok, "hostname": "example.test"})
		resp := gw.protected(context.Background(), EndpointWorker, "demo__lookup", raw, nil)
		ev, _ := rec.Last()
		if resp.Decision != audit.Deny || ev.Category != audit.UpstreamResultDenied {
			t.Fatalf("expected deny/UPSTREAM_RESULT_DENIED, got resp=%+v ev=%+v", resp, ev)
		}
		if ev.ExecutionOutcome != audit.ExecutionCompleted || !ev.ToolError || !ev.BackendAttempted || ev.Effect != audit.EffectRead {
			t.Fatalf("expected completed+tool_error, got %+v", ev)
		}
		logBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logBytes), `"call_id":"`+ev.CallID+`"`) || !strings.Contains(string(logBytes), `"tool_error":true`) {
			t.Fatalf("stdio exec log missing correlated tool_error for %q: %s", ev.CallID, logBytes)
		}
	})

	t.Run("unknown when mock upstream killed mid-call", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "exec.jsonl")
		readyFile := filepath.Join(dir, "ready")
		gw, rec, capTok := setupGateway(t, []string{bin, "-log", logPath, "-hang-tool", "lookup", "-ready-file", readyFile}, audit.EffectRead, "lookup")
		raw, _ := json.Marshal(map[string]any{"capability": capTok, "hostname": "example.test"})

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = gw.protected(context.Background(), EndpointWorker, "demo__lookup", raw, nil)
		}()

		deadline := time.Now().Add(4 * time.Second)
		var ready []byte
		for time.Now().Before(deadline) {
			if data, err := os.ReadFile(readyFile); err == nil && len(data) > 0 {
				ready = data
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(ready) == 0 {
			t.Fatal("timed out waiting for mock-security-server to enter hang-tool")
		}
		lines := strings.Split(strings.TrimSpace(string(ready)), "\n")
		pid, err := strconv.Atoi(lines[0])
		if err != nil {
			t.Fatalf("invalid pid %q: %v", ready, err)
		}
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatalf("SIGKILL %d: %v", pid, err)
		}
		wg.Wait()

		ev, _ := rec.Last()
		if ev.ExecutionOutcome != audit.ExecutionUnknown || !ev.BackendAttempted || ev.ToolError || ev.Effect != audit.EffectRead {
			t.Fatalf("killed upstream must record unknown: %+v", ev)
		}
		if ev.Outcome != audit.Deny || ev.Category != audit.UpstreamUnavailable {
			t.Fatalf("killed upstream category/outcome = %s/%s", ev.Outcome, ev.Category)
		}
		if len(lines) < 2 || lines[1] != ev.CallID {
			t.Fatalf("upstream received call_id=%v, audit has %q", lines, ev.CallID)
		}
	})

	t.Run("not_sent when upstream command missing", func(t *testing.T) {
		gw, rec, capTok := setupGateway(t, []string{filepath.Join(t.TempDir(), "missing-binary")}, audit.EffectRead, "lookup")
		raw, _ := json.Marshal(map[string]any{"capability": capTok, "hostname": "example.test"})
		_ = gw.protected(context.Background(), EndpointWorker, "demo__lookup", raw, nil)
		ev, _ := rec.Last()
		if ev.ExecutionOutcome != audit.ExecutionNotSent || ev.BackendAttempted || ev.ToolError || ev.Effect != audit.EffectRead {
			t.Fatalf("missing binary must record not_sent: %+v", ev)
		}
	})

	t.Run("denied on out-of-scope hostname", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "exec.jsonl")
		gw, rec, capTok := setupGateway(t, []string{bin, "-log", logPath}, audit.EffectRead, "lookup")
		raw, _ := json.Marshal(map[string]any{"capability": capTok, "hostname": "other.test"})
		_ = gw.protected(context.Background(), EndpointWorker, "demo__lookup", raw, nil)
		ev, _ := rec.Last()
		if ev.ExecutionOutcome != audit.ExecutionDenied || ev.BackendAttempted || ev.ToolError || ev.Effect != audit.EffectRead {
			t.Fatalf("scope denial must record denied: %+v", ev)
		}
		if _, err := os.Stat(logPath); !os.IsNotExist(err) {
			t.Fatalf("denied call wrote upstream exec log: %v", err)
		}
	})
}

type partialConn struct {
	net.Conn
	maxBytes int
	wrote    *atomic.Bool
}

func (c *partialConn) Write(p []byte) (int, error) {
	chunk := p
	if len(chunk) > c.maxBytes {
		chunk = chunk[:c.maxBytes]
	}
	n, _ := c.Conn.Write(chunk)
	if n > 0 {
		c.wrote.Store(true)
	}
	_ = c.Conn.Close()
	return n, syscall.ECONNRESET
}

type panicSink struct {
	rec   *audit.Recorder
	panic atomic.Bool
}

func (s *panicSink) Record(ev audit.Event) error {
	if s.panic.Load() {
		panic("audit sink panic")
	}
	return s.rec.Record(ev)
}

func TestPanicRecoveryPreAndPostDispatch(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"

	t.Run("panic before dispatch gives denied with 0 backend calls", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		srv := httptest.NewServer(mock.MCPHandler(secret))
		defer srv.Close()
		*l.gw.cfg.Upstream = *backend.New(srv.URL, secret, 3*time.Second)
		l.gw.cfg.CallUpstream = func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			panic("injected pre-dispatch panic before verify/AUTH_DISPATCHING")
		}
		defer func() { l.gw.cfg.CallUpstream = nil }()

		handle, _ := l.child(t, nil, []string{"auth-log-01"})
		ev, resp := l.readArtifact(context.Background(), handle, "auth-log-01")
		if mock.TotalExecutions() != 0 {
			t.Fatalf("pre-dispatch panic executed %d backend calls, want 0", mock.TotalExecutions())
		}
		if resp.Decision != audit.Deny || resp.Category != CategoryInternalError || resp.Reason != "internal error" || resp.BackendExecuted || resp.ExecutionOutcome != audit.ExecutionDenied {
			t.Fatalf("unexpected pre-dispatch panic response: %+v", resp)
		}
		if ev.Category != CategoryInternalError || ev.Outcome != audit.Deny || ev.ExecutionOutcome != audit.ExecutionDenied || ev.BackendAttempted {
			t.Fatalf("unexpected pre-dispatch panic audit event: %+v", ev)
		}
		if len(l.rec.Events()) != 1 {
			t.Fatalf("expected exactly 1 audit event (no AUTH_DISPATCHING), got %+v", l.rec.Events())
		}
		res := resp.toolResult()
		if !res.IsError {
			t.Fatal("expected IsError=true on pre-dispatch panic toolResult")
		}
		var wire map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &wire); err != nil {
			t.Fatalf("unmarshal toolResult: %v", err)
		}
		if wire["decision"] != audit.Deny || wire["backend_executed"] != false {
			t.Fatalf("unexpected pre-dispatch wire JSON: %v", wire)
		}
	})

	t.Run("panic after dispatch gives unknown and audit records unknown", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		srv := httptest.NewServer(mock.MCPHandler(secret))
		defer srv.Close()
		*l.gw.cfg.Upstream = *backend.New(srv.URL, secret, 3*time.Second)
		l.gw.cfg.CallUpstream = func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			// Run the real verified call (writing AUTH_DISPATCHING and sending
			// the request to mocktool), then panic in response handling before
			// CallVerifiedEvidence returns to enforce.
			_, _ = client.CallVerifiedEvidence(ctx, name, args, verify)
			panic("injected post-dispatch response handling panic")
		}
		defer func() { l.gw.cfg.CallUpstream = nil }()

		handle, _ := l.child(t, nil, []string{"auth-log-01"})
		ev, resp := l.readArtifact(context.Background(), handle, "auth-log-01")
		if mock.TotalExecutions() != 1 {
			t.Fatalf("expected backend to have received the call before response panic, got %d", mock.TotalExecutions())
		}
		if resp.Decision != audit.ExecutionUnknown || resp.Category != CategoryInternalError || resp.ExecutionOutcome != audit.ExecutionUnknown || !resp.BackendExecuted {
			t.Fatalf("unexpected post-dispatch panic response: %+v", resp)
		}
		if strings.Contains(strings.ToLower(resp.Reason), "denied") || !strings.Contains(strings.ToLower(resp.Reason), "unknown") || !strings.Contains(strings.ToLower(resp.Reason), "retry") {
			t.Fatalf("post-dispatch panic reason should warn outcome unknown / do not retry, never denied: %q", resp.Reason)
		}

		evs := l.rec.Events()
		if len(evs) != 2 {
			t.Fatalf("expected AUTH_DISPATCHING + post-panic INTERNAL_ERROR events, got %d: %+v", len(evs), evs)
		}
		if evs[0].Category != CategoryPreDispatch || evs[0].RequestID != ev.RequestID {
			t.Fatalf("first event must be correlated AUTH_DISPATCHING, got %+v", evs[0])
		}
		if ev.Category != CategoryInternalError || ev.Outcome != audit.Deny || ev.ExecutionOutcome != audit.ExecutionUnknown || !ev.BackendAttempted || ev.Effect != audit.EffectRead || ev.Contract.Status != "match" {
			t.Fatalf("unexpected post-dispatch panic audit event: %+v", ev)
		}

		res := resp.toolResult()
		if !res.IsError {
			t.Fatal("expected IsError=true on post-dispatch panic toolResult")
		}
		body := res.Content[0].(*mcp.TextContent).Text
		if strings.Contains(strings.ToLower(body), "denied") {
			t.Fatalf("post-dispatch panic caller JSON must never say denied: %s", body)
		}
		var wire map[string]any
		if err := json.Unmarshal([]byte(body), &wire); err != nil {
			t.Fatalf("unmarshal toolResult: %v", err)
		}
		if wire["decision"] != audit.ExecutionUnknown ||
			wire["category"] != CategoryInternalError ||
			wire["execution_outcome"] != audit.ExecutionUnknown ||
			wire["backend_attempted"] != true ||
			wire["backend_executed"] != true {
			t.Fatalf("unexpected post-dispatch wire JSON: %v", wire)
		}
	})

	t.Run("panic inside the recover path still answers unknown", func(t *testing.T) {
		l := newLab(t)
		mock := mocktool.New()
		srv := httptest.NewServer(mock.MCPHandler(secret))
		defer srv.Close()
		*l.gw.cfg.Upstream = *backend.New(srv.URL, secret, 3*time.Second)
		sink := &panicSink{rec: l.rec}
		l.gw.cfg.Audit = sink
		l.gw.cfg.CallUpstream = func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			_, _ = client.CallVerifiedEvidence(ctx, name, args, verify)
			sink.panic.Store(true)
			panic("injected post-dispatch panic")
		}
		defer func() { l.gw.cfg.CallUpstream = nil }()

		handle, _ := l.child(t, nil, []string{"auth-log-01"})
		raw, _ := json.Marshal(map[string]any{"capability": handle, "artifact_id": "auth-log-01"})
		resp := l.gw.protected(context.Background(), EndpointWorker, policy.OpReadLabArtifact, raw, nil)
		if resp.Decision != audit.ExecutionUnknown || resp.ExecutionOutcome != audit.ExecutionUnknown || !resp.BackendExecuted || resp.Category != CategoryInternalError {
			t.Fatalf("unexpected guarded recover response: %+v", resp)
		}
		res := resp.toolResult()
		if !res.IsError {
			t.Fatal("expected IsError=true on guarded recover")
		}
		body := res.Content[0].(*mcp.TextContent).Text
		if strings.Contains(strings.ToLower(body), "denied") {
			t.Fatalf("guarded recover caller JSON must never say denied: %s", body)
		}
		var wire map[string]any
		if err := json.Unmarshal([]byte(body), &wire); err != nil {
			t.Fatalf("unmarshal toolResult: %v", err)
		}
		if wire["decision"] != audit.ExecutionUnknown || wire["execution_outcome"] != audit.ExecutionUnknown || wire["backend_executed"] != true {
			t.Fatalf("unexpected guarded recover wire JSON: %v", wire)
		}
	})
}
