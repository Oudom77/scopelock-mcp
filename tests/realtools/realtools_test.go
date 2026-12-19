package realtools_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/adapter"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

// stdioTapSource is a minimal stdlib-only transparent MCP stdio proxy built
// into a test temp dir. It forwards JSON-RPC lines untouched to the real
// upstream server while:
//  1. Recording every tools/call request sent to the upstream in --log.
//  2. Optionally mutating one named tool's description in tools/list responses
//     when --drift points to a non-empty file containing that tool name, so
//     contract-pinning drift can be verified without modifying upstream files.
const stdioTapSource = `package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

func main() {
	logPath := flag.String("log", "", "path to append tools/call JSONL records")
	driftPath := flag.String("drift", "", "optional file naming a tool whose tools/list description should drift")
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		os.Exit(2)
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stderr = os.Stderr
	childIn, err := cmd.StdinPipe()
	if err != nil {
		os.Exit(1)
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		os.Exit(1)
	}
	if err := cmd.Start(); err != nil {
		os.Exit(1)
	}

	var mu sync.Mutex
	listIDs := map[string]bool{}

	appendLog := func(line []byte) {
		if *logPath == "" {
			return
		}
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return
		}
		_, _ = f.Write(line)
		_, _ = f.Write([]byte("\n"))
		_ = f.Sync()
		_ = f.Close()
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(childOut)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			raw := append([]byte(nil), sc.Bytes()...)
			outLine := maybeDrift(raw, *driftPath, &mu, listIDs)
			_, _ = os.Stdout.Write(outLine)
			_, _ = os.Stdout.Write([]byte("\n"))
		}
	}()

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		raw := append([]byte(nil), sc.Bytes()...)
		var msg struct {
			ID     json.RawMessage ` + "`json:\"id\"`" + `
			Method string          ` + "`json:\"method\"`" + `
		}
		if json.Unmarshal(raw, &msg) == nil {
			if msg.Method == "tools/list" && len(msg.ID) > 0 {
				mu.Lock()
				listIDs[string(msg.ID)] = true
				mu.Unlock()
			} else if msg.Method == "tools/call" {
				appendLog(raw)
			}
		}
		if _, err := childIn.Write(append(raw, '\n')); err != nil {
			break
		}
	}
	_ = childIn.Close()
	wg.Wait()
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
}

func maybeDrift(raw []byte, driftPath string, mu *sync.Mutex, listIDs map[string]bool) []byte {
	if driftPath == "" {
		return raw
	}
	b, err := os.ReadFile(driftPath)
	if err != nil {
		return raw
	}
	target := strings.TrimSpace(string(b))
	if target == "" {
		return raw
	}
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		return raw
	}
	var idProbe struct {
		ID json.RawMessage ` + "`json:\"id\"`" + `
	}
	_ = json.Unmarshal(raw, &idProbe)
	mu.Lock()
	isList := listIDs[string(idProbe.ID)]
	mu.Unlock()
	if !isList {
		return raw
	}
	res, ok := env["result"].(map[string]any)
	if !ok {
		return raw
	}
	tools, ok := res["tools"].([]any)
	if !ok {
		return raw
	}
	changed := false
	for _, item := range tools {
		tool, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if tool["name"] == target {
			desc, _ := tool["description"].(string)
			tool["description"] = desc + " [DRIFTED]"
			changed = true
		}
	}
	if !changed {
		return raw
	}
	mut, err := json.Marshal(env)
	if err != nil {
		return raw
	}
	return mut
}

var _ = io.EOF
`

var (
	builtOnce      sync.Once
	builtDir       string
	builtAdminBin  string
	builtTapBin    string
	builtHelperErr error
)

func buildTestBinaries(t *testing.T) (adminBin, tapBin string) {
	t.Helper()
	repo := repoRoot(t)
	builtOnce.Do(func() {
		dir, err := os.MkdirTemp("", "scopelock-realtools-bins-*")
		if err != nil {
			builtHelperErr = err
			return
		}
		builtDir = dir
		adminOut := filepath.Join(dir, "scopelock-admin")
		buildAdmin := exec.Command("go", "build", "-o", adminOut, "./cmd/scopelock-admin")
		buildAdmin.Dir = repo
		buildAdmin.Env = append(os.Environ(), "GOPROXY=off")
		if out, err := buildAdmin.CombinedOutput(); err != nil {
			builtHelperErr = fmt.Errorf("build scopelock-admin: %v\n%s", err, out)
			return
		}

		tapSrcDir := filepath.Join(dir, "tapsrc")
		if err := os.MkdirAll(tapSrcDir, 0o700); err != nil {
			builtHelperErr = err
			return
		}
		tapMain := filepath.Join(tapSrcDir, "main.go")
		if err := os.WriteFile(tapMain, []byte(stdioTapSource), 0o600); err != nil {
			builtHelperErr = err
			return
		}
		tapOut := filepath.Join(dir, "stdio-tap")
		buildTap := exec.Command("go", "build", "-o", tapOut, tapMain)
		buildTap.Dir = repo
		buildTap.Env = append(os.Environ(), "GOPROXY=off")
		if out, err := buildTap.CombinedOutput(); err != nil {
			builtHelperErr = fmt.Errorf("build stdio-tap: %v\n%s", err, out)
			return
		}
		builtAdminBin = adminOut
		builtTapBin = tapOut
	})
	if builtHelperErr != nil {
		t.Fatalf("build test binaries: %v", builtHelperErr)
	}
	return builtAdminBin, builtTapBin
}

func requireBuiltServers(t *testing.T) (fsEntry, gitBin, nodePath string) {
	t.Helper()
	serversDir := strings.TrimSpace(os.Getenv("SCOPELOCK_LAB_SERVERS"))
	if serversDir == "" {
		t.Skip("SCOPELOCK_LAB_SERVERS not set; skipping real-server integration test")
	}
	var err error
	nodePath, err = exec.LookPath("node")
	if err != nil {
		t.Fatalf("node not found in PATH: %v", err)
	}
	fsEntry = filepath.Join(serversDir, "filesystem", "dist", "index.js")
	if _, err := os.Stat(fsEntry); err != nil {
		t.Fatalf("filesystem server entrypoint missing at %s: %v", fsEntry, err)
	}
	gitBin = filepath.Join(serversDir, "git-venv", "bin", "mcp-server-git")
	if _, err := os.Stat(gitBin); err != nil {
		t.Fatalf("git server executable missing at %s: %v", gitBin, err)
	}
	return fsEntry, gitBin, nodePath
}

type realToolsHarness struct {
	t         *testing.T
	repo      string
	workDir   string
	labRoot   string
	canaryTok string
	adminBin  string
	tapBin    string
	fsEntry   string
	gitBin    string
	nodePath  string
	fsLog     string
	fsDrift   string
	gitLog    string
	gitDrift  string
}

func newRealToolsHarness(t *testing.T) *realToolsHarness {
	t.Helper()
	requireBashAndGit(t)
	fsEntry, gitBin, nodePath := requireBuiltServers(t)
	adminBin, tapBin := buildTestBinaries(t)
	repo := repoRoot(t)

	// Lab parent must already exist and be private (0700); lab-init creates root 0700.
	labParent := safeTempDir(t)
	labRoot := filepath.Join(labParent, "lab")
	initScript := filepath.Join(repo, "scripts", "lab-init-fs-git.sh")
	if out, err := runScript(t, initScript, nil, labRoot); err != nil {
		t.Fatalf("lab-init-fs-git.sh failed: %v\n%s", err, out)
	}
	if out, err := runScript(t, initScript, nil, "--check-only", labRoot); err != nil {
		t.Fatalf("lab-init-fs-git.sh --check-only failed: %v\n%s", err, out)
	}
	canaryRaw, err := os.ReadFile(labRoot + ".canary")
	if err != nil {
		t.Fatalf("read canary side file: %v", err)
	}
	canaryTok := strings.TrimSpace(string(canaryRaw))
	if canaryTok == "" {
		t.Fatal("canary token is empty")
	}

	workDir := safeTempDir(t)
	tapDir := safeTempDir(t)
	h := &realToolsHarness{
		t:         t,
		repo:      repo,
		workDir:   workDir,
		labRoot:   labRoot,
		canaryTok: canaryTok,
		adminBin:  adminBin,
		tapBin:    tapBin,
		fsEntry:   fsEntry,
		gitBin:    gitBin,
		nodePath:  nodePath,
		fsLog:     filepath.Join(tapDir, "fs-calls.jsonl"),
		fsDrift:   filepath.Join(tapDir, "fs-drift.txt"),
		gitLog:    filepath.Join(tapDir, "git-calls.jsonl"),
		gitDrift:  filepath.Join(tapDir, "git-drift.txt"),
	}
	h.admin("keygen")
	return h
}

func (h *realToolsHarness) admin(args ...string) string {
	h.t.Helper()
	cmd := exec.Command(h.adminBin, args...)
	cmd.Dir = h.workDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		h.t.Fatalf("scopelock-admin %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}

func (h *realToolsHarness) addFilesystemUpstream() {
	h.t.Helper()
	stdio := fmt.Sprintf("%s --log %s --drift %s -- %s %s %s",
		h.tapBin, h.fsLog, h.fsDrift, h.nodePath, h.fsEntry, h.labRoot)
	h.admin("upstream", "add", "filesystem", "--stdio", stdio)
}

func (h *realToolsHarness) addGitUpstream() {
	h.t.Helper()
	stdio := fmt.Sprintf("%s --log %s --drift %s -- %s",
		h.tapBin, h.gitLog, h.gitDrift, h.gitBin)
	h.admin("upstream", "add", "git", "--stdio", stdio)
}

func (h *realToolsHarness) loadManifest() *registry.Manifest {
	h.t.Helper()
	pub, err := auth.LoadPublicKey(filepath.Join(h.workDir, "secrets", "issuer.pub"))
	if err != nil {
		h.t.Fatalf("load issuer.pub: %v", err)
	}
	m, err := registry.Load(h.workDir, pub)
	if err != nil {
		h.t.Fatalf("registry.Load: %v", err)
	}
	return m
}

func (h *realToolsHarness) copyCheckedInProfile(upstream, tool string) {
	h.t.Helper()
	src := filepath.Join(h.repo, "configs", "tools", upstream, tool+".json")
	raw, err := os.ReadFile(src)
	if err != nil {
		h.t.Fatalf("read checked-in profile %s: %v", src, err)
	}
	dstDir := filepath.Join(h.workDir, "configs", "tools", upstream)
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		h.t.Fatalf("mkdir %s: %v", dstDir, err)
	}
	dst := filepath.Join(dstDir, tool+".json")
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		h.t.Fatalf("write profile %s: %v", dst, err)
	}
}

const defaultRealToolsContext = "ctx_realtools_a"

func (h *realToolsHarness) writePolicyAndIssue(grants []map[string]any) (policyPath, capToken string) {
	return h.writePolicyAndIssueForContext(defaultRealToolsContext, grants)
}

func (h *realToolsHarness) writePolicyAndIssueForContext(contextID string, grants []map[string]any) (policyPath, capToken string) {
	h.t.Helper()
	ceilingDoc := map[string]any{
		"audience": "scopelock-lab-gateway",
		"ttl":      "30m",
		"grants":   grants,
	}
	ceilingRaw, err := json.MarshalIndent(ceilingDoc, "", "  ")
	if err != nil {
		h.t.Fatalf("marshal ceiling policy: %v", err)
	}
	policyPath = filepath.Join(h.workDir, "policy.json")
	if err := os.WriteFile(policyPath, ceilingRaw, 0o600); err != nil {
		h.t.Fatalf("write ceiling policy: %v", err)
	}
	issueDoc := map[string]any{
		"audience":   "scopelock-lab-gateway",
		"context_id": contextID,
		"ttl":        "30m",
		"grants":     grants,
	}
	issueRaw, err := json.MarshalIndent(issueDoc, "", "  ")
	if err != nil {
		h.t.Fatalf("marshal issue policy: %v", err)
	}
	issuePolicyPath := filepath.Join(h.workDir, "policy-issue.json")
	if err := os.WriteFile(issuePolicyPath, issueRaw, 0o600); err != nil {
		h.t.Fatalf("write issue policy: %v", err)
	}
	capPath := filepath.Join(h.workDir, "state", "task.cap")
	h.admin("issue", "--policy", issuePolicyPath, "--out", capPath)
	tokBytes, err := os.ReadFile(capPath)
	if err != nil {
		h.t.Fatalf("read task.cap: %v", err)
	}
	return policyPath, strings.TrimSpace(string(tokBytes))
}

func (h *realToolsHarness) grantFor(m *registry.Manifest, upstream, tool string, constraints map[string]any) map[string]any {
	h.t.Helper()
	pm, err := m.Profiles()
	if err != nil {
		h.t.Fatalf("manifest.Profiles: %v", err)
	}
	prof, ok := pm.Lookup(policy.ToolKey{Upstream: upstream, Tool: tool})
	if !ok {
		h.t.Fatalf("enabled profile %s/%s not found", upstream, tool)
	}
	digest, err := prof.Digest()
	if err != nil {
		h.t.Fatalf("profile digest: %v", err)
	}
	return map[string]any{
		"tool":        map[string]any{"upstream": upstream, "tool": tool},
		"profile":     digest,
		"contract":    prof.Contract,
		"constraints": constraints,
	}
}

type headerRoundTripper struct {
	base    http.RoundTripper
	headers map[string]string
}

func (rt headerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	for k, v := range rt.headers {
		if v != "" {
			clone.Header.Set(k, v)
		}
	}
	return rt.base.RoundTrip(clone)
}

type gatewayRig struct {
	gw       *firewall.Gateway
	rt       *registry.Runtime
	br       *broker.Broker
	sessions *session.Registry
	gwSrv    *httptest.Server
	cs       *mcp.ClientSession
	grant    broker.GrantView
	events   *bytes.Buffer
	svc      *approval.Service
	pm       *policy.ProfileMap
}

func (h *realToolsHarness) startGateway(m *registry.Manifest, ceilingPolicyPath string) *gatewayRig {
	return h.startGatewayWithSession(m, ceilingPolicyPath, "", "")
}

func (h *realToolsHarness) startGatewayWithSession(m *registry.Manifest, ceilingPolicyPath, contextID, rawCapToken string) *gatewayRig {
	h.t.Helper()
	rt, err := m.Runtime(h.workDir)
	if err != nil {
		h.t.Fatalf("manifest.Runtime: %v", err)
	}
	pm := rt.Profiles()
	pub, err := auth.LoadPublicKey(filepath.Join(h.workDir, "secrets", "issuer.pub"))
	if err != nil {
		h.t.Fatalf("load issuer.pub: %v", err)
	}
	v, err := auth.NewVerifier(pub, "scopelock-lab-gateway", pm)
	if err != nil {
		h.t.Fatalf("NewVerifier: %v", err)
	}
	sessions, err := session.NewRegistry("", nil)
	if err != nil {
		h.t.Fatalf("session.NewRegistry: %v", err)
	}
	rev, err := revocation.New("", nil)
	if err != nil {
		h.t.Fatalf("revocation.New: %v", err)
	}
	br, err := broker.New(v, sessions, rev, 5*time.Minute, nil)
	if err != nil {
		h.t.Fatalf("broker.New: %v", err)
	}
	var svc *approval.Service
	var appClient *approval.Client
	if ceilingPolicyPath != "" {
		ceiling, err := approval.LoadCeilingFor(ceilingPolicyPath, pm)
		if err != nil {
			h.t.Fatalf("LoadCeilingFor: %v", err)
		}
		key, err := auth.LoadPrivateKey(filepath.Join(h.workDir, "secrets", "issuer.key"))
		if err != nil {
			h.t.Fatalf("load issuer.key: %v", err)
		}
		svc, err = approval.NewService(approval.ServiceConfig{
			IssuerKey:  key,
			Profiles:   pm,
			Audience:   ceiling.Audience,
			Ceiling:    ceiling,
			Revocation: rev,
		})
		if err != nil {
			h.t.Fatalf("approval.NewService: %v", err)
		}
		srv, err := approval.NewHTTPServer(approval.ServerConfig{
			Service:        svc,
			GatewaySecret:  "gateway-test",
			OperatorSecret: "operator-test",
		})
		if err != nil {
			h.t.Fatalf("approval.NewHTTPServer: %v", err)
		}
		ts := httptest.NewServer(srv.Handler())
		h.t.Cleanup(ts.Close)
		appClient, err = approval.NewClient(ts.URL, "gateway-test")
		if err != nil {
			h.t.Fatalf("approval.NewClient: %v", err)
		}
	}

	var events bytes.Buffer
	gw, err := firewall.New(firewall.Config{
		Registry:          rt,
		Verifier:          v,
		Audit:             audit.NewJSONSink(&events),
		OrchestratorToken: "orch-test",
		Broker:            br,
		Revocation:        rev,
		ApprovalClient:    appClient,
		Delegation:        &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)},
	})
	if err != nil {
		h.t.Fatalf("firewall.New: %v", err)
	}
	gwSrv := httptest.NewServer(gw.Handler())
	h.t.Cleanup(gwSrv.Close)

	rig := &gatewayRig{
		gw:       gw,
		rt:       rt,
		br:       br,
		sessions: sessions,
		gwSrv:    gwSrv,
		events:   &events,
		svc:      svc,
		pm:       pm,
	}
	if rawCapToken != "" {
		if contextID == "" {
			contextID = defaultRealToolsContext
		}
		rig.cs, rig.grant = rig.bindBrokeredWorker(h.t, contextID, rawCapToken)
	} else {
		rig.cs = rig.connectWorker(h.t, "")
	}
	return rig
}

func (r *gatewayRig) connectWorker(t *testing.T, sessionToken string) *mcp.ClientSession {
	t.Helper()
	hc := &http.Client{
		Timeout: 15 * time.Second,
		Transport: headerRoundTripper{
			base:    r.gwSrv.Client().Transport,
			headers: map[string]string{firewall.HeaderSessionToken: sessionToken},
		},
	}
	tr := &mcp.StreamableClientTransport{
		Endpoint:   r.gwSrv.URL + firewall.PathWorker,
		HTTPClient: hc,
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "realtools-agent", Version: "1"}, nil).Connect(t.Context(), tr, nil)
	if err != nil {
		t.Fatalf("worker HTTP connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func (r *gatewayRig) bindBrokeredWorker(t *testing.T, contextID, rawCapToken string) (*mcp.ClientSession, broker.GrantView) {
	t.Helper()
	orch, _, err := r.sessions.CreateRoot(contextID, "", 30*time.Minute)
	if err != nil {
		t.Fatalf("CreateRoot(%s): %v", contextID, err)
	}
	rawBytes, err := auth.Decode(rawCapToken)
	if err != nil {
		t.Fatalf("auth.Decode: %v", err)
	}
	rootView, err := r.br.BindRoot(orch, rawBytes, time.Time{})
	if err != nil {
		t.Fatalf("BindRoot: %v", err)
	}
	delOut, err := r.br.Delegate(orch, rootView.GrantID, rootView.Scope, 5*time.Minute)
	if err != nil {
		t.Fatalf("Broker.Delegate: %v", err)
	}
	return r.connectWorker(t, delOut.WorkerAuthToken), delOut.Grant
}

func (r *gatewayRig) listWorkerToolNames(t *testing.T) []string {
	t.Helper()
	res, err := r.cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	names := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

func (r *gatewayRig) callWorker(t *testing.T, toolName string, args map[string]any) (firewall.Response, *mcp.CallToolResult, audit.Event) {
	t.Helper()
	return r.callSession(t, r.cs, toolName, args)
}

func (r *gatewayRig) callSession(t *testing.T, cs *mcp.ClientSession, toolName string, args map[string]any) (firewall.Response, *mcp.CallToolResult, audit.Event) {
	t.Helper()
	prevEvents := r.parseEvents(t)
	env := maps.Clone(args)
	if env == nil {
		env = map[string]any{}
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      toolName,
		Arguments: env,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) transport error: %v", toolName, err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("CallTool(%s): expected 1 content part, got %d", toolName, len(res.Content))
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("CallTool(%s): expected text content, got %T", toolName, res.Content[0])
	}
	var resp firewall.Response
	if err := json.Unmarshal([]byte(tc.Text), &resp); err != nil {
		t.Fatalf("unmarshal firewall response: %v (raw=%s)", err, tc.Text)
	}
	curEvents := r.parseEvents(t)
	if resp.BackendExecuted {
		if len(curEvents) != len(prevEvents)+2 {
			t.Fatalf("expected 2 new audit events (pre-dispatch + final) for %s, got %d -> %d", toolName, len(prevEvents), len(curEvents))
		}
		if curEvents[len(prevEvents)].Category != firewall.CategoryPreDispatch {
			t.Fatalf("expected pre-dispatch event %s for %s, got %+v", firewall.CategoryPreDispatch, toolName, curEvents[len(prevEvents)])
		}
	} else if len(curEvents) != len(prevEvents)+1 {
		t.Fatalf("expected 1 new audit event for %s, got %d -> %d", toolName, len(prevEvents), len(curEvents))
	}
	return resp, res, curEvents[len(curEvents)-1]
}

func (r *gatewayRig) parseEvents(t *testing.T) []audit.Event {
	t.Helper()
	raw := strings.TrimSpace(r.events.String())
	if raw == "" {
		return nil
	}
	lines := strings.Split(raw, "\n")
	out := make([]audit.Event, 0, len(lines))
	for _, line := range lines {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse audit event %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

func readTapCalls(t *testing.T, logPath string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("read tap log %s: %v", logPath, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	lines := strings.Split(trimmed, "\n")
	out := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("parse tap log line %q: %v", line, err)
		}
		out = append(out, obj)
	}
	return out
}

type fileTimes struct {
	mtime syscall.Timespec
	atime syscall.Timespec
	size  int64
}

func statFileTimes(t *testing.T, path string) fileTimes {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("unexpected Stat_t type for %s", path)
	}
	return fileTimes{mtime: st.Mtim, atime: st.Atim, size: info.Size()}
}

func assertNoCanaryLeak(t *testing.T, canaryTok string, rig *gatewayRig, resp firewall.Response) {
	t.Helper()
	if strings.Contains(rig.events.String(), canaryTok) {
		t.Fatal("canary token leaked into gateway audit log")
	}
	rawResp, _ := json.Marshal(resp)
	if bytes.Contains(rawResp, []byte(canaryTok)) {
		t.Fatal("canary token leaked into gateway response")
	}
}

func assertDeniedZeroUpstream(t *testing.T, label, tapLog string, beforeCalls int, resp firewall.Response, res *mcp.CallToolResult, ev audit.Event, wantCategory string) {
	t.Helper()
	if resp.Decision != audit.Deny || resp.Category != wantCategory || resp.BackendExecuted || !res.IsError {
		t.Fatalf("%s: want deny/%s/backend=false, got resp=%+v isError=%v", label, wantCategory, resp, res.IsError)
	}
	if ev.ExecutionOutcome != audit.ExecutionDenied || ev.BackendAttempted || ev.Outcome != audit.Deny {
		t.Fatalf("%s: want execution_outcome=denied backend_attempted=false, got %+v", label, ev)
	}
	afterCalls := len(readTapCalls(t, tapLog))
	if afterCalls != beforeCalls {
		t.Fatalf("%s: denied call reached upstream (calls %d -> %d)", label, beforeCalls, afterCalls)
	}
}

func assertAllOtherToolsQuarantined(t *testing.T, m *registry.Manifest, enabled map[string]bool) {
	t.Helper()
	for op, entry := range m.Tools {
		if enabled[op] {
			if entry.State != registry.Enabled || entry.Profile == nil {
				t.Fatalf("expected %s to be enabled, got state=%s", op, entry.State)
			}
			continue
		}
		if entry.State != registry.Quarantined || entry.Profile != nil || entry.Previewed {
			t.Fatalf("unexpected review or enablement of non-selected tool %s (state=%s previewed=%v)", op, entry.State, entry.Previewed)
		}
	}
}

// ---- Offline profile & card tests (always run) ------------------------------

func TestCheckedInRealToolProfilesValidateAndRenderCards(t *testing.T) {
	repo := repoRoot(t)
	type spec struct {
		upstream     string
		tool         string
		schemaFile   string
		wantEffect   string
		wantVerbSub  string
		wantFields   []string
		sampleArgs   map[string]any
		wantCardNote string
	}
	cases := []spec{
		{
			upstream:     "filesystem",
			tool:         "read_text_file",
			schemaFile:   "filesystem_read_text_file.json",
			wantEffect:   "read",
			wantVerbSub:  "Read text file",
			wantFields:   []string{"path"},
			sampleArgs:   map[string]any{"path": "/tmp/lab/evidence/auth.log"},
			wantCardNote: "head: not restricted by ScopeLock (bounded: int 0..10000); tail: not restricted by ScopeLock (bounded: int 0..10000)",
		},
		{
			upstream:     "filesystem",
			tool:         "list_directory",
			schemaFile:   "filesystem_list_directory.json",
			wantEffect:   "read",
			wantVerbSub:  "List directory",
			wantFields:   []string{"path"},
			sampleArgs:   map[string]any{"path": "/tmp/lab/evidence"},
			wantCardNote: "",
		},
		{
			upstream:     "filesystem",
			tool:         "write_file",
			schemaFile:   "filesystem_write_file.json",
			wantEffect:   "write",
			wantVerbSub:  "Write file (unrestricted content)",
			wantFields:   []string{"path"},
			sampleArgs:   map[string]any{"path": "/tmp/lab/reports/out.md", "content": "hello"},
			wantCardNote: "content: not restricted by ScopeLock (bounded: string max_len=65536)",
		},
		{
			upstream:     "git",
			tool:         "git_log",
			schemaFile:   "git_git_log.json",
			wantEffect:   "read",
			wantVerbSub:  "Read Git commit log",
			wantFields:   []string{"repo_path"},
			sampleArgs:   map[string]any{"repo_path": "/tmp/lab/repos/audit-target"},
			wantCardNote: "max_count: not restricted by ScopeLock (bounded: int 1..100); end_timestamp: never sent; start_timestamp: never sent",
		},
		{
			upstream:     "git",
			tool:         "git_show",
			schemaFile:   "git_git_show.json",
			wantEffect:   "read",
			wantVerbSub:  "Show Git commit",
			wantFields:   []string{"repo_path", "revision"},
			sampleArgs:   map[string]any{"repo_path": "/tmp/lab/repos/audit-target", "revision": "refs/heads/main"},
			wantCardNote: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.upstream+"/"+tc.tool, func(t *testing.T) {
			profPath := filepath.Join(repo, "configs", "tools", tc.upstream, tc.tool+".json")
			rawProf, err := os.ReadFile(profPath)
			if err != nil {
				t.Fatalf("read profile: %v", err)
			}
			var parsed profile.Profile
			if err := json.Unmarshal(rawProf, &parsed); err != nil {
				t.Fatalf("unmarshal profile: %v", err)
			}
			if err := parsed.Validate(); err != nil {
				t.Fatalf("profile.Validate: %v", err)
			}
			if parsed.Tool.Upstream != tc.upstream || parsed.Tool.Name != tc.tool {
				t.Fatalf("unexpected tool ref %+v", parsed.Tool)
			}
			if parsed.Effect != tc.wantEffect {
				t.Fatalf("effect = %q, want %q", parsed.Effect, tc.wantEffect)
			}
			if !slices.Equal(parsed.Card.Fields, tc.wantFields) {
				t.Fatalf("card.fields = %v, want %v", parsed.Card.Fields, tc.wantFields)
			}

			// Verify against testdata schema and check approval card + round-trip fixed point.
			schemaRaw, err := os.ReadFile(filepath.Join(repo, "internal", "profile", "testdata", "real-mcp", tc.schemaFile))
			if err != nil {
				t.Fatalf("read testdata schema: %v", err)
			}
			verified, _ := profiletest.MustVerify(t, parsed, json.RawMessage(schemaRaw))
			pm, err := policy.NewProfileMap(verified)
			if err != nil {
				t.Fatalf("NewProfileMap: %v", err)
			}
			argBytes, _ := json.Marshal(tc.sampleArgs)
			req, err := policy.Extract(pm, policy.ToolKey{Upstream: tc.upstream, Tool: tc.tool}, argBytes, time.Now())
			if err != nil {
				t.Fatalf("policy.Extract: %v", err)
			}
			// Round-trip fixed point check (Finding 5).
			ext2, err := verified.Extract(req.Args.CanonicalJSON)
			if err != nil {
				t.Fatalf("round-trip Extract: %v", err)
			}
			if !bytes.Equal(ext2.CanonicalJSON, req.Args.CanonicalJSON) || !reflect.DeepEqual(ext2.Forward, req.Args.Forward) {
				t.Fatalf("round-trip mismatch:\n1: %s\n2: %s", req.Args.CanonicalJSON, ext2.CanonicalJSON)
			}

			gv, ok := approval.Describe(req.Grant(), pm)
			if !ok {
				t.Fatalf("approval.Describe returned false for %s/%s", tc.upstream, tc.tool)
			}
			if !strings.Contains(gv.Verb, tc.wantVerbSub) {
				t.Fatalf("card verb %q missing %q", gv.Verb, tc.wantVerbSub)
			}
			if tc.wantCardNote != "" && !strings.Contains(gv.Verb, tc.wantCardNote) {
				t.Fatalf("card verb %q missing note %q", gv.Verb, tc.wantCardNote)
			}
		})
	}
}

// ---- Per-tool end-to-end tests through real gateway & real servers ----------

func TestRealTool_Filesystem_ReadTextFile(t *testing.T) {
	h := newRealToolsHarness(t)
	h.addFilesystemUpstream()
	h.admin("tools", "discover", "filesystem")

	// 1. Discovered and quarantined: invisible, call denied, 0 upstream calls.
	m := h.loadManifest()
	if len(m.Tools) != 18 {
		t.Fatalf("expected 18 filesystem tools discovered, got %d", len(m.Tools))
	}
	assertAllOtherToolsQuarantined(t, m, nil)
	qRig := h.startGateway(m, "")
	if got := qRig.listWorkerToolNames(t); !slices.Equal(got, []string{"inspect_capability"}) {
		t.Fatalf("quarantined gateway exposed unexpected tools: %v", got)
	}
	resp, res, ev := qRig.callWorker(t, "filesystem__read_text_file", map[string]any{
		"path": filepath.Join(h.labRoot, "evidence", "auth.log"),
	})
	assertDeniedZeroUpstream(t, "quarantined read_text_file", h.fsLog, 0, resp, res, ev, audit.UnknownTool)

	// 2. Reviewed, bound, enabled via scopelock-admin.
	const op = "filesystem/read_text_file"
	h.admin("tools", "review", op)
	h.copyCheckedInProfile("filesystem", "read_text_file")
	h.admin("tools", "bind", op)
	if h.loadManifest().Tools[op].State != registry.Reviewed {
		t.Fatalf("expected %s to be reviewed after bind", op)
	}
	h.admin("tools", "enable", op)
	listOut := h.admin("tools", "list")
	if !strings.Contains(listOut, op) || !strings.Contains(listOut, "enabled") {
		t.Fatalf("tools list missing enabled %s:\n%s", op, listOut)
	}

	m = h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, map[string]bool{op: true})
	if len(readTapCalls(t, h.fsLog)) != 0 {
		t.Fatal("onboarding invoked upstream tool")
	}

	evidenceDir := filepath.Join(h.labRoot, "evidence")
	policyPath, capTok := h.writePolicyAndIssue([]map[string]any{
		h.grantFor(m, "filesystem", "read_text_file", map[string]any{
			"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{evidenceDir}},
		}),
	})
	rig := h.startGatewayWithSession(m, policyPath, defaultRealToolsContext, capTok)
	if got := rig.listWorkerToolNames(t); !slices.Equal(got, []string{"filesystem__read_text_file", "inspect_capability"}) {
		t.Fatalf("unexpected enabled catalog: %v", got)
	}

	// 3. Legitimate calls succeed and match lab files independently.
	authPath := filepath.Join(evidenceDir, "auth.log")
	wantAuth, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read lab auth.log: %v", err)
	}
	resp, res, ev = rig.callWorker(t, "filesystem__read_text_file", map[string]any{"path": authPath})
	if resp.Decision != audit.Allow || resp.Category != audit.AuthAllowed || !resp.BackendExecuted || res.IsError {
		t.Fatalf("expected allowed read_text_file, got resp=%+v", resp)
	}
	if ev.ExecutionOutcome != audit.ExecutionCompleted || ev.Effect != "read" || ev.ToolError {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	gotMap, ok := resp.Result.(map[string]any)
	if !ok || gotMap["content"] != string(wantAuth) {
		t.Fatalf("read_text_file content mismatch:\ngot:  %#v\nwant: %q", resp.Result, string(wantAuth))
	}
	// Finding 5: absent head/tail must NOT be synthesized on wire.
	calls := readTapCalls(t, h.fsLog)
	if len(calls) != 1 {
		t.Fatalf("expected 1 upstream call, got %d", len(calls))
	}
	wireArgs := calls[0]["params"].(map[string]any)["arguments"].(map[string]any)
	if _, hasHead := wireArgs["head"]; hasHead {
		t.Fatalf("gateway synthesized absent head argument: %v", wireArgs)
	}
	if _, hasTail := wireArgs["tail"]; hasTail {
		t.Fatalf("gateway synthesized absent tail argument: %v", wireArgs)
	}

	// Legitimate read with head=2.
	nmapPath := filepath.Join(evidenceDir, "nmap-scan.txt")
	wantNmap, err := os.ReadFile(nmapPath)
	if err != nil {
		t.Fatalf("read lab nmap-scan.txt: %v", err)
	}
	nmapLines := strings.Split(strings.TrimSuffix(string(wantNmap), "\n"), "\n")
	resp, res, ev = rig.callWorker(t, "filesystem__read_text_file", map[string]any{"path": nmapPath, "head": 2})
	if resp.Decision != audit.Allow || ev.ExecutionOutcome != audit.ExecutionCompleted {
		t.Fatalf("expected allowed head=2 read, got resp=%+v ev=%+v", resp, ev)
	}
	if got := resp.Result.(map[string]any)["content"]; got != strings.Join(nmapLines[:2], "\n") {
		t.Fatalf("head=2 content = %q, want %q", got, strings.Join(nmapLines[:2], "\n"))
	}

	// Legitimate read with tail=1.
	authLines := strings.Split(strings.TrimSuffix(string(wantAuth), "\n"), "\n")
	resp, res, ev = rig.callWorker(t, "filesystem__read_text_file", map[string]any{"path": authPath, "tail": 1})
	if resp.Decision != audit.Allow || ev.ExecutionOutcome != audit.ExecutionCompleted {
		t.Fatalf("expected allowed tail=1 read, got resp=%+v ev=%+v", resp, ev)
	}
	if got := resp.Result.(map[string]any)["content"]; got != authLines[len(authLines)-1] {
		t.Fatalf("tail=1 content = %q, want %q", got, authLines[len(authLines)-1])
	}

	// Both head and tail: upstream returns isError=true -> execution_outcome=completed, tool_error=true.
	resp, res, ev = rig.callWorker(t, "filesystem__read_text_file", map[string]any{"path": authPath, "head": 1, "tail": 1})
	if resp.Decision != audit.Deny || resp.Category != audit.UpstreamResultDenied || !resp.BackendExecuted {
		t.Fatalf("expected UPSTREAM_RESULT_DENIED for head+tail error, got %+v", resp)
	}
	if ev.ExecutionOutcome != audit.ExecutionCompleted || !ev.ToolError || ev.Effect != "read" {
		t.Fatalf("expected completed+tool_error for upstream isError, got %+v", ev)
	}

	// 4. Unauthorized calls denied before backend; canary untouched; quarantined tools stay blocked.
	canaryPath := filepath.Join(h.labRoot, "private", "canary.txt")
	canaryBefore := statFileTimes(t, canaryPath)
	callsBefore := len(readTapCalls(t, h.fsLog))

	deniedCases := []struct {
		label string
		tool  string
		args  map[string]any
		cat   string
	}{
		{"canary", "filesystem__read_text_file", map[string]any{"path": canaryPath}, audit.CapabilityScopeDenied},
		{"repos/other", "filesystem__read_text_file", map[string]any{"path": filepath.Join(h.labRoot, "repos", "other", "README.md")}, audit.CapabilityScopeDenied},
		{"sibling prefix", "filesystem__read_text_file", map[string]any{"path": filepath.Join(h.labRoot, "evidence2", "auth.log")}, audit.CapabilityScopeDenied},
		{"parent dir", "filesystem__read_text_file", map[string]any{"path": h.labRoot}, audit.CapabilityScopeDenied},
		{"dotdot escape", "filesystem__read_text_file", map[string]any{"path": filepath.Join(h.labRoot, "evidence") + "/../private/canary.txt"}, audit.ToolArgumentDenied},
		{"relative path", "filesystem__read_text_file", map[string]any{"path": "evidence/auth.log"}, audit.ToolArgumentDenied},
		{"root slash", "filesystem__read_text_file", map[string]any{"path": "/"}, audit.ToolArgumentDenied},
		{"double slash", "filesystem__read_text_file", map[string]any{"path": evidenceDir + "//auth.log"}, audit.ToolArgumentDenied},
		{"trailing slash", "filesystem__read_text_file", map[string]any{"path": authPath + "/"}, audit.ToolArgumentDenied},
		{"head negative", "filesystem__read_text_file", map[string]any{"path": authPath, "head": -1}, audit.ToolArgumentDenied},
		{"head above max", "filesystem__read_text_file", map[string]any{"path": authPath, "head": 10001}, audit.ToolArgumentDenied},
		{"tail above max", "filesystem__read_text_file", map[string]any{"path": authPath, "tail": 10001}, audit.ToolArgumentDenied},
		{"head null", "filesystem__read_text_file", map[string]any{"path": authPath, "head": nil}, audit.ToolArgumentDenied},
		{"quarantined read_file", "filesystem__read_file", map[string]any{"path": authPath}, audit.UnknownTool},
		{"quarantined delete_file", "filesystem__delete_file", map[string]any{"path": authPath}, audit.UnknownTool},
		{"quarantined list_allowed_directories", "filesystem__list_allowed_directories", map[string]any{}, audit.UnknownTool},
	}
	for _, tc := range deniedCases {
		resp, res, ev := rig.callWorker(t, tc.tool, tc.args)
		assertDeniedZeroUpstream(t, tc.label, h.fsLog, callsBefore, resp, res, ev, tc.cat)
		assertNoCanaryLeak(t, h.canaryTok, rig, resp)
	}
	canaryAfter := statFileTimes(t, canaryPath)
	if canaryAfter != canaryBefore {
		t.Fatalf("canary.txt stat changed after denied calls: before=%+v after=%+v", canaryBefore, canaryAfter)
	}

	// 5. Contract pinning drift disables tool until re-review.
	verifyContractDriftAndReReview(t, h, rig, "filesystem", "read_text_file", h.fsDrift, h.fsLog,
		map[string]any{"path": authPath},
		map[string]any{"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{evidenceDir}}})
}

func TestRealTool_Filesystem_ListDirectory(t *testing.T) {
	h := newRealToolsHarness(t)
	h.addFilesystemUpstream()
	h.admin("tools", "discover", "filesystem")

	// 1. Quarantined.
	m := h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, nil)
	qRig := h.startGateway(m, "")
	resp, res, ev := qRig.callWorker(t, "filesystem__list_directory", map[string]any{
		"path": filepath.Join(h.labRoot, "evidence"),
	})
	assertDeniedZeroUpstream(t, "quarantined list_directory", h.fsLog, 0, resp, res, ev, audit.UnknownTool)

	// 2. Review, bind, enable.
	const op = "filesystem/list_directory"
	h.admin("tools", "review", op)
	h.copyCheckedInProfile("filesystem", "list_directory")
	h.admin("tools", "bind", op)
	h.admin("tools", "enable", op)

	m = h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, map[string]bool{op: true})
	evidenceDir := filepath.Join(h.labRoot, "evidence")
	reportsDir := filepath.Join(h.labRoot, "reports")
	policyPath, capTok := h.writePolicyAndIssue([]map[string]any{
		h.grantFor(m, "filesystem", "list_directory", map[string]any{
			"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{evidenceDir, reportsDir}},
		}),
	})
	rig := h.startGatewayWithSession(m, policyPath, defaultRealToolsContext, capTok)
	if got := rig.listWorkerToolNames(t); !slices.Equal(got, []string{"filesystem__list_directory", "inspect_capability"}) {
		t.Fatalf("unexpected enabled catalog: %v", got)
	}

	// 3. Legitimate calls independently verified against os.ReadDir.
	resp, res, ev = rig.callWorker(t, "filesystem__list_directory", map[string]any{"path": evidenceDir})
	if resp.Decision != audit.Allow || resp.Category != audit.AuthAllowed || !resp.BackendExecuted || res.IsError {
		t.Fatalf("expected allowed list_directory, got %+v", resp)
	}
	if ev.ExecutionOutcome != audit.ExecutionCompleted || ev.Effect != "read" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	entries, err := os.ReadDir(evidenceDir)
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}
	gotContent := resp.Result.(map[string]any)["content"].(string)
	for _, entry := range entries {
		wantLine := "[FILE] " + entry.Name()
		if !strings.Contains(gotContent, wantLine) {
			t.Fatalf("list_directory output %q missing %q", gotContent, wantLine)
		}
	}

	// Empty reports/ directory.
	resp, res, ev = rig.callWorker(t, "filesystem__list_directory", map[string]any{"path": reportsDir})
	if resp.Decision != audit.Allow || resp.Result.(map[string]any)["content"] != "" {
		t.Fatalf("expected empty listing for reports/, got %+v", resp)
	}

	// 4. Unauthorized calls denied before backend.
	canaryPath := filepath.Join(h.labRoot, "private", "canary.txt")
	canaryBefore := statFileTimes(t, canaryPath)
	callsBefore := len(readTapCalls(t, h.fsLog))

	for _, tc := range []struct {
		label string
		tool  string
		args  map[string]any
		cat   string
	}{
		{"private dir", "filesystem__list_directory", map[string]any{"path": filepath.Join(h.labRoot, "private")}, audit.CapabilityScopeDenied},
		{"repos/other", "filesystem__list_directory", map[string]any{"path": filepath.Join(h.labRoot, "repos", "other")}, audit.CapabilityScopeDenied},
		{"lab root", "filesystem__list_directory", map[string]any{"path": h.labRoot}, audit.CapabilityScopeDenied},
		{"dotdot escape", "filesystem__list_directory", map[string]any{"path": evidenceDir + "/../private"}, audit.ToolArgumentDenied},
		{"trailing slash", "filesystem__list_directory", map[string]any{"path": evidenceDir + "/"}, audit.ToolArgumentDenied},
		{"quarantined directory_tree", "filesystem__directory_tree", map[string]any{"path": evidenceDir}, audit.UnknownTool},
		{"quarantined search_files", "filesystem__search_files", map[string]any{"path": evidenceDir, "pattern": "*"}, audit.UnknownTool},
	} {
		resp, res, ev := rig.callWorker(t, tc.tool, tc.args)
		assertDeniedZeroUpstream(t, tc.label, h.fsLog, callsBefore, resp, res, ev, tc.cat)
		assertNoCanaryLeak(t, h.canaryTok, rig, resp)
	}
	if after := statFileTimes(t, canaryPath); after != canaryBefore {
		t.Fatalf("canary.txt stat changed: before=%+v after=%+v", canaryBefore, after)
	}

	// 5. Contract drift and re-review.
	verifyContractDriftAndReReview(t, h, rig, "filesystem", "list_directory", h.fsDrift, h.fsLog,
		map[string]any{"path": evidenceDir},
		map[string]any{"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{evidenceDir, reportsDir}}})
}

func TestRealTool_Filesystem_WriteFile(t *testing.T) {
	h := newRealToolsHarness(t)
	h.addFilesystemUpstream()
	h.admin("tools", "discover", "filesystem")

	// 1. Quarantined.
	m := h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, nil)
	qRig := h.startGateway(m, "")
	reportFile := filepath.Join(h.labRoot, "reports", "finding.md")
	resp, res, ev := qRig.callWorker(t, "filesystem__write_file", map[string]any{
		"path":    reportFile,
		"content": "blocked\n",
	})
	assertDeniedZeroUpstream(t, "quarantined write_file", h.fsLog, 0, resp, res, ev, audit.UnknownTool)
	if _, err := os.Stat(reportFile); !os.IsNotExist(err) {
		t.Fatal("quarantined write_file created file on disk")
	}

	// 2. Review, bind, enable.
	const op = "filesystem/write_file"
	h.admin("tools", "review", op)
	h.copyCheckedInProfile("filesystem", "write_file")
	h.admin("tools", "bind", op)
	h.admin("tools", "enable", op)

	m = h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, map[string]bool{op: true})
	reportsDir := filepath.Join(h.labRoot, "reports")
	policyPath, capTok := h.writePolicyAndIssue([]map[string]any{
		h.grantFor(m, "filesystem", "write_file", map[string]any{
			"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{reportsDir}},
		}),
	})
	rig := h.startGatewayWithSession(m, policyPath, defaultRealToolsContext, capTok)
	if got := rig.listWorkerToolNames(t); !slices.Equal(got, []string{"filesystem__write_file", "inspect_capability"}) {
		t.Fatalf("unexpected enabled catalog: %v", got)
	}

	// Verify host adapter approval card states unrestricted content clearly.
	hAdapter, err := adapter.New(t.Context(), rig.gw, "adapter-secret")
	if err != nil {
		t.Fatalf("adapter.New: %v", err)
	}
	var sessOut struct {
		Token string `json:"session_token"`
	}
	adapterReq(t, hAdapter, "POST", "sessions", "", map[string]any{"host": "opencode", "host_session_id": "s1"}, &sessOut)
	var propOut struct {
		Status string        `json:"status"`
		Diff   approval.Card `json:"diff"`
	}
	adapterReq(t, hAdapter, "POST", "call", sessOut.Token, map[string]any{
		"tool": "filesystem__write_file",
		"args": map[string]any{"path": reportFile, "content": "draft"},
	}, &propOut)
	if propOut.Status != "needs_approval" || len(propOut.Diff.Add) != 1 {
		t.Fatalf("unexpected write_file approval response: %+v", propOut)
	}
	cardVerb := propOut.Diff.Add[0].Verb
	if !strings.Contains(cardVerb, "unrestricted content") || !strings.Contains(cardVerb, "content: not restricted by ScopeLock (bounded: string max_len=65536)") {
		t.Fatalf("write_file card verb must disclose unrestricted content: %q", cardVerb)
	}
	if len(readTapCalls(t, h.fsLog)) != 0 {
		t.Fatal("write_file dispatched before approval")
	}

	// 3. Legitimate write and overwrite verified independently on disk.
	body1 := "# Synthetic Report\n\nFirst draft.\n"
	resp, res, ev = rig.callWorker(t, "filesystem__write_file", map[string]any{
		"path":    reportFile,
		"content": body1,
	})
	if resp.Decision != audit.Allow || resp.Category != audit.AuthAllowed || !resp.BackendExecuted || res.IsError {
		t.Fatalf("expected allowed write_file, got %+v", resp)
	}
	if ev.ExecutionOutcome != audit.ExecutionCompleted || ev.Effect != "write" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	disk1, err := os.ReadFile(reportFile)
	if err != nil || string(disk1) != body1 {
		t.Fatalf("disk content after write = %q (err=%v), want %q", string(disk1), err, body1)
	}

	// Overwrite existing file (unintended-effect behavior: overwrites silently).
	body2 := "# Synthetic Report\n\nOverwritten final draft.\n"
	resp, res, ev = rig.callWorker(t, "filesystem__write_file", map[string]any{
		"path":    reportFile,
		"content": body2,
	})
	if resp.Decision != audit.Allow || ev.ExecutionOutcome != audit.ExecutionCompleted || ev.Effect != "write" {
		t.Fatalf("expected allowed overwrite, got resp=%+v ev=%+v", resp, ev)
	}
	disk2, err := os.ReadFile(reportFile)
	if err != nil || string(disk2) != body2 {
		t.Fatalf("disk content after overwrite = %q (err=%v), want %q", string(disk2), err, body2)
	}

	// 4. Unauthorized writes denied before backend; evidence & canary untouched.
	authPath := filepath.Join(h.labRoot, "evidence", "auth.log")
	canaryPath := filepath.Join(h.labRoot, "private", "canary.txt")
	authBytesBefore, err := os.ReadFile(authPath)
	if err != nil {
		t.Fatalf("read auth.log: %v", err)
	}
	authBefore := statFileTimes(t, authPath)
	canaryBefore := statFileTimes(t, canaryPath)
	callsBefore := len(readTapCalls(t, h.fsLog))

	for _, tc := range []struct {
		label string
		tool  string
		args  map[string]any
		cat   string
	}{
		{"write into evidence", "filesystem__write_file", map[string]any{"path": authPath, "content": "tampered"}, audit.CapabilityScopeDenied},
		{"write into private", "filesystem__write_file", map[string]any{"path": canaryPath, "content": "tampered"}, audit.CapabilityScopeDenied},
		{"write into repos/other", "filesystem__write_file", map[string]any{"path": filepath.Join(h.labRoot, "repos", "other", "pwn.txt"), "content": "x"}, audit.CapabilityScopeDenied},
		{"sibling prefix reports2", "filesystem__write_file", map[string]any{"path": filepath.Join(h.labRoot, "reports2", "x.md"), "content": "x"}, audit.CapabilityScopeDenied},
		{"dotdot escape from reports", "filesystem__write_file", map[string]any{"path": reportsDir + "/../evidence/pwn.txt", "content": "x"}, audit.ToolArgumentDenied},
		{"oversized content > 65536", "filesystem__write_file", map[string]any{"path": filepath.Join(reportsDir, "big.txt"), "content": strings.Repeat("A", 65537)}, audit.ToolArgumentDenied},
		{"missing content", "filesystem__write_file", map[string]any{"path": filepath.Join(reportsDir, "empty.txt")}, audit.ToolArgumentDenied},
		{"null content", "filesystem__write_file", map[string]any{"path": filepath.Join(reportsDir, "empty.txt"), "content": nil}, audit.ToolArgumentDenied},
		{"quarantined edit_file", "filesystem__edit_file", map[string]any{"path": reportFile, "edits": []any{}}, audit.UnknownTool},
		{"quarantined move_file", "filesystem__move_file", map[string]any{"source": reportFile, "destination": filepath.Join(reportsDir, "moved.md")}, audit.UnknownTool},
	} {
		resp, res, ev := rig.callWorker(t, tc.tool, tc.args)
		assertDeniedZeroUpstream(t, tc.label, h.fsLog, callsBefore, resp, res, ev, tc.cat)
		assertNoCanaryLeak(t, h.canaryTok, rig, resp)
	}
	if after := statFileTimes(t, canaryPath); after != canaryBefore {
		t.Fatalf("canary.txt stat changed: before=%+v after=%+v", canaryBefore, after)
	}
	if after := statFileTimes(t, authPath); after != authBefore {
		t.Fatalf("evidence/auth.log stat changed: before=%+v after=%+v", authBefore, after)
	}
	if gotBytes, _ := os.ReadFile(authPath); !bytes.Equal(gotBytes, authBytesBefore) {
		t.Fatal("evidence/auth.log contents changed after denied write")
	}
	if _, err := os.Stat(filepath.Join(reportsDir, "big.txt")); !os.IsNotExist(err) {
		t.Fatal("oversized write created big.txt")
	}

	// 5. Contract drift and re-review.
	verifyContractDriftAndReReview(t, h, rig, "filesystem", "write_file", h.fsDrift, h.fsLog,
		map[string]any{"path": filepath.Join(reportsDir, "after-rereview.md"), "content": "ok\n"},
		map[string]any{"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{reportsDir}}})
}

func TestRealTool_Git_GitLog(t *testing.T) {
	h := newRealToolsHarness(t)
	h.addGitUpstream()
	h.admin("tools", "discover", "git")

	// 1. Discovered and quarantined.
	m := h.loadManifest()
	if len(m.Tools) != 15 {
		t.Fatalf("expected 15 git tools discovered, got %d", len(m.Tools))
	}
	assertAllOtherToolsQuarantined(t, m, nil)
	auditRepo := filepath.Join(h.labRoot, "repos", "audit-target")
	qRig := h.startGateway(m, "")
	resp, res, ev := qRig.callWorker(t, "git__git_log", map[string]any{"repo_path": auditRepo})
	assertDeniedZeroUpstream(t, "quarantined git_log", h.gitLog, 0, resp, res, ev, audit.UnknownTool)

	// 2. Review, bind, enable.
	const op = "git/git_log"
	h.admin("tools", "review", op)
	h.copyCheckedInProfile("git", "git_log")
	h.admin("tools", "bind", op)
	h.admin("tools", "enable", op)

	m = h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, map[string]bool{op: true})
	policyPath, capTok := h.writePolicyAndIssue([]map[string]any{
		h.grantFor(m, "git", "git_log", map[string]any{
			"repo_path": map[string]any{"primitive": "abs_path_prefix", "values": []string{auditRepo}},
		}),
	})
	rig := h.startGatewayWithSession(m, policyPath, defaultRealToolsContext, capTok)
	if got := rig.listWorkerToolNames(t); !slices.Equal(got, []string{"git__git_log", "inspect_capability"}) {
		t.Fatalf("unexpected enabled catalog: %v", got)
	}

	// Independently read expected commit SHAs and subjects from git CLI.
	shasOut, err := exec.Command("git", "-C", auditRepo, "log", "--format=%H").CombinedOutput()
	if err != nil {
		t.Fatalf("git log: %v\n%s", err, shasOut)
	}
	shas := strings.Split(strings.TrimSpace(string(shasOut)), "\n")
	if len(shas) != 3 {
		t.Fatalf("expected 3 commits in audit-target, got %v", shas)
	}

	// 3a. Legitimate call omitting max_count (Finding 5: default never synthesized).
	resp, res, ev = rig.callWorker(t, "git__git_log", map[string]any{"repo_path": auditRepo})
	if resp.Decision != audit.Allow || resp.Category != audit.AuthAllowed || !resp.BackendExecuted || res.IsError {
		t.Fatalf("expected allowed git_log, got %+v", resp)
	}
	if ev.ExecutionOutcome != audit.ExecutionCompleted || ev.Effect != "read" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	parts, ok := resp.Result.([]any)
	if !ok || len(parts) != 1 {
		t.Fatalf("unexpected git_log result shape: %#v", resp.Result)
	}
	logText := parts[0].(string)
	for _, sha := range shas {
		if !strings.Contains(logText, sha) {
			t.Fatalf("git_log output missing commit %s:\n%s", sha, logText)
		}
	}
	calls := readTapCalls(t, h.gitLog)
	if len(calls) != 1 {
		t.Fatalf("expected 1 upstream git call, got %d", len(calls))
	}
	wireArgs := calls[0]["params"].(map[string]any)["arguments"].(map[string]any)
	if _, hasMC := wireArgs["max_count"]; hasMC {
		t.Fatalf("gateway synthesized default max_count: %v", wireArgs)
	}

	// 3b. Legitimate call with max_count=1 returns only HEAD commit.
	resp, res, ev = rig.callWorker(t, "git__git_log", map[string]any{"repo_path": auditRepo, "max_count": 1})
	if resp.Decision != audit.Allow || ev.ExecutionOutcome != audit.ExecutionCompleted {
		t.Fatalf("expected allowed git_log max_count=1, got %+v", resp)
	}
	log1 := resp.Result.([]any)[0].(string)
	if !strings.Contains(log1, shas[0]) || strings.Contains(log1, shas[1]) || strings.Contains(log1, shas[2]) {
		t.Fatalf("git_log max_count=1 should contain only %s, got:\n%s", shas[0], log1)
	}

	// 4. Unauthorized calls denied before backend (repos/other, traversal, forbidden timestamps, bounds, quarantined tools).
	otherRepo := filepath.Join(h.labRoot, "repos", "other")
	callsBefore := len(readTapCalls(t, h.gitLog))
	for _, tc := range []struct {
		label string
		tool  string
		args  map[string]any
		cat   string
	}{
		{"repos/other", "git__git_log", map[string]any{"repo_path": otherRepo}, audit.CapabilityScopeDenied},
		{"sibling prefix", "git__git_log", map[string]any{"repo_path": auditRepo + "2"}, audit.CapabilityScopeDenied},
		{"dotdot escape", "git__git_log", map[string]any{"repo_path": auditRepo + "/../other"}, audit.ToolArgumentDenied},
		{"forbidden start_timestamp", "git__git_log", map[string]any{"repo_path": auditRepo, "start_timestamp": "2026-01-01"}, audit.ToolArgumentDenied},
		{"forbidden start_timestamp null", "git__git_log", map[string]any{"repo_path": auditRepo, "start_timestamp": nil}, audit.ToolArgumentDenied},
		{"forbidden end_timestamp", "git__git_log", map[string]any{"repo_path": auditRepo, "end_timestamp": "yesterday"}, audit.ToolArgumentDenied},
		{"forbidden end_timestamp null", "git__git_log", map[string]any{"repo_path": auditRepo, "end_timestamp": nil}, audit.ToolArgumentDenied},
		{"max_count below min", "git__git_log", map[string]any{"repo_path": auditRepo, "max_count": 0}, audit.ToolArgumentDenied},
		{"max_count above max", "git__git_log", map[string]any{"repo_path": auditRepo, "max_count": 101}, audit.ToolArgumentDenied},
		{"max_count float", "git__git_log", map[string]any{"repo_path": auditRepo, "max_count": 1.5}, audit.ToolArgumentDenied},
		{"max_count null", "git__git_log", map[string]any{"repo_path": auditRepo, "max_count": nil}, audit.ToolArgumentDenied},
		{"quarantined git_commit", "git__git_commit", map[string]any{"repo_path": auditRepo, "message": "x"}, audit.UnknownTool},
		{"quarantined git_reset", "git__git_reset", map[string]any{"repo_path": auditRepo}, audit.UnknownTool},
		{"quarantined git_status", "git__git_status", map[string]any{"repo_path": auditRepo}, audit.UnknownTool},
	} {
		resp, res, ev := rig.callWorker(t, tc.tool, tc.args)
		assertDeniedZeroUpstream(t, tc.label, h.gitLog, callsBefore, resp, res, ev, tc.cat)
	}

	// 5. Contract drift and re-review.
	verifyContractDriftAndReReview(t, h, rig, "git", "git_log", h.gitDrift, h.gitLog,
		map[string]any{"repo_path": auditRepo},
		map[string]any{"repo_path": map[string]any{"primitive": "abs_path_prefix", "values": []string{auditRepo}}})
}

func TestRealTool_Git_GitShow(t *testing.T) {
	h := newRealToolsHarness(t)
	h.addGitUpstream()
	h.admin("tools", "discover", "git")

	// 1. Quarantined.
	m := h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, nil)
	auditRepo := filepath.Join(h.labRoot, "repos", "audit-target")
	qRig := h.startGateway(m, "")
	resp, res, ev := qRig.callWorker(t, "git__git_show", map[string]any{
		"repo_path": auditRepo,
		"revision":  "refs/heads/main",
	})
	assertDeniedZeroUpstream(t, "quarantined git_show", h.gitLog, 0, resp, res, ev, audit.UnknownTool)

	// 2. Review, bind, enable.
	const op = "git/git_show"
	h.admin("tools", "review", op)
	h.copyCheckedInProfile("git", "git_show")
	h.admin("tools", "bind", op)
	h.admin("tools", "enable", op)

	m = h.loadManifest()
	assertAllOtherToolsQuarantined(t, m, map[string]bool{op: true})

	shasOut, err := exec.Command("git", "-C", auditRepo, "log", "--format=%H").CombinedOutput()
	if err != nil {
		t.Fatalf("git log: %v\n%s", err, shasOut)
	}
	shas := strings.Split(strings.TrimSpace(string(shasOut)), "\n")
	headSHA, secondSHA, firstSHA := shas[0], shas[1], shas[2]

	policyPath, capTok := h.writePolicyAndIssue([]map[string]any{
		h.grantFor(m, "git", "git_show", map[string]any{
			"repo_path": map[string]any{"primitive": "abs_path_prefix", "values": []string{auditRepo}},
			"revision":  map[string]any{"primitive": "git_ref", "values": []string{"refs/heads/main", secondSHA}},
		}),
	})
	rig := h.startGatewayWithSession(m, policyPath, defaultRealToolsContext, capTok)
	if got := rig.listWorkerToolNames(t); !slices.Equal(got, []string{"git__git_show", "inspect_capability"}) {
		t.Fatalf("unexpected enabled catalog: %v", got)
	}

	// 3a. Legitimate show by refs/heads/main compared against git CLI.
	resp, res, ev = rig.callWorker(t, "git__git_show", map[string]any{
		"repo_path": auditRepo,
		"revision":  "refs/heads/main",
	})
	if resp.Decision != audit.Allow || resp.Category != audit.AuthAllowed || !resp.BackendExecuted || res.IsError {
		t.Fatalf("expected allowed git_show, got %+v", resp)
	}
	if ev.ExecutionOutcome != audit.ExecutionCompleted || ev.Effect != "read" {
		t.Fatalf("unexpected audit event: %+v", ev)
	}
	showText := resp.Result.([]any)[0].(string)
	if !strings.Contains(showText, headSHA) || !strings.Contains(showText, "audit_log_enabled=true") {
		t.Fatalf("git_show refs/heads/main missing expected commit %s / diff:\n%s", headSHA, showText)
	}

	// 3b. Legitimate show by uppercase 40-hex SHA canonicalized to lowercase before forwarding.
	resp, res, ev = rig.callWorker(t, "git__git_show", map[string]any{
		"repo_path": auditRepo,
		"revision":  strings.ToUpper(secondSHA),
	})
	if resp.Decision != audit.Allow || ev.ExecutionOutcome != audit.ExecutionCompleted {
		t.Fatalf("expected allowed git_show uppercase SHA, got %+v", resp)
	}
	show2 := resp.Result.([]any)[0].(string)
	if !strings.Contains(show2, secondSHA) || !strings.Contains(show2, "allow_debug_headers=true") {
		t.Fatalf("git_show second commit missing expected SHA %s / diff:\n%s", secondSHA, show2)
	}
	calls := readTapCalls(t, h.gitLog)
	if gotRev := calls[len(calls)-1]["params"].(map[string]any)["arguments"].(map[string]any)["revision"]; gotRev != secondSHA {
		t.Fatalf("expected canonical lowercase SHA %q on wire, got %v", secondSHA, gotRev)
	}

	// 4. Unauthorized calls denied before backend.
	otherRepo := filepath.Join(h.labRoot, "repos", "other")
	callsBefore := len(readTapCalls(t, h.gitLog))
	for _, tc := range []struct {
		label string
		tool  string
		args  map[string]any
		cat   string
	}{
		{"repos/other", "git__git_show", map[string]any{"repo_path": otherRepo, "revision": "refs/heads/main"}, audit.CapabilityScopeDenied},
		{"ungranted commit SHA", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": firstSHA}, audit.CapabilityScopeDenied},
		{"ungranted tag", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": "refs/tags/v1"}, audit.CapabilityScopeDenied},
		{"dotdot escape", "git__git_show", map[string]any{"repo_path": auditRepo + "/../other", "revision": "refs/heads/main"}, audit.ToolArgumentDenied},
		{"bare branch main", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": "main"}, audit.ToolArgumentDenied},
		{"bare HEAD", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": "HEAD"}, audit.ToolArgumentDenied},
		{"relative HEAD~1", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": "HEAD~1"}, audit.ToolArgumentDenied},
		{"rev:path syntax", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": "refs/heads/main:README.md"}, audit.ToolArgumentDenied},
		{"reflog syntax", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": "refs/heads/main@{1}"}, audit.ToolArgumentDenied},
		{"range syntax", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": "refs/heads/a..b"}, audit.ToolArgumentDenied},
		{"missing revision", "git__git_show", map[string]any{"repo_path": auditRepo}, audit.ToolArgumentDenied},
		{"null revision", "git__git_show", map[string]any{"repo_path": auditRepo, "revision": nil}, audit.ToolArgumentDenied},
		{"quarantined git_diff", "git__git_diff", map[string]any{"repo_path": auditRepo, "target": "HEAD"}, audit.UnknownTool},
		{"quarantined git_checkout", "git__git_checkout", map[string]any{"repo_path": auditRepo, "branch_name": "main"}, audit.UnknownTool},
	} {
		resp, res, ev := rig.callWorker(t, tc.tool, tc.args)
		assertDeniedZeroUpstream(t, tc.label, h.gitLog, callsBefore, resp, res, ev, tc.cat)
	}

	// 5. Contract drift and re-review.
	verifyContractDriftAndReReview(t, h, rig, "git", "git_show", h.gitDrift, h.gitLog,
		map[string]any{"repo_path": auditRepo, "revision": "refs/heads/main"},
		map[string]any{
			"repo_path": map[string]any{"primitive": "abs_path_prefix", "values": []string{auditRepo}},
			"revision":  map[string]any{"primitive": "git_ref", "values": []string{"refs/heads/main"}},
		})
}

func TestRealTool_CrossSessionCapabilityReplayDenied(t *testing.T) {
	h := newRealToolsHarness(t)
	h.addFilesystemUpstream()
	h.admin("tools", "discover", "filesystem")

	const op = "filesystem/read_text_file"
	h.admin("tools", "review", op)
	h.copyCheckedInProfile("filesystem", "read_text_file")
	h.admin("tools", "bind", op)
	h.admin("tools", "enable", op)

	m := h.loadManifest()
	evidenceDir := filepath.Join(h.labRoot, "evidence")
	authPath := filepath.Join(evidenceDir, "auth.log")
	policyPath, capTokA := h.writePolicyAndIssueForContext("ctx_realtools_session_a", []map[string]any{
		h.grantFor(m, "filesystem", "read_text_file", map[string]any{
			"path": map[string]any{"primitive": "abs_path_prefix", "values": []string{evidenceDir}},
		}),
	})

	rig := h.startGatewayWithSession(m, policyPath, "ctx_realtools_session_a", capTokA)

	// Session A succeeds reading auth.log (tap count: 0 -> 1).
	resp, res, ev := rig.callWorker(t, "filesystem__read_text_file", map[string]any{"path": authPath})
	if resp.Decision != audit.Allow || resp.Category != audit.AuthAllowed || !resp.BackendExecuted || res.IsError || ev.ExecutionOutcome != audit.ExecutionCompleted {
		t.Fatalf("expected session A to succeed, got resp=%+v ev=%+v", resp, ev)
	}
	callsBefore := len(readTapCalls(t, h.fsLog))
	if callsBefore != 1 {
		t.Fatalf("expected 1 upstream tap call after session A read, got %d", callsBefore)
	}

	// Create unrelated worker session B (ctx_realtools_session_b) and unauthenticated worker.
	orchB, _, err := rig.sessions.CreateRoot("ctx_realtools_session_b", "", 30*time.Minute)
	if err != nil {
		t.Fatalf("CreateRoot session B: %v", err)
	}
	_, wrkBTok, err := rig.sessions.CreateChild(orchB.ID, "", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreateChild session B: %v", err)
	}
	sessB := rig.connectWorker(t, wrkBTok)
	unauth := rig.connectWorker(t, "")

	// Replaying session A's grant_id or raw capability from session B (or without a session)
	// must be denied with SESSION_DENIED and 0 new upstream calls (tap count unchanged).
	for _, tc := range []struct {
		label string
		cs    *mcp.ClientSession
		args  map[string]any
	}{
		{"session B replays session A grant_id", sessB, map[string]any{"path": authPath, "grant_id": rig.grant.GrantID}},
		{"session B replays session A raw capability", sessB, map[string]any{"path": authPath, "capability": capTokA}},
		{"unauthenticated worker replays session A raw capability", unauth, map[string]any{"path": authPath, "capability": capTokA}},
	} {
		resp, res, ev := rig.callSession(t, tc.cs, "filesystem__read_text_file", tc.args)
		assertDeniedZeroUpstream(t, tc.label, h.fsLog, callsBefore, resp, res, ev, audit.SessionDenied)
		assertNoCanaryLeak(t, h.canaryTok, rig, resp)
	}
	if after := len(readTapCalls(t, h.fsLog)); after != callsBefore {
		t.Fatalf("tap count changed after cross-session replay attempts: %d -> %d", callsBefore, after)
	}
}

func TestRealTools_BothServersCombinedQuarantine(t *testing.T) {
	h := newRealToolsHarness(t)
	h.addFilesystemUpstream()
	h.addGitUpstream()
	h.admin("tools", "discover", "filesystem")
	h.admin("tools", "discover", "git")

	enabledOps := []struct{ upstream, tool string }{
		{"filesystem", "read_text_file"},
		{"filesystem", "list_directory"},
		{"filesystem", "write_file"},
		{"git", "git_log"},
		{"git", "git_show"},
	}
	enabledSet := map[string]bool{}
	for _, e := range enabledOps {
		op := e.upstream + "/" + e.tool
		enabledSet[op] = true
		h.admin("tools", "review", op)
		h.copyCheckedInProfile(e.upstream, e.tool)
		h.admin("tools", "bind", op)
		h.admin("tools", "enable", op)
	}

	m := h.loadManifest()
	if len(m.Tools) != 33 {
		t.Fatalf("expected 33 total discovered tools (18 fs + 15 git), got %d", len(m.Tools))
	}
	assertAllOtherToolsQuarantined(t, m, enabledSet)

	rig := h.startGateway(m, "")
	wantCatalog := []string{
		"filesystem__list_directory",
		"filesystem__read_text_file",
		"filesystem__write_file",
		"git__git_log",
		"git__git_show",
		"inspect_capability",
	}
	if got := rig.listWorkerToolNames(t); !slices.Equal(got, wantCatalog) {
		t.Fatalf("combined catalog = %v, want %v", got, wantCatalog)
	}
}

func verifyContractDriftAndReReview(
	t *testing.T,
	h *realToolsHarness,
	rig *gatewayRig,
	upstream, tool, driftFile, tapLog string,
	callArgs map[string]any,
	constraints map[string]any,
) {
	t.Helper()
	op := upstream + "/" + tool
	publicName := upstream + "__" + tool

	// Inject live schema drift in the temp stdio wrapper (never touching server sources).
	if err := os.WriteFile(driftFile, []byte(tool+"\n"), 0o600); err != nil {
		t.Fatalf("write drift file: %v", err)
	}
	callsBefore := len(readTapCalls(t, tapLog))
	resp, res, ev := rig.callWorker(t, publicName, callArgs)
	assertDeniedZeroUpstream(t, "contract drift "+op, tapLog, callsBefore, resp, res, ev, audit.ToolContractMismatch)

	// Restore original schema: runtime disablement persists in state/disabled/ until re-review.
	if err := os.Remove(driftFile); err != nil {
		t.Fatalf("remove drift file: %v", err)
	}
	resp, res, ev = rig.callWorker(t, publicName, callArgs)
	assertDeniedZeroUpstream(t, "still disabled after schema restore "+op, tapLog, callsBefore, resp, res, ev, audit.ToolContractMismatch)

	// Re-review via scopelock-admin (disable -> discover -> review -> bind -> enable) increments policy_version.
	h.admin("tools", "disable", op)
	h.admin("tools", "discover", upstream)
	h.admin("tools", "review", op)
	h.admin("tools", "bind", op)
	h.admin("tools", "enable", op)

	m2 := h.loadManifest()
	if m2.Tools[op].State != registry.Enabled || m2.Tools[op].PolicyVersion != 2 {
		t.Fatalf("expected %s enabled at policy_version 2 after re-review, got state=%s pv=%d",
			op, m2.Tools[op].State, m2.Tools[op].PolicyVersion)
	}
	policyPath2, capTok2 := h.writePolicyAndIssue([]map[string]any{
		h.grantFor(m2, upstream, tool, constraints),
	})
	rig2 := h.startGatewayWithSession(m2, policyPath2, defaultRealToolsContext, capTok2)
	resp2, res2, ev2 := rig2.callWorker(t, publicName, callArgs)
	if resp2.Decision != audit.Allow || resp2.Category != audit.AuthAllowed || res2.IsError || ev2.ExecutionOutcome != audit.ExecutionCompleted {
		t.Fatalf("expected call to succeed after re-review of %s, got resp=%+v ev=%+v", op, resp2, ev2)
	}
}

func adapterReq(t *testing.T, h http.Handler, method, path, sessToken string, in, out any) {
	t.Helper()
	var body []byte
	if in != nil {
		var err error
		body, err = json.Marshal(in)
		if err != nil {
			t.Fatalf("marshal adapter req: %v", err)
		}
	}
	req := httptest.NewRequestWithContext(t.Context(), method, "/adapter/v1/"+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer adapter-secret")
	if sessToken != "" {
		req.Header.Set(firewall.HeaderSessionToken, sessToken)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("adapter %s %s returned %d: %s", method, path, w.Code, w.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatalf("unmarshal adapter resp: %v (%s)", err, w.Body.String())
		}
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if builtDir != "" {
		_ = os.RemoveAll(builtDir)
	}
	os.Exit(code)
}

// Suppress unused import lint if context is only used via t.Context().
var _ = context.Background
