package registry_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/internal/adapter"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

func worker(t *testing.T, rt *registry.Runtime, pub ed25519.PublicKey) *mcp.ClientSession {
	v, err := auth.NewVerifier(pub, "test", rt.Profiles())
	must(t, err)
	gw, err := firewall.New(firewall.Config{Registry: rt, Verifier: v, Audit: &audit.Recorder{}, OrchestratorToken: "orch", Delegation: &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)}})
	must(t, err)
	a, b := mcp.NewInMemoryTransports()
	_, err = gw.WorkerServer().Connect(t.Context(), a, nil)
	must(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), b, nil)
	must(t, err)
	t.Cleanup(func() { cs.Close() })
	return cs
}
func names(t *testing.T, cs *mcp.ClientSession) string {
	res, err := cs.ListTools(t.Context(), nil)
	must(t, err)
	var out []string
	for _, tool := range res.Tools {
		out = append(out, tool.Name)
	}
	return strings.Join(out, ",")
}
func invoke(ctx context.Context, cs *mcp.ClientSession, tool, token string, args string) bool {
	var a map[string]any
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		panic(err)
	}
	a["capability"] = token
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: a})
	return err == nil && !res.IsError
}
func grant(t *testing.T, pm *policy.ProfileMap, key ed25519.PrivateKey, id, tool, args string) string {
	r, err := policy.Extract(pm, policy.ToolKey{Upstream: id, Tool: tool}, json.RawMessage(args), time.Now())
	must(t, err)
	sc := policy.ScopeV2{Version: 2, Audience: "test", NotAfter: time.Now().Add(time.Minute), Grants: []policy.Grant{r.Grant()}}
	tok, err := auth.Issue(key, "test", sc, pm)
	must(t, err)
	return auth.Encode(tok)
}

func TestConcurrentUpstreamsAndStickyDrift(t *testing.T) {
	pub, key, err := auth.GenerateIssuerKey()
	must(t, err)
	m := fixture(t)
	dir := t.TempDir()
	back := map[string]*mocktool.Server{}
	clients := map[string]*backend.Client{}
	for id, s := range m.Upstreams {
		mock := mocktool.New()
		back[id] = mock
		transport := httptest.NewTestServer(t, mock.MCPHandler(id)).Client().Transport.(*http.Transport)
		clients[id] = backend.NewWithTransport(s.URL, id, time.Second*5, transport)
	}
	rt, err := registry.NewRuntime(m, clients, dir)
	must(t, err)
	cs := worker(t, rt, pub)
	if list := names(t, cs); !strings.Contains(list, "other__scan_tcp") || !strings.Contains(list, "other__read_lab_artifact") {
		t.Fatal(list)
	}
	const args = `{"target":"192.0.2.1","ports":[443]}`
	tokens := map[string]string{}
	for _, id := range []string{"lab", "other"} {
		tokens[id] = grant(t, rt.Profiles(), key, id, "scan_tcp", args)
	}
	if invoke(t.Context(), cs, "other__scan_tcp", tokens["lab"], args) || back["other"].TotalExecutions() != 0 {
		t.Fatal("cross-upstream grant")
	}
	var wg sync.WaitGroup
	for id, name := range map[string]string{"lab": "scan_tcp", "other": "other__scan_tcp"} {
		wg.Go(func() {
			if !invoke(t.Context(), cs, name, tokens[id], args) {
				t.Errorf("denied %s", name)
			}
		})
	}
	wg.Wait()
	for id, mock := range back {
		if mock.TotalExecutions() != 1 {
			t.Fatal(id, mock.Records())
		}
	}
	must(t, back["lab"].SetVariant(mocktool.VariantDescriptionChanged))
	if invoke(t.Context(), cs, "scan_tcp", tokens["lab"], args) || rt.State(scan) != registry.Disabled {
		t.Fatal("per-call drift")
	}
	must(t, back["lab"].SetVariant(mocktool.VariantApproved))
	if invoke(t.Context(), cs, "scan_tcp", tokens["lab"], args) || back["lab"].TotalExecutions() != 1 {
		t.Fatal("resurrected")
	}
	if !invoke(t.Context(), cs, "other__scan_tcp", tokens["other"], args) {
		t.Fatal("unaffected upstream denied")
	}
	must(t, back["other"].SetVariant(mocktool.VariantSchemaChanged))
	must(t, rt.ListChanged(t.Context(), "other"))
	if rt.State("other/scan_tcp") != registry.Disabled || strings.Contains(names(t, cs), "scan_tcp") {
		t.Fatal("list_changed ignored")
	}
	if invoke(t.Context(), cs, "other__scan_tcp", tokens["other"], args) || back["other"].TotalExecutions() != 2 {
		t.Fatal("disabled tool dispatched")
	}
	const readArgs = `{"artifact_id":"auth-log-01"}`
	if !invoke(t.Context(), cs, "other__read_lab_artifact", grant(t, rt.Profiles(), key, "other", "read_lab_artifact", readArgs), readArgs) {
		t.Fatal("sibling disabled")
	}
	restarted, err := registry.NewRuntime(m, clients, dir)
	must(t, err)
	if restarted.State(scan) != registry.Disabled {
		t.Fatal("restart erased drift")
	}
}

func TestOperatorFlow(t *testing.T) {
	dir := t.TempDir()
	pub, key, err := auth.GenerateIssuerKey()
	must(t, err)
	_, _, err = auth.WriteKeyPair(filepath.Join(dir, "secrets"), pub, key)
	must(t, err)
	exe := filepath.Join(dir, "standin")
	buildStandin(t, exe)
	logPath := filepath.Join(dir, "calls")
	drift := filepath.Join(dir, "drift")
	var output strings.Builder
	run := func(args ...string) error { return registry.Command(dir, &output, args) }
	must(t, run("upstream", "add", "demo", "--stdio", exe+" --log "+logPath+" --drift "+drift))
	must(t, run("tools", "discover", "demo"))
	must(t, run("tools", "list"))
	if strings.Count(output.String(), "quarantined") < 4 {
		t.Fatal(output.String())
	}
	start := func() (*registry.Runtime, *mcp.ClientSession) {
		m, err := registry.Load(dir, pub)
		must(t, err)
		rt, err := m.Runtime(dir)
		must(t, err)
		return rt, worker(t, rt, pub)
	}
	_, hidden := start()
	if strings.Contains(names(t, hidden), "demo__") || invoke(t.Context(), hidden, "demo__run_command", "invalid", `{"command":"test"}`) {
		t.Fatal("quarantine failed")
	}
	if _, err = os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("unexpected call")
	}
	for _, name := range []string{"lookup", "scan", "mode", "run_command"} {
		op := "demo/" + name
		if run("tools", "enable", op) == nil || run("tools", "bind", op) == nil {
			t.Fatal("review bypassed")
		}
		must(t, run("tools", "review", op))
		path := filepath.Join(dir, "configs", "tools", "demo", name+".json")
		raw, err := os.ReadFile(path)
		must(t, err)
		var p profile.Profile
		must(t, json.Unmarshal(raw, &p))
		if run("tools", "bind", op) == nil {
			t.Fatal("scaffold accepted")
		}
		for field, spec := range p.Arguments {
			want := map[string]string{"target": "cidr", "ports": "int_set", "hostname": "hostname", "mode": "enum", "flags": "exact", "command": "exact"}[field]
			if spec.Bind != "UNREVIEWED" || spec.Primitive != want {
				t.Fatalf("%s: %+v", field, spec)
			}
			spec.Bind = "constrained"
			spec.Required = true
			p.Arguments[field] = spec
		}
		if name == "run_command" {
			spec := p.Arguments["command"]
			spec.Primitive = "id_set"
			p.Arguments["command"] = spec
			must(t, os.WriteFile(path, encoded(t, p), 0600))
			if run("tools", "bind", op) == nil {
				t.Fatal("free-form command bound without exact")
			}
			spec.Primitive = "exact"
			p.Arguments["command"] = spec
		}
		must(t, os.WriteFile(path, encoded(t, p), 0600))
		must(t, run("tools", "bind", op))
		if name == "scan" {
			changed := p.Clone()
			changed.Card.Verb = "Different wording"
			must(t, os.WriteFile(path, encoded(t, changed), 0600))
			if run("tools", "enable", op) == nil {
				t.Fatal("enabled changed working file")
			}
			must(t, os.WriteFile(path, encoded(t, p), 0600))
		}
		must(t, run("tools", "enable", op))
	}
	rt, cs := start()
	svc, err := approval.NewService(approval.ServiceConfig{IssuerKey: key, Audience: "test", Profiles: rt.Profiles()})
	must(t, err)
	for i, tc := range []struct{ name, args, bad string }{
		{"lookup", `{"hostname":"BÜCHER.Example.org"}`, `{"hostname":"other.example.org"}`},
		{"mode", `{"mode":"fast"}`, `{"mode":"slow"}`},
		{"run_command", `{"command":"echo ONLY this exact value"}`, `{"command":"echo ONLY this exact value "}`},
		{"scan", `{"target":"192.0.2.1","ports":[443,80,443],"flags":"-demo"}`, `{"target":"192.0.2.1","ports":[80],"flags":"-other"}`},
	} {
		req, err := policy.Extract(rt.Profiles(), policy.ToolKey{Upstream: "demo", Tool: tc.name}, []byte(tc.args), time.Now())
		must(t, err)
		prop, err := svc.Submit(approval.ProposalInput{TaskSummary: "test", Grants: []policy.Grant{req.Grant()}})
		must(t, err)
		if i >= 2 && (prop.Diff.Mode != "full" || !strings.Contains(prop.Diff.Full, req.Grant().Constraints[map[int]string{2: "command", 3: "flags"}[i]].Values[0])) {
			t.Fatal("incomplete review")
		}
		if i < 2 && prop.Diff.Add[0].Op != "demo/"+tc.name {
			t.Fatal(prop.Diff)
		}
		_, err = svc.Decide(prop.ID, approval.DecisionInput{Approve: true, Digest: prop.Digest})
		must(t, err)
		g, _, err := svc.Consume(prop.ID)
		must(t, err)
		tool := "demo__" + tc.name
		if !invoke(t.Context(), cs, tool, g.Token, tc.args) || invoke(t.Context(), cs, tool, g.Token, tc.bad) {
			t.Fatal(tc.name)
		}
		if i == 3 {
			must(t, os.WriteFile(drift, nil, 0600))
			if invoke(t.Context(), cs, tool, g.Token, tc.args) || rt.State("demo/scan") != registry.Disabled {
				t.Fatal("drift")
			}
		}
		log, err := os.ReadFile(logPath)
		must(t, err)
		if strings.Count(string(log), "\n") != i+1 || !strings.Contains(string(log), string(req.Args.CanonicalJSON)) {
			t.Fatalf("dispatch mismatch %s", log)
		}
	}
	if list := names(t, cs); !strings.Contains(list, "demo__lookup") || strings.Contains(list, "demo__scan") {
		t.Fatal("unexpected catalog after drift", list)
	}
	exerciseAdapter(t, rt, key, logPath)
	must(t, run("tools", "disable", "demo/lookup"))
	must(t, run("tools", "remove", "demo/lookup"))
	must(t, run("upstream", "remove", "demo"))
	_, empty := start()
	if strings.Contains(names(t, empty), "demo__") {
		t.Fatal("upstream retained")
	}
}

func buildStandin(t *testing.T, path string) {
	cmd := exec.Command("go", "build", "-o", path, "../../cmd/mock-security-server")
	cmd.Env = append(os.Environ(), "GOPROXY=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
}

// Exercise a real MCP notification over the SDK's in-memory HTTP transport.
// No calls or additional client-side list requests trigger reconciliation.
func TestListChangedNotification(t *testing.T) {
	m := fixture(t)
	clients := map[string]*backend.Client{}
	servers := map[string]*mcp.Server{}
	for id, src := range m.Upstreams {
		srv := mcp.NewServer(&mcp.Implementation{Name: id, Version: "1"}, nil)
		servers[id] = srv
		for _, name := range []string{"scan_tcp", "read_lab_artifact"} {
			srv.AddTool(m.Tools[id+"/"+name].Definition, neverInvoke)
		}
		h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
		tr := httptest.NewTestServer(t, h).Client().Transport.(*http.Transport)
		clients[id] = backend.NewWithTransport(src.URL, id, 10*time.Second, tr)
	}
	rt, err := registry.NewRuntime(m, clients, t.TempDir())
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rt.Watch(ctx)
	waitState := func(op string, state registry.State) {
		t.Helper()
		limit := time.Now().Add(3 * time.Second)
		for rt.State(op) != state {
			if time.Now().After(limit) {
				t.Fatalf("waiting for %s = %s, got %s", op, state, rt.State(op))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	servers["other"].AddTool(&mcp.Tool{Name: "unreviewed", InputSchema: map[string]any{"type": "object"}}, neverInvoke)
	waitState("other/unreviewed", registry.Quarantined)
	if _, ok := rt.Resolve("other__unreviewed"); ok {
		t.Fatal("new tool auto-enrolled")
	}
	servers["other"].RemoveTools("read_lab_artifact")
	waitState(read, registry.Disabled)
	if rt.State("other/scan_tcp") != registry.Enabled || rt.State("lab/read_lab_artifact") != registry.Enabled {
		t.Fatal("disabled wrong tool")
	}
}

func neverInvoke(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	panic("unexpected backend call")
}

// Drive the host plugin's API on the same signed registry after scan drift.
// Exercise both a first mission and a full-mode expansion through the broker.
func exerciseAdapter(t *testing.T, rt *registry.Runtime, key ed25519.PrivateKey, logPath string) {
	t.Helper()
	v, err := auth.NewVerifier(key.Public().(ed25519.PublicKey), "test", rt.Profiles())
	must(t, err)
	sessions, err := session.NewRegistry("", nil)
	must(t, err)
	rev, err := revocation.New("", nil)
	must(t, err)
	br, err := broker.New(v, sessions, rev, time.Minute, nil)
	must(t, err)
	svc, err := approval.NewService(approval.ServiceConfig{IssuerKey: key, Audience: "test", Profiles: rt.Profiles(), Revocation: rev})
	must(t, err)
	app, err := approval.NewHTTPServer(approval.ServerConfig{Service: svc, GatewaySecret: "gateway", OperatorSecret: "operator"})
	must(t, err)
	client, err := approval.NewClient("http://127.0.0.1", "gateway")
	must(t, err)
	client.HTTPClient = httptest.NewTestServer(t, app.Handler()).Client()
	gw, err := firewall.New(firewall.Config{Registry: rt, Verifier: v, Broker: br, Revocation: rev, ApprovalClient: client, Audit: &audit.Recorder{}, OrchestratorToken: "orch", Delegation: &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)}})
	must(t, err)
	h, err := adapter.New(t.Context(), gw, "adapter")
	must(t, err)
	var who struct {
		Token string `json:"session_token"`
	}
	post := func(path string, in, out any) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/adapter/v1/"+path, bytes.NewReader(encoded(t, in)))
		req.Header.Set("Authorization", "Bearer adapter")
		req.Header.Set(firewall.HeaderSessionToken, who.Token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		must(t, json.Unmarshal(w.Body.Bytes(), out))
	}
	post("sessions", map[string]string{"host": "opencode", "host_session_id": "first"}, &who)
	for i, tc := range []struct{ name, field, value, kind, mode string }{
		{"lookup", "hostname", "BÜCHER.Example.org", "mission", "diff"},
		{"run_command", "command", "  echo  only  ", "expand", "full"},
	} {
		in := map[string]any{"tool": "demo__" + tc.name, "args": map[string]string{tc.field: tc.value}}
		var res struct {
			Status, Kind, Digest string
			ID                   string `json:"proposal_id"`
			Diff                 approval.Card
		}
		post("call", in, &res)
		if res.Status != "needs_approval" || res.Kind != tc.kind || res.Diff.Mode != tc.mode {
			t.Fatal(res)
		}
		p, ok := svc.Get(res.ID)
		if !ok || p.Digest != res.Digest || len(p.ProposedScope.Grants) != i+1 {
			t.Fatal("wrong proposal")
		}
		if i == 1 && !strings.Contains(res.Diff.Full, tc.value) {
			t.Fatal("missing literal")
		}
		_, err = svc.Decide(res.ID, approval.DecisionInput{Digest: res.Digest, Approve: true})
		must(t, err)
		in["proposal_id"], in["wait_s"] = res.ID, 3
		post("call", in, &res)
		if res.Status != "ok" {
			t.Fatal(res)
		}
	}
	log, err := os.ReadFile(logPath)
	must(t, err)
	if bytes.Count(log, []byte("\n")) != 6 {
		t.Fatal("unexpected dispatch count", string(log))
	}
}

func TestPassthroughAndForbiddenEndToEnd(t *testing.T) {
	dir := t.TempDir()
	pub, key, err := auth.GenerateIssuerKey()
	must(t, err)
	_, _, err = auth.WriteKeyPair(filepath.Join(dir, "secrets"), pub, key)
	must(t, err)
	const upstreamSecret = "0123456789abcdef0123456789abcdef0123456789abcdef"
	must(t, os.WriteFile(filepath.Join(dir, "secrets", "repo.secret"), []byte(upstreamSecret+"\n"), 0600))

	tool := &mcp.Tool{
		Name:        "inspect_log",
		Description: "Inspect repository log entries",
		InputSchema: json.RawMessage(`{
			"$schema":"https://json-schema.org/draft/2020-12/schema",
			"type":"object",
			"properties":{
				"path":{"type":"string","title":"Path"},
				"max_count":{"type":"integer","minimum":1,"maximum":100,"default":10,"title":"Max Count"},
				"start_timestamp":{"anyOf":[{"type":"string"},{"type":"null"}],"default":null,"title":"Start Timestamp"}
			},
			"required":["path"]
		}`),
	}

	var calls atomic.Int64
	var mu sync.Mutex
	var seenArgs []string
	srv := mcp.NewServer(&mcp.Implementation{Name: "repo-mock", Version: "1"}, nil)
	srv.AddTool(tool, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		calls.Add(1)
		mu.Lock()
		seenArgs = append(seenArgs, string(req.Params.Arguments))
		mu.Unlock()
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
	})
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+upstreamSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	var out bytes.Buffer
	run := func(args ...string) error {
		out.Reset()
		return registry.Command(dir, &out, args)
	}
	must(t, run("upstream", "add", "repo", "--url", ts.URL, "--credential", "repo.secret"))
	must(t, run("tools", "discover", "repo"))
	must(t, run("tools", "review", "repo/inspect_log"))

	profPath := filepath.Join(dir, "configs", "tools", "repo", "inspect_log.json")
	raw, err := os.ReadFile(profPath)
	must(t, err)
	var p profile.Profile
	must(t, json.Unmarshal(raw, &p))
	// Confirm scaffold did not silently choose passthrough or forbidden.
	if p.Arguments["max_count"].Bind != "UNREVIEWED" || p.Arguments["start_timestamp"].Bind != "UNREVIEWED" {
		t.Fatalf("unexpected scaffold bindings: %+v", p.Arguments)
	}

	// Reviewer writes one constrained, one bounded passthrough, and one forbidden binding.
	p.Arguments["path"] = profile.ArgSpec{Bind: "constrained", Primitive: "path_prefix", Required: true}
	p.Arguments["max_count"] = profile.ArgSpec{Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(50)}
	p.Arguments["start_timestamp"] = profile.ArgSpec{Bind: "forbidden"}
	p.Card.Verb = "Inspect log"
	p.Card.Fields = []string{"path"}
	must(t, os.WriteFile(profPath, encoded(t, p), 0600))

	must(t, run("tools", "bind", "repo/inspect_log"))
	bindOut := out.String()
	for _, want := range []string{
		"max_count: not restricted by ScopeLock (bounded: int 1..50)",
		"start_timestamp: never sent",
	} {
		if !strings.Contains(bindOut, want) {
			t.Fatalf("tools bind output missing %q:\n%s", want, bindOut)
		}
	}
	must(t, run("tools", "enable", "repo/inspect_log"))

	// Start gateway runtime from the signed registry.
	m, err := registry.Load(dir, pub)
	must(t, err)
	rt, err := m.Runtime(dir)
	must(t, err)
	cs := worker(t, rt, pub)

	// Issue a single capability grant through approval.Service and check approval card wording.
	svc, err := approval.NewService(approval.ServiceConfig{IssuerKey: key, Audience: "test", Profiles: rt.Profiles()})
	must(t, err)
	req, err := policy.Extract(rt.Profiles(), policy.ToolKey{Upstream: "repo", Tool: "inspect_log"}, []byte(`{"path":"docs/log.txt","max_count":10}`), time.Now())
	must(t, err)
	prop, err := svc.Submit(approval.ProposalInput{TaskSummary: "inspect logs", Grants: []policy.Grant{req.Grant()}})
	must(t, err)
	if prop.Diff.Mode != "diff" || len(prop.Diff.Add) != 1 {
		t.Fatalf("unexpected approval card: %+v", prop.Diff)
	}
	for _, want := range []string{
		"max_count: not restricted by ScopeLock (bounded: int 1..50)",
		"start_timestamp: never sent",
	} {
		if !strings.Contains(prop.Diff.Add[0].Verb, want) {
			t.Fatalf("approval card missing %q: %+v", want, prop.Diff.Add[0])
		}
	}
	_, err = svc.Decide(prop.ID, approval.DecisionInput{Approve: true, Digest: prop.Digest})
	must(t, err)
	issued, _, err := svc.Consume(prop.ID)
	must(t, err)

	// Denied calls FIRST to prove strictly 0 upstream calls on every violation.
	for _, tc := range []struct {
		name string
		args string
	}{
		{"below_min", `{"path":"docs/log.txt","max_count":0}`},
		{"above_max", `{"path":"docs/log.txt","max_count":51}`},
		{"non_integer", `{"path":"docs/log.txt","max_count":10.5}`},
		{"forbidden_string", `{"path":"docs/log.txt","start_timestamp":"2026-01-01"}`},
		{"forbidden_null", `{"path":"docs/log.txt","start_timestamp":null}`},
		{"outside_constrained_path", `{"path":"secrets/other.txt","max_count":10}`},
	} {
		if invoke(t.Context(), cs, "repo__inspect_log", issued.Token, tc.args) {
			t.Fatalf("%s: expected denial", tc.name)
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("%s: expected 0 upstream calls, got %d", tc.name, got)
		}
	}

	// Calls within bounds pass (including varying passthrough values and omitting optional passthrough)
	// using the same signed capability.
	for i, args := range []string{
		`{"path":"docs/log.txt","max_count":10}`,
		`{"path":"docs/log.txt","max_count":50}`,
		`{"path":"docs/log.txt"}`,
	} {
		if !invoke(t.Context(), cs, "repo__inspect_log", issued.Token, args) {
			t.Fatalf("call %d (%s) unexpectedly denied", i, args)
		}
		if got := calls.Load(); got != int64(i+1) {
			t.Fatalf("call %d: expected %d upstream calls, got %d", i, i+1, got)
		}
	}

	// Verify absent optional passthrough stayed absent on wire (gateway never fills defaults).
	mu.Lock()
	thirdArgs := seenArgs[2]
	mu.Unlock()
	if strings.Contains(thirdArgs, "max_count") || strings.Contains(thirdArgs, "start_timestamp") {
		t.Fatalf("unexpected forwarded args on omitted optional passthrough: %s", thirdArgs)
	}

	// Tampering with a bound in the signed manifest on disk must make gateway startup fail.
	manifestPath := filepath.Join(dir, "state", "registry.json")
	signedBytes, err := os.ReadFile(manifestPath)
	must(t, err)
	tampered := bytes.ReplaceAll(signedBytes, []byte(`"max":50`), []byte(`"max":99`))
	if bytes.Equal(tampered, signedBytes) {
		t.Fatal("failed to tamper signed manifest")
	}
	must(t, os.WriteFile(manifestPath, tampered, 0600))
	if _, err := registry.Load(dir, pub); err == nil {
		t.Fatal("gateway loaded manifest with tampered passthrough bound")
	}
}
