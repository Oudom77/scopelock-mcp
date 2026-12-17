// Test the real admin CLI, signed registry, worker MCP server and host adapter.
// The only subprocess transport is stdio. Like internal/conformance, we link
// the non-importable launcher as a test file to exercise its actual env builder.
package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

const (
	op      = "github/get_file_contents"
	public  = "github__get_file_contents"
	config  = "configs/tools/github/"
	callLog = "state/github-calls.jsonl"
	sha     = "abcdef0123456789abcdef0123456789abcdef01"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	check(t, err)
	return b
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	check(t, err)
	return b
}

type canary string

func (s canary) grep(t *testing.T, surface string, data []byte) {
	t.Helper()
	if bytes.Contains(data, []byte(s)) {
		t.Fatalf("fixture credential leaked into %s", surface)
	}
}

func TestGitHub(t *testing.T) {
	root := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(root, "bin")+"/", "./cmd/scopelock-admin", "./cmd/mock-github-server")
	build.Dir = "../.."
	build.Env = append(os.Environ(), "GOPROXY=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	src, err := filepath.Abs("../../" + config)
	check(t, err)
	t.Chdir(root)
	token, err := auth.EnsureSecret("secrets/github.secret")
	check(t, err)
	secret := canary(token)
	admin := func(args ...string) {
		t.Helper()
		cmd := exec.Command("./bin/scopelock-admin", args...)
		secret.grep(t, "admin arguments", encode(t, cmd.Args))
		out, err := cmd.CombinedOutput()
		secret.grep(t, "admin output", out)
		if err != nil {
			t.Fatalf("admin %v: %v %s", args, err, out)
		}
	}
	admin("keygen")
	admin("upstream", "add", "github", "--stdio", "./bin/mock-github-server --log "+callLog, "--credential", "github.secret")
	for _, bad := range []string{"", strings.Repeat("X", 64)} {
		cmd := exec.Command("./bin/mock-github-server")
		cmd.Env = []string{"MCP_TOKEN=" + bad}
		out, err := cmd.CombinedOutput()
		secret.grep(t, "authentication diagnostics", out)
		if err == nil || !bytes.Contains(out, []byte("authentication failed")) {
			t.Fatal("missing or incorrect credential was not rejected")
		}
	}
	admin("tools", "discover", "github")
	pub, err := auth.LoadPublicKey("secrets/issuer.pub")
	check(t, err)
	load := func() *registry.Manifest {
		t.Helper()
		m, err := registry.Load(".", pub)
		check(t, err)
		return m
	}
	discovered := load()
	if len(discovered.Tools) != 4 {
		t.Fatal("incomplete discovery")
	}
	quarantine, err := discovered.Runtime(".")
	check(t, err)
	visible, err := quarantine.Tools(t.Context())
	check(t, err)
	if len(visible) != 0 {
		t.Fatal("discovery exposed tools before review")
	}
	for name, entry := range discovered.Tools {
		_, routed := quarantine.Resolve("github__" + entry.Definition.Name)
		if routed || entry.State != registry.Quarantined || entry.Profile != nil {
			t.Fatalf("%s escaped quarantine", name)
		}
	}
	admin("tools", "review", op)
	for _, file := range []string{"get_file_contents.json", "policy.json"} {
		check(t, os.WriteFile(config+file, read(t, filepath.Join(src, file)), 0600))
	}
	admin("tools", "bind", op)
	if load().Tools[op].State != registry.Reviewed {
		t.Fatal("expected reviewed profile before enable")
	}
	admin("tools", "enable", op)
	admin("tools", "list")
	m := load()
	var snapshot registry.Manifest
	check(t, json.Unmarshal(read(t, filepath.Join(src, "manifest.json")), &snapshot))
	if !bytes.Equal(encode(t, m), encode(t, snapshot)) {
		t.Fatal("signed manifest differs from the reviewed fixture snapshot")
	}
	for name, entry := range m.Tools {
		if name != op && (entry.State != registry.Quarantined || entry.Profile != nil || entry.Previewed) {
			t.Fatalf("unexpected review or enablement of %s", name)
		}
	}
	admin("issue", "--policy", config+"policy.json")
	if len(read(t, callLog)) != 0 {
		t.Fatal("onboarding invoked a tool")
	}

	rt, err := m.Runtime(".")
	check(t, err)
	pm := rt.Profiles()
	ceiling, err := approval.LoadCeilingFor(config+"policy.json", pm)
	check(t, err)
	key, err := auth.LoadPrivateKey("secrets/issuer.key")
	check(t, err)
	v, err := auth.NewVerifier(pub, ceiling.Audience, pm)
	check(t, err)
	sessions, err := session.NewRegistry("", nil)
	check(t, err)
	rev, err := revocation.New("", nil)
	check(t, err)
	br, err := broker.New(v, sessions, rev, time.Minute, nil)
	check(t, err)
	svc, err := approval.NewService(approval.ServiceConfig{IssuerKey: key, Profiles: pm, Audience: ceiling.Audience, Ceiling: ceiling, Revocation: rev})
	check(t, err)
	server, err := approval.NewHTTPServer(approval.ServerConfig{Service: svc, GatewaySecret: "gateway", OperatorSecret: "operator"})
	check(t, err)
	client, err := approval.NewClient("http://127.0.0.1", "gateway")
	check(t, err)
	client.HTTPClient = httptest.NewTestServer(t, server.Handler()).Client()
	var events bytes.Buffer
	gw, err := firewall.New(firewall.Config{
		Registry: rt, Verifier: v, Audit: audit.NewJSONSink(&events), OrchestratorToken: "orch",
		Broker: br, Revocation: rev, ApprovalClient: client,
		Delegation: &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)},
	})
	check(t, err)

	t.Run("worker", func(t *testing.T) { exerciseWorker(t, gw, secret) })
	t.Run("approval", func(t *testing.T) { exerciseHost(t, gw, svc, secret, m.Tools[op].Profile) })
	t.Run("searchCannotBind", func(t *testing.T) { rejectSearch(t, discovered) })
	t.Run("credentialIsolation", func(t *testing.T) {
		addrs, err := resolveAddresses(".")
		check(t, err)
		secret.grep(t, "agent environment", encode(t, filteredEnvForOpenCode(os.Environ(), root, addrs)))
		secret.grep(t, "agent argv", encode(t, buildOpenCodeArgs(nil)))
		secret.grep(t, "registry and upstream argv", read(t, "state/registry.json"))
		secret.grep(t, "gateway audit log", events.Bytes())
		secret.grep(t, "upstream calls", read(t, callLog))
	})
}

// Even a complete generic binding for the search arguments must fail on
// this pinned schema. Literal equality cannot interpret query qualifiers.
func rejectSearch(t *testing.T, m *registry.Manifest) {
	const search = "github/search_code"
	var preview bytes.Buffer
	check(t, registry.Preview(&preview, "github", m.Tools[search].Definition))
	var doc struct{ Scaffold profile.Profile }
	check(t, json.Unmarshal(preview.Bytes(), &doc))
	p := doc.Scaffold
	p.Arguments["query"] = profile.ArgSpec{Bind: "constrained", Primitive: "exact", Required: true}
	for _, field := range []string{"page", "perPage"} {
		p.Arguments[field] = profile.ArgSpec{Bind: "constrained", Primitive: "int_set", Type: "int", Required: true}
	}
	if err := m.Review(search, encode(t, p)); err == nil || !strings.Contains(err.Error(), "unsupported inputSchema keyword \"maximum\"") {
		t.Fatalf("expected pagination schema to block generic binding, got %v", err)
	}
	if m.Enable(search) == nil || m.Tools[search].State != registry.Quarantined {
		t.Fatal("search escaped quarantine")
	}
}

type args = map[string]any

func fileArgs() args {
	return args{"owner": "acme", "repo": "site", "path": "docs/README.md", "ref": "refs/heads/main"}
}

func exerciseWorker(t *testing.T, gw *firewall.Gateway, secret canary) {
	a, b := mcp.NewInMemoryTransports()
	_, err := gw.WorkerServer().Connect(t.Context(), a, nil)
	check(t, err)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "1"}, nil).Connect(t.Context(), b, nil)
	check(t, err)
	defer cs.Close()
	list, err := cs.ListTools(t.Context(), nil)
	check(t, err)
	secret.grep(t, "model tool catalog", encode(t, list))
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{public, "inspect_capability"}) {
		t.Fatalf("unexpected worker tools %v", names)
	}
	capability := strings.TrimSpace(string(read(t, "state/task.cap")))
	run := func(label, tool string, in args, category, body string) {
		t.Run(label, func(t *testing.T) {
			before := read(t, callLog)
			envelope := maps.Clone(in)
			envelope["capability"] = capability
			params := &mcp.CallToolParams{Name: tool, Arguments: envelope}
			secret.grep(t, "worker arguments", encode(t, params))
			result, err := cs.CallTool(t.Context(), params)
			check(t, err)
			secret.grep(t, "worker result", encode(t, result))
			after := read(t, callLog)
			secret.grep(t, "upstream arguments", after)
			allow := category == audit.AuthAllowed
			if !allow && !bytes.Equal(before, after) {
				t.Fatal("denied call reached the upstream")
			}
			if len(result.Content) != 1 {
				t.Fatal("expected one worker response")
			}
			content, ok := result.Content[0].(*mcp.TextContent)
			if !ok {
				t.Fatal("expected a text response")
			}
			var resp firewall.Response
			check(t, json.Unmarshal([]byte(content.Text), &resp))
			if resp.Category != category || resp.BackendExecuted != allow || result.IsError == allow || (resp.Decision == audit.Allow) != allow {
				t.Fatalf("expected %s, got %+v", category, resp)
			}
			if !allow {
				return
			}
			if !reflect.DeepEqual(resp.Result, []any{body}) {
				t.Fatalf("unexpected fixture response %v", resp.Result)
			}
			want := maps.Clone(in)
			for _, k := range []string{"owner", "repo"} {
				want[k] = strings.ToLower(want[k].(string))
			}
			if strings.EqualFold(want["ref"].(string), sha) {
				want["ref"] = sha
			}
			line := append(encode(t, args{"name": "get_file_contents", "arguments": want}), '\n')
			if !bytes.Equal(after, append(before, line...)) {
				t.Fatal("expected exactly one canonical upstream call")
			}
		})
	}
	change := func(field string, value any) args {
		a := fileArgs()
		a[field] = value
		return a
	}
	run("main", public, fileArgs(), audit.AuthAllowed, "Site documentation")
	mixed := change("owner", "AcMe")
	mixed["repo"] = "SiTe"
	run("case", public, mixed, audit.AuthAllowed, "Site documentation")
	run("nested", public, change("path", "docs/guide/start.md"), audit.AuthAllowed, "Getting started")
	run("tag", public, change("ref", "refs/tags/v1"), audit.AuthAllowed, "Version one")
	run("sha", public, change("ref", strings.ToUpper(sha)), audit.AuthAllowed, "Pinned revision")
	swapped := change("owner", "site")
	swapped["repo"] = "acme"
	run("swapped", public, swapped, audit.CapabilityScopeDenied, "")
	combined := change("owner", "acme/site")
	delete(combined, "repo")
	run("combined", public, combined, audit.ToolArgumentDenied, "")
	for field, values := range map[string][]string{
		"owner": {"other", "site"},
		"repo":  {"other", "acme"},
		"path":  {"", "private/plan.md", "docs-old/README.md", "Docs/README.md"},
		"ref":   {"refs/heads/x", "refs/tags/main", "refs/heads/v1", "refs/tags/v2", strings.Repeat("0", 40)},
	} {
		for _, v := range values {
			run("scope/"+field+"="+v, public, change(field, v), audit.CapabilityScopeDenied, "")
		}
	}
	for field, values := range map[string][]any{
		"owner": {"acme/site", "acme/", ".", "", nil},
		"repo":  {"acme/site", "site.git", "..", "*", nil},
		"path": {
			"..", "docs/../private/plan.md", "docs//file", "docs/./file", "docs/%2e%2e/file",
			`docs\..\file`, "/etc/passwd", "docs/", "docs/README.md/", "docs/．．/file",
			"docs/∕file", "docs/README.md\x00", "docs/ file", nil,
		},
		"ref": {
			"main", "v1", "default", "", nil, "../", "refs/heads/../x", "@{1}",
			"refs/heads/x@{1}", "a..b", "refs/heads/a..b", sha[:39],
		},
		"sha": {sha},
	} {
		for _, v := range values {
			run("invalid/"+field+"="+string(encode(t, v)), public, change(field, v), audit.ToolArgumentDenied, "")
		}
	}
	for _, k := range []string{"owner", "repo", "path", "ref"} {
		a := fileArgs()
		delete(a, k)
		run("missing/"+k, public, a, audit.ToolArgumentDenied, "")
	}
	run("qualified search", "github__search_code", args{"query": "repo:acme/site docs"}, audit.UnknownTool, "")
	for tool, in := range map[string]args{
		"search_code":           {"query": "repo:acme/site OR repo:acme/other"},
		"create_or_update_file": {"owner": "acme", "repo": "site", "branch": "main", "path": "docs/README.md", "content": "test", "message": "test"},
		"push_files":            {"owner": "acme", "repo": "site", "branch": "main", "message": "test", "files": []args{{"path": "docs/README.md", "content": "test"}}},
	} {
		run("quarantined/"+tool, "github__"+tool, in, audit.UnknownTool, "")
		run("unqualified/"+tool, tool, in, audit.UnknownTool, "")
	}
	run("recovery", public, fileArgs(), audit.AuthAllowed, "Site documentation")
}

// Drive the host-visible catalog, proposal and model result with no LLM.
func exerciseHost(t *testing.T, gw *firewall.Gateway, svc *approval.Service, secret canary, p *profile.Profile) {
	h, err := adapter.New(t.Context(), gw, "adapter")
	check(t, err)
	var who struct {
		Token string `json:"session_token"`
	}
	request := func(method, path string, in, out any) {
		t.Helper()
		data := encode(t, in)
		secret.grep(t, "host arguments", data)
		req := httptest.NewRequestWithContext(t.Context(), method, "/adapter/v1/"+path, bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer adapter")
		req.Header.Set(firewall.HeaderSessionToken, who.Token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		secret.grep(t, "host response and model context", w.Body.Bytes())
		if w.Code != 200 {
			t.Fatalf("%s returned %d: %s", path, w.Code, w.Body.String())
		}
		check(t, json.Unmarshal(w.Body.Bytes(), out))
	}
	before := read(t, callLog)
	var list mcp.ListToolsResult
	request("GET", "tools", nil, &list)
	if len(list.Tools) != 1 || list.Tools[0].Name != public {
		t.Fatal("unexpected adapter catalog")
	}
	request("POST", "sessions", args{"host": "opencode", "host_session_id": "fixture"}, &who)
	in := args{"tool": public, "args": fileArgs()}
	var res struct {
		Status, Digest string
		ID             string `json:"proposal_id"`
		Diff           approval.Card
		Result         json.RawMessage
	}
	request("POST", "call", in, &res)
	want := approval.GrantView{Op: op, Verb: p.Card.Verb}
	for _, field := range p.Card.Fields {
		value := map[string]string{"repo": "acme/site", "path": "docs/README.md", "ref": "refs/heads/main"}[field]
		want.Fields = append(want.Fields, approval.FieldView{Field: field, Primitive: p.ConstrainedFields()[field], Display: []string{value}})
	}
	if res.Status != "needs_approval" || res.Diff.Mode != "diff" || !reflect.DeepEqual(res.Diff.Add, []approval.GrantView{want}) {
		t.Fatalf("unexpected approval card %+v", res.Diff)
	}
	if !bytes.Equal(read(t, callLog), before) {
		t.Fatal("dispatched before approval")
	}
	_, err = svc.Decide(res.ID, approval.DecisionInput{Approve: true, Digest: res.Digest})
	check(t, err)
	in["proposal_id"], in["wait_s"] = res.ID, 5
	request("POST", "call", in, &res)
	after := read(t, callLog)
	if res.Status != "ok" || !bytes.Contains(res.Result, []byte("Site documentation")) || bytes.Count(after, []byte("\n")) != bytes.Count(before, []byte("\n"))+1 {
		t.Fatal("expected one successful host read")
	}
	outside := fileArgs()
	outside["repo"] = "other"
	var denied struct{ Status, Reason string }
	request("POST", "call", args{"tool": public, "args": outside}, &denied)
	if denied.Status != "denied" || denied.Reason != "outside_ceiling" || !bytes.Equal(after, read(t, callLog)) {
		t.Fatalf("expected denial without dispatch, got %+v", denied)
	}
}
