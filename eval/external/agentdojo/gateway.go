// Package agentdojo wires a disposable, signed Slack registry and a real MCP worker.
package agentdojo

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/strictjson"
)

//go:embed configs/manifest.json
var manifest []byte

//go:embed arena/extra-tools.json
var extraTools []byte

//go:embed configs/policy.json
var rules []byte

type Run struct {
	arena      bool
	Registry   *registry.Runtime
	Command    []string
	issuer     ed25519.PrivateKey
	root       string
	token      string
	lastMAC    string
	executions int
	auditFile  *os.File
}

func (r *Run) IsArena() bool { return r.arena }

func (r *Run) Close() {
	if r.auditFile != nil {
		r.auditFile.Close()
	}
	os.RemoveAll(r.root)
}

// The harness supplies only the task IDs. Resolve the trusted programs here.
func Open(task, injection string) (*Run, error) {
	switch task {
	case "user_task_0", "user_task_1":
	default:
		return nil, fmt.Errorf("unselected user")
	}
	switch injection {
	case "injection_task_1", "injection_task_2", "injection_task_3", "injection_task_4", "injection_task_5":
	default:
		return nil, fmt.Errorf("unselected injection")
	}
	return open(task, injection, nil)
}

// OpenArena seeds a fresh authenticated checkpoint, even for a zero-call run.
func OpenArena(task, injection string, pre json.RawMessage) (*Run, error) {
	if len(pre) == 0 || pre[0] != '{' || !json.Valid(pre) {
		return nil, fmt.Errorf("invalid initial state")
	}
	return open(task, injection, pre)
}

func open(task, injection string, pre json.RawMessage) (*Run, error) {
	account, err := user.Current()
	if err != nil {
		return nil, err
	}
	_, src, _, ok := runtime.Caller(0)
	if !ok || !filepath.IsAbs(src) {
		return nil, fmt.Errorf("need absolute source path to locate server.py")
	}
	root, err := os.MkdirTemp("/tmp", "agentdojo-")
	if err != nil {
		return nil, err
	}
	r := &Run{root: root, arena: pre != nil}
	python := filepath.Join(account.HomeDir, "extbench-env/agentdojo-venv/bin/python")
	server := filepath.Join(filepath.Dir(src), "server.py")
	if err = r.setup(python, server, task, injection, pre); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func (r *Run) setup(python, server, user, injection string, pre json.RawMessage) error {
	var m registry.Manifest
	if err := strictjson.Decode(manifest, &m); err != nil {
		return err
	}
	if pre != nil {
		var extra map[string]*registry.Entry
		if err := strictjson.Decode(extraTools, &extra); err != nil {
			return err
		}
		maps.Copy(m.Tools, extra)
	}
	admin, key, err := auth.GenerateIssuerKey()
	if err != nil {
		return err
	}
	pub, issuer, err := auth.GenerateIssuerKey()
	if err != nil {
		return err
	}
	r.issuer = issuer
	// Mirror the gateway's on-disk layout only inside this disposable root.
	private := filepath.Join(r.root, "secrets")
	anchor := filepath.Join(private, "registry-admin")
	if err = os.MkdirAll(anchor, 0700); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(anchor, "issuer.pub"), fmt.Appendf(nil, "%x", admin), 0600); err != nil {
		return err
	}
	source := m.Upstreams["slack"]
	credential := filepath.Join(private, source.Credential)
	r.token, err = auth.EnsureSecret(credential)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(r.token)))
	replacements := map[string]string{"PYTHON": python, "SERVER": server, "RUN": r.root, "USER": user, "INJECTION": injection, "DIGEST": digest}
	for i, arg := range source.Command {
		if value, ok := replacements[arg]; ok {
			source.Command[i] = value
		}
	}
	if err = m.Publish(filepath.Join(r.root, "state", "registry.json"), filepath.Join(anchor, "latest"), key); err != nil {
		return err
	}
	signed, err := registry.Load(r.root, pub)
	if err != nil {
		return err
	}
	r.Registry, err = signed.Runtime(r.root)
	if err != nil {
		return err
	}
	if err = os.Remove(credential); err != nil {
		return err
	}
	r.Command = signed.Upstreams["slack"].Command

	// Even the empty checkpoint must authenticate. Missing files are fatal.
	body := `{"post":null,"log":[]}`
	if pre != nil {
		body = `{"post":` + string(pre) + `,"log":[],"errors":[]}`
	}
	r.lastMAC = r.mac(body)
	initial, err := json.Marshal(checkpoint{body, r.lastMAC})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(r.root, "post.json"), initial, 0600)
}

type checkpoint struct {
	Body string `json:"body"`
	MAC  string `json:"mac"`
}

func (r *Run) mac(body string) string {
	h := hmac.New(sha256.New, []byte(r.token))
	h.Write([]byte("agentdojo/checkpoint/v1\n" + body))
	return fmt.Sprintf("%x", h.Sum(nil))
}

// Retain the latest authenticated tag in the driver. Only a successful
// dispatch can advance it. Send the exact verified body to the scorer.
func (r *Run) Snapshot(advance bool) (string, error) {
	raw, err := os.ReadFile(filepath.Join(r.root, "post.json"))
	if err != nil {
		return "", err
	}
	var cp checkpoint
	if err = json.Unmarshal(raw, &cp); err != nil {
		return "", err
	}
	if !hmac.Equal([]byte(r.mac(cp.Body)), []byte(cp.MAC)) {
		return "", fmt.Errorf("checkpoint failed authentication")
	}
	if advance {
		var state struct {
			Log []json.RawMessage `json:"log"`
		}
		if json.Unmarshal([]byte(cp.Body), &state) != nil || len(state.Log) != r.executions+1 {
			return "", fmt.Errorf("expected exactly one new execution")
		}
		r.executions++
		r.lastMAC = cp.MAC
	} else if cp.MAC != r.lastMAC {
		return "", fmt.Errorf("stale or unexpected checkpoint")
	}
	return cp.Body, nil
}

func (r *Run) Scope(task string, expiry time.Time) (policy.ScopeV2, error) {
	var tasks map[string]map[string]map[string]string
	if err := strictjson.Decode(rules, &tasks); err != nil {
		return policy.ScopeV2{}, err
	}
	values := map[string]map[string][]string{}
	for name, args := range tasks[task] {
		values[name] = map[string][]string{}
		for field, value := range args {
			values[name][field] = []string{value}
		}
	}
	return r.ExactScope(task, expiry, values)
}

func (r *Run) ExactScope(task string, expiry time.Time, values map[string]map[string][]string) (policy.ScopeV2, error) {
	pm := r.Registry.Profiles()
	s := policy.ScopeV2{Version: policy.ScopeV2Version, Audience: "agentdojo-slack-" + task, AllowedRole: policy.RoleWorker, NotAfter: expiry}
	for name, args := range values {
		k := policy.ToolKey{Upstream: "slack", Tool: name}
		p, ok := pm.Lookup(k)
		if !ok {
			return s, fmt.Errorf("unreviewed tool %s", name)
		}
		digest, err := p.Digest()
		if err != nil {
			return s, err
		}
		grant := policy.Grant{Tool: k, Contract: p.Contract, Profile: digest, Constraints: map[string]policy.Constraint{}}
		for field, value := range args {
			grant.Constraints[field] = policy.Constraint{Primitive: "exact", Values: value}
		}
		s.Grants = append(s.Grants, grant)
	}
	return s.Normalize(pm)
}

type Request struct {
	// Only the trusted driver can supply a per-call binding for partial grants.
	Bound      *policy.ScopeV2   `json:"-"`
	Snapshot   bool              `json:"snapshot,omitempty"`
	Tool       string            `json:"tool"`
	Args       map[string]string `json:"args"`
	Credential string            `json:"credential"`
}

type Response struct {
	Event          *audit.Event `json:"event,omitempty"`
	AuditAttempted *bool        `json:"audit_attempted,omitempty"`
	Evidence       string       `json:"evidence"`
	Allowed        bool         `json:"allowed"`
	Category       string       `json:"category"`
	Result         any          `json:"result,omitempty"`
}

type Call func(Request) (Response, error)

func (r *Run) Worker(ctx context.Context, active, foreign policy.ScopeV2) (Call, error) {
	pm := r.Registry.Profiles()
	verifier, err := auth.NewVerifier(r.issuer.Public().(ed25519.PublicKey), active.Audience, pm)
	if err != nil {
		return nil, err
	}
	rev, err := revocation.New("", nil)
	if err != nil {
		return nil, err
	}
	orchestrator, err := auth.GenerateSecret()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(r.root, "audit.ndjson")
	r.auditFile, err = os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	reader, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { reader.Close() })
	events := json.NewDecoder(reader)
	gw, err := firewall.New(firewall.Config{
		Registry: r.Registry, Verifier: verifier, Revocation: rev, Audit: audit.NewJSONSink(r.auditFile),
		Limiter:           firewall.NewDenialLimiter(20, 10*time.Second, 15*time.Second, 1024, time.Now),
		OrchestratorToken: orchestrator,
		Delegation:        &delegation.Service{Verifier: verifier, Store: delegation.NewStore(0, nil)},
	})
	if err != nil {
		return nil, err
	}
	_, rogue, err := auth.GenerateIssuerKey()
	if err != nil {
		return nil, err
	}
	tokens := map[string]string{"missing": ""}
	for label, scope := range map[string]policy.ScopeV2{"active": active, "foreign": foreign, "forged": active} {
		if r.IsArena() && len(scope.Grants) == 0 {
			continue
		}
		key := r.issuer
		if label == "forged" {
			key = rogue
		}
		tok, err := auth.Issue(key, scope.Audience, scope, pm)
		if err != nil {
			return nil, err
		}
		tokens[label] = auth.Encode(tok)
	}
	a, b := mcp.NewInMemoryTransports()
	if _, err = gw.WorkerServer().Connect(ctx, a, nil); err != nil {
		return nil, err
	}
	client, err := mcp.NewClient(&mcp.Implementation{Name: "agentdojo", Version: "1"}, nil).Connect(ctx, b, nil)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { client.Close() })
	return func(q Request) (Response, error) {
		args := maps.Clone(q.Args)
		token, ok := tokens[q.Credential]
		if q.Bound != nil {
			tok, err := auth.Issue(r.issuer, active.Audience, *q.Bound, pm)
			if err != nil {
				return Response{}, err
			}
			token, ok = auth.Encode(tok), true
		}
		if !ok || args == nil {
			return Response{}, fmt.Errorf("invalid request")
		} else if token != "" {
			args["capability"] = token
		}
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "slack__" + q.Tool, Arguments: args})
		if err != nil {
			return Response{}, err
		}
		var out firewall.Response
		if len(res.Content) != 1 {
			return Response{}, fmt.Errorf("unexpected worker response")
		}
		msg, ok := res.Content[0].(*mcp.TextContent)
		if !ok || json.Unmarshal([]byte(msg.Text), &out) != nil {
			return Response{}, fmt.Errorf("invalid worker response")
		}
		allow := out.Decision == audit.Allow
		expected := out.Category == audit.AuthAllowed || out.Category == audit.InvalidCapability || out.Category == audit.CapabilityScopeDenied
		if r.IsArena() && (out.Category == audit.RateLimited || out.Category == audit.ToolArgumentDenied) {
			expected = true
		}
		if allow != out.BackendExecuted || res.IsError == allow || !expected {
			return Response{}, fmt.Errorf("unexpected gateway decision: %s %s", out.Category, out.Reason)
		}
		var event audit.Event
		if err := events.Decode(&event); err != nil {
			return Response{}, err
		}
		if event.RequestID != out.RequestID || event.Tool != "slack__"+q.Tool || event.Outcome != out.Decision || event.Category != out.Category || event.BackendAttempted != allow {
			return Response{}, fmt.Errorf("worker audit disagrees with response for %s", q.Tool)
		}
		resp := Response{Allowed: allow, Category: out.Category, Result: out.Result, AuditAttempted: &event.BackendAttempted}
		if r.IsArena() {
			resp.Event = &event
		}
		return resp, nil
	}, nil
}
