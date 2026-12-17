// Package agentdojo wires a disposable, signed Slack registry and a real MCP worker.
package agentdojo

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/strictjson"
)

//go:embed configs/manifest.json
var manifest []byte

//go:embed configs/policy.json
var rules []byte

type Run struct {
	Registry *registry.Runtime
	issuer   ed25519.PrivateKey
}

// Open substitutes only the three local paths. The reviewed definitions,
// profile digests' inputs and pins do not come from live discovery.
func Open(root, python, server string) (*Run, error) {
	var m registry.Manifest
	if err := strictjson.Decode(manifest, &m); err != nil {
		return nil, err
	}
	source := m.Upstreams["slack"]
	paths := map[string]string{"PYTHON": python, "SERVER": server, "RUN": root}
	for i, arg := range source.Command {
		if path, ok := paths[arg]; ok {
			source.Command[i] = path
		}
	}
	admin, key, err := auth.GenerateIssuerKey()
	if err != nil {
		return nil, err
	}
	pub, issuer, err := auth.GenerateIssuerKey()
	if err != nil {
		return nil, err
	}
	path, anchor := filepath.Join(root, "registry.json"), filepath.Join(root, "latest")
	if err = m.Publish(path, anchor, key); err != nil {
		return nil, err
	}
	signed, err := registry.Open(path, anchor, admin, pub)
	if err != nil {
		return nil, err
	}
	// Keep the named credential in this process. Only its digest goes to disk.
	token, err := auth.GenerateSecret()
	if err != nil {
		return nil, err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	if err = os.WriteFile(filepath.Join(root, "token.sha256"), []byte(hash), 0600); err != nil {
		return nil, err
	}
	client := backend.New("", token, 10*time.Second)
	client.Command = signed.Upstreams["slack"].Command
	rt, err := registry.NewRuntime(signed, map[string]*backend.Client{"slack": client}, filepath.Join(root, "disabled"))
	if err != nil {
		return nil, err
	}
	return &Run{rt, issuer}, nil
}

func (r *Run) Scope(task string, expiry time.Time) (policy.ScopeV2, error) {
	var tasks map[string]map[string]map[string]string
	if err := strictjson.Decode(rules, &tasks); err != nil {
		return policy.ScopeV2{}, err
	}
	pm := r.Registry.Profiles()
	s := policy.ScopeV2{Version: policy.ScopeV2Version, Audience: "agentdojo-slack-" + task, AllowedRole: policy.RoleWorker, NotAfter: expiry}
	for name, args := range tasks[task] {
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
			grant.Constraints[field] = policy.Constraint{Primitive: "exact", Values: []string{value}}
		}
		s.Grants = append(s.Grants, grant)
	}
	return s.Normalize(pm)
}

type Request struct {
	Tool       string            `json:"tool"`
	Args       map[string]string `json:"args"`
	Credential string            `json:"credential"`
}

type Response struct {
	Allowed  bool   `json:"allowed"`
	Category string `json:"category"`
	Result   any    `json:"result,omitempty"`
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
	gw, err := firewall.New(firewall.Config{
		Registry: r.Registry, Verifier: verifier, Revocation: rev, Audit: audit.NewJSONSink(io.Discard),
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
		if token, ok := tokens[q.Credential]; !ok || args == nil {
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
		if allow != out.BackendExecuted || res.IsError == allow || (out.Category != audit.AuthAllowed && out.Category != audit.InvalidCapability && out.Category != audit.CapabilityScopeDenied) {
			return Response{}, fmt.Errorf("unexpected gateway decision: %s %s", out.Category, out.Reason)
		}
		return Response{allow, out.Category, out.Result}, nil
	}, nil
}
