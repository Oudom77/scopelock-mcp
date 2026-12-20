package adapter

import (
	"context"
	"encoding/json"
	"errors"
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
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/toolcontract"
)

func TestAgentCeilings(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		name := "configured"
		if !enabled {
			name = "file absent"
		}
		t.Run(name, func(t *testing.T) {
			l, calls := setupAgentCeilings(t, enabled)
			root := l.register(t, "lead", "")
			register := func(id, parent, agent string) identity {
				t.Helper()
				var child identity
				l.request(t, "sessions", "", registration{Host: "opencode", ID: id, Parent: parent, Agent: agent, Title: "Web Agent"}, &child)
				return child
			}
			recon := register("recon-helper", "lead", "recon")
			web := register("web-helper", "lead", "web")
			unknown := register("unknown-helper", "lead", "other")
			blank := register("blank-helper", "lead", "")
			nested := register("nested-web-helper", "recon-helper", "web")
			nestedRecon := register("nested-recon-helper", "recon-helper", "recon")
			nmap := kaliCall("nmap_scan", a)
			gobuster := kaliCall("gobuster_scan", a)
			denied := func(who identity, in callInput, reason string) {
				t.Helper()
				before := calls.Load()
				proposals := len(l.svc.List())
				out := l.call(t, who, in, "denied")
				if out.Reason != reason || calls.Load() != before || len(l.svc.List()) != proposals {
					t.Fatalf("expected %s with zero upstream calls or proposals, got %+v", reason, out)
				}
			}
			execute := func(who identity, in callInput) {
				t.Helper()
				before := calls.Load()
				var out result
				l.request(t, "call", who.Token, in, &out)
				if out.Status != "ok" || calls.Load() != before+1 {
					t.Fatalf("expected one successful upstream call, got %+v", out)
				}
			}
			start := func(who identity, in callInput, kind string) result {
				t.Helper()
				before := calls.Load()
				p := l.call(t, who, in, "needs_approval")
				if p.Kind != kind || calls.Load() != before {
					t.Fatalf("expected %s proposal, got %+v", kind, p)
				}
				return p
			}
			approve := func(who identity, in callInput, p result) {
				t.Helper()
				_, err := l.svc.Decide(p.ID, approval.DecisionInput{Approve: true, Digest: p.Digest})
				check(t, err)
				in.ProposalID, in.Wait = p.ID, 3
				execute(who, in)
			}
			if !enabled {
				approve(unknown, nmap, start(unknown, nmap, "mission"))
				approve(recon, gobuster, start(recon, gobuster, "expand"))
				execute(web, nmap)
				return
			}

			denied(web, nmap, "outside_agent_ceiling")
			p := start(web, gobuster, "mission")
			var view proposalView
			l.request(t, "proposals/"+p.ID, "", nil, &view)
			if view.SessionTitle != "Web Agent (web)" || view.SessionID != web.ID {
				t.Fatalf("card missing requesting agent: %+v", view)
			}
			retry := gobuster
			retry.ProposalID = p.ID
			if again := start(web, retry, "mission"); again.ID != p.ID || again.Digest != p.Digest || len(l.svc.List()) != 1 {
				t.Fatalf("proposal retry created a different card: %+v", again)
			}
			denied(root, retry, "invalid_proposal")
			wrongArgs := kaliCall("gobuster_scan", b)
			wrongArgs.ProposalID = p.ID
			denied(web, wrongArgs, "invalid_proposal")

			pm := l.br.Verifier.Profiles()
			req, err := policy.Extract(pm, policy.ToolKey{Upstream: "kali", Tool: "nmap_scan"}, nmap.Args, time.Now())
			check(t, err)
			extraTool := view.ProposedScope.Clone()
			extraTool.Grants = append(extraTool.Grants, req.Grant())
			outsideRange := view.ProposedScope.Clone()
			outsideRange.Grants[0].Constraints["target"] = policy.Constraint{Primitive: "cidr", Values: []string{"192.168.56.0/24"}}
			for _, edit := range []policy.ScopeV2{extraTool, outsideRange} {
				if _, err := l.svc.Decide(p.ID, approval.DecisionInput{Digest: p.Digest, EditedScope: &edit}); !errors.Is(err, approval.ErrExceedsCeiling) {
					t.Fatalf("edit outside the agent ceiling: got %v", err)
				}
			}
			inCeiling := view.ProposedScope.Clone()
			inCeiling.Grants[0].Constraints["target"] = policy.Constraint{Primitive: "cidr", Values: []string{"192.168.56.110/32", "192.168.56.112/32"}}
			inCeiling.MaxDelegationDepth = approval.IntPtr(2)
			edited, err := l.svc.Decide(p.ID, approval.DecisionInput{Digest: p.Digest, EditedScope: &inCeiling})
			check(t, err)
			p.Digest = edited.Digest
			approve(web, gobuster, p)
			approve(recon, nmap, start(recon, nmap, "expand"))
			webExpansion := kaliCall("gobuster_scan", b)
			approve(web, webExpansion, start(web, webExpansion, "expand"))
			calls.Store(0)
			denied(recon, gobuster, "outside_agent_ceiling")
			denied(web, nmap, "outside_agent_ceiling")
			denied(nested, gobuster, "outside_agent_ceiling")
			denied(unknown, nmap, "unknown_agent")
			denied(blank, nmap, "unknown_agent")
			status, body, err := send(l.http, base+"sessions", secret, "", registration{Host: "opencode", ID: "recon-helper", Parent: "lead", Agent: "web"})
			check(t, err)
			if status != http.StatusConflict {
				t.Fatalf("agent change accepted: HTTP %d %s", status, body)
			}
			execute(recon, nmap)
			execute(web, gobuster)
			execute(nestedRecon, nmap)
			execute(register("blank-helper", "lead", "recon"), nmap)
		})
	}
}

func kaliCall(tool, target string) callInput {
	args, _ := json.Marshal(object{"target": target})
	return callInput{Tool: "kali__" + tool, Args: args}
}

// This upstream implements inert Kali-named tools to exercise the gateway
// without depending on external scanners or a running lab.
func setupAgentCeilings(t *testing.T, enabled bool) (*lab, *atomic.Int32) {
	t.Helper()
	dir := t.TempDir()
	calls := &atomic.Int32{}
	up := mcp.NewServer(&mcp.Implementation{Name: "test-kali", Version: "1"}, nil)
	const url = "http://127.0.0.1/mcp"
	m := registry.New()
	check(t, m.AddSource("kali", registry.Source{URL: url, AllowAnonymous: true}))
	for _, name := range []string{"nmap_scan", "server_health", "gobuster_scan", "fetch"} {
		tool := &mcp.Tool{Name: name, InputSchema: json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"}},"required":["target"],"additionalProperties":false}`)}
		up.AddTool(tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
		fp, err := toolcontract.Fingerprint(tool)
		check(t, err)
		p := profile.Profile{
			ProfileVersion: 1, Tool: profile.ToolRef{Upstream: "kali", Name: name}, Contract: fp, Effect: "read",
			Arguments: map[string]profile.ArgSpec{"target": {Bind: "constrained", Primitive: "cidr", Required: true}},
			Output:    profile.OutputSpec{MaxBytes: 1024}, Card: profile.CardSpec{Verb: name, Fields: []string{"target"}},
		}
		profileJSON, err := json.Marshal(p)
		check(t, err)
		check(t, m.Discover("kali", tool))
		check(t, m.Review("kali/"+name, profileJSON))
		check(t, m.Enable("kali/"+name))
	}
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up }, nil)
	tr := httptest.NewTestServer(t, mcpHandler).Client().Transport.(*http.Transport)
	client := backend.NewWithTransport(url, "", 5*time.Second, tr)
	client.Anonymous = true
	rt, err := registry.NewRuntime(m, map[string]*backend.Client{"kali": client}, "")
	check(t, err)
	pm := rt.Profiles()
	var rootGrants []policy.Grant
	for _, tool := range []string{"nmap_scan", "server_health", "gobuster_scan", "fetch"} {
		req, err := policy.Extract(pm, policy.ToolKey{Upstream: "kali", Tool: tool}, kaliCall(tool, a).Args, time.Now())
		check(t, err)
		grant := req.Grant()
		grant.Constraints["target"] = policy.Constraint{Primitive: "cidr", Values: []string{"192.168.56.0/24"}}
		rootGrants = append(rootGrants, grant)
	}
	write := func(path string, value any) {
		t.Helper()
		data, err := json.Marshal(value)
		check(t, err)
		check(t, os.WriteFile(path, data, 0o600))
	}
	rootPath := filepath.Join(dir, "root-policy.json")
	agentPath := filepath.Join(dir, "agent-ceilings.json")
	write(rootPath, approval.Ceiling{Audience: "test", Grants: rootGrants})
	if enabled {
		webGrants := (policy.ScopeV2{Grants: rootGrants[2:]}).Clone().Grants
		webGrants[0].Constraints["target"] = policy.Constraint{Primitive: "cidr", Values: []string{"192.168.56.0/25"}}
		write(agentPath, map[string][]policy.Grant{"recon": rootGrants[:2], "web": webGrants})
	}
	ceilings, err := approval.LoadAgentCeilings(agentPath, rootPath, pm)
	check(t, err)
	rootCeiling, err := approval.LoadCeilingFor(rootPath, pm)
	check(t, err)
	pub, priv, err := auth.GenerateIssuerKey()
	check(t, err)
	v, err := auth.NewVerifier(pub, "test", pm)
	check(t, err)
	reg, err := session.NewRegistry("", nil)
	check(t, err)
	rev, err := revocation.New("", nil)
	check(t, err)
	br, err := broker.New(v, reg, rev, time.Minute, nil)
	check(t, err)
	svc, err := approval.NewService(approval.ServiceConfig{IssuerKey: priv, Audience: "test", Profiles: pm, Ceiling: rootCeiling, Revocation: rev})
	check(t, err)
	app, err := approval.NewHTTPServer(approval.ServerConfig{Service: svc, GatewaySecret: "gateway", OperatorSecret: "operator"})
	check(t, err)
	ac, err := approval.NewClient("http://127.0.0.1", "gateway")
	check(t, err)
	ac.HTTPClient = httptest.NewTestServer(t, app.Handler()).Client()
	gw, err := firewall.New(firewall.Config{Registry: rt, Verifier: v, Broker: br, Revocation: rev, ApprovalClient: ac,
		Delegation: &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil)},
		Audit:      &audit.Recorder{}, OrchestratorToken: "orch"})
	check(t, err)
	h, err := NewWithAgentCeilings(t.Context(), gw, secret, ceilings)
	check(t, err)
	httpClient := httptest.NewTestServer(t, gw.HandlerWithAdapter(h)).Client()
	httpClient.Timeout = 5 * time.Second
	return &lab{http: httpClient, svc: svc, br: br}, calls
}
