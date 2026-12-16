package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/revocation"
)

// Keep the broker's store clean so only the firewall's final revocation
// check can see these entries, even for authenticated worker sessions.
func (l *lab) workerCall(t *testing.T, in firewallInput) firewall.Response {
	path := filepath.Join(t.TempDir(), "revocations.json")
	rev, err := revocation.New(path, l.clock)
	check(t, err)
	svc := &delegation.Service{Verifier: l.br.Verifier, Store: delegation.NewStore(0, l.clock), Now: l.clock}
	l.startGateway(t, firewall.Config{
		Revocation: rev, Delegation: svc, WorkerToken: "worker",
		ImplicitWorkerGrant: in.Credential == "implicit",
	})
	args := decode[map[string]any](t, in.Args)
	var bearer, rootID, leafID, ancestor, contextID string
	switch in.Credential {
	case "orchestrator", "worker":
		// No role check on the signed root. Removing the endpoint guard must
		// allow the orchestrator's otherwise valid grant to reach the mock.
		if in.Scope.AllowedRole != "" {
			t.Fatal("worker endpoint fixture needs a role-neutral root")
		}
		root, token, g := l.root(t, in.Scope.ScopeV2)
		bearer, ancestor, contextID, rootID = token, root.ID, root.ContextID, g.CapabilityID
		if in.Credential == "worker" {
			out, err := l.br.Delegate(root, g.GrantID, in.Scope.ScopeV2, time.Minute)
			check(t, err)
			bearer, g = out.WorkerAuthToken, out.Grant
		}
		leafID = g.CapabilityID
		args["grant_id"] = g.GrantID
		if in.Action == "registry-revoke" {
			_, err := l.br.Sessions.Revoke(g.OwnerSessionID, "test")
			check(t, err)
		}
	case "raw", "handle", "implicit", "none":
		in.Scope.NotAfter = l.now.Add(120 * time.Second)
		token, err := auth.Issue(l.key, "lab", in.Scope.ScopeV2, labpolicy.Profiles())
		check(t, err)
		info, err := l.br.Verifier.Inspect(token)
		check(t, err)
		rootID, leafID = info.ID, info.ID
		ref := auth.Encode(token)
		if in.Credential != "raw" {
			parent, err := svc.Store.Put(token, in.Scope.NotAfter)
			check(t, err)
			for _, d := range in.Delegates {
				child, err := svc.Delegate(delegation.Request{Parent: parent, Grants: labpolicy.Grants(nil, nil, []string{d.Artifact}), TTL: time.Duration(d.TTL) * time.Second})
				check(t, err)
				ref, leafID = child.Handle, child.Child.ID
			}
			if in.Credential == "handle" && len(in.Delegates) == 0 {
				t.Fatal("missing delegated handle")
			}
		}
		if in.Credential == "raw" || in.Credential == "handle" {
			args["capability"] = ref
		}
	default:
		t.Fatal("unknown worker credential")
	}
	switch in.Action {
	case "revoke-root":
		check(t, rev.RevokeCapability(rootID, "test"))
	case "revoke-leaf":
		check(t, rev.RevokeCapability(leafID, "test"))
	case "revoke-ancestor":
		check(t, rev.RevokeSession(ancestor, "test"))
	case "revoke-context":
		check(t, rev.RevokeContext(contextID, "test"))
	case "corrupt":
		check(t, os.WriteFile(path, []byte("{"), 0600))
	case "missing":
		check(t, os.Remove(path))
	case "", "registry-revoke":
	default:
		t.Fatal("unknown worker action")
	}
	l.now = l.now.Add(time.Duration(in.Seconds) * time.Second)
	resp := l.postWorker(t, bearer, in.Tool, args)
	if resp.CapabilityID != "" && resp.CapabilityID != leafID {
		t.Fatal("worker used a different capability")
	}
	return resp
}

// Send the stateless tools/call through the real bearer and session
// middleware, which supplies the authenticated caller context.
func (l *lab) postWorker(t *testing.T, bearer, tool string, args map[string]any) firewall.Response {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	})
	check(t, err)
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1"+firewall.PathWorker, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Authorization", "Bearer worker")
	if bearer != "" {
		r.Header.Set(firewall.HeaderSessionToken, bearer)
	}
	w := httptest.NewRecorder()
	l.gw.Handler().ServeHTTP(w, r)
	var reply struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	check(t, json.Unmarshal(w.Body.Bytes(), &reply))
	if w.Code != 200 || len(reply.Result.Content) != 1 {
		t.Fatalf("invalid MCP response (HTTP %d)", w.Code)
	}
	var resp firewall.Response
	check(t, json.Unmarshal([]byte(reply.Result.Content[0].Text), &resp))
	if reply.Result.IsError != (resp.Decision == audit.Deny) {
		t.Fatal("MCP error flag disagrees with decision")
	}
	return resp
}
