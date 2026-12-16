package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"scopelock-mcp/internal/adapter"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/firewall"
)

type call struct {
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args"`
	ID   string          `json:"proposal_id,omitempty"`
	Wait int             `json:"wait_s,omitempty"`
}

type response struct {
	Status, Kind, Reason string
	ID                   string `json:"proposal_id"`
	Diff                 json.RawMessage
}

type identity struct {
	Token   string `json:"session_token"`
	Context string `json:"context_id"`
}

func runAdapter(t *testing.T, raw json.RawMessage) outcome {
	in := decode[struct {
		Initial call
		Edit    *approval.DecisionInput
		Request call
		Depth   int
		Action  string
		Granted []string
	}](t, raw)
	l := newLab(t)
	svc := l.service(t, reviewCeiling())
	server, err := approval.NewHTTPServer(approval.ServerConfig{Service: svc, GatewaySecret: "submit", OperatorSecret: "operator"})
	check(t, err)
	client, err := approval.NewClient("http://127.0.0.1", "submit")
	check(t, err)
	client.HTTPClient = httptest.NewTestServer(t, server.Handler()).Client()
	l.gateway(t, client)
	handler, err := adapter.New(t.Context(), l.gw, "adapter")
	check(t, err)
	request := func(path, token string, body, out any) {
		t.Helper()
		data, err := json.Marshal(body)
		check(t, err)
		method := "POST"
		if body == nil {
			method = "GET"
		}
		r := httptest.NewRequestWithContext(t.Context(), method, "/adapter/v1/"+path, bytes.NewReader(data))
		r.Header.Set("Authorization", "Bearer adapter")
		r.Header.Set(firewall.HeaderSessionToken, token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: HTTP %d %s", path, w.Code, w.Body)
		}
		if out != nil {
			check(t, json.Unmarshal(w.Body.Bytes(), out))
		}
	}
	register := func(id, parent string) identity {
		var who identity
		request("sessions", "", map[string]string{"host": "opencode", "host_session_id": id, "parent_host_session_id": parent}, &who)
		return who
	}
	invoke := func(who identity, c call) response {
		var res response
		request("call", who.Token, c, &res)
		return res
	}
	decide := func(who identity, c call, p response, dec approval.DecisionInput) response {
		if p.Status != "needs_approval" || p.ID == "" {
			t.Fatalf("missing proposal: %s %s", p.Status, p.Reason)
		}
		_, err := svc.Decide(p.ID, dec)
		check(t, err)
		c.ID, c.Wait = p.ID, 5
		return invoke(who, c)
	}
	root := register("s0", "")
	caller := root
	for i := range in.Depth {
		caller = register(fmt.Sprintf("s%d", i+1), fmt.Sprintf("s%d", i))
	}
	approve := approval.DecisionInput{Approve: true}
	if in.Initial.Tool != "" {
		dec := approve
		if in.Edit != nil {
			dec = *in.Edit
		}
		p := invoke(root, in.Initial)
		if p.Kind != "mission" {
			t.Fatalf("initial card: %s %s", p.Kind, p.Reason)
		}
		if r := decide(root, in.Initial, p, dec); r.Status != "ok" {
			t.Fatalf("initial approval: %s %s", r.Status, r.Reason)
		}
	}
	switch in.Action {
	case "pause", "resume":
		ctx := map[string]string{"context_id": root.Context}
		request("pause", "", ctx, nil)
		if in.Action == "resume" {
			request("resume", "", ctx, nil)
		}
	case "revoke":
		check(t, l.br.Revocation.RevokeContext(root.Context, "test"))
	case "expire":
		l.now = l.now.Add(600 * time.Second)
	}
	p := invoke(caller, in.Request)
	switch in.Action {
	case "integrity":
		if p.Kind != "expand" {
			t.Fatalf("expected expand, got %s %s", p.Kind, p.Reason)
		}
		var card struct {
			Proposed approval.CanonicalScope `json:"proposed_scope"`
			Diff     json.RawMessage
		}
		request("proposals/"+p.ID, "", nil, &card)
		if !bytes.Equal(card.Diff, p.Diff) {
			t.Fatal("proposal and call diffs disagree")
		}
		snapshot := func() broker.GrantView {
			var tree struct {
				Contexts []struct {
					Grants []struct {
						broker.GrantView
						Status string
					}
				}
			}
			request("state", "", nil, &tree)
			if len(tree.Contexts) != 1 {
				t.Fatalf("want one mission context, got %d", len(tree.Contexts))
			}
			var active broker.GrantView
			for _, g := range tree.Contexts[0].Grants {
				if g.Status == "active" && g.DelegationDepth == 0 {
					if active.GrantID != "" {
						t.Fatal("multiple active roots")
					}
					active = g.GrantView
				}
			}
			if active.GrantID == "" {
				t.Fatal("active root missing")
			}
			return active
		}
		base := snapshot()
		before := l.authority(t, base)
		if r := decide(caller, in.Request, p, approve); r.Status != "ok" {
			t.Fatalf("expansion: %s %s", r.Status, r.Reason)
		}
		if l.br.CheckGrant(base.GrantID) != broker.ErrGrantRevoked {
			t.Fatal("previous mission was not superseded")
		}
		after := l.authority(t, snapshot())
		return compareReview(t, before, after, card.Proposed, p.Diff)
	case "decline":
		p = decide(caller, in.Request, p, approval.DecisionInput{})
	case "approve":
		p = decide(caller, in.Request, p, approve)
	case "repeat":
		again := invoke(caller, in.Request)
		if p.ID == "" || again.ID != p.ID || len(svc.List()) != 1 {
			t.Fatal("pending proposal was not reused")
		}
	case "cancel":
		request("proposals/"+p.ID+"/cancel", caller.Token, map[string]string{}, nil)
		in.Request.ID = p.ID
		p = invoke(caller, in.Request)
	case "", "pause", "resume", "revoke", "expire":
	default:
		t.Fatal("unknown action")
	}
	switch p.Status {
	case "ok":
		ev, ok := l.log.Last()
		if !ok || ev.GrantID == "" {
			t.Fatal("missing grant")
		}
		s, err := l.br.Sessions.Authenticate(caller.Token)
		check(t, err)
		_, g, err := l.br.ResolveForCaller(s, ev.GrantID)
		check(t, err)
		if in.Granted != nil {
			got := l.authority(t, g)
			if !slices.Equal(got.tuples, in.Granted) {
				t.Fatalf("helper grant covers %v, want %v", got.tuples, in.Granted)
			}
		}
		return outcome{"allow", fmt.Sprintf("depth %d", g.DelegationDepth)}
	case "needs_approval":
		// Settle pending polls so no waiter outlives this case.
		if r := decide(caller, in.Request, p, approval.DecisionInput{}); r.Reason != "declined" {
			t.Fatal("unexpected decision")
		}
		return outcome{p.Status, p.Kind}
	case "denied":
		return outcome{"deny", p.Reason}
	default:
		t.Fatal("unexpected adapter response")
	}
	return outcome{}
}
