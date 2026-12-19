package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/toolcontract"
)

const (
	base   = "http://127.0.0.1/adapter/v1/"
	secret = "test-adapter"
	ui     = "test-host-ui"
	a      = "192.168.56.110"
	b      = "192.168.56.111"
)

type lab struct {
	http, operator *http.Client
	gw             *firewall.Gateway
	svc            *approval.Service
	br             *broker.Broker
	mock           *mocktool.Server
	log            *audit.Recorder
	uiLog          string
	callUpstream   func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error)
	sink           *countSink
}

type countSink struct {
	inner      *audit.Recorder
	mu         sync.Mutex
	calls      int
	panicAfter int
}

func (s *countSink) Record(ev audit.Event) error {
	s.mu.Lock()
	s.calls++
	panicNow := s.panicAfter > 0 && s.calls >= s.panicAfter
	s.mu.Unlock()
	if panicNow {
		panic("audit sink panic")
	}
	return s.inner.Record(ev)
}

func (s *countSink) PanicAfter(n int) {
	s.mu.Lock()
	s.panicAfter = n
	s.mu.Unlock()
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Exercise both HTTP handlers, the actual approval client and signed Biscuits,
// and the real MCP backend over Go's in-memory HTTP test network.
func setup(t *testing.T) *lab {
	t.Helper()
	l := &lab{mock: mocktool.New(), log: &audit.Recorder{}, uiLog: filepath.Join(t.TempDir(), "audit.log")}
	l.sink = &countSink{inner: l.log}
	pub, priv, err := auth.GenerateIssuerKey()
	check(t, err)
	v, err := auth.NewVerifier(pub, "test", labpolicy.Profiles())
	check(t, err)
	reg, err := session.NewRegistry("", nil)
	check(t, err)
	rev, err := revocation.New("", nil)
	check(t, err)
	l.br, err = broker.New(v, reg, rev, 5*time.Minute, nil)
	check(t, err)
	l.svc, err = approval.NewService(approval.ServiceConfig{IssuerKey: priv, Audience: "test", Revocation: rev,
		Ceiling: &approval.Ceiling{Networks: []string{"192.168.56.0/24"}, Ports: []int{22, 80, 443, 8080}, Artifacts: []string{"auth-log-01"}}})
	check(t, err)
	app, err := approval.NewHTTPServer(approval.ServerConfig{Service: l.svc, GatewaySecret: "gateway", OperatorSecret: "console", HostUISecret: ui, AuditLogPath: l.uiLog})
	check(t, err)
	l.operator = httptest.NewTestServer(t, app.Handler()).Client()
	ac, err := approval.NewClient("http://127.0.0.1", "gateway")
	check(t, err)
	ac.HTTPClient = l.operator
	back := httptest.NewTestServer(t, l.mock.MCPHandler("backend")).Client()
	up := backend.NewWithTransport("http://127.0.0.1/mcp", "backend", 5*time.Second, back.Transport.(*http.Transport))
	tools, err := up.ListTools(t.Context())
	check(t, err)
	pins, err := toolcontract.NewPins(up.Endpoint, tools, time.Now())
	check(t, err)
	// Deliberately seed a usable, unrelated legacy grant. Flow must ignore it.
	legacy := &delegation.Service{Verifier: v, Store: delegation.NewStore(0, nil), MaxTTL: time.Minute}
	root, err := auth.Issue(priv, "test", labpolicy.ScopeV2("test", time.Now().Add(time.Hour), nil, nil, []string{"auth-log-01"}), labpolicy.Profiles())
	check(t, err)
	_, err = legacy.Delegate(delegation.Request{Parent: auth.Encode(root), Grants: labpolicy.Grants(nil, nil, []string{"auth-log-01"}), TTL: time.Minute})
	check(t, err)
	gw, err := firewall.New(firewall.Config{Broker: l.br, Verifier: v, Revocation: rev, ApprovalClient: ac, Audit: l.sink,
		Upstream: up, Pins: pins, Delegation: legacy, OrchestratorToken: "orch", WorkerToken: "worker", ImplicitWorkerGrant: true,
		CallUpstream: func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			if l.callUpstream != nil {
				return l.callUpstream(ctx, client, name, args, verify)
			}
			return client.CallVerifiedEvidence(ctx, name, args, verify)
		},
	})
	check(t, err)
	l.gw = gw
	if _, err := New(t.Context(), gw, ""); err == nil {
		t.Fatal("empty adapter secret accepted")
	}
	h, err := New(t.Context(), gw, secret)
	check(t, err)
	l.http = httptest.NewTestServer(t, gw.HandlerWithAdapter(h)).Client()
	l.http.Timeout = 5 * time.Second
	return l
}

type identity struct {
	ID      string `json:"session_id"`
	Token   string `json:"session_token"`
	Context string `json:"context_id"`
	Role    string `json:"role"`
}

type result struct {
	Status, Kind, Reason, Message string
	ID                            string `json:"proposal_id"`
	Digest                        string
	Diff                          approval.Card
	Allowed                       scope
	Result                        json.RawMessage
}

func send(c *http.Client, url, bearer, token string, body any) (int, []byte, error) {
	method := "GET"
	var raw []byte
	if body != nil {
		method = "POST"
		if str, ok := body.(string); ok {
			raw = []byte(str)
		} else {
			raw, _ = json.Marshal(body)
		}
	}
	r, err := http.NewRequest(method, url, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if token != "" {
		r.Header.Set(firewall.HeaderSessionToken, token)
	}
	resp, err := c.Do(r)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

func (l *lab) request(t *testing.T, path, token string, body any, out any) {
	t.Helper()
	c, url, auth := l.http, base+path, secret
	if strings.HasPrefix(path, "operator/") {
		c, url, auth = l.operator, "http://127.0.0.1/"+path, ui
	}
	status, data, err := send(c, url, auth, token, body)
	check(t, err)
	if status != 200 {
		t.Fatalf("%s got HTTP %d %s", path, status, data)
	}
	if out != nil {
		check(t, json.Unmarshal(data, out))
	}
}

func (l *lab) register(t *testing.T, id, parent string) identity {
	t.Helper()
	var who identity
	l.request(t, "sessions", "", registration{Host: "opencode", ID: id, Parent: parent}, &who)
	if who.Token == "" || who.ID == "" || who.Context == "" {
		t.Fatalf("incomplete registration: %+v", who)
	}
	return who
}

func scan(target string, ports ...int) callInput {
	args, _ := json.Marshal(object{"target": target, "ports": ports})
	return callInput{Tool: "scan_tcp", Args: args, Intent: "Review lab host"}
}
func artifact() callInput {
	return callInput{Tool: "read_lab_artifact", Args: json.RawMessage(`{"artifact_id":"auth-log-01"}`)}
}

func (l *lab) call(t *testing.T, who identity, in callInput, want string) result {
	t.Helper()
	var out result
	l.request(t, "call", who.Token, in, &out)
	if out.Status != want {
		t.Fatalf("want %s got %+v", want, out)
	}
	if want == "ok" {
		if !bytes.Contains(out.Result, []byte("structuredContent")) || bytes.Contains(out.Result, []byte("capability")) || bytes.Contains(out.Result, []byte("grant_id")) {
			t.Fatalf("invalid MCP result: %s", out.Result)
		}
		ev, _ := l.log.Last()
		records := l.mock.Records()
		if ev.SessionID != who.ID || ev.GrantID == "" || ev.Contract.Status != "match" || ev.RequestID == "" || len(records) == 0 || records[len(records)-1].RequestID != ev.RequestID {
			t.Fatalf("uncorrelated call: %+v", ev)
		}
	}
	return out
}

func (l *lab) decide(t *testing.T, who identity, in callInput, id string, decision object, want string) result {
	t.Helper()
	p, ok := l.svc.Get(id)
	if !ok {
		t.Fatal("no proposal")
	}
	if decision["use_edited_scope"] == true {
		edit := p.ProposedScope.Clone()
		edit.Grants = labpolicy.Grants(decision["targets"].([]string), decision["ports"].([]int), nil)
		if decision["allow_delegation"] == false {
			edit.MaxDelegationDepth = approval.IntPtr(0)
		}
		edit.NotAfter = p.CreatedAt.Add(time.Duration(decision["ttl_seconds"].(int)) * time.Second)
		l.request(t, "operator/decide", "", object{"proposal_id": id, "digest": p.Digest, "edited_scope": edit, "approve": false}, &p)
		decision = object{"approve": true}
	}
	decision["digest"] = p.Digest
	decision["proposal_id"] = id
	l.request(t, "operator/decide", "", decision, nil)
	in.ProposalID = id
	in.Wait = 3
	return l.call(t, who, in, want)
}

func (l *lab) approve(t *testing.T, who identity, in callInput) result {
	t.Helper()
	p := l.call(t, who, in, "needs_approval")
	l.decide(t, who, in, p.ID, object{"approve": true}, "ok")
	return p
}

func (l *lab) grants(t *testing.T, ctx string) []grantState {
	t.Helper()
	var state struct {
		Contexts []struct {
			ID     string `json:"context_id"`
			Grants []grantState
		}
	}
	l.request(t, "state", "", nil, &state)
	for _, tree := range state.Contexts {
		if tree.ID == ctx {
			return tree.Grants
		}
	}
	t.Fatal("context missing")
	return nil
}

func TestCallerIsolationAndAttenuation(t *testing.T) {
	l := setup(t)
	ra, rb := l.register(t, "A", ""), l.register(t, "B", "")
	ca, cb, sib := l.register(t, "helper-A", "A"), l.register(t, "helper-B", "B"), l.register(t, "sibling", "A")
	if ra.Context == rb.Context || ca.Context != ra.Context || cb.Context != rb.Context || ca.Role != "worker" || ra.Role != "orchestrator" {
		t.Fatal("incorrect tree")
	}
	l.approve(t, ra, scan(a, 22, 80))
	l.approve(t, rb, scan(b, 443))
	for _, tc := range []struct {
		name string
		who  identity
		in   callInput
	}{
		{"child A", ca, scan(a, 22)}, {"child B", cb, scan(b, 443)}, {"sibling", sib, scan(a, 80)},
		{"older root", ra, scan(a, 80)}, {"older child", ca, scan(a, 22)}, {"other root", rb, scan(b, 443)},
	} {
		t.Run(tc.name, func(t *testing.T) { l.call(t, tc.who, tc.in, "ok") })
	}
	ga, gb := l.grants(t, ra.Context), l.grants(t, rb.Context)
	if len(ga) != 3 || len(gb) != 2 {
		t.Fatalf("grants %+v %+v", ga, gb)
	}
	for _, g := range []grantState{ga[1], ga[2], gb[1]} {
		if g.DelegationDepth != 1 || len(g.Scope.Grants) != 1 || !strings.HasSuffix(g.Scope.Grants[0].Constraints["target"].Values[0], "/32") || len(g.Scope.Grants[0].Constraints["ports"].Values) != 1 || g.Status != "active" {
			t.Fatalf("not attenuated: %+v", g)
		}
	}
	if ga[1].Scope.Grants[0].Constraints["ports"].Values[0] != "22" || ga[1].OwnerSessionID != ca.ID || ga[1].ParentGrantID != ga[0].GrantID || ga[1].ExpiresAt.After(ga[0].ExpiresAt) {
		t.Fatal("wrong child grant")
	}
	for _, tc := range []struct {
		name  string
		who   identity
		other grantState
	}{
		{"parent", ca, ga[0]}, {"sibling", ca, ga[2]}, {"unrelated root", ca, gb[0]}, {"unrelated child", ca, gb[1]}, {"other context", rb, ga[1]},
	} {
		t.Run("reject "+tc.name, func(t *testing.T) {
			sess, err := l.br.Sessions.Get(tc.who.ID)
			check(t, err)
			if _, _, err := l.br.ResolveForCaller(sess, tc.other.GrantID); !errors.Is(err, broker.ErrUnauthorizedGrant) {
				t.Fatalf("wrong grant accepted: %v", err)
			}
			in := scan(a, 22)
			in.Args = json.RawMessage(fmt.Sprintf(`{"target":%q,"ports":[22],"grant_id":%q}`, a, tc.other.GrantID))
			code, _, err := send(l.http, base+"call", secret, tc.who.Token, in)
			check(t, err)
			if code != 400 {
				t.Errorf("grant injection returned %d", code)
			}
		})
	}
	before := l.mock.TotalExecutions()
	for _, tc := range []struct {
		name string
		who  identity
		in   callInput
	}{
		{"unrelated", ca, scan(b, 443)}, {"wrong port", cb, scan(b, 22)}, {"legacy grant", ca, artifact()}, {"unrelated root", ra, scan(b, 443)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := l.call(t, tc.who, tc.in, "needs_approval")
			if p.Kind != "expand" {
				t.Fatalf("unexpected approval %+v", p)
			}
			got := l.decide(t, tc.who, tc.in, p.ID, object{"approve": false}, "denied")
			if got.Reason != "declined" || (tc.who == ca && !slices.Equal(got.Allowed[0].Fields[1].Display, []string{"22"})) {
				t.Fatalf("wrong denial: %+v", got)
			}
		})
	}
	if l.mock.TotalExecutions() != before || len(l.grants(t, ra.Context)) != 3 || len(l.grants(t, rb.Context)) != 2 {
		t.Fatal("unauthorized delegation or execution")
	}
}

func TestProposalReuseAndEditedDecisions(t *testing.T) {
	for _, tc := range []struct {
		name           string
		in             callInput
		decision       object
		status, reason string
	}{
		{"accepted", scan(a, 22), object{"approve": true}, "ok", ""},
		{"edited", scan(a, 22), object{"approve": true, "use_edited_scope": true, "targets": []string{a}, "ports": []int{80}, "ttl_seconds": 30}, "denied", "outside_scope"},
		{"denied", artifact(), object{"approve": false}, "denied", "declined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := setup(t)
			who := l.register(t, "root", "")
			other := l.register(t, "other", "")
			var wg sync.WaitGroup
			for range 12 {
				wg.Go(func() {
					code, data, err := send(l.http, base+"call", secret, who.Token, tc.in)
					var out result
					if err != nil || code != 200 || json.Unmarshal(data, &out) != nil || out.Status != "needs_approval" || out.Kind != "mission" || out.ID == "" {
						t.Errorf("concurrent call: %v %s", err, data)
					}
				})
			}
			wg.Wait()
			list := l.svc.List()
			if len(list) != 1 || list[0].SessionID != who.ID || list[0].ContextID != who.Context || list[0].Status != "pending" {
				t.Fatalf("got proposals %+v", list)
			}
			id := list[0].ID
			if tc.in.Intent != "" && list[0].TaskSummary != tc.in.Intent {
				t.Fatal("intent lost")
			}
			var view proposalView
			l.request(t, "proposals/"+id, "", nil, &view)
			if view.ID != id || view.Summary == "" || len(view.Diff.Add) == 0 {
				t.Fatalf("bad view %+v", view)
			}
			resume := tc.in
			resume.ProposalID = id
			if out := l.call(t, other, resume, "denied"); out.Reason != "invalid_proposal" {
				t.Fatal("resumed another caller's proposal")
			}
			if tc.name == "accepted" {
				if got := l.call(t, who, scan(a, 22), "needs_approval"); got.ID != id {
					t.Fatal("stacked proposals for same target and port")
				}
				resume.Wait = 1
				if got := l.call(t, who, resume, "needs_approval"); got.ID != id {
					t.Fatal("poll returned another id")
				}
			}
			if got := l.decide(t, who, tc.in, id, tc.decision, tc.status); got.Reason != tc.reason {
				t.Fatalf("decision: %+v", got)
			}
			if tc.name == "edited" {
				if l.mock.TotalExecutions() != 0 {
					t.Fatal("edited-out call executed")
				}
				l.call(t, who, scan(a, 80), "ok")
			}
			if len(l.svc.List()) != 1 {
				t.Fatal("replayed approval")
			}
		})
	}
}

func TestExpandPauseResumeRevoke(t *testing.T) {
	for _, tc := range []struct {
		name, by      string
		childRequests bool
	}{
		{"parent expands", "capability_id", false}, {"child expands", "context_id", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := setup(t)
			parent := l.register(t, "parent", "")
			child := l.register(t, "child", "parent")
			l.approve(t, parent, scan(a, 22))
			l.call(t, child, scan(a, 22), "ok")
			who := parent
			if tc.childRequests {
				who = child
			}
			p := l.approve(t, who, scan(a, 443))
			if p.Kind != "expand" || !slices.Equal(p.Diff.Add[0].Fields[1].Display, []string{"443"}) || !slices.Equal(p.Diff.Add[0].Fields[0].Display, []string{a + "/32"}) || !slices.Equal(p.Diff.Current[0].Fields[1].Display, []string{"22"}) {
				t.Fatalf("bad difference %+v", p)
			}
			l.call(t, parent, scan(a, 22), "ok")
			l.call(t, child, scan(a, 443), "ok")
			grants := l.grants(t, parent.Context)
			if len(grants) != 4 || grants[0].Status != "revoked" || grants[1].Status != "revoked" || grants[2].Status != "active" || grants[3].Status != "active" || grants[2].DelegationDepth != 0 || grants[2].CapabilityID == grants[0].CapabilityID || grants[3].ParentGrantID != grants[2].GrantID {
				t.Fatalf("replacement %+v", grants)
			}
			ok, entry, err := l.br.Revocation.Check([]string{grants[0].CapabilityID}, "", "")
			if err != nil || !ok || entry.Reason != "superseded" {
				t.Fatalf("missing supersession: %+v %v", entry, err)
			}
			for _, step := range []struct{ action, status, reason string }{
				{"pause", "denied", "paused"}, {"resume", "ok", ""}, {"revoke", "denied", "revoked"},
			} {
				before := l.mock.TotalExecutions()
				if step.action == "revoke" {
					value := grants[2].CapabilityID
					if tc.by == "context_id" {
						value = parent.Context
					}
					l.request(t, "operator/revoke", "", object{tc.by: value}, nil)
				} else {
					l.request(t, step.action, "", object{"context_id": parent.Context}, nil)
				}
				for _, caller := range []identity{parent, child} {
					got := l.call(t, caller, scan(a, 443), step.status)
					if got.Reason != step.reason {
						t.Fatalf("%s: %+v", step.action, got)
					}
				}
				if step.status == "denied" && l.mock.TotalExecutions() != before {
					t.Fatalf("executed during %s", step.action)
				}
			}
			if len(l.svc.List()) != 2 {
				t.Fatal("unexpected approvals")
			}
		})
	}
}

func TestAdapterAuthenticationAndValidation(t *testing.T) {
	l := setup(t)
	parent := l.register(t, "root", "")
	child := l.register(t, "child", "root")
	rotated := l.register(t, "root", "")
	if rotated.ID != parent.ID || rotated.Context != parent.Context || rotated.Token == parent.Token {
		t.Fatal("registration did not rotate token in place")
	}
	for _, tc := range []struct {
		name, path, bearer, token string
		body                      any
		code                      int
	}{
		{"missing secret", "state", "", "", nil, 401},
		{"wrong principal", "sessions", ui, "", registration{Host: "opencode", ID: "x"}, 401},
		{"missing secret with token", "call", "", rotated.Token, scan(a, 22), 401},
		{"missing token", "call", secret, "", scan(a, 22), 401},
		{"stale", "call", secret, parent.Token, scan(a, 22), 401},
		{"stale close", "sessions/close", secret, parent.Token, "{}", 401},
		{"missing parent", "sessions", secret, "", registration{Host: "opencode", ID: "X", Parent: "missing"}, 409},
		{"reparent", "sessions", secret, "", registration{Host: "opencode", ID: "child"}, 409},
		{"duplicate", "call", secret, rotated.Token, `{"tool":"scan_tcp","args":{"target":"192.168.56.110","Target":"192.168.56.111","ports":[22]}}`, 400},
		{"unknown", "call", secret, rotated.Token, `{"tool":"scan_tcp","args":{},"session_id":"wrong"}`, 400},
		{"capability", "call", secret, rotated.Token, `{"tool":"read_lab_artifact","args":{"artifact_id":"auth-log-01","capability":""}}`, 400},
		{"wait", "call", secret, rotated.Token, `{"tool":"scan_tcp","args":{},"wait_s":61}`, 400},
		{"forbidden tool", "call", secret, rotated.Token, `{"tool":"request_approval","args":{}}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, raw, err := send(l.http, base+tc.path, tc.bearer, tc.token, tc.body)
			check(t, err)
			if code != tc.code || !bytes.Contains(raw, []byte(`"error":{"code"`)) {
				t.Fatalf("got %d %s", code, raw)
			}
		})
	}
	if out := l.call(t, rotated, scan("10.0.0.1", 22), "denied"); out.Reason != "outside_ceiling" {
		t.Fatalf("ceiling: %+v", out)
	}
	l.request(t, "sessions/close", rotated.Token, "{}", nil)
	for _, token := range []string{rotated.Token, child.Token} {
		code, _, err := send(l.http, base+"call", secret, token, scan(a, 22))
		check(t, err)
		if code != 401 {
			t.Fatal("closed session usable")
		}
	}
	if l.mock.TotalExecutions() != 0 || len(l.svc.List()) != 0 {
		t.Fatal("invalid request reached backend or approval")
	}
}

func TestPinAndTimeline(t *testing.T) {
	l := setup(t)
	who := l.register(t, "root", "")
	var tools struct{ Tools []struct{ Name string } }
	l.request(t, "tools", "", nil, &tools)
	if len(tools.Tools) != 2 {
		t.Fatal("incomplete tool catalog")
	}
	req, err := http.NewRequestWithContext(t.Context(), "GET", base+"events", nil)
	check(t, err)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := l.http.Do(req)
	check(t, err)
	defer resp.Body.Close()
	l.approve(t, who, scan(a, 22))
	scanner := bufio.NewScanner(resp.Body)
	for _, kind := range []string{"pending", "approved", "executed"} {
		var ev event
		if !scanner.Scan() {
			t.Fatalf("stream interrupted %v", scanner.Err())
		}
		check(t, json.Unmarshal([]byte(strings.TrimPrefix(scanner.Text(), "data: ")), &ev))
		if ev.Kind != kind || ev.Summary == "" || ev.ContextID != who.Context || ev.SessionID != who.ID || !scanner.Scan() || scanner.Text() != "" {
			t.Fatalf("SSE: %+v", ev)
		}
	}
	var history struct{ Events []event }
	l.request(t, "events?history=2", "", nil, &history)
	if len(history.Events) != 2 || history.Events[1].Kind != "executed" || history.Events[1].Detail["request_id"] != l.mock.Records()[0].RequestID {
		t.Fatalf("history %+v", history)
	}
	for _, variant := range []string{mocktool.VariantDescriptionChanged, mocktool.VariantSchemaChanged} {
		check(t, l.mock.SetVariant(variant))
		code, body, err := send(l.http, base+"tools", secret, "", nil)
		check(t, err)
		check(t, json.Unmarshal(body, &tools))
		if code != 200 || len(tools.Tools) != 1 || tools.Tools[0].Name != "read_lab_artifact" {
			t.Fatalf("unexpected discovery after drift: %d %s", code, body)
		}
		if got := l.call(t, who, scan(a, 22), "denied"); got.Reason != "tool_contract_mismatch" || !strings.Contains(got.Message, "re-approval") || l.mock.TotalExecutions() != 1 {
			t.Fatal("tool contract not enforced")
		}
	}
}

func TestHostUIPrincipal(t *testing.T) {
	l := setup(t)
	for _, tc := range []struct {
		path, bearer string
		body         any
		code         int
	}{
		{"proposals", ui, nil, 200}, {"activity", ui, nil, 200}, {"mission", ui, "{}", 401}, {"magic-link", ui, "{}", 401},
		{"proposals", "gateway", nil, 401}, {"decide", "gateway", "{}", 401}, {"revoke", secret, "{}", 401}, {"proposals", "console", nil, 200},
	} {
		code, _, err := send(l.operator, "http://127.0.0.1/operator/"+tc.path, tc.bearer, "", tc.body)
		check(t, err)
		if code != tc.code {
			t.Fatalf("%s returned %d", tc.path, code)
		}
	}
	who := l.register(t, "ui", "")
	l.approve(t, who, artifact())
	l.request(t, "operator/revoke", "", object{"context_id": who.Context}, nil)
	raw, err := os.ReadFile(l.uiLog)
	check(t, err)
	for _, endpoint := range []string{"proposals", "activity", "decide", "revoke"} {
		if !strings.Contains(string(raw), "/operator/"+endpoint) {
			t.Errorf("missing audit for %s", endpoint)
		}
	}
	if bytes.Count(raw, []byte(`"principal":"host-ui"`)) != 4 || bytes.Contains(raw, []byte(ui)) {
		t.Fatalf("unexpected audit %s", raw)
	}
}

func TestLongPollRechecksSessionBeforeExecution(t *testing.T) {
	for _, change := range []string{"rotate", "close", "pause", "revoke"} {
		t.Run(change, func(t *testing.T) {
			l := setup(t)
			parent := l.register(t, "parent", "")
			who := l.register(t, "child", "parent")
			in := scan(a, 22)
			in.Wait = 3
			done := make(chan result, 1)
			go func() {
				code, body, err := send(l.http, base+"call", secret, who.Token, in)
				var got result
				if err != nil || code != 200 || json.Unmarshal(body, &got) != nil {
					t.Errorf("poll failed: %d %s %v", code, body, err)
				}
				done <- got
			}()
			deadline := time.Now().Add(2 * time.Second)
			for len(l.svc.List()) == 0 {
				if time.Now().After(deadline) {
					t.Fatal("proposal not submitted")
				}
				time.Sleep(time.Millisecond)
			}
			id := l.svc.List()[0].ID
			switch change {
			case "rotate":
				l.register(t, "child", "parent")
			case "close":
				l.request(t, "sessions/close", parent.Token, "{}", nil)
			case "pause":
				l.request(t, "pause", "", object{"context_id": parent.Context}, nil)
			case "revoke":
				l.request(t, "operator/revoke", "", object{"context_id": parent.Context}, nil)
			}
			prop, _ := l.svc.Get(id)
			l.request(t, "operator/decide", "", object{"proposal_id": id, "digest": prop.Digest, "approve": true}, nil)
			got := <-done
			if got.Status != "denied" || l.mock.TotalExecutions() != 0 {
				t.Fatalf("executed after %s: %+v", change, got)
			}
		})
	}
}

func TestParentDelegationLimits(t *testing.T) {
	for _, allow := range []bool{false, true} {
		t.Run(fmt.Sprint("allow=", allow), func(t *testing.T) {
			l := setup(t)
			root := l.register(t, "parent", "")
			child := l.register(t, "child", "parent")
			in := scan(a, 22)
			initial := l.call(t, root, in, "needs_approval")
			l.decide(t, root, in, initial.ID, object{"approve": true, "use_edited_scope": true, "targets": []string{a}, "ports": []int{22, 80}, "ttl_seconds": 30, "allow_delegation": allow}, "ok")
			if !allow {
				p := l.call(t, child, in, "needs_approval")
				if len(l.grants(t, root.Context)) != 1 || p.Kind != "expand" {
					t.Fatal("delegation depth exceeded")
				}
				l.decide(t, child, in, p.ID, object{"approve": false}, "denied")
				return
			}
			l.call(t, child, in, "ok")
			grants := l.grants(t, root.Context)
			if len(grants) != 2 || grants[1].ExpiresAt.After(grants[0].ExpiresAt) || !slices.Equal(grants[1].Scope.Grants[0].Constraints["ports"].Values, []string{"22"}) {
				t.Fatalf("scope or lifetime exceeded %+v", grants)
			}
			grandchild := l.register(t, "grandchild", "child")
			p := l.call(t, grandchild, in, "needs_approval")
			if len(l.grants(t, root.Context)) != 2 {
				t.Fatal("depth limit exceeded")
			}
			l.decide(t, grandchild, in, p.ID, object{"approve": true}, "ok")
			grants = l.grants(t, root.Context)
			if last := grants[len(grants)-1]; last.OwnerSessionID != grandchild.ID || last.DelegationDepth != 2 {
				t.Fatal("incorrect nested attenuation")
			}
		})
	}
}

func TestProposalReuseKeyIncludesPorts(t *testing.T) {
	l := setup(t)
	who := l.register(t, "root", "")

	p22 := l.call(t, who, scan(a, 22), "needs_approval")
	if p22.ID == "" {
		t.Fatal("missing port-22 proposal id")
	}
	if again := l.call(t, who, scan(a, 22), "needs_approval"); again.ID != p22.ID {
		t.Fatalf("repeat port-22 call did not reuse %s, got %s", p22.ID, again.ID)
	}

	p8080 := l.call(t, who, scan(a, 8080), "needs_approval")
	if p8080.ID == "" || p8080.ID == p22.ID {
		t.Fatalf("port-8080 call reused port-22 proposal %s (got %+v)", p22.ID, p8080)
	}
	if !slices.Equal(p8080.Diff.Add[0].Fields[1].Display, []string{"8080"}) {
		t.Fatalf("port-8080 diff = %+v", p8080.Diff)
	}

	pMultiA := l.call(t, who, scan(a, 80, 443), "needs_approval")
	pMultiB := l.call(t, who, scan(a, 443, 80), "needs_approval")
	if pMultiA.ID == p22.ID || pMultiA.ID == p8080.ID || pMultiA.ID != pMultiB.ID {
		t.Fatalf("multi-port reuse mismatch: a=%s b=%s p22=%s p8080=%s", pMultiA.ID, pMultiB.ID, p22.ID, p8080.ID)
	}
}

func TestProposalCancel(t *testing.T) {
	l := setup(t)
	who := l.register(t, "root", "")
	other := l.register(t, "other", "")

	p := l.call(t, who, scan(a, 22), "needs_approval")
	if p.ID == "" {
		t.Fatal("expected pending proposal")
	}

	// Missing session token -> 401.
	code, raw, err := send(l.http, base+"proposals/"+p.ID+"/cancel", secret, "", "{}")
	check(t, err)
	if code != 401 || !bytes.Contains(raw, []byte(`"invalid_session"`)) {
		t.Fatalf("cancel without session token: %d %s", code, raw)
	}

	// Different session -> 404 unknown_proposal.
	code, raw, err = send(l.http, base+"proposals/"+p.ID+"/cancel", secret, other.Token, "{}")
	check(t, err)
	if code != 404 || !bytes.Contains(raw, []byte(`"unknown_proposal"`)) {
		t.Fatalf("cancel by another session: %d %s", code, raw)
	}

	// Unknown proposal ID -> 404 unknown_proposal.
	code, raw, err = send(l.http, base+"proposals/does-not-exist/cancel", secret, who.Token, "{}")
	check(t, err)
	if code != 404 || !bytes.Contains(raw, []byte(`"unknown_proposal"`)) {
		t.Fatalf("cancel unknown proposal: %d %s", code, raw)
	}

	// Start a long-poll waiting on the pending proposal so we verify cancel wakes it immediately.
	pollIn := scan(a, 22)
	pollIn.ProposalID = p.ID
	pollIn.Wait = 5
	pollDone := make(chan result, 1)
	go func() {
		var got result
		l.request(t, "call", who.Token, pollIn, &got)
		pollDone <- got
	}()
	time.Sleep(30 * time.Millisecond)

	// Requesting session cancels the pending proposal.
	var okResp struct{ OK bool }
	l.request(t, "proposals/"+p.ID+"/cancel", who.Token, "{}", &okResp)
	if !okResp.OK {
		t.Fatal("cancel did not return ok:true")
	}

	select {
	case got := <-pollDone:
		if got.Status != "denied" || got.Reason != "cancelled" {
			t.Fatalf("waiting poll after cancel = %+v, want denied/cancelled", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting poll did not unblock after cancel")
	}

	// Proposal view is cancelled, and card disappears from /state pending list.
	var view proposalView
	l.request(t, "proposals/"+p.ID, "", nil, &view)
	if view.Status != "cancelled" {
		t.Fatalf("proposal view status = %q, want cancelled", view.Status)
	}
	var stateResp struct {
		Contexts []struct {
			ID      string `json:"context_id"`
			Pending []proposalView
		}
	}
	l.request(t, "state", "", nil, &stateResp)
	for _, c := range stateResp.Contexts {
		if c.ID == who.Context && len(c.Pending) != 0 {
			t.Fatalf("cancelled proposal still in pending: %+v", c.Pending)
		}
	}

	// Event timeline and audit log both record cancellation with ApprovalCancelled.
	countCancelEvents := func() int {
		var hist struct{ Events []event }
		l.request(t, "events?history=50", "", nil, &hist)
		n := 0
		for _, ev := range hist.Events {
			if ev.Kind == "cancelled" && ev.Detail["proposal_id"] == p.ID && ev.SessionID == who.ID {
				n++
			}
		}
		return n
	}
	if n := countCancelEvents(); n != 1 {
		t.Fatalf("expected 1 cancelled timeline event, got %d", n)
	}
	countCancelAudits := func() int {
		n := 0
		for _, ev := range l.log.Events() {
			if ev.SessionID == who.ID && ev.Category == audit.ApprovalCancelled && ev.Outcome == audit.Deny && ev.Reason == message("cancelled") && !ev.BackendAttempted {
				n++
			}
		}
		return n
	}
	auditsBeforeRepeat := countCancelAudits()
	if auditsBeforeRepeat < 1 {
		t.Fatalf("expected APPROVAL_CANCELLED audit event, got %+v", l.log.Events())
	}

	// Approval console list must no longer show the cancelled proposal as pending.
	var consoleList approval.OperatorListResponse
	l.request(t, "operator/proposals", "", nil, &consoleList)
	for _, cp := range consoleList.Proposals {
		if cp.ID == p.ID && cp.Status == approval.StatusPending {
			t.Fatalf("cancelled proposal still pending in approval console: %+v", cp)
		}
	}

	// Idempotent no-op on already-cancelled proposal (no extra event or audit).
	l.request(t, "proposals/"+p.ID+"/cancel", who.Token, "", &okResp)
	if !okResp.OK {
		t.Fatal("repeat cancel did not return ok:true")
	}
	if n := countCancelEvents(); n != 1 {
		t.Fatalf("repeat cancel emitted duplicate timeline event (%d)", n)
	}
	if n := countCancelAudits(); n != auditsBeforeRepeat {
		t.Fatalf("repeat cancel emitted duplicate audit event (%d vs %d)", n, auditsBeforeRepeat)
	}

	// A later approval on the cancelled proposal must fail (409) and bind nothing.
	code, raw, err = send(l.operator, "http://127.0.0.1/operator/decide", ui, "", object{"proposal_id": p.ID, "approve": true})
	check(t, err)
	if code != 409 || !bytes.Contains(raw, []byte(`PROPOSAL_NOT_PENDING`)) {
		t.Fatalf("decide after cancel got %d %s, want 409 PROPOSAL_NOT_PENDING", code, raw)
	}
	if grants := l.grants(t, who.Context); len(grants) != 0 {
		t.Fatalf("approval of cancelled proposal bound grants: %+v", grants)
	}
	if l.mock.TotalExecutions() != 0 {
		t.Fatalf("unexpected backend execution after cancel: %d", l.mock.TotalExecutions())
	}

	// Resuming the cancelled proposal ID is denied; a fresh call starts a new proposal.
	resume := scan(a, 22)
	resume.ProposalID = p.ID
	if got := l.call(t, who, resume, "denied"); got.Reason != "cancelled" {
		t.Fatalf("resuming cancelled proposal = %+v", got)
	}
	fresh := l.approve(t, who, scan(a, 22))
	if fresh.ID == p.ID {
		t.Fatal("fresh call reused cancelled proposal id")
	}

	// Idempotent no-op on an already-decided (approved) proposal.
	l.request(t, "proposals/"+fresh.ID+"/cancel", who.Token, "{}", &okResp)
	if !okResp.OK {
		t.Fatal("cancel on decided proposal did not return ok:true")
	}
	l.call(t, who, scan(a, 22), "ok")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Deterministic approve-then-cancel race: the operator approves the proposal
// and the approval service consumes the grant on /wait, but the adapter cancels
// before receiving the /wait response. The capability must end revoked and
// never bound.
func TestProposalCancelApproveRaceRevokesCapability(t *testing.T) {
	l := setup(t)
	waitConsumed := make(chan struct{})
	releaseWait := make(chan struct{})
	baseRT := l.operator.Transport
	var once sync.Once
	l.operator.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := baseRT.RoundTrip(r)
		if strings.HasSuffix(r.URL.Path, "/wait") {
			once.Do(func() {
				close(waitConsumed)
				<-releaseWait
			})
		}
		return resp, err
	})

	who := l.register(t, "root", "")
	p := l.call(t, who, scan(a, 22), "needs_approval")

	// Approve on the approval service: /wait consumes the minted Biscuit on the
	// server, then blocks on releaseWait before returning to adapter.submit().
	decided, err := l.svc.Decide(p.ID, approval.DecisionInput{Approve: true, Digest: p.Digest})
	check(t, err)
	if decided.CapabilityID == "" {
		t.Fatal("expected capability id from approval")
	}
	select {
	case <-waitConsumed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for /wait to consume approval")
	}

	// Cancel arrives while adapter still considers the proposal pending.
	var okResp struct{ OK bool }
	l.request(t, "proposals/"+p.ID+"/cancel", who.Token, "{}", &okResp)
	if !okResp.OK {
		t.Fatal("cancel did not return ok:true")
	}
	close(releaseWait)
	time.Sleep(30 * time.Millisecond)

	// Zero grants bound, capability revoked in both revocation store and approval service.
	if grants := l.grants(t, who.Context); len(grants) != 0 {
		t.Fatalf("raced approval bound grants: %+v", grants)
	}
	revoked, _, err := l.br.Revocation.Check([]string{decided.CapabilityID}, "", "")
	check(t, err)
	if !revoked {
		t.Fatalf("capability %s not revoked in broker revocation store after approve/cancel race", decided.CapabilityID)
	}
	if !l.svc.IsRevoked(decided.CapabilityID, who.Context) {
		t.Fatalf("capability %s not revoked in approval service after approve/cancel race", decided.CapabilityID)
	}
	if l.mock.TotalExecutions() != 0 {
		t.Fatalf("unexpected execution after raced cancel: %d", l.mock.TotalExecutions())
	}
}

func TestDisplayFallbackAndUpstreamKey(t *testing.T) {
	l := setup(t)
	s := server{broker: l.br}
	sc := labpolicy.ScopeV2("test", time.Now().Add(time.Minute), []string{a}, []int{80}, []string{"auth-log-01"})
	sc.Grants[1].Constraints["artifact_id"] = policy.Constraint{Primitive: "unknown", Values: []string{"do-not-omit"}}
	view := s.display(sc)
	if !strings.Contains(view.summary(), "do-not-omit") || !strings.Contains(view.summary(), a) {
		t.Fatal(view.summary())
	}
	req, err := policy.Extract(labpolicy.Profiles(), sc.Grants[0].Tool, []byte(`{"target":"192.0.2.1","ports":[80]}`), time.Now())
	check(t, err)
	key := keyFor("caller", req)
	req.Tool.Upstream = "other"
	if key == keyFor("caller", req) {
		t.Fatal("proposal collision")
	}
}

func TestAdapterCallPanicRecoveryAuditsAndNeverDispatches(t *testing.T) {
	l := setup(t)
	who := l.register(t, "panic-host", "")
	// Corrupt internal server map to force a nil-dereference panic inside call/selectGrant
	// (which runs inside HostCall's GrantSelector and is recovered by firewall.protected).
	s := &server{
		ctx:     t.Context(),
		gateway: l.gw,
		broker:  l.br,
		client:  nil,
		// contexts deliberately nil to trigger panic on dereference in checkLocked/selectGrant.
		contexts:  map[string]*mission{},
		hosts:     map[string]*member{},
		members:   map[string]*member{},
		proposals: map[string]*proposal{},
		open:      map[proposalKey]*proposal{},
	}
	sess, err := l.br.Sessions.Authenticate(who.Token)
	check(t, err)

	// 1. Panic inside HostCall's GrantSelector -> recovered by firewall.protected,
	//    returns status="denied", reason="internal_error", 0 backend calls, audited denial.
	body, err := json.Marshal(scan(a, 80))
	check(t, err)
	req := httptest.NewRequest(http.MethodPost, "/adapter/v1/call", bytes.NewReader(body))
	req.Header.Set(firewall.HeaderSessionToken, who.Token)
	w := httptest.NewRecorder()
	s.call(w, req, sess)
	if w.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 denied response after recovered panic, got %d: %s", w.Code, w.Body.String())
	}
	var got result
	check(t, json.Unmarshal(w.Body.Bytes(), &got))
	if got.Status != "denied" || got.Reason != "internal_error" {
		t.Fatalf("unexpected response after panic: %+v", got)
	}
	if l.mock.TotalExecutions() != 0 {
		t.Fatalf("panicking adapter call dispatched %d backend calls, want 0", l.mock.TotalExecutions())
	}
	ev, ok := l.log.Last()
	if !ok || ev.Category != firewall.CategoryInternalError || ev.Reason != "internal error" || ev.Outcome != audit.Deny || ev.BackendAttempted {
		t.Fatalf("expected audited INTERNAL_ERROR denial, got %+v", ev)
	}

	// 2. Panic directly in adapter.call (outside HostCall, e.g. nil contexts in allowed()).
	//    Ensure adapter.call's own defer recover() also audits INTERNAL_ERROR and never panics.
	beforeCount := len(l.log.Events())
	s2 := &server{
		ctx:     t.Context(),
		gateway: l.gw,
		broker:  l.br,
		// contexts is nil; s2.call's post-HostCall s2.allowed(caller) panics if reached,
		// or nil s2.contexts inside selectGrant panics inside HostCall. Trigger a direct
		// panic outside HostCall by passing a nil Request body to decode.
		contexts: nil,
	}
	req2 := httptest.NewRequest(http.MethodPost, "/adapter/v1/call", nil)
	req2.Body = nil // io.ReadAll(nil) panics before HostCall is ever reached
	req2.Header.Set(firewall.HeaderSessionToken, who.Token)
	w2 := httptest.NewRecorder()
	s2.call(w2, req2, sess)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 denied response from adapter recover, got %d: %s", w2.Code, w2.Body.String())
	}
	var got2 result
	check(t, json.Unmarshal(w2.Body.Bytes(), &got2))
	if got2.Status != "denied" || got2.Reason != "internal_error" {
		t.Fatalf("unexpected response from adapter recover: %+v", got2)
	}
	if l.mock.TotalExecutions() != 0 {
		t.Fatalf("direct adapter panic dispatched %d backend calls, want 0", l.mock.TotalExecutions())
	}
	evs := l.log.Events()
	if len(evs) != beforeCount+1 {
		t.Fatalf("expected 1 new audited event from adapter recover, got %d -> %d", beforeCount, len(evs))
	}
	last := evs[len(evs)-1]
	if last.Category != firewall.CategoryInternalError || last.Reason != "internal error" || last.Outcome != audit.Deny || last.BackendAttempted {
		t.Fatalf("unexpected direct adapter panic audit event: %+v", last)
	}
}

func TestAdapterCallPreAndPostDispatchPanic(t *testing.T) {
	t.Run("panic before dispatch gives denied with 0 backend calls", func(t *testing.T) {
		l := setup(t)
		who := l.register(t, "pre-panic-host", "")
		l.approve(t, who, scan(a, 80))

		beforeExecs := l.mock.TotalExecutions()
		beforeEvs := len(l.log.Events())
		l.callUpstream = func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			panic("injected pre-dispatch panic before verify/AUTH_DISPATCHING")
		}
		defer func() { l.callUpstream = nil }()

		var got map[string]any
		l.request(t, "call", who.Token, scan(a, 80), &got)
		if l.mock.TotalExecutions() != beforeExecs {
			t.Fatalf("pre-dispatch panic executed backend: %d -> %d", beforeExecs, l.mock.TotalExecutions())
		}
		if got["status"] != "denied" || got["reason"] != "internal_error" {
			t.Fatalf("unexpected pre-dispatch adapter response: %v", got)
		}
		newEvs := l.log.Events()[beforeEvs:]
		if len(newEvs) != 1 || newEvs[0].Category != firewall.CategoryInternalError || newEvs[0].ExecutionOutcome != audit.ExecutionDenied || newEvs[0].BackendAttempted || newEvs[0].Outcome != audit.Deny {
			t.Fatalf("expected 1 pre-dispatch INTERNAL_ERROR/denied audit event, got %+v", newEvs)
		}
	})

	t.Run("panic after dispatch in backend response handling gives unknown", func(t *testing.T) {
		l := setup(t)
		who := l.register(t, "post-panic-host", "")
		l.approve(t, who, scan(a, 80))

		beforeExecs := l.mock.TotalExecutions()
		beforeEvs := len(l.log.Events())
		l.callUpstream = func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			// Run the real verified call (writing AUTH_DISPATCHING and
			// executing on mocktool), then panic in response handling before
			// returning to firewall.enforce.
			_, _ = client.CallVerifiedEvidence(ctx, name, args, verify)
			panic("injected post-dispatch response handling panic")
		}
		defer func() { l.callUpstream = nil }()

		var got map[string]any
		l.request(t, "call", who.Token, scan(a, 80), &got)
		if l.mock.TotalExecutions() != beforeExecs+1 {
			t.Fatalf("expected backend to have executed before response panic: %d -> %d", beforeExecs, l.mock.TotalExecutions())
		}
		msg, _ := got["message"].(string)
		reqID, _ := got["request_id"].(string)
		if got["status"] != audit.ExecutionUnknown ||
			got["reason"] != "internal_error" ||
			got["execution_outcome"] != audit.ExecutionUnknown ||
			got["backend_attempted"] != true ||
			got["backend_executed"] != true ||
			reqID == "" {
			t.Fatalf("unexpected post-dispatch adapter response: %v", got)
		}
		if strings.Contains(strings.ToLower(msg), "denied") || !strings.Contains(strings.ToLower(msg), "unknown") || !strings.Contains(strings.ToLower(msg), "retry") {
			t.Fatalf("post-dispatch message must warn outcome unknown / do not retry, never denied: %q", msg)
		}

		newEvs := l.log.Events()[beforeEvs:]
		if len(newEvs) != 2 {
			t.Fatalf("expected AUTH_DISPATCHING + INTERNAL_ERROR audit events, got %+v", newEvs)
		}
		if newEvs[0].Category != firewall.CategoryPreDispatch || newEvs[0].RequestID != reqID {
			t.Fatalf("expected correlated AUTH_DISPATCHING first, got %+v", newEvs[0])
		}
		last := newEvs[1]
		if last.Category != firewall.CategoryInternalError ||
			last.Outcome != audit.Deny ||
			last.ExecutionOutcome != audit.ExecutionUnknown ||
			!last.BackendAttempted ||
			last.RequestID != reqID ||
			last.CallID != reqID {
			t.Fatalf("unexpected post-dispatch audit event: %+v", last)
		}

		var evResp struct {
			Events []event `json:"events"`
		}
		l.request(t, "events?history=5", "", nil, &evResp)
		if len(evResp.Events) == 0 {
			t.Fatal("expected adapter timeline event")
		}
		tl := evResp.Events[len(evResp.Events)-1]
		if tl.Kind != audit.ExecutionUnknown ||
			tl.Detail["backend_attempted"] != true ||
			tl.Detail["backend_executed"] != true ||
			tl.Detail["execution_outcome"] != audit.ExecutionUnknown ||
			tl.Detail["request_id"] != reqID {
			t.Fatalf("unexpected adapter timeline event: %+v", tl)
		}
	})

	t.Run("panic after dispatch inside adapter recover gives unknown", func(t *testing.T) {
		l := setup(t)
		who := l.register(t, "direct-post-panic-host", "")
		l.approve(t, who, scan(a, 80))

		sess, err := l.br.Sessions.Authenticate(who.Token)
		check(t, err)
		grants := l.grants(t, who.Context)
		if len(grants) == 0 {
			t.Fatal("expected approved mission grant")
		}
		// Build a direct *server holding the approved mission so we can drop
		// its context entry after tools/call executes, forcing a panic in
		// adapter.call's own post-HostCall s.allowed(caller) path.
		tree := &mission{
			id:      who.Context,
			root:    sess.ID,
			current: grants[0].GrantView,
			grants:  []broker.GrantView{grants[0].GrantView},
		}
		s := &server{
			ctx:       t.Context(),
			gateway:   l.gw,
			broker:    l.br,
			contexts:  map[string]*mission{who.Context: tree},
			hosts:     map[string]*member{},
			members:   map[string]*member{},
			proposals: map[string]*proposal{},
			open:      map[proposalKey]*proposal{},
		}

		beforeExecs := l.mock.TotalExecutions()
		beforeEvs := len(l.log.Events())
		l.callUpstream = func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			// Run the real verified call, then remove the mission context and
			// return OutcomeUnknown so HostCall returns UPSTREAM_UNAVAILABLE
			// and adapter.call falls through to s.allowed(caller), triggering
			// a nil-deref panic recovered directly by adapter.call.
			_, _ = client.CallVerifiedEvidence(ctx, name, args, verify)
			s.mu.Lock()
			delete(s.contexts, who.Context)
			s.mu.Unlock()
			return backend.CallEvidence{Outcome: backend.OutcomeUnknown, Attempted: true}, backend.ErrUnavailable
		}
		defer func() { l.callUpstream = nil }()

		body, err := json.Marshal(scan(a, 80))
		check(t, err)
		req := httptest.NewRequest(http.MethodPost, "/adapter/v1/call", bytes.NewReader(body))
		req.Header.Set(firewall.HeaderSessionToken, who.Token)
		w := httptest.NewRecorder()
		s.call(w, req, sess)

		if l.mock.TotalExecutions() != beforeExecs+1 {
			t.Fatalf("expected backend to have executed before adapter panic: %d -> %d", beforeExecs, l.mock.TotalExecutions())
		}
		if w.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 unknown response, got %d: %s", w.Code, w.Body.String())
		}
		var got map[string]any
		check(t, json.Unmarshal(w.Body.Bytes(), &got))
		msg, _ := got["message"].(string)
		reqID, _ := got["request_id"].(string)
		if got["status"] != audit.ExecutionUnknown ||
			got["reason"] != "internal_error" ||
			got["execution_outcome"] != audit.ExecutionUnknown ||
			got["backend_attempted"] != true ||
			got["backend_executed"] != true ||
			reqID == "" {
			t.Fatalf("unexpected direct post-dispatch adapter response: %v", got)
		}
		if strings.Contains(strings.ToLower(msg), "denied") || !strings.Contains(strings.ToLower(msg), "unknown") || !strings.Contains(strings.ToLower(msg), "retry") {
			t.Fatalf("direct post-dispatch message must warn outcome unknown / do not retry, never denied: %q", msg)
		}

		newEvs := l.log.Events()[beforeEvs:]
		if len(newEvs) < 2 {
			t.Fatalf("expected pre-dispatch + post-panic audit events, got %+v", newEvs)
		}
		if newEvs[0].Category != firewall.CategoryPreDispatch || newEvs[0].RequestID != reqID {
			t.Fatalf("expected correlated AUTH_DISPATCHING first, got %+v", newEvs[0])
		}
		last := newEvs[len(newEvs)-1]
		if last.Category != firewall.CategoryInternalError ||
			last.Outcome != audit.Deny ||
			last.ExecutionOutcome != audit.ExecutionUnknown ||
			!last.BackendAttempted ||
			last.RequestID != reqID ||
			last.CallID != reqID {
			t.Fatalf("unexpected direct post-dispatch audit event: %+v", last)
		}
		if len(s.events.history) == 0 {
			t.Fatal("expected timeline event from adapter recover")
		}
		tl := s.events.history[len(s.events.history)-1]
		if tl.Kind != audit.ExecutionUnknown ||
			tl.Detail["backend_attempted"] != true ||
			tl.Detail["backend_executed"] != true ||
			tl.Detail["execution_outcome"] != audit.ExecutionUnknown ||
			tl.Detail["request_id"] != reqID {
			t.Fatalf("unexpected direct post-dispatch timeline event: %+v", tl)
		}
	})

	t.Run("panic inside the adapter recover path still answers unknown", func(t *testing.T) {
		l := setup(t)
		who := l.register(t, "guarded-recover-host", "")
		l.approve(t, who, scan(a, 80))

		sess, err := l.br.Sessions.Authenticate(who.Token)
		check(t, err)
		grants := l.grants(t, who.Context)
		if len(grants) == 0 {
			t.Fatal("expected approved mission grant")
		}
		tree := &mission{
			id:      who.Context,
			root:    sess.ID,
			current: grants[0].GrantView,
			grants:  []broker.GrantView{grants[0].GrantView},
		}
		s := &server{
			ctx:       t.Context(),
			gateway:   l.gw,
			broker:    l.br,
			contexts:  map[string]*mission{who.Context: tree},
			hosts:     map[string]*member{},
			members:   map[string]*member{},
			proposals: map[string]*proposal{},
			open:      map[proposalKey]*proposal{},
		}

		beforeCalls := 0
		l.sink.mu.Lock()
		beforeCalls = l.sink.calls
		l.sink.mu.Unlock()
		l.callUpstream = func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
			_, _ = client.CallVerifiedEvidence(ctx, name, args, verify)
			s.mu.Lock()
			delete(s.contexts, who.Context)
			s.mu.Unlock()
			// Fail every audit write from the adapter recover path onward.
			l.sink.PanicAfter(beforeCalls + 3)
			return backend.CallEvidence{Outcome: backend.OutcomeUnknown, Attempted: true}, backend.ErrUnavailable
		}
		defer func() { l.callUpstream = nil }()

		body, err := json.Marshal(scan(a, 80))
		check(t, err)
		req := httptest.NewRequest(http.MethodPost, "/adapter/v1/call", bytes.NewReader(body))
		req.Header.Set(firewall.HeaderSessionToken, who.Token)
		w := httptest.NewRecorder()
		s.call(w, req, sess)

		if w.Code != http.StatusOK {
			t.Fatalf("expected HTTP 200 unknown fallback, got %d: %s", w.Code, w.Body.String())
		}
		var got map[string]any
		check(t, json.Unmarshal(w.Body.Bytes(), &got))
		if got["status"] != audit.ExecutionUnknown ||
			got["execution_outcome"] != audit.ExecutionUnknown ||
			got["backend_attempted"] != true ||
			got["backend_executed"] != true {
			t.Fatalf("unexpected guarded adapter response: %v", got)
		}
		msg, _ := got["message"].(string)
		if strings.Contains(strings.ToLower(msg), "denied") || !strings.Contains(strings.ToLower(msg), "unknown") {
			t.Fatalf("guarded adapter message must warn unknown, never denied: %q", msg)
		}
	})
}
