package firewall

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/testcap"
	"scopelock-mcp/internal/toolcontract"
)

type lab struct {
	gw      *Gateway
	rec     *audit.Recorder
	svc     *delegation.Service
	v       *auth.Verifier
	priv    []byte
	now     time.Time
	root    []byte // serialized root token
	rootRef string // handle with NO trusted scope (like an admin-provided root)
	rootSc  policy.ScopeV2
}

func newLab(t *testing.T) *lab {
	t.Helper()
	now := time.Now()
	clock := func() time.Time { return now }

	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := auth.NewVerifier(pub, "test-gateway", labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	scope := labpolicy.ScopeV2("test-gateway", now.Add(30*time.Minute), []string{"192.168.56.0/24"}, []int{22, 80, 443, 8080}, []string{"auth-log-01", "web-access-01"})
	root, err := auth.Issue(priv, "test-gateway", scope, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	store := delegation.NewStore(0, clock)
	svc := &delegation.Service{Verifier: v, Store: store, MaxTTL: 5 * time.Minute, Now: clock}
	rootRef, err := store.Put(root, scope.NotAfter.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rec := &audit.Recorder{}
	pins, err := toolcontract.NewPins("", slices.Collect(maps.Values(labpolicy.Definitions())), now)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{
		Verifier:          v,
		Delegation:        svc,
		Upstream:          &backend.Client{},
		Pins:              pins,
		Audit:             rec,
		Now:               clock,
		OrchestratorToken: "test-orch-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &lab{gw: gw, rec: rec, svc: svc, v: v, priv: priv, now: now, root: root, rootRef: rootRef, rootSc: scope}
}

// child delegates a trusted child limited to the given ports/artifacts.
func (l *lab) child(t *testing.T, ports []int64, artifacts []string) (handle string, token []byte) {
	t.Helper()
	var targets []string
	if len(ports) > 0 {
		targets = []string{"192.168.56.0/24"}
	}
	ps := make([]int, len(ports))
	for i, v := range ports {
		ps[i] = int(v)
	}
	req := delegation.Request{Parent: l.rootRef, TTL: time.Minute, Grants: labpolicy.Grants(targets, ps, artifacts)}
	res, err := l.svc.Delegate(req)
	if err != nil {
		t.Fatalf("delegate: %v", err)
	}
	tok, _, err := l.svc.Store.Resolve(res.Handle)
	if err != nil {
		t.Fatal(err)
	}
	return res.Handle, tok
}

func (l *lab) scan(ctx context.Context, capRef, target string, ports ...int) (audit.Event, string) {
	raw, _ := json.Marshal(map[string]any{"capability": capRef, "target": target, "ports": ports})
	res := l.gw.protected(ctx, EndpointWorker, policy.OpScanTCP, raw, nil).toolResult()
	ev, _ := l.rec.Last()
	return ev, res.Content[0].(*mcp.TextContent).Text
}

// widen appends an offline block that widens ports (a holder can always do
// this with Biscuit itself). The gateway still enforces the intersection.
func (l *lab) widen(t *testing.T, tok []byte, ports []uint16) []byte {
	t.Helper()
	s := l.rootSc.Clone()
	var values []string
	for _, v := range ports {
		values = append(values, strconv.Itoa(int(v)))
	}
	testcap.Set(&s, "ports", values...)
	return testcap.Append(t, tok, s, 0)

}

func portsParam(t *testing.T, ev audit.Event, key string) []uint16 {
	t.Helper()
	v, ok := ev.Params[key]
	if !ok {
		return nil
	}
	p, ok := v.([]uint16)
	if !ok {
		t.Fatalf("%s has type %T", key, v)
	}
	return p
}

func assertNoGranted(t *testing.T, ev audit.Event) {
	t.Helper()
	for _, k := range []string{"granted_targets", "granted_ports", "granted_artifacts"} {
		if _, ok := ev.Params[k]; ok {
			t.Fatalf("%s must not be recorded without a trusted scope: %v", k, ev.Params)
		}
	}
}

func TestPortDenialReportsTrustedGrantedPorts(t *testing.T) {
	l := newLab(t)
	handle, _ := l.child(t, []int64{80, 443}, nil)

	ev, _ := l.scan(context.Background(), handle, "192.168.56.110", 22)
	if ev.Category != audit.CapabilityScopeDenied {
		t.Fatalf("category = %s", ev.Category)
	}
	if ev.Params["scope_denial_cause"] != "ports" {
		t.Fatalf("cause = %v", ev.Params["scope_denial_cause"])
	}
	if got := portsParam(t, ev, "granted_ports"); !reflect.DeepEqual(got, []uint16{80, 443}) {
		t.Fatalf("granted_ports = %v", got)
	}
	if got := portsParam(t, ev, "offending_ports"); !reflect.DeepEqual(got, []uint16{22}) {
		t.Fatalf("offending_ports = %v", got)
	}
	if ev.Params["offending_target"] != "192.168.56.110/32" || ev.Params["granted_targets"] != "192.168.56.0/24" {
		t.Fatalf("params = %v", ev.Params)
	}
	if !strings.Contains(ev.Reason, "port(s) 22") || !strings.Contains(ev.Reason, "[80,443]") {
		t.Fatalf("reason = %q", ev.Reason)
	}
}

func TestPortDenialReportsOnlyOffendingPorts(t *testing.T) {
	l := newLab(t)
	handle, _ := l.child(t, []int64{80, 443}, nil)
	ev, _ := l.scan(context.Background(), handle, "192.168.56.110", 80, 22, 8080)
	if got := portsParam(t, ev, "offending_ports"); !reflect.DeepEqual(got, []uint16{22, 8080}) {
		t.Fatalf("offending_ports = %v", got)
	}
}

func TestTargetAndArtifactDenialCauses(t *testing.T) {
	l := newLab(t)
	handle, _ := l.child(t, []int64{80}, []string{"auth-log-01"})

	ev, _ := l.scan(context.Background(), handle, "8.8.8.8", 80)
	if ev.Params["scope_denial_cause"] != "target" || !strings.Contains(ev.Reason, "target 8.8.8.8") {
		t.Fatalf("target denial: cause=%v reason=%q", ev.Params["scope_denial_cause"], ev.Reason)
	}

	raw := json.RawMessage(`{"capability":"` + handle + `","artifact_id":"secret-keys"}`)
	_ = l.gw.protected(context.Background(), EndpointWorker, policy.OpReadLabArtifact, raw, nil)
	ev, _ = l.rec.Last()
	if ev.Params["scope_denial_cause"] != "artifact" || ev.Params["offending_artifact"] != "secret-keys" {
		t.Fatalf("artifact denial params = %v", ev.Params)
	}
	if !reflect.DeepEqual(ev.Params["granted_artifacts"], []string{"auth-log-01"}) {
		t.Fatalf("granted_artifacts = %v", ev.Params["granted_artifacts"])
	}
}

func TestOperationDenialCause(t *testing.T) {
	l := newLab(t)
	handle, _ := l.child(t, nil, []string{"auth-log-01"}) // artifacts only
	ev, _ := l.scan(context.Background(), handle, "192.168.56.110", 80)
	if ev.Category != audit.CapabilityScopeDenied || ev.Params["scope_denial_cause"] != "operation" {
		t.Fatalf("category=%s params=%v", ev.Category, ev.Params)
	}
}

// A holder can append a widening block offline. Biscuit enforces the
// intersection of all blocks, so the call is denied, and the operator message
// must report what the gateway granted — not what the attacker's block claims.
func TestOfflineWideningDeniedAndReportsTrustedPorts(t *testing.T) {
	l := newLab(t)
	handle, childTok := l.child(t, []int64{80, 443}, nil)
	widened := l.widen(t, childTok, []uint16{22, 80, 443, 8080})

	if _, err := l.v.Inspect(widened); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("widened block accepted for preflight: %v", err)
	}

	// (1) The gateway holds this token under a handle with the scope it granted.
	h2, err := l.svc.Store.PutWithScope(widened, l.now.Add(time.Hour), mustScopeOf(t, l, handle))
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := l.scan(context.Background(), h2, "192.168.56.110", 22)
	if ev.Category != audit.CapabilityScopeDenied {
		t.Fatalf("widened token must still be denied, got %s", ev.Category)
	}
	if got := portsParam(t, ev, "granted_ports"); !reflect.DeepEqual(got, []uint16{80, 443}) {
		t.Fatalf("granted_ports = %v, want the trusted [80 443]", got)
	}
	if strings.Contains(ev.Reason, "22,80") || strings.Contains(ev.Reason, "8080") {
		t.Fatalf("reason leaks widened ports: %q", ev.Reason)
	}

	// (2) Presented as a raw token there is NO trusted scope: no allowed list.
	ev, _ = l.scan(context.Background(), auth.Encode(widened), "192.168.56.110", 22)
	if ev.Category != audit.CapabilityScopeDenied {
		t.Fatalf("raw widened token must be denied, got %s", ev.Category)
	}
	assertNoGranted(t, ev)
	if ev.Params["scope_denial_cause"] != "unknown" {
		t.Fatalf("cause = %v", ev.Params["scope_denial_cause"])
	}
	if got := portsParam(t, ev, "offending_ports"); !reflect.DeepEqual(got, []uint16{22}) {
		t.Fatalf("offending_ports = %v", got)
	}
	if strings.Contains(ev.Reason, "allowed") || strings.Contains(ev.Reason, "granted") {
		t.Fatalf("raw-token reason claims an allowed list: %q", ev.Reason)
	}
}

func mustScopeOf(t *testing.T, l *lab, handle string) policy.ScopeV2 {
	t.Helper()
	sc, ok := l.svc.Store.ScopeOf(handle)
	if !ok {
		t.Fatal("delegated handle has no trusted scope")
	}
	return sc
}

func TestRawTokenDenialReportsNoAllowedList(t *testing.T) {
	l := newLab(t)
	// The exact (valid) root token, presented raw: denied only because port
	// 9999 is outside it. We may say what was requested, not what is allowed.
	ev, _ := l.scan(context.Background(), auth.Encode(l.root), "192.168.56.110", 9999)
	if ev.Category != audit.CapabilityScopeDenied {
		t.Fatalf("category = %s", ev.Category)
	}
	assertNoGranted(t, ev)
	if ev.Params["offending_target"] != "192.168.56.110/32" {
		t.Fatalf("offending_target = %v", ev.Params["offending_target"])
	}
	if got := portsParam(t, ev, "offending_ports"); !reflect.DeepEqual(got, []uint16{9999}) {
		t.Fatalf("offending_ports = %v", got)
	}
	if !strings.Contains(ev.Reason, "9999") || strings.Contains(ev.Reason, "[") {
		t.Fatalf("reason = %q", ev.Reason)
	}

	// A handle stored without a scope (admin root) behaves the same.
	ev, _ = l.scan(context.Background(), l.rootRef, "192.168.56.110", 9999)
	assertNoGranted(t, ev)
}

func TestBrokeredSessionDenialUsesGrantViewScope(t *testing.T) {
	l := newLab(t)
	clock := func() time.Time { return l.now }
	reg, err := session.NewRegistry("", clock)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := revocation.New("", clock)
	if err != nil {
		t.Fatal(err)
	}
	br, err := broker.New(l.v, reg, rev, 5*time.Minute, clock)
	if err != nil {
		t.Fatal(err)
	}
	l.gw.cfg.Broker = br

	orch, _, err := reg.CreateRoot("ctx_test", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rootScope := l.rootSc
	rootScope.ContextID = "ctx_test"
	rootTok, err := auth.Issue(l.priv, "test-gateway", rootScope, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := br.BindRoot(orch, rootTok, rootScope.NotAfter); err != nil {
		t.Fatal(err)
	}
	out, err := br.Delegate(orch, "", labpolicy.ScopeV2("test-gateway", time.Time{}, []string{"192.168.56.0/24"}, []int{80, 443}, nil), time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.WithValue(context.Background(), callerSessionCtxKey{}, authenticatedSession{session: out.WorkerSession})
	ev, body := l.scan(ctx, "", "192.168.56.110", 22)
	if ev.Category != audit.CapabilityScopeDenied {
		t.Fatalf("category = %s (%s)", ev.Category, ev.Reason)
	}
	if got := portsParam(t, ev, "granted_ports"); !reflect.DeepEqual(got, []uint16{80, 443}) {
		t.Fatalf("granted_ports = %v", got)
	}
	if ev.Params["capability"] != "broker_session" {
		t.Fatalf("capability param = %v", ev.Params["capability"])
	}
	if strings.Contains(body, out.WorkerAuthToken) {
		t.Fatal("response leaks the session token")
	}
}

func TestMissionHandleCarriesApprovedScope(t *testing.T) {
	l := newLab(t)
	approved := labpolicy.ScopeV2("test-gateway", l.now.Add(time.Minute), []string{"192.168.56.0/24"}, []int{80, 443}, nil)
	sc, ok := missionPolicyScope(labpolicy.Profiles(), approved, "ctx_x", l.now.Add(time.Minute).Truncate(time.Second))
	if !ok {
		t.Fatal("approved scope did not convert")
	}
	h, err := l.gw.cachedMissionHandle("cap-1", l.root, l.now.Add(time.Minute), sc, ok)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := l.svc.Store.ScopeOf(h)
	if !ok || !reflect.DeepEqual(got.Grants[0].Constraints["ports"].Values, []string{"443", "80"}) {
		t.Fatalf("mission scope = %+v ok=%v", got, ok)
	}
	// Cached: same capability ID returns the same handle (scope preserved).
	h2, err := l.gw.cachedMissionHandle("cap-1", l.root, l.now.Add(time.Minute), sc, ok)
	if err != nil || h2 != h {
		t.Fatalf("cache miss: %v %q vs %q", err, h2, h)
	}
}

func TestDenialDoesNotChangeDecision(t *testing.T) {
	// Enrichment only rewrites diagnostics; an in-scope call is still decided
	// by the verifier (here: allowed past auth, then fails closed upstream).
	l := newLab(t)
	handle, _ := l.child(t, []int64{80}, nil)
	ev, _ := l.scan(context.Background(), handle, "192.168.56.110", 80)
	if ev.Category == audit.CapabilityScopeDenied {
		t.Fatalf("in-scope call denied as scope violation: %s", ev.Reason)
	}
	if _, ok := ev.Params["scope_denial_cause"]; ok {
		t.Fatal("scope denial params recorded for a non-scope denial")
	}
}

func TestAuditAndResponseContainNoSecrets(t *testing.T) {
	l := newLab(t)
	handle, childTok := l.child(t, []int64{80, 443}, nil)
	widenedRaw := auth.Encode(l.widen(t, childTok, []uint16{22, 80, 443}))
	rawRoot := auth.Encode(l.root)
	const sessTok = "slsess_secretsessiontoken"

	var bodies []string
	for _, ref := range []string{handle, widenedRaw, rawRoot, l.rootRef, "cap_deadbeefdeadbeefdeadbeefdeadbeef"} {
		_, body := l.scan(context.Background(), ref, "192.168.56.110", 22)
		bodies = append(bodies, body)
	}
	raw, err := json.Marshal(l.rec.Events())
	if err != nil {
		t.Fatal(err)
	}
	all := string(raw) + strings.Join(bodies, "\n")
	for name, secret := range map[string]string{
		"child handle": handle, "root handle": l.rootRef, "widened token": widenedRaw,
		"root token": rawRoot, "token prefix": rawRoot[:24], "session token": sessTok,
		"orchestrator bearer": "test-orch-token", "forged handle": "deadbeefdeadbeef",
	} {
		if strings.Contains(all, secret) {
			t.Errorf("audit/response contains the %s", name)
		}
	}
}

func TestDescribeScopeDenialPure(t *testing.T) {
	trusted := labpolicy.ScopeV2("test-gateway", time.Time{}, []string{"10.0.0.0/24"}, []int{80}, []string{"a-1"})
	scan := func(target string, ports ...uint16) policy.Request {
		return testcap.Request(policy.OpScanTCP, map[string]any{"target": netip.MustParsePrefix(target).Addr().String(), "ports": ports}, time.Now())
	}
	cases := []struct {
		name    string
		req     policy.Request
		granted policy.ScopeV2
		trusted bool
		cause   string
	}{
		{"target", scan("8.8.8.8/32", 80), trusted, true, "target"},
		{"ports", scan("10.0.0.5/32", 80, 22), trusted, true, "ports"},
		{"in scope", scan("10.0.0.5/32", 80), trusted, true, "unknown"},
		{"artifact", testcap.Request(policy.OpReadLabArtifact, map[string]string{"artifact_id": "b-2"}, time.Now()), trusted, true, "artifact"},
		{"operation", policy.Request{Tool: policy.ToolKey{Tool: "other"}}, trusted, true, "operation"},
		{"no artifacts granted", testcap.Request(policy.OpReadLabArtifact, map[string]string{"artifact_id": "a-1"}, time.Now()), policy.ScopeV2{
			Grants: trusted.Grants[:1]}, true, "operation"},
		{"untrusted", scan("10.0.0.5/32", 22), trusted, false, "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := describeScopeDenial(tc.req, tc.granted, tc.trusted)
			if d.Cause != tc.cause {
				t.Fatalf("cause = %s, want %s", d.Cause, tc.cause)
			}
			if !tc.trusted && (d.Trusted || d.AllowedPorts != nil || d.AllowedTargets != nil || d.AllowedArtifacts != nil) {
				t.Fatalf("untrusted detail carries an allowed list: %+v", d)
			}
		})
	}
}

func TestRegistryDenialKeepsLiteralOutOfAudit(t *testing.T) {
	req := testcap.Request(policy.OpScanTCP, map[string]any{"target": "192.0.2.1", "ports": []int{80}}, time.Now())
	const literal = "private value"
	arg := req.Args.Constrained["target"]
	arg.Primitive, arg.Canonical = "exact", literal
	req.Args.Constrained["target"] = arg
	rejection := &auth.Error{Kind: auth.KindScope, Detail: "failed check containing " + literal}
	for _, id := range []string{"custom", "lab"} {
		req.Tool.Upstream = id
		ev := audit.Event{Reason: rejection.Error()}
		enrichScopeDenial(&ev, req, policy.ScopeV2{}, false, rejection)
		raw, err := json.Marshal(ev)
		if err != nil || ev.Reason != auth.DenialReason(rejection) || strings.Contains(string(raw), literal) {
			t.Fatal(string(raw), err)
		}
	}
}

func TestStaleGrantNeedsReapproval(t *testing.T) {
	for _, change := range []string{"profile", "contract"} {
		t.Run(change, func(t *testing.T) {
			l := newLab(t)
			sc := labpolicy.ScopeV2(l.v.Audience(), l.now.Add(time.Hour), []string{"192.168.56.0/24"}, []int{80}, nil)
			g := &sc.Grants[0]
			p, _ := labpolicy.Profiles().Lookup(g.Tool)
			tool := labpolicy.Definitions()[g.Tool.Tool]
			if change == "profile" {
				p.Output.MaxBytes--
			} else {
				tool.Title = "Earlier definition"
				p.Contract, _ = toolcontract.Fingerprint(tool)
			}
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			old, err := profile.LoadForTool("lab", raw, tool)
			if err != nil {
				t.Fatal(err)
			}
			pm, err := policy.NewProfileMap(old)
			if err != nil {
				t.Fatal(err)
			}
			g.Contract = old.Contract
			g.Profile, err = old.Digest()
			if err != nil {
				t.Fatal(err)
			}
			tok, err := auth.Issue(l.priv, l.v.Audience(), sc, pm)
			if err != nil {
				t.Fatal(err)
			}
			ev, body := l.scan(t.Context(), auth.Encode(tok), "192.168.56.110", 80)
			if ev.Category != audit.CapabilityScopeDenied || ev.BackendAttempted ||
				!strings.Contains(ev.Reason, "policy changed") || !strings.Contains(ev.Reason, "re-approval") || !strings.Contains(body, ev.Reason) {
				t.Fatalf("stale %s: %s", change, body)
			}
		})
	}
}

func TestDispatchRechecksAuthorization(t *testing.T) {
	for _, want := range []string{audit.CapabilityExpired, audit.CapabilityRevoked, audit.ToolContractMismatch} {
		t.Run(want, func(t *testing.T) {
			l := newLab(t)
			handle, tok := l.child(t, []int64{80}, nil)
			info, err := l.v.Inspect(tok)
			if err != nil {
				t.Fatal(err)
			}
			rev, err := revocation.New("", nil)
			if err != nil {
				t.Fatal(err)
			}
			l.gw.cfg.Revocation = rev
			var contacted atomic.Bool
			l.gw.cfg.Now = func() time.Time {
				if contacted.Load() && want == audit.CapabilityExpired {
					return l.now.Add(2 * time.Minute) // child expired, root still valid
				}
				return l.now
			}
			mock := mocktool.New()
			handler := mock.MCPHandler("secret")
			// The upstream is first contacted after the initial authorization and revocation check.
			var once sync.Once
			srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				once.Do(func() {
					contacted.Store(true)
					var err error
					switch want {
					case audit.CapabilityRevoked:
						err = rev.RevokeCapability(info.RevocationIDs[0], "root revoked")
					case audit.ToolContractMismatch:
						err = mock.SetVariant(mocktool.VariantDescriptionChanged)
					}
					if err != nil {
						t.Error(err)
					}
				})
				handler.ServeHTTP(w, r)
			}))
			transport := srv.Client().Transport.(*http.Transport)
			*l.gw.cfg.Upstream = *backend.NewWithTransport("http://lab/mcp", "secret", 5*time.Second, transport)
			ev, body := l.scan(t.Context(), handle, "192.168.56.110", 80)
			if !contacted.Load() || ev.Category != want || ev.BackendAttempted || mock.TotalExecutions() != 0 {
				t.Fatalf("want %s at dispatch, got %s", want, body)
			}
			if want == audit.ToolContractMismatch && !strings.Contains(ev.Reason, "re-approval") {
				t.Fatal(ev.Reason)
			}
		})
	}
}

func wireMockUpstream(t *testing.T, l *lab, onRequest func()) *mocktool.Server {
	t.Helper()
	mock := mocktool.New()
	handler := mock.MCPHandler("secret")
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onRequest != nil {
			onRequest()
		}
		handler.ServeHTTP(w, r)
	}))
	transport := srv.Client().Transport.(*http.Transport)
	*l.gw.cfg.Upstream = *backend.NewWithTransport("http://lab/mcp", "secret", 5*time.Second, transport)
	return mock
}

func TestAuthorizationTimeoutDeniesWithoutCallingBackend(t *testing.T) {
	multiBranch := func(t *testing.T, l *lab) string {
		t.Helper()
		sc := labpolicy.ScopeV2(l.v.Audience(), l.now.Add(30*time.Minute), []string{"10.0.0.0/24"}, []int{22}, nil)
		sc.Grants = append(sc.Grants, labpolicy.Grants([]string{"192.168.56.0/24"}, []int{80}, nil)...)
		tok, err := auth.Issue(l.priv, l.v.Audience(), sc, labpolicy.Profiles())
		if err != nil {
			t.Fatal(err)
		}
		return auth.Encode(tok)
	}

	t.Run("normal call allowed", func(t *testing.T) {
		l := newLab(t)
		mock := wireMockUpstream(t, l, nil)
		tok := multiBranch(t, l)
		ev, body := l.scan(t.Context(), tok, "192.168.56.110", 80)
		if ev.Outcome != audit.Allow || ev.Category != audit.AuthAllowed || mock.TotalExecutions() != 1 {
			t.Fatalf("normal multi-branch call should execute backend: %s (execs=%d)", body, mock.TotalExecutions())
		}
	})

	waitSignal := func(t *testing.T, ch <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
		}
	}

	t.Run("timeout before later matching branch", func(t *testing.T) {
		l := newLab(t)
		mock := wireMockUpstream(t, l, nil)
		tok := multiBranch(t, l)

		entered := make(chan struct{}, 1)
		finished := make(chan struct{}, 1)
		release := make(chan struct{})
		var started atomic.Bool
		l.gw.cfg.Verifier = l.v.CloneWithDeadlineForTest(80*time.Millisecond, 2, func(a biscuit.Authorizer) error {
			started.Store(true)
			entered <- struct{}{}
			defer func() { finished <- struct{}{} }()
			<-release
			return a.Authorize()
		})
		t.Cleanup(func() {
			close(release)
			if started.Load() {
				<-finished
			}
		})

		ev, body := l.scan(t.Context(), tok, "192.168.56.110", 80)
		waitSignal(t, entered, "evaluator entry")
		if ev.Outcome != audit.Deny || ev.Reason != "authorization timeout" || ev.BackendAttempted || mock.TotalExecutions() != 0 {
			t.Fatalf("want timeout denial with 0 backend calls, got %s (execs=%d)", body, mock.TotalExecutions())
		}
		if slices.Contains(ev.ChecksPassed, "biscuit_signature_chain") {
			t.Fatalf("timeout should not claim signature check passed: %v", ev.ChecksPassed)
		}
	})

	t.Run("timeout with missing final atom", func(t *testing.T) {
		l := newLab(t)
		mock := wireMockUpstream(t, l, nil)
		sc := labpolicy.ScopeV2(l.v.Audience(), l.now.Add(30*time.Minute), []string{"192.168.56.0/24"}, []int{80}, nil)
		sc.ContextID = "ctx-required"
		tok, err := auth.Issue(l.priv, l.v.Audience(), sc, labpolicy.Profiles())
		if err != nil {
			t.Fatal(err)
		}

		entered := make(chan struct{}, 1)
		finished := make(chan struct{}, 1)
		release := make(chan struct{})
		var started atomic.Bool
		l.gw.cfg.Verifier = l.v.CloneWithDeadlineForTest(80*time.Millisecond, 2, func(a biscuit.Authorizer) error {
			started.Store(true)
			entered <- struct{}{}
			defer func() { finished <- struct{}{} }()
			<-release
			return a.Authorize()
		})
		t.Cleanup(func() {
			close(release)
			if started.Load() {
				<-finished
			}
		})

		ev, body := l.scan(t.Context(), auth.Encode(tok), "192.168.56.110", 80)
		waitSignal(t, entered, "evaluator entry")
		if ev.Outcome != audit.Deny || ev.Reason != "authorization timeout" || ev.BackendAttempted || mock.TotalExecutions() != 0 {
			t.Fatalf("want timeout denial on missing final atom, got %s (execs=%d)", body, mock.TotalExecutions())
		}
	})

	t.Run("dispatch recheck timeout", func(t *testing.T) {
		l := newLab(t)
		var contacted, blockRecheck, started atomic.Bool
		var once sync.Once
		mock := wireMockUpstream(t, l, func() {
			once.Do(func() {
				contacted.Store(true)
				blockRecheck.Store(true)
			})
		})

		entered := make(chan struct{}, 1)
		finished := make(chan struct{}, 1)
		release := make(chan struct{})
		// Give initial 2-block authorization ample budget under -race so only
		// the blocked dispatch recheck hits the deadline.
		l.gw.cfg.Verifier = l.v.CloneWithDeadlineForTest(150*time.Millisecond, 2, func(a biscuit.Authorizer) error {
			if blockRecheck.Load() {
				started.Store(true)
				entered <- struct{}{}
				defer func() { finished <- struct{}{} }()
				<-release
			}
			return a.Authorize()
		})
		t.Cleanup(func() {
			close(release)
			if started.Load() {
				<-finished
			}
		})

		handle, _ := l.child(t, []int64{80}, nil)
		ev, body := l.scan(t.Context(), handle, "192.168.56.110", 80)
		waitSignal(t, entered, "recheck evaluator entry")
		if !contacted.Load() || ev.Outcome != audit.Deny || ev.Reason != "authorization timeout" || ev.BackendAttempted || mock.TotalExecutions() != 0 {
			t.Fatalf("want dispatch recheck timeout denial with 0 backend calls, got %s (contacted=%v execs=%d)", body, contacted.Load(), mock.TotalExecutions())
		}
	})

	t.Run("semaphore full fails closed", func(t *testing.T) {
		l := newLab(t)
		mock := wireMockUpstream(t, l, nil)
		handle, _ := l.child(t, []int64{80}, nil)

		var block, started atomic.Bool
		block.Store(true)
		var calls atomic.Int32
		entered := make(chan struct{}, 2)
		finished := make(chan struct{}, 2)
		release := make(chan struct{})
		l.gw.cfg.Verifier = l.v.CloneWithDeadlineForTest(120*time.Millisecond, 1, func(a biscuit.Authorizer) error {
			calls.Add(1)
			if block.Load() {
				started.Store(true)
				entered <- struct{}{}
				defer func() { finished <- struct{}{} }()
				<-release
			}
			return a.Authorize()
		})
		released := false
		t.Cleanup(func() {
			if !released {
				close(release)
				if started.Load() {
					<-finished
				}
			}
		})

		ev1, body1 := l.scan(t.Context(), handle, "192.168.56.110", 80)
		waitSignal(t, entered, "first slot entry")
		if ev1.Outcome != audit.Deny || ev1.Reason != "authorization timeout" || mock.TotalExecutions() != 0 {
			t.Fatalf("first call want timeout denial, got %s", body1)
		}

		start := time.Now()
		ev2, body2 := l.scan(t.Context(), handle, "192.168.56.110", 80)
		if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
			t.Fatalf("semaphore-full request blocked too long: %v", elapsed)
		}
		if ev2.Outcome != audit.Deny || ev2.Reason != "authorization timeout" || ev2.BackendAttempted || mock.TotalExecutions() != 0 {
			t.Fatalf("semaphore-full call want timeout denial with 0 backend calls, got %s", body2)
		}
		if calls.Load() != 1 {
			t.Fatalf("evaluator called %d times while single slot was occupied; want 1", calls.Load())
		}

		block.Store(false)
		close(release)
		released = true
		<-finished

		ev3, body3 := l.scan(t.Context(), handle, "192.168.56.110", 80)
		if ev3.Outcome != audit.Allow || mock.TotalExecutions() != 1 {
			t.Fatalf("normal call after drain should succeed: %s (execs=%d)", body3, mock.TotalExecutions())
		}
	})
}

func TestRequireBrokerSessionConfigValidation(t *testing.T) {
	l := newLab(t)
	reg, err := session.NewRegistry("", func() time.Time { return l.now })
	if err != nil {
		t.Fatal(err)
	}
	rev, err := revocation.New("", func() time.Time { return l.now })
	if err != nil {
		t.Fatal(err)
	}
	br, err := broker.New(l.v, reg, rev, 5*time.Minute, func() time.Time { return l.now })
	if err != nil {
		t.Fatal(err)
	}
	baseCfg := func() Config {
		return Config{
			Verifier:          l.v,
			Delegation:        l.svc,
			Upstream:          &backend.Client{},
			Pins:              l.gw.cfg.Pins,
			Audit:             &audit.Recorder{},
			Now:               func() time.Time { return l.now },
			OrchestratorToken: "orch",
			WorkerToken:       "worker",
		}
	}

	// RequireBrokerSession + ImplicitWorkerGrant must fail at startup.
	cfg := baseCfg()
	cfg.Broker = br
	cfg.RequireBrokerSession = true
	cfg.ImplicitWorkerGrant = true
	if _, err := New(cfg); err == nil {
		t.Fatal("expected New to reject RequireBrokerSession + ImplicitWorkerGrant")
	}

	// RequireBrokerSession + AllowLegacyBearer must fail at startup.
	cfg = baseCfg()
	cfg.Broker = br
	cfg.RequireBrokerSession = true
	cfg.AllowLegacyBearer = true
	if _, err := New(cfg); err == nil {
		t.Fatal("expected New to reject RequireBrokerSession + AllowLegacyBearer")
	}

	// RequireBrokerSession without Broker must fail at startup.
	cfg = baseCfg()
	cfg.RequireBrokerSession = true
	if _, err := New(cfg); err == nil {
		t.Fatal("expected New to reject RequireBrokerSession without Broker")
	}

	// RequireBrokerSession with Broker succeeds and rejects non-context-bound root tokens.
	cfg = baseCfg()
	cfg.Broker = br
	cfg.RequireBrokerSession = true
	rec := &audit.Recorder{}
	cfg.Audit = rec
	gw, err := New(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	orch, _, err := reg.CreateRoot("ctx_no_bind", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// l.root has empty ContextID in Block 0.
	rootView, err := br.BindRoot(orch, l.root, l.now.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(t.Context(), callerSessionCtxKey{}, authenticatedSession{session: orch})
	resp := gw.protected(ctx, "adapter", policy.OpScanTCP, json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`), func(policy.Request) Selection {
		return Selection{GrantID: rootView.GrantID}
	})
	if resp.Decision != audit.Deny || resp.Category != audit.SessionDenied || resp.BackendExecuted {
		t.Fatalf("non-context-bound root in broker should be denied, got %+v", resp)
	}
}
