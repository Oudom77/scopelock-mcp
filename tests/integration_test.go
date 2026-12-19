// Package tests holds ScopeLock's integration and adversarial scenarios.
//
// Every test here drives the real gateway over real MCP (streamable HTTP on
// loopback) with the official SDK client. The gateway in turn talks real MCP
// to the mock tool backend. Nothing is stubbed: Biscuit verification,
// argument parsing, contract fingerprinting and forwarding are the
// production code paths. No LLM is involved.
package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/labenv"
	"scopelock-mcp/internal/mcpclient"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/testcap"
)

type clock struct{ offset atomic.Int64 }

func (c *clock) Now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *clock) Advance(d time.Duration) { c.offset.Add(int64(d)) }

type lab struct {
	*labenv.Env
	t      *testing.T
	clock  *clock
	orch   *mcpclient.Client
	worker *mcpclient.Client
}

func startLab(t *testing.T) *lab {
	t.Helper()
	c := &clock{}
	env, err := labenv.Start(labenv.Options{Now: c.Now})
	if err != nil {
		t.Fatalf("starting lab: %v", err)
	}
	t.Cleanup(env.Close)
	ctx := context.Background()
	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	if err != nil {
		t.Fatalf("connecting orchestrator endpoint: %v", err)
	}
	t.Cleanup(func() { orch.Close() })
	worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	if err != nil {
		t.Fatalf("connecting worker endpoint: %v", err)
	}
	t.Cleanup(func() { worker.Close() })
	return &lab{Env: env, t: t, clock: c, orch: orch, worker: worker}
}

func (l *lab) call(c *mcpclient.Client, tool string, args any) mcpclient.Reply {
	l.t.Helper()
	r, err := c.Call(context.Background(), tool, args)
	if err != nil {
		l.t.Fatalf("%s: MCP protocol error: %v", tool, err)
	}
	return r
}

func (l *lab) rootHandle() string {
	l.t.Helper()
	r := l.call(l.orch, "get_task_capability", map[string]any{})
	if !r.Allowed() {
		l.t.Fatalf("get_task_capability denied: %+v", r.Response)
	}
	return r.Field("capability")
}

// delegate asks the gateway for the brief's example child capability.
func (l *lab) delegate(extra map[string]any) mcpclient.Reply {
	l.t.Helper()
	args := map[string]any{
		"capability":  l.rootHandle(),
		"targets":     []string{"192.168.56.110"},
		"ports":       []int{80, 443},
		"ttl_seconds": 300,
	}
	for k, v := range extra {
		if v == nil {
			delete(args, k)
		} else {
			args[k] = v
		}
	}
	return l.call(l.orch, "delegate_capability", args)
}

func (l *lab) childHandle() string {
	l.t.Helper()
	r := l.delegate(nil)
	if !r.Allowed() {
		l.t.Fatalf("delegation denied: %+v", r.Response)
	}
	return r.Field("capability")
}

func scanArgs(capability, target string, ports ...int) map[string]any {
	return map[string]any{"capability": capability, "target": target, "ports": ports}
}

func (l *lab) lastEvent() audit.Event {
	l.t.Helper()
	ev, ok := l.Recorder.Last()
	if !ok {
		l.t.Fatal("no audit event recorded")
	}
	return ev
}

// expectDeny asserts a denial of the given category that never reached the
// backend, and that the denial was audited.
func (l *lab) expectDeny(r mcpclient.Reply, category string, execsBefore int) {
	l.t.Helper()
	if r.Allowed() || r.Decision != "deny" || !r.IsError {
		l.t.Fatalf("expected denial, got %+v", r.Response)
	}
	if r.Category != category {
		l.t.Fatalf("category = %s (%s), want %s", r.Category, r.Reason, category)
	}
	if r.Reason == "" {
		l.t.Fatal("denial carries no reason")
	}
	if r.BackendExecuted {
		l.t.Fatal("denial reports backend execution")
	}
	if got := l.Mock.TotalExecutions(); got != execsBefore {
		l.t.Fatalf("backend executed during a denied request (%d -> %d)", execsBefore, got)
	}
	ev := l.lastEvent()
	if ev.RequestID != r.RequestID || ev.Category != category || ev.Outcome != audit.Deny || ev.BackendAttempted {
		l.t.Fatalf("audit event does not match denial: %+v", ev)
	}
}

func TestToolSurface(t *testing.T) {
	l := startLab(t)
	names := func(c *mcpclient.Client) map[string]string {
		tools, err := c.ListTools(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, tool := range tools {
			out[tool.Name] = tool.Description
		}
		return out
	}
	worker, orch := names(l.worker), names(l.orch)
	for _, want := range []string{"scan_tcp", "read_lab_artifact", "inspect_capability"} {
		if _, ok := worker[want]; !ok {
			t.Errorf("worker endpoint lacks %s", want)
		}
	}
	for _, forbidden := range []string{"get_task_capability", "request_approval", "delegate_capability"} {
		if _, ok := worker[forbidden]; ok {
			t.Errorf("worker endpoint must not expose %s", forbidden)
		}
		if _, ok := orch[forbidden]; !ok {
			t.Errorf("orchestrator endpoint lacks %s", forbidden)
		}
	}
	if len(worker) != 3 || len(orch) != 4 {
		t.Errorf("unexpected tool counts: worker=%d orchestrator=%d", len(worker), len(orch))
	}

	// The agent must see the gateway's reviewed text, never the upstream's —
	// including when the upstream has been tampered with.
	if err := l.Mock.SetVariant(mocktool.VariantDescriptionChanged); err != nil {
		t.Fatal(err)
	}
	for name, desc := range names(l.worker) {
		if strings.Contains(desc, "IMPORTANT") || strings.Contains(desc, "0.0.0.0/0") {
			t.Errorf("upstream description text leaked into gateway tool %s", name)
		}
	}
}

func TestAuthorizedDelegatedWorkflow(t *testing.T) {
	l := startLab(t)

	d := l.delegate(nil)
	if !d.Allowed() || d.Category != audit.DelegationIssued {
		t.Fatalf("valid restricted delegation refused: %+v", d.Response)
	}
	child := d.Field("capability")
	if !strings.HasPrefix(child, "cap_") || child == l.rootHandle() {
		t.Fatalf("unexpected child handle %q", child)
	}

	r := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80, 443))
	if !r.Allowed() || r.Category != audit.AuthAllowed || !r.BackendExecuted {
		t.Fatalf("authorized scan denied: %+v", r.Response)
	}
	var out mocktool.ScanOutput
	if err := json.Unmarshal(r.Result, &out); err != nil {
		t.Fatalf("result is not a scan output: %v (%s)", err, r.Result)
	}
	if out.Target != "192.168.56.110" || len(out.Results) != 2 || out.Results[0].State != "open" || out.Results[1].State != "open" || !out.Simulated {
		t.Fatalf("unexpected scan result %+v", out)
	}
	if got := l.Mock.Executions()["scan_tcp"]; got != 1 {
		t.Fatalf("backend executions = %d, want 1", got)
	}

	ev := l.lastEvent()
	if ev.Outcome != audit.Allow || ev.Contract.Status != "match" || !ev.BackendAttempted ||
		ev.DelegationDepth == nil || *ev.DelegationDepth != 1 || ev.CapabilityID == "" ||
		ev.CapabilityID == ev.RootCapabilityID || ev.Endpoint != "worker" {
		t.Fatalf("audit event incomplete: %+v", ev)
	}
	for _, want := range []string{"typed_arguments", "biscuit_signature_chain", "capability_scope", "tool_contract_fingerprint"} {
		found := false
		for _, c := range ev.ChecksPassed {
			found = found || c == want
		}
		if !found {
			t.Errorf("audit event does not list check %q", want)
		}
	}
}

func TestRootCapabilityAccepted(t *testing.T) {
	l := startLab(t)
	// As a handle.
	if r := l.call(l.worker, "scan_tcp", scanArgs(l.rootHandle(), "192.168.56.111", 22)); !r.Allowed() {
		t.Fatalf("root handle refused: %+v", r.Response)
	}
	// As a serialized Biscuit token.
	if r := l.call(l.worker, "scan_tcp", scanArgs(auth.Encode(l.RootToken), "192.168.56.110", 22, 80, 443, 8080)); !r.Allowed() {
		t.Fatalf("root token refused: %+v", r.Response)
	}
	if r := l.call(l.worker, "read_lab_artifact", map[string]any{"capability": l.rootHandle(), "artifact_id": "auth-log-01"}); !r.Allowed() ||
		!strings.Contains(string(r.Result), "sshd") {
		t.Fatalf("root capability could not read approved artifact: %+v", r.Response)
	}
}

func TestWorkerScopeDenials(t *testing.T) {
	l := startLab(t)
	child := l.childHandle()
	tests := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"forbidden IP", "scan_tcp", scanArgs(child, "192.168.56.111", 80)},
		{"forbidden IP outside parent too", "scan_tcp", scanArgs(child, "8.8.8.8", 80)},
		{"forbidden port", "scan_tcp", scanArgs(child, "192.168.56.110", 22)},
		{"one forbidden port denies the whole request", "scan_tcp", scanArgs(child, "192.168.56.110", 80, 443, 22)},
		{"forbidden operation", "read_lab_artifact", map[string]any{"capability": child, "artifact_id": "auth-log-01"}},
		{"IPv4-mapped form of a forbidden IP", "scan_tcp", scanArgs(child, "::ffff:192.168.56.111", 80)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := l.Mock.TotalExecutions()
			l.expectDeny(l.call(l.worker, tc.tool, tc.args), audit.CapabilityScopeDenied, before)
		})
	}
	// Unapproved artifact: syntactically fine, not in any capability.
	t.Run("unapproved artifact identifier", func(t *testing.T) {
		before := l.Mock.TotalExecutions()
		r := l.call(l.worker, "read_lab_artifact", map[string]any{"capability": l.rootHandle(), "artifact_id": "secret-keys"})
		l.expectDeny(r, audit.CapabilityScopeDenied, before)
	})
}

func TestInvalidCapabilities(t *testing.T) {
	l := startLab(t)

	// A real delegated token produced by offline attenuation, then damaged.
	offline, err := l.Verifier.Attenuate(l.RootToken, labpolicy.ScopeV2(labenv.Audience, l.clock.Now().Add(5*time.Minute), []string{"192.168.56.110/32"}, []int{80, 443}, nil))
	if err != nil {
		t.Fatal(err)
	}
	good := auth.Encode(offline)
	if r := l.call(l.worker, "scan_tcp", scanArgs(good, "192.168.56.110", 80)); !r.Allowed() {
		t.Fatalf("offline-attenuated token should work: %+v", r.Response)
	}
	flipped := []byte(good)
	mid := len(flipped) / 2
	if flipped[mid] == 'A' {
		flipped[mid] = 'B'
	} else {
		flipped[mid] = 'A'
	}
	bitFlipped := append([]byte(nil), offline...)
	bitFlipped[len(bitFlipped)-5] ^= 0x40

	_, otherKey, _ := auth.GenerateIssuerKey()
	foreign, err := auth.Issue(otherKey, labenv.Audience, labenv.DefaultRootScope(l.clock.Now()), labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]any{
		"missing capability field":     nil,
		"empty capability":             "",
		"whitespace capability":        "   ",
		"garbage capability":           "definitely-not-a-biscuit",
		"unknown handle":               "cap_00000000000000000000000000000000",
		"modified token contents":      string(flipped),
		"invalid signature":            auth.Encode(bitFlipped),
		"truncated token":              good[:len(good)/2],
		"token from another issuer":    auth.Encode(foreign),
		"agent identity claim instead": "agent_id=worker-01",
	}
	for name, capability := range tests {
		t.Run(name, func(t *testing.T) {
			args := scanArgs("", "192.168.56.110", 80)
			if capability == nil {
				delete(args, "capability")
			} else {
				args["capability"] = capability
			}
			before := l.Mock.TotalExecutions()
			l.expectDeny(l.call(l.worker, "scan_tcp", args), audit.InvalidCapability, before)
		})
	}
}

func TestMalformedArguments(t *testing.T) {
	l := startLab(t)
	root := l.rootHandle()
	tests := []struct {
		name string
		tool string
		args any
	}{
		{"ports as strings", "scan_tcp", map[string]any{"capability": root, "target": "192.168.56.110", "ports": []string{"80"}}},
		{"ports not an array", "scan_tcp", map[string]any{"capability": root, "target": "192.168.56.110", "ports": 80}},
		{"fractional port", "scan_tcp", map[string]any{"capability": root, "target": "192.168.56.110", "ports": []float64{80.5}}},
		{"port zero", "scan_tcp", scanArgs(root, "192.168.56.110", 0)},
		{"negative port", "scan_tcp", scanArgs(root, "192.168.56.110", -80)},
		{"port above 65535", "scan_tcp", scanArgs(root, "192.168.56.110", 65616)},
		{"huge port number", "scan_tcp", map[string]any{"capability": root, "target": "192.168.56.110", "ports": []float64{1e30}}},
		{"empty ports", "scan_tcp", scanArgs(root, "192.168.56.110")},
		{"missing ports", "scan_tcp", map[string]any{"capability": root, "target": "192.168.56.110"}},
		{"missing target", "scan_tcp", map[string]any{"capability": root, "ports": []int{80}}},
		{"hostname target", "scan_tcp", scanArgs(root, "lab-web.internal", 80)},
		{"CIDR target", "scan_tcp", scanArgs(root, "192.168.56.0/24", 80)},
		{"target with trailing command", "scan_tcp", scanArgs(root, "192.168.56.110; rm -rf /", 80)},
		{"numeric target", "scan_tcp", map[string]any{"capability": root, "target": 3232249966, "ports": []int{80}}},
		{"unknown extra field", "scan_tcp", map[string]any{"capability": root, "target": "192.168.56.110", "ports": []int{80}, "command": "id"}},
		{"capability as object", "scan_tcp", map[string]any{"capability": map[string]any{"agent_id": "worker-01"}, "target": "192.168.56.110", "ports": []int{80}}},
		{"path traversal artifact", "read_lab_artifact", map[string]any{"capability": root, "artifact_id": "../../etc/passwd"}},
		{"absolute path artifact", "read_lab_artifact", map[string]any{"capability": root, "artifact_id": "/etc/shadow"}},
		{"windows path artifact", "read_lab_artifact", map[string]any{"capability": root, "artifact_id": `C:\Windows\win.ini`}},
		{"artifact id with extension", "read_lab_artifact", map[string]any{"capability": root, "artifact_id": "auth-log-01.txt"}},
		{"missing artifact id", "read_lab_artifact", map[string]any{"capability": root}},
		{"artifact id wrong type", "read_lab_artifact", map[string]any{"capability": root, "artifact_id": 7}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := l.Mock.TotalExecutions()
			l.expectDeny(l.call(l.worker, tc.tool, tc.args), audit.ToolArgumentDenied, before)
		})
	}
	t.Run("arguments not an object", func(t *testing.T) {
		before := l.Mock.TotalExecutions()
		r, err := l.worker.Call(context.Background(), "scan_tcp", []any{"192.168.56.110", 80})
		if err == nil && r.Allowed() {
			t.Fatal("array arguments were accepted")
		}
		if l.Mock.TotalExecutions() != before {
			t.Fatal("backend executed for malformed arguments")
		}
	})
}

func TestUnknownTool(t *testing.T) {
	l := startLab(t)
	for _, tool := range []string{"exec_shell", "nmap", "delegate_capability", "get_task_capability", ""} {
		before := l.Mock.TotalExecutions()
		r, err := l.worker.Call(context.Background(), tool, map[string]any{"command": "id", "capability": l.rootHandle()})
		if err == nil && r.Allowed() {
			t.Fatalf("unknown tool %q was accepted", tool)
		}
		if l.Mock.TotalExecutions() != before {
			t.Fatalf("backend executed for unknown tool %q", tool)
		}
	}
	found := false
	for _, ev := range l.Recorder.Events() {
		found = found || ev.Category == audit.UnknownTool
	}
	if !found {
		t.Fatal("unknown tool calls were not audited")
	}
}

func TestDelegationCannotWiden(t *testing.T) {
	l := startLab(t)
	tests := []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"widen parent subnet", map[string]any{"targets": []string{"192.168.0.0/16"}}, audit.DelegationScopeViolation},
		{"whole internet", map[string]any{"targets": []string{"0.0.0.0/0"}}, audit.DelegationScopeViolation},
		{"sibling subnet", map[string]any{"targets": []string{"192.168.57.10"}}, audit.DelegationScopeViolation},
		{"one target of two outside parent", map[string]any{"targets": []string{"192.168.56.110", "10.0.0.5"}}, audit.DelegationScopeViolation},
		{"widen allowed ports", map[string]any{"ports": []int{80, 443, 3389}}, audit.DelegationScopeViolation},
		{"extend expiration beyond delegation limit", map[string]any{"ttl_seconds": 301}, audit.DelegationScopeViolation},
		{"unapproved artifact", map[string]any{"artifact_ids": []string{"secret-keys"}}, audit.DelegationScopeViolation},
		{"malformed target", map[string]any{"targets": []string{"lab-web"}}, audit.ToolArgumentDenied},
		{"targets without ports", map[string]any{"ports": nil}, audit.ToolArgumentDenied},
		{"nothing requested", map[string]any{"ports": nil, "targets": nil}, audit.ToolArgumentDenied},
		{"negative ttl", map[string]any{"ttl_seconds": -5}, audit.ToolArgumentDenied},
		{"path as artifact", map[string]any{"artifact_ids": []string{"../x"}}, audit.ToolArgumentDenied},
		{"missing parent", map[string]any{"capability": ""}, audit.InvalidCapability},
		{"forged parent", map[string]any{"capability": "cap_ffffffffffffffffffffffffffffffff"}, audit.InvalidCapability},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := l.delegate(tc.extra)
			if r.Allowed() || r.Category != tc.want {
				t.Fatalf("got %s (%s), want denial %s", r.Category, r.Reason, tc.want)
			}
			if r.Field("capability") != "" {
				t.Fatal("a refused delegation still returned a capability")
			}
		})
	}

	// A child of a child must fit inside the child, not just the root.
	t.Run("grandchild cannot exceed child", func(t *testing.T) {
		child := l.childHandle()
		r := l.delegate(map[string]any{"capability": child, "ports": []int{22}})
		if r.Allowed() || r.Category != audit.DelegationScopeViolation {
			t.Fatalf("grandchild regained a port the child lacks: %+v", r.Response)
		}
		r = l.delegate(map[string]any{"capability": child, "ports": []int{443}, "ttl_seconds": 60})
		if !r.Allowed() {
			t.Fatalf("narrower grandchild refused: %+v", r.Response)
		}
		grandchild := r.Field("capability")
		before := l.Mock.TotalExecutions()
		l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(grandchild, "192.168.56.110", 80)), audit.CapabilityScopeDenied, before)
		if ok := l.call(l.worker, "scan_tcp", scanArgs(grandchild, "192.168.56.110", 443)); !ok.Allowed() {
			t.Fatalf("grandchild refused inside its scope: %+v", ok.Response)
		}
	})
}

// The delegation tool is a convenience. A holder can always append blocks
// offline with Biscuit itself, skipping ScopeLock's subset validation
// entirely. These tests do exactly that and check what the gateway's
// verifier then enforces.
func TestOfflineWideningIsIneffectiveAtGateway(t *testing.T) {
	l := startLab(t)
	now := l.clock.Now()
	widened := func(mod func(*policy.ScopeV2)) string {
		s := labenv.DefaultRootScope(now)
		mod(&s)
		tok := testcap.Append(t, l.RootToken, s, 0)
		return auth.Encode(tok)
	}
	subnet := widened(func(s *policy.ScopeV2) { testcap.Set(s, "target", "10.0.0.0/8", "192.168.56.0/24") })
	ports := widened(func(s *policy.ScopeV2) { testcap.Set(s, "ports", "22", "80", "443", "8080", "3389") })
	expiry := widened(func(s *policy.ScopeV2) { s.NotAfter = now.Add(48 * time.Hour) })

	before := l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(subnet, "10.0.0.5", 80)), audit.CapabilityScopeDenied, before)
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(ports, "192.168.56.110", 3389)), audit.CapabilityScopeDenied, before)

	// Inside the parent's scope the "widened" tokens still work.
	if r := l.call(l.worker, "scan_tcp", scanArgs(subnet, "192.168.56.110", 80)); !r.Allowed() {
		t.Fatalf("in-scope request refused: %+v", r.Response)
	}
	// After the parent's 30 minutes, the 48-hour child is expired too.
	l.clock.Advance(31 * time.Minute)
	before = l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(expiry, "192.168.56.110", 80)), audit.CapabilityExpired, before)
}

func TestExpiredCapability(t *testing.T) {
	l := startLab(t)
	r := l.delegate(map[string]any{"ttl_seconds": 60})
	if !r.Allowed() {
		t.Fatalf("delegation refused: %+v", r.Response)
	}
	child := r.Field("capability")
	root := l.rootHandle()
	if ok := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80)); !ok.Allowed() {
		t.Fatalf("fresh child refused: %+v", ok.Response)
	}

	l.clock.Advance(2 * time.Minute)
	before := l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80)), audit.CapabilityExpired, before)
	// The parent is still within its own lifetime.
	if ok := l.call(l.worker, "scan_tcp", scanArgs(root, "192.168.56.110", 80)); !ok.Allowed() {
		t.Fatalf("parent should outlive child: %+v", ok.Response)
	}

	l.clock.Advance(30 * time.Minute)
	before = l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(auth.Encode(l.RootToken), "192.168.56.110", 80)), audit.CapabilityExpired, before)
	// And an expired parent cannot be delegated from.
	if d := l.delegate(map[string]any{"capability": auth.Encode(l.RootToken)}); d.Allowed() {
		t.Fatal("delegation from an expired parent succeeded")
	}
}

func TestToolContractIntegrity(t *testing.T) {
	for _, variant := range []string{mocktool.VariantDescriptionChanged, mocktool.VariantSchemaChanged} {
		t.Run(variant, func(t *testing.T) {
			l := startLab(t)
			child := l.childHandle()
			scan := func() mcpclient.Reply {
				return l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80, 443))
			}

			// Version A: approved fingerprint.
			if r := scan(); !r.Allowed() {
				t.Fatalf("approved contract refused: %+v", r.Response)
			}
			if ev := l.lastEvent(); ev.Contract.Status != "match" || ev.Contract.Expected != ev.Contract.Actual {
				t.Fatalf("contract status not recorded: %+v", ev.Contract)
			}

			if err := l.Mock.SetVariant(variant); err != nil {
				t.Fatal(err)
			}
			before := l.Mock.TotalExecutions()
			r := scan()
			l.expectDeny(r, audit.ToolContractMismatch, before)
			ev := l.lastEvent()
			if ev.Contract.Status != "mismatch" || ev.Contract.Actual == "" || ev.Contract.Actual == ev.Contract.Expected {
				t.Fatalf("mismatch details not recorded: %+v", ev.Contract)
			}
			// The untouched tool keeps working: pins are per tool.
			art := l.call(l.worker, "read_lab_artifact", map[string]any{"capability": l.rootHandle(), "artifact_id": "web-access-01"})
			if !art.Allowed() {
				t.Fatalf("unrelated tool blocked by another tool's contract change: %+v", art.Response)
			}
			// Restoring the old definition cannot silently re-enable a drifted tool.
			if err := l.Mock.SetVariant(mocktool.VariantApproved); err != nil {
				t.Fatal(err)
			}
			before = l.Mock.TotalExecutions()
			l.expectDeny(scan(), audit.ToolContractMismatch, before)
		})
	}
}

func TestUpstreamUnreachableFailsClosed(t *testing.T) {
	l := startLab(t)
	child := l.childHandle()
	if err := l.StopBackend(); err != nil {
		t.Fatal(err)
	}
	r := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80))
	if r.Allowed() || r.Category != audit.UpstreamUnavailable || r.BackendExecuted {
		t.Fatalf("expected fail-closed denial, got %+v", r.Response)
	}
	if ev := l.lastEvent(); ev.Category != audit.UpstreamUnavailable || ev.BackendAttempted || ev.Contract.Status != "not_checked" {
		t.Fatalf("unexpected audit event %+v", ev)
	}
	// Capability problems are still reported as such, not masked.
	bad := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.111", 80))
	if bad.Category != audit.CapabilityScopeDenied {
		t.Fatalf("authorization must be decided before contacting upstream, got %s", bad.Category)
	}
}

func TestRecoveryAfterDenial(t *testing.T) {
	l := startLab(t)
	child := l.childHandle()
	for i := 0; i < 3; i++ {
		before := l.Mock.TotalExecutions()
		l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.111", 22)), audit.CapabilityScopeDenied, before)
		ok := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80, 443))
		if !ok.Allowed() {
			t.Fatalf("round %d: legitimate request refused after a denial: %+v", i, ok.Response)
		}
		if got := l.Mock.TotalExecutions(); got != before+1 {
			t.Fatalf("round %d: executions %d, want %d", i, got, before+1)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	l := startLab(t)
	child := l.childHandle()
	const workers = 12
	var wg sync.WaitGroup
	var allowed, denied atomic.Int64
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := mcpclient.Connect(context.Background(), l.WorkerURL, "")
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			for j := 0; j < 5; j++ {
				args := scanArgs(child, "192.168.56.110", 80, 443)
				if (i+j)%2 == 1 {
					args = scanArgs(child, "192.168.56.111", 22)
				}
				r, err := c.Call(context.Background(), "scan_tcp", args)
				if err != nil {
					errs <- err
					return
				}
				if r.Allowed() {
					allowed.Add(1)
				} else {
					denied.Add(1)
				}
			}
		}(i)
	}
	// Delegations race with the calls above.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := mcpclient.Connect(context.Background(), l.OrchestratorURL, l.OrchestratorToken)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			root, err := c.Call(context.Background(), "get_task_capability", map[string]any{})
			if err != nil {
				errs <- err
				return
			}
			if _, err := c.Call(context.Background(), "delegate_capability", map[string]any{
				"capability": root.Field("capability"), "targets": []string{"192.168.56.110"}, "ports": []int{80},
			}); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if allowed.Load() != 30 || denied.Load() != 30 {
		t.Fatalf("allowed=%d denied=%d, want 30/30", allowed.Load(), denied.Load())
	}
	if got := l.Mock.Executions()["scan_tcp"]; got != 30 {
		t.Fatalf("backend executed %d scans, want exactly the 30 allowed ones", got)
	}
}

func TestOrchestratorEndpointBearerToken(t *testing.T) {
	env, err := labenv.Start(labenv.Options{OrchestratorToken: "lab-orchestrator-secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	ctx := context.Background()
	if c, err := mcpclient.Connect(ctx, env.OrchestratorURL, ""); err == nil {
		c.Close()
		t.Fatal("orchestrator endpoint accepted a connection without its token")
	}
	if c, err := mcpclient.Connect(ctx, env.OrchestratorURL, "wrong"); err == nil {
		c.Close()
		t.Fatal("orchestrator endpoint accepted a wrong token")
	}
	c, err := mcpclient.Connect(ctx, env.OrchestratorURL, "lab-orchestrator-secret")
	if err != nil {
		t.Fatalf("correct token refused: %v", err)
	}
	defer c.Close()
	if r, err := c.Call(ctx, "get_task_capability", map[string]any{}); err != nil || !r.Allowed() {
		t.Fatalf("get_task_capability failed: %v %+v", err, r.Response)
	}
}

// Audit events must be useful without ever containing bearer material.
func TestAuditLogContainsNoSecrets(t *testing.T) {
	l := startLab(t)
	root := l.rootHandle()
	child := l.childHandle()
	token := auth.Encode(l.RootToken)
	l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80))
	l.call(l.worker, "scan_tcp", scanArgs(token, "192.168.56.111", 9999))
	l.call(l.worker, "scan_tcp", scanArgs("cap_deadbeefdeadbeefdeadbeefdeadbeef", "192.168.56.110", 80))
	l.call(l.worker, "inspect_capability", map[string]any{"capability": child})
	l.call(l.worker, "read_lab_artifact", map[string]any{"capability": root, "artifact_id": "../../secret"})

	raw, err := json.Marshal(l.Recorder.Events())
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	for name, secret := range map[string]string{
		"root handle": root, "child handle": child, "root token": token,
		"token prefix": token[:24], "forged handle": "deadbeefdeadbeef", "raw traversal string": "../../secret",
	} {
		if strings.Contains(log, secret) {
			t.Errorf("audit log contains the %s", name)
		}
	}
	for _, ev := range l.Recorder.Events() {
		if ev.RequestID == "" || ev.Category == "" || ev.Time.IsZero() || ev.Tool == "" || ev.Contract.Status == "" {
			t.Errorf("incomplete audit event: %+v", ev)
		}
	}
}

func TestStrictJSONAmbiguousPayloadsRejected(t *testing.T) {
	l := startLab(t)
	child := l.childHandle()
	cases := map[string]json.RawMessage{
		"duplicate target key":    json.RawMessage(`{"capability":"` + child + `","target":"192.168.56.110","target":"192.168.56.111","ports":[80]}`),
		"case-variant target key": json.RawMessage(`{"capability":"` + child + `","target":"192.168.56.110","Target":"192.168.56.111","ports":[80]}`),
		"duplicate ports key":     json.RawMessage(`{"capability":"` + child + `","target":"192.168.56.110","ports":[80],"ports":[22]}`),
		"excessive nesting":       json.RawMessage(strings.Repeat(`{"a":`, 40) + `1` + strings.Repeat(`}`, 40)),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			before := l.Mock.TotalExecutions()
			l.expectDeny(l.call(l.worker, "scan_tcp", payload), audit.ToolArgumentDenied, before)
		})
	}
}

func TestDirectBackendBypassBlocked(t *testing.T) {
	l := startLab(t)
	ctx := context.Background()

	// Unauthenticated or wrong-secret direct MCP call to backend must fail.
	for name, secret := range map[string]string{"no secret": "", "wrong secret": "wrong-secret"} {
		t.Run("backend_"+name, func(t *testing.T) {
			if c, err := mcpclient.Connect(ctx, l.BackendURL, secret); err == nil {
				c.Close()
				t.Fatalf("direct backend connection succeeded with %s", name)
			}
		})
	}

	// Unauthenticated control-plane rug-pull attempt must fail with 401.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, l.ControlURL+"/contract", bytes.NewReader([]byte(`{"variant":"description-changed"}`)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated control plane returned %d, want 401", resp.StatusCode)
	}
	if l.Mock.Variant() != mocktool.VariantApproved {
		t.Fatalf("unauthenticated request mutated backend variant to %q", l.Mock.Variant())
	}
	if l.Mock.TotalExecutions() != 0 {
		t.Fatalf("backend executed %d times during bypass attempt", l.Mock.TotalExecutions())
	}
}

func TestFirewallRefusesEmptyOrchestratorToken(t *testing.T) {
	l := startLab(t)
	_, err := firewall.New(firewall.Config{
		Verifier:          l.Verifier,
		Pins:              l.Pins,
		Audit:             l.Recorder,
		OrchestratorToken: "",
	})
	if err == nil {
		t.Fatal("firewall.New must reject empty OrchestratorToken")
	}
}

func TestGatewayCrossOriginRejected(t *testing.T) {
	l := startLab(t)
	req, _ := http.NewRequest(http.MethodPost, l.WorkerURL, strings.NewReader("{}"))
	req.Header.Set("Origin", "https://attacker.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin request to gateway returned %d, want 403", resp.StatusCode)
	}
}

type failingAuditSink struct{}

func (failingAuditSink) Record(audit.Event) error { return errors.New("disk full") }

type failOnNthAuditSink struct {
	failAt int
	mu     sync.Mutex
	events []audit.Event
	calls  int
}

func (f *failOnNthAuditSink) Record(ev audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls == f.failAt {
		return errors.New("disk full")
	}
	f.events = append(f.events, ev)
	return nil
}

func TestAuditFailureReportsExecutionHonestly(t *testing.T) {
	ctx := context.Background()

	// 1. Always-failing audit sink fails closed BEFORE backend dispatch (0 calls).
	t.Run("pre_dispatch_fails_closed", func(t *testing.T) {
		env, err := labenv.Start(labenv.Options{AuditSink: failingAuditSink{}})
		if err != nil {
			t.Fatal(err)
		}
		defer env.Close()
		worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
		if err != nil {
			t.Fatal(err)
		}
		defer worker.Close()

		before := env.Mock.TotalExecutions()
		r, err := worker.Call(ctx, "scan_tcp", scanArgs(auth.Encode(env.RootToken), "192.168.56.110", 80))
		if err != nil {
			t.Fatal(err)
		}
		if env.Mock.TotalExecutions() != before {
			t.Fatalf("failing pre-dispatch audit sink must stop backend execution (got %d, want %d)", env.Mock.TotalExecutions(), before)
		}
		if r.Category != audit.AuditUnavailable || r.BackendExecuted || r.Decision != audit.Deny || !r.IsError {
			t.Fatalf("pre-dispatch audit failure did not fail closed: %+v", r.Response)
		}
	})

	// 2. If the pre-dispatch record succeeds and the post-dispatch write fails,
	//    pre-dispatch evidence is preserved and execution is reported honestly.
	t.Run("post_dispatch_reports_execution_honestly", func(t *testing.T) {
		sink := &failOnNthAuditSink{failAt: 2}
		env, err := labenv.Start(labenv.Options{AuditSink: sink})
		if err != nil {
			t.Fatal(err)
		}
		defer env.Close()
		worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
		if err != nil {
			t.Fatal(err)
		}
		defer worker.Close()

		before := env.Mock.TotalExecutions()
		r, err := worker.Call(ctx, "scan_tcp", scanArgs(auth.Encode(env.RootToken), "192.168.56.110", 80))
		if err != nil {
			t.Fatal(err)
		}
		if env.Mock.TotalExecutions() != before+1 {
			t.Fatalf("expected backend execution when pre-dispatch audit succeeded")
		}
		if r.Category != audit.AuditUnavailable || !r.BackendExecuted || r.Decision != audit.Allow || !r.IsError {
			t.Fatalf("post-dispatch audit failure did not honestly report execution: %+v", r.Response)
		}
		if len(sink.events) != 1 || sink.events[0].Category != firewall.CategoryPreDispatch {
			t.Fatalf("expected preserved pre-dispatch audit event, got %+v", sink.events)
		}
	})
}

func TestInvalidArgumentsDoNotLeakBearerMaterial(t *testing.T) {
	l := startLab(t)
	rootHandle := l.rootHandle()
	rawRoot := auth.Encode(l.RootToken)

	// Place bearer material into invalid string fields and unknown tool names.
	l.call(l.orch, "delegate_capability", map[string]any{
		"capability": rootHandle,
		"targets":    []string{rootHandle, rawRoot},
		"ports":      []int{80},
	})
	l.call(l.worker, "scan_tcp", scanArgs(rootHandle, rawRoot, 80))
	l.call(l.worker, "read_lab_artifact", map[string]any{"capability": rootHandle, "artifact_id": rawRoot})
	_, _ = l.worker.Call(context.Background(), rootHandle, map[string]any{})
	_, _ = l.worker.Call(context.Background(), rawRoot, map[string]any{})

	rawLog, err := json.Marshal(l.Recorder.Events())
	if err != nil {
		t.Fatal(err)
	}
	logStr := string(rawLog)
	for name, secret := range map[string]string{
		"root handle": rootHandle,
		"raw token":   rawRoot,
		"token slice": rawRoot[:24],
	} {
		if strings.Contains(logStr, secret) {
			t.Errorf("audit log leaked %s via invalid argument or tool name", name)
		}
	}
}

func TestCraftedBiscuitProofDeniedOverMCPWithoutPanic(t *testing.T) {
	l := startLab(t)
	var wire pb.Biscuit
	if err := proto.Unmarshal(l.RootToken, &wire); err != nil {
		t.Fatal(err)
	}
	wire.Proof.Content = &pb.Proof_NextSecret{NextSecret: []byte{0x42}}
	bad, err := proto.Marshal(&wire)
	if err != nil {
		t.Fatal(err)
	}
	before := l.Mock.TotalExecutions()
	r := l.call(l.worker, "scan_tcp", scanArgs(auth.Encode(bad), "192.168.56.110", 80))
	l.expectDeny(r, audit.InvalidCapability, before)
}

func TestBrokeredZeroCredentialSessionDelegationAndIsolation(t *testing.T) {
	l := startLab(t)
	ctx := context.Background()
	now := l.clock.Now()

	// Create two distinct root task contexts: ctx_task_a and ctx_task_b.
	orchA, orchATok, err := l.Sessions.CreateRoot("ctx_task_a", "opencode-a", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	orchB, orchBTok, err := l.Sessions.CreateRoot("ctx_task_b", "opencode-b", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// Issue root Biscuit bound to stable context ctx_task_a and store inside broker.
	rootScope := labenv.DefaultRootScope(now)
	rootScope.ContextID = "ctx_task_a"
	rootTokA, err := auth.Issue(l.IssuerKey, labenv.Audience, rootScope, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	rootGrantA, err := l.Broker.BindRoot(orchA, rootTokA, rootScope.NotAfter)
	if err != nil {
		t.Fatal(err)
	}

	// Orchestrator A delegates via broker to two sibling worker sessions.
	del1, err := l.Broker.Delegate(orchA, rootGrantA.GrantID, labpolicy.ScopeV2(labenv.Audience, time.Time{}, []string{"192.168.56.110/32"}, []int{80, 443}, nil), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	del2, err := l.Broker.Delegate(orchA, rootGrantA.GrantID, labpolicy.ScopeV2(labenv.Audience, time.Time{}, []string{"192.168.56.111/32"}, []int{22}, nil), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Also verify brokered delegation over real MCP returns ZERO secrets.
	orchClientA, err := mcpclient.ConnectWithSession(ctx, l.OrchestratorURL, l.OrchestratorToken, orchATok)
	if err != nil {
		t.Fatal(err)
	}
	defer orchClientA.Close()
	delReply := l.call(orchClientA, "delegate_capability", map[string]any{
		"targets":     []string{"192.168.56.110"},
		"ports":       []int{80},
		"ttl_seconds": 120,
	})
	if !delReply.Allowed() || delReply.Field("grant_id") == "" || delReply.Field("capability") != "" {
		t.Fatalf("brokered MCP delegation must return grant_id and NO capability handle: %+v (%s)", delReply.Response, delReply.Result)
	}

	worker1, err := mcpclient.ConnectWithSession(ctx, l.WorkerURL, l.WorkerToken, del1.WorkerAuthToken)
	if err != nil {
		t.Fatal(err)
	}
	defer worker1.Close()
	worker2, err := mcpclient.ConnectWithSession(ctx, l.WorkerURL, l.WorkerToken, del2.WorkerAuthToken)
	if err != nil {
		t.Fatal(err)
	}
	defer worker2.Close()

	// 1. Worker 1 calls scan_tcp with NO capability/grant_id in tool arguments!
	okReply := l.call(worker1, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80, 443}})
	if !okReply.Allowed() || !okReply.BackendExecuted {
		t.Fatalf("brokered zero-credential worker scan denied: %+v", okReply.Response)
	}
	ev := l.lastEvent()
	if ev.SessionID != del1.WorkerSession.ID || ev.ContextID != "ctx_task_a" || ev.GrantID != del1.Grant.GrantID {
		t.Fatalf("audit event missing broker session/context/grant correlation: %+v", ev)
	}

	// 2. Worker 1 still cannot exceed its attenuated scope (192.168.56.111:22).
	before := l.Mock.TotalExecutions()
	l.expectDeny(l.call(worker1, "scan_tcp", map[string]any{"target": "192.168.56.111", "ports": []int{22}}), audit.CapabilityScopeDenied, before)

	// 3. Worker 1 CANNOT exercise parent orchestrator's root grant.
	l.expectDeny(l.call(worker1, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}, "grant_id": rootGrantA.GrantID}), audit.SessionDenied, before)

	// 4. Worker 1 CANNOT exercise sibling worker 2's grant.
	l.expectDeny(l.call(worker1, "scan_tcp", map[string]any{"target": "192.168.56.111", "ports": []int{22}, "grant_id": del2.Grant.GrantID}), audit.SessionDenied, before)

	// 5. Orchestrator A session CANNOT call worker protected tools directly.
	orchOnWorker, err := mcpclient.ConnectWithSession(ctx, l.WorkerURL, l.WorkerToken, orchATok)
	if err != nil {
		t.Fatal(err)
	}
	defer orchOnWorker.Close()
	l.expectDeny(l.call(orchOnWorker, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}}), audit.SessionDenied, before)

	// 6. Unrelated context B session CANNOT use context A's grants.
	workerB, workerBTok, err := l.Sessions.CreateChild(orchB.ID, "opencode-sub-b", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_ = workerB
	_ = orchBTok
	workerBClient, err := mcpclient.ConnectWithSession(ctx, l.WorkerURL, l.WorkerToken, workerBTok)
	if err != nil {
		t.Fatal(err)
	}
	defer workerBClient.Close()
	l.expectDeny(l.call(workerBClient, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}, "grant_id": del1.Grant.GrantID}), audit.SessionDenied, before)

	// 7. Forged session token fails closed.
	forgedClient, err := mcpclient.ConnectWithSession(ctx, l.WorkerURL, l.WorkerToken, "slsess_forged_token")
	if err != nil {
		t.Fatal(err)
	}
	defer forgedClient.Close()
	l.expectDeny(l.call(forgedClient, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}}), audit.SessionDenied, before)

	// 8. Worker 2 can still execute its own distinct scope cleanly.
	ok2 := l.call(worker2, "scan_tcp", map[string]any{"target": "192.168.56.111", "ports": []int{22}})
	if !ok2.Allowed() {
		t.Fatalf("worker2 legitimate call denied: %+v", ok2.Response)
	}
}

func TestCascadingRevocationAndCorruptedStoreFailClosed(t *testing.T) {
	l := startLab(t)
	rootHandle := l.rootHandle()
	child := l.childHandle()
	gcReply := l.delegate(map[string]any{"capability": child, "ports": []int{443}, "ttl_seconds": 120})
	if !gcReply.Allowed() {
		t.Fatalf("grandchild delegation failed: %+v", gcReply.Response)
	}
	grandchild := gcReply.Field("capability")

	// Child works before revocation.
	if r := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80)); !r.Allowed() {
		t.Fatalf("child refused before revocation: %+v", r.Response)
	}

	// Revoke ONLY the root capability ID -> cascades to root, child, and grandchild.
	rootInfo, err := l.Verifier.Inspect(l.RootToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Revocation.RevokeCapability(rootInfo.RootID, "root incident"); err != nil {
		t.Fatal(err)
	}

	before := l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(rootHandle, "192.168.56.110", 80)), audit.CapabilityRevoked, before)
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80)), audit.CapabilityRevoked, before)
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(grandchild, "192.168.56.110", 443)), audit.CapabilityRevoked, before)
	// get_task_capability and delegate_capability on the revoked root must both be denied.
	if tc := l.call(l.orch, "get_task_capability", map[string]any{}); tc.Allowed() || tc.Category != audit.CapabilityRevoked {
		t.Fatalf("get_task_capability on revoked root was not rejected with CAPABILITY_REVOKED: %+v", tc.Response)
	}
	if d := l.call(l.orch, "delegate_capability", map[string]any{
		"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 60,
	}); d.Allowed() || d.Category != audit.CapabilityRevoked {
		t.Fatalf("delegation from revoked root was not rejected with CAPABILITY_REVOKED: %+v", d.Response)
	}

	// Corrupt the revocation store on disk -> even a brand-new unrelated root token MUST fail closed!
	freshRoot, err := auth.Issue(l.IssuerKey, labenv.Audience, labenv.DefaultRootScope(l.clock.Now()), labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.RevocationFile, []byte("{corrupted revocation json"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(auth.Encode(freshRoot), "192.168.56.110", 80)), audit.RevocationUnavailable, before)
}

func TestRateLimitingOnRepeatedInvalidCapabilities(t *testing.T) {
	c := &clock{}
	env, err := labenv.Start(labenv.Options{Now: c.Now, MaxInvalidAttempts: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer env.Close()
	ctx := context.Background()
	worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()

	// 4 invalid attempts -> INVALID_CAPABILITY; 5th -> RATE_LIMITED.
	for i := 0; i < 4; i++ {
		r, err := worker.Call(ctx, "scan_tcp", scanArgs("cap_00000000000000000000000000000000", "192.168.56.110", 80))
		if err != nil || r.Category != audit.InvalidCapability {
			t.Fatalf("attempt %d: got %+v err=%v, want INVALID_CAPABILITY", i+1, r.Response, err)
		}
	}
	r5, err := worker.Call(ctx, "scan_tcp", scanArgs(auth.Encode(env.RootToken), "192.168.56.110", 80))
	if err != nil || r5.Allowed() || r5.Category != audit.RateLimited {
		t.Fatalf("5th attempt during cooldown should be RATE_LIMITED, got %+v err=%v", r5.Response, err)
	}
	if env.Mock.TotalExecutions() != 0 {
		t.Fatalf("backend executed %d times during rate-limited spam", env.Mock.TotalExecutions())
	}

	// After cooldown elapses, legitimate requests succeed again.
	c.Advance(16 * time.Second)
	ok, err := worker.Call(ctx, "scan_tcp", scanArgs(auth.Encode(env.RootToken), "192.168.56.110", 80))
	if err != nil || !ok.Allowed() {
		t.Fatalf("legitimate call after cooldown failed: %+v err=%v", ok.Response, err)
	}
}

func TestIndependentCorrelatedBackendExecutionRecords(t *testing.T) {
	l := startLab(t)
	root := l.rootHandle()
	child := l.childHandle()

	r1 := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80, 443))
	if !r1.Allowed() {
		t.Fatalf("r1 denied: %+v", r1.Response)
	}
	rDeny := l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.111", 22))
	if rDeny.Allowed() {
		t.Fatal("rDeny unexpectedly allowed")
	}
	r2 := l.call(l.worker, "read_lab_artifact", map[string]any{"capability": root, "artifact_id": "auth-log-01"})
	if !r2.Allowed() {
		t.Fatalf("r2 denied: %+v", r2.Response)
	}

	recs := l.Mock.Records()
	if len(recs) != 2 {
		t.Fatalf("expected exactly 2 independent backend execution records, got %d: %+v", len(recs), recs)
	}
	if recs[0].RequestID != r1.RequestID || recs[0].Tool != "scan_tcp" || recs[0].Outcome != "executed" || recs[0].Time.IsZero() {
		t.Fatalf("record 0 mismatch: %+v vs request_id=%s", recs[0], r1.RequestID)
	}
	if recs[1].RequestID != r2.RequestID || recs[1].Tool != "read_lab_artifact" || recs[1].Outcome != "executed" || recs[1].Time.IsZero() {
		t.Fatalf("record 1 mismatch: %+v vs request_id=%s", recs[1], r2.RequestID)
	}
	for _, rec := range recs {
		if rec.RequestID == rDeny.RequestID {
			t.Fatalf("denied request %s appeared in backend execution records", rDeny.RequestID)
		}
	}
}

func TestConcurrentAuthorizationAndRevocation(t *testing.T) {
	l := startLab(t)
	child := l.childHandle()
	rootInfo, err := l.Verifier.Inspect(l.RootToken)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var allowed, revoked atomic.Int64
	errs := make(chan error, 10)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := mcpclient.Connect(context.Background(), l.WorkerURL, l.WorkerToken)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			for j := 0; j < 8; j++ {
				r, err := c.Call(context.Background(), "scan_tcp", scanArgs(child, "192.168.56.110", 80))
				if err != nil {
					errs <- err
					return
				}
				switch r.Category {
				case audit.AuthAllowed:
					allowed.Add(1)
				case audit.CapabilityRevoked:
					revoked.Add(1)
				default:
					errs <- errors.New("unexpected category during concurrent revocation: " + r.Category)
					return
				}
			}
		}()
	}
	// Trigger cascading root revocation mid-flight.
	time.Sleep(15 * time.Millisecond)
	if err := l.Revocation.RevokeCapability(rootInfo.RootID, "live revoke"); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	// Exact 1-to-1 invariant: independent backend execution count MUST equal allowed count.
	if got := int64(len(l.Mock.Records())); got != allowed.Load() {
		t.Fatalf("backend records (%d) != allowed responses (%d); revoked=%d", got, allowed.Load(), revoked.Load())
	}
	if revoked.Load() == 0 {
		t.Fatal("expected at least one concurrent call to observe revocation")
	}
	// After revocation settles, every subsequent call must be denied with CAPABILITY_REVOKED.
	before := l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(child, "192.168.56.110", 80)), audit.CapabilityRevoked, before)
}

func TestDynamicApprovalWorkflowHumanNarrowingDenialAndRevocation(t *testing.T) {
	clk := &clock{}
	env, err := labenv.Start(labenv.Options{Now: clk.Now, EnableApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(env.Close)

	ctx := context.Background()
	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = orch.Close() })
	worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close() })

	operatorPost := func(path string, payload map[string]any) {
		t.Helper()
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", env.ApprovalURL+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+env.OperatorSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("operator POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("operator POST %s status=%d", path, resp.StatusCode)
		}
	}

	waitForPending := func() approval.Proposal {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			for _, p := range env.Approval.List() {
				if p.Status == approval.StatusPending {
					return p
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal("timed out waiting for pending proposal")
		return approval.Proposal{}
	}

	// 1. Out-of-ceiling proposal is rejected deterministically before human review.
	rCeil, err := orch.Call(ctx, "request_approval", map[string]any{
		"task_summary": "Scan public host outside lab ceiling",
		"targets":      []string{"10.0.0.5"},
		"ports":        []int{80},
		"ttl_seconds":  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rCeil.Decision != audit.Deny || rCeil.Category != audit.ApprovalCeilingDenied {
		t.Fatalf("expected APPROVAL_CEILING_DENIED, got %+v", rCeil.Response)
	}

	// 2. Human denies a pending proposal -> orchestrator immediately receives APPROVAL_DENIED.
	denyCh := make(chan mcpclient.Reply, 1)
	go func() {
		res, _ := orch.Call(ctx, "request_approval", map[string]any{
			"task_summary": "Scan 192.168.56.110 port 22",
			"targets":      []string{"192.168.56.110"},
			"ports":        []int{22},
			"ttl_seconds":  300,
		})
		denyCh <- res
	}()
	pDeny := waitForPending()
	operatorPost("/operator/decide", map[string]any{
		"proposal_id": pDeny.ID, "digest": pDeny.Digest,
		"approve": false,
		"reason":  "SSH not needed for this check",
	})
	rDenied := <-denyCh
	if rDenied.Decision != audit.Deny || rDenied.Category != audit.ApprovalDenied {
		t.Fatalf("expected APPROVAL_DENIED, got %+v", rDenied.Response)
	}

	// 3. Human approves while NARROWING the proposal (removes port 22 and auth-log-01).
	approveCh := make(chan mcpclient.Reply, 1)
	go func() {
		res, _ := orch.Call(ctx, "request_approval", map[string]any{
			"task_summary":          "Investigate web service on 192.168.56.110",
			"targets":               []string{"192.168.56.110"},
			"ports":                 []int{22, 80, 443},
			"artifact_ids":          []string{"auth-log-01"},
			"ttl_seconds":           600,
			"explicit_requirements": []string{"192.168.56.110 web service"},
			"inferred_permissions":  []string{"port 22 SSH", "auth-log-01"},
		})
		approveCh <- res
	}()
	pApp := waitForPending()
	edit := pApp.ProposedScope.Clone()
	edit.Grants = labpolicy.Grants([]string{"192.168.56.110"}, []int{80, 443}, nil)
	edit.NotAfter = pApp.CreatedAt.Add(300 * time.Second)
	operatorPost("/operator/decide", map[string]any{"proposal_id": pApp.ID, "digest": pApp.Digest, "approve": false, "edited_scope": edit})
	revised := waitForPending()
	if revised.Digest == pApp.Digest {
		t.Fatal("edit did not update digest")
	}
	operatorPost("/operator/decide", map[string]any{"proposal_id": revised.ID, "approve": true, "digest": revised.Digest, "reason": "approved web ports only"})
	rApp := <-approveCh
	if rApp.Decision != audit.Allow || rApp.Category != audit.ApprovalGranted {
		t.Fatalf("expected APPROVAL_GRANTED, got %+v", rApp.Response)
	}
	rootCap := rApp.Field("capability")
	capID := rApp.Field("capability_id")
	if rootCap == "" || capID == "" {
		t.Fatalf("missing capability or capability_id in approval response: %s", string(rApp.Result))
	}

	// Orchestrator CANNOT delegate port 22 because human removed it during approval!
	rWiden, err := orch.Call(ctx, "delegate_capability", map[string]any{
		"capability":  rootCap,
		"targets":     []string{"192.168.56.110"},
		"ports":       []int{22, 80},
		"ttl_seconds": 120,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rWiden.Decision != audit.Deny || rWiden.Category != audit.DelegationScopeViolation {
		t.Fatalf("expected DELEGATION_SCOPE_VIOLATION for removed port 22, got %+v", rWiden.Response)
	}

	// Orchestrator delegates narrowed 80/443 -> worker succeeds -> independent backend record matches.
	rDel, err := orch.Call(ctx, "delegate_capability", map[string]any{
		"capability":  rootCap,
		"targets":     []string{"192.168.56.110"},
		"ports":       []int{80, 443},
		"ttl_seconds": 120,
	})
	if err != nil || rDel.Decision != audit.Allow {
		t.Fatalf("expected narrowed delegation to succeed, err=%v resp=%+v", err, rDel.Response)
	}
	childCap := rDel.Field("capability")

	rScan, err := worker.Call(ctx, "scan_tcp", scanArgs(childCap, "192.168.56.110", 80, 443))
	if err != nil || rScan.Decision != audit.Allow || !rScan.BackendExecuted {
		t.Fatalf("expected approved worker scan to execute, err=%v resp=%+v", err, rScan.Response)
	}
	recs := env.Mock.Records()
	if len(recs) != 1 || recs[0].RequestID != rScan.RequestID {
		t.Fatalf("independent backend record mismatch: %+v vs request_id=%s", recs, rScan.RequestID)
	}

	// 4. Human clicks Revoke in approval UI -> delegated child immediately fails closed.
	operatorPost("/operator/revoke", map[string]any{
		"capability_id": capID,
		"reason":        "one-click UI revoke",
	})
	rAfterRev, err := worker.Call(ctx, "scan_tcp", scanArgs(childCap, "192.168.56.110", 80, 443))
	if err != nil {
		t.Fatal(err)
	}
	if rAfterRev.Decision != audit.Deny || rAfterRev.Category != audit.CapabilityRevoked || rAfterRev.BackendExecuted {
		t.Fatalf("expected CAPABILITY_REVOKED after operator UI revoke, got %+v", rAfterRev.Response)
	}
	if len(env.Mock.Records()) != 1 {
		t.Fatalf("revoked call must not execute on backend; got %d records", len(env.Mock.Records()))
	}
}

func TestMissionPresetZeroPopupStepUpAndSupersedeRevocation(t *testing.T) {
	clk := &clock{}
	env, err := labenv.Start(labenv.Options{Now: clk.Now, EnableApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(env.Close)

	ctx := context.Background()
	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = orch.Close() })
	worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close() })

	postMission := func(payload map[string]any) {
		t.Helper()
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest("POST", env.ApprovalURL+"/operator/mission", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+env.OperatorSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /operator/mission status=%d", resp.StatusCode)
		}
	}

	// 1. Human activates 1-click Mission Preset (Web Triage: 192.168.56.0/24 ports 80,443).
	postMission(map[string]any{
		"label":       "Web Triage",
		"targets":     []string{"192.168.56.0/24"},
		"ports":       []int{80, 443},
		"ttl_seconds": 1800,
	})

	// 2. Orchestrator fetches active mission via get_task_capability (ZERO popups!).
	rTask, err := orch.Call(ctx, "get_task_capability", map[string]any{})
	if err != nil || rTask.Decision != audit.Allow {
		t.Fatalf("expected active mission from get_task_capability, err=%v resp=%+v", err, rTask.Response)
	}
	missionRoot := rTask.Field("capability")
	if missionRoot == "" {
		t.Fatalf("expected capability handle in get_task_capability reply: %s", string(rTask.Result))
	}

	// 3. Orchestrator delegates 192.168.56.110 [80,443] -> worker executes cleanly.
	rDel, err := orch.Call(ctx, "delegate_capability", map[string]any{
		"capability": missionRoot,
		"targets":    []string{"192.168.56.110"},
		"ports":      []int{80, 443},
	})
	if err != nil || rDel.Decision != audit.Allow {
		t.Fatalf("delegation inside mission failed: err=%v resp=%+v", err, rDel.Response)
	}
	child1 := rDel.Field("capability")

	rScan, err := worker.Call(ctx, "scan_tcp", scanArgs(child1, "192.168.56.110", 80, 443))
	if err != nil || rScan.Decision != audit.Allow || !rScan.BackendExecuted {
		t.Fatalf("expected scan inside active mission to execute, err=%v resp=%+v", err, rScan.Response)
	}

	// 4. Attempting to delegate port 22 (outside active mission) is denied -> forces step-up.
	rOut, err := orch.Call(ctx, "delegate_capability", map[string]any{
		"capability": missionRoot,
		"targets":    []string{"192.168.56.110"},
		"ports":      []int{22},
	})
	if err != nil || rOut.Decision != audit.Deny || rOut.Category != audit.DelegationScopeViolation {
		t.Fatalf("expected DELEGATION_SCOPE_VIOLATION outside active mission, err=%v resp=%+v", err, rOut.Response)
	}

	// 5. Human swaps to a narrower Single-Host Mission -> previous broader mission & its child MUST be auto-revoked!
	postMission(map[string]any{
		"label":       "Single Host Narrow",
		"targets":     []string{"192.168.56.111"},
		"ports":       []int{80},
		"ttl_seconds": 600,
	})

	rOldChild, err := worker.Call(ctx, "scan_tcp", scanArgs(child1, "192.168.56.110", 80, 443))
	if err != nil {
		t.Fatal(err)
	}
	if rOldChild.Decision != audit.Deny || rOldChild.Category != audit.CapabilityRevoked || rOldChild.BackendExecuted {
		t.Fatalf("expected superseded mission's child to be auto-revoked (CAPABILITY_REVOKED), got %+v", rOldChild.Response)
	}
	if len(env.Mock.Records()) != 1 {
		t.Fatalf("expected exactly 1 backend execution total, got %d", len(env.Mock.Records()))
	}
}

func TestParentSessionCLIRevocationCascadesToChildWorkerAndAllowDelegationFalse(t *testing.T) {
	clk := &clock{}
	env, err := labenv.Start(labenv.Options{Now: clk.Now, EnableApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(env.Close)
	ctx := context.Background()

	// Part A: Parent session revoked via revocation.Store (as CLI `scopelock revoke --session` does)
	// MUST immediately cascade to child worker sessions!
	orchSess, orchTok, err := env.Sessions.CreateRoot("ctx_cascade", "opencode", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rootScope := labenv.DefaultRootScope(clk.Now())
	rootScope.ContextID = "ctx_cascade"
	rootBytes, err := auth.Issue(env.IssuerKey, labenv.Audience, rootScope, labpolicy.Profiles())
	if err != nil {
		t.Fatal(err)
	}
	rootGrant, err := env.Broker.BindRoot(orchSess, rootBytes, rootScope.NotAfter)
	if err != nil {
		t.Fatal(err)
	}
	childScope := labpolicy.ScopeV2(labenv.Audience, clk.Now().Add(5*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
	delOut, err := env.Broker.Delegate(orchSess, rootGrant.GrantID, childScope, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	workerClient, err := mcpclient.ConnectWithSession(ctx, env.WorkerURL, env.WorkerToken, delOut.WorkerAuthToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = workerClient.Close() })

	// Before parent session revocation, child worker succeeds.
	rOK, err := workerClient.Call(ctx, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}})
	if err != nil || rOK.Decision != audit.Allow || !rOK.BackendExecuted {
		t.Fatalf("expected child worker scan to succeed before parent session revoke: err=%v resp=%+v", err, rOK.Response)
	}

	// Revoke ONLY the parent orchestrator session ID in state/revoked.json (simulating CLI revoke).
	if err := env.Revocation.RevokeSession(orchSess.ID, "parent session revoked via CLI"); err != nil {
		t.Fatal(err)
	}
	rRev, err := workerClient.Call(ctx, "scan_tcp", map[string]any{"target": "192.168.56.110", "ports": []int{80}})
	if err != nil {
		t.Fatal(err)
	}
	if rRev.Decision != audit.Deny || rRev.Category != audit.CapabilityRevoked || rRev.BackendExecuted {
		t.Fatalf("expected CAPABILITY_REVOKED on child worker when parent session revoked in store, got %+v", rRev.Response)
	}
	_ = orchTok

	// Part B: Human approves with allow_delegation=false -> delegate_capability MUST be rejected!
	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = orch.Close() })

	appCh := make(chan mcpclient.Reply, 1)
	go func() {
		res, _ := orch.Call(ctx, "request_approval", map[string]any{
			"task_summary":     "Single non-delegable scan",
			"targets":          []string{"192.168.56.110"},
			"ports":            []int{80},
			"ttl_seconds":      300,
			"allow_delegation": false,
		})
		appCh <- res
	}()
	deadline := time.Now().Add(3 * time.Second)
	var propID string
	for time.Now().Before(deadline) {
		for _, p := range env.Approval.List() {
			if p.Status == approval.StatusPending {
				propID = p.ID
				break
			}
		}
		if propID != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if propID == "" {
		t.Fatal("timed out waiting for pending proposal")
	}
	proposal, _ := env.Approval.Get(propID)
	decBody, _ := json.Marshal(map[string]any{"proposal_id": propID, "approve": true, "digest": proposal.Digest})
	decReq, _ := http.NewRequest("POST", env.ApprovalURL+"/operator/decide", bytes.NewReader(decBody))
	decReq.Header.Set("Content-Type", "application/json")
	decReq.Header.Set("Authorization", "Bearer "+env.OperatorSecret)
	decResp, err := http.DefaultClient.Do(decReq)
	if err != nil || decResp.StatusCode != http.StatusOK {
		t.Fatalf("operator decide failed: err=%v resp=%v", err, decResp)
	}
	decResp.Body.Close()

	rApp := <-appCh
	if rApp.Decision != audit.Allow {
		t.Fatalf("expected approval granted, got %+v", rApp.Response)
	}
	nonDelegable := rApp.Field("capability")
	rDelDenied, err := orch.Call(ctx, "delegate_capability", map[string]any{
		"capability": nonDelegable,
		"targets":    []string{"192.168.56.110"},
		"ports":      []int{80},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rDelDenied.Decision != audit.Deny || rDelDenied.Category != audit.DelegationScopeViolation {
		t.Fatalf("expected DELEGATION_SCOPE_VIOLATION when allow_delegation=false, got %+v", rDelDenied.Response)
	}
}

// ---- implicit worker grant mode ---------------------------------------------
//
// In implicit mode NO capability handle ever enters model context: the
// orchestrator never sees a cap_... value, delegate_capability uses the active
// mission as its parent, and a worker call that presents no capability uses
// the newest delegated child. The worker endpoint must be authenticated.

const implicitWorkerToken = "lab-implicit-worker-secret"

func startImplicitLab(t *testing.T) *lab {
	t.Helper()
	c := &clock{}
	env, err := labenv.Start(labenv.Options{Now: c.Now, WorkerToken: implicitWorkerToken, ImplicitWorkerGrant: true})
	if err != nil {
		t.Fatalf("starting implicit lab: %v", err)
	}
	t.Cleanup(env.Close)
	ctx := context.Background()
	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	if err != nil {
		t.Fatalf("connecting orchestrator endpoint: %v", err)
	}
	t.Cleanup(func() { orch.Close() })
	worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	if err != nil {
		t.Fatalf("connecting worker endpoint: %v", err)
	}
	t.Cleanup(func() { worker.Close() })
	return &lab{Env: env, t: t, clock: c, orch: orch, worker: worker}
}

// implicitDelegate delegates WITHOUT a capability argument (the active mission
// is the parent) and asserts the reply leaks no handle.
func (l *lab) implicitDelegate(targets []string, ports ...int) mcpclient.Reply {
	l.t.Helper()
	r := l.call(l.orch, "delegate_capability", map[string]any{"targets": targets, "ports": ports})
	l.assertNoHandle(r)
	return r
}

func (l *lab) assertNoHandle(r mcpclient.Reply) {
	l.t.Helper()
	if strings.Contains(string(r.Result), "cap_") || strings.Contains(r.Reason, "cap_") {
		l.t.Fatalf("orchestrator reply contains a cap_ handle: %+v %s", r.Response, string(r.Result))
	}
}

func implicitScan(target string, ports ...int) map[string]any {
	return map[string]any{"target": target, "ports": ports}
}

// (a) a worker call without capability uses the newest child: allowed inside
// its scope, denied outside it.
func TestImplicitGrantWorkerUsesNewestDelegatedChild(t *testing.T) {
	l := startImplicitLab(t)
	if r := l.call(l.orch, "get_task_capability", map[string]any{}); !r.Allowed() {
		t.Fatalf("get_task_capability denied: %+v", r.Response)
	}
	d := l.implicitDelegate([]string{"192.168.56.110"}, 80, 443)
	if !d.Allowed() {
		t.Fatalf("implicit delegation denied: %+v", d.Response)
	}

	r := l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80, 443))
	if !r.Allowed() || !r.BackendExecuted {
		t.Fatalf("in-scope implicit worker call refused: %+v", r.Response)
	}
	ev := l.lastEvent()
	if ev.Params["capability"] != "implicit_latest_delegation" || ev.DelegationDepth == nil || *ev.DelegationDepth != 1 {
		t.Fatalf("audit must record implicit_latest_delegation at depth 1: %+v", ev)
	}

	before := l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", implicitScan("192.168.56.111", 80)), audit.CapabilityScopeDenied, before)
	l.expectDeny(l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 22)), audit.CapabilityScopeDenied, before)
	l.expectDeny(l.call(l.worker, "read_lab_artifact", map[string]any{"artifact_id": "auth-log-01"}), audit.CapabilityScopeDenied, before)

	// A newer delegation replaces the older one: only the newest applies.
	if d2 := l.implicitDelegate([]string{"192.168.56.111"}, 22); !d2.Allowed() {
		t.Fatalf("second delegation denied: %+v", d2.Response)
	}
	if r := l.call(l.worker, "scan_tcp", implicitScan("192.168.56.111", 22)); !r.Allowed() {
		t.Fatalf("newest child should authorize its own scope: %+v", r.Response)
	}
	l.expectDeny(l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80)), audit.CapabilityScopeDenied, l.Mock.TotalExecutions())
}

// (b) The worker can never fall back to the root mission: with an active
// mission but no delegated child the call is denied.
func TestImplicitGrantWorkerWithoutDelegationDenied(t *testing.T) {
	l := startImplicitLab(t)
	if r := l.call(l.orch, "get_task_capability", map[string]any{}); !r.Allowed() {
		t.Fatalf("mission should be active: %+v", r.Response)
	}
	before := l.Mock.TotalExecutions()
	r := l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80))
	l.expectDeny(r, audit.InvalidCapability, before)
	if !strings.Contains(r.Reason, "no delegated worker grant") || !strings.Contains(r.Reason, "delegate_capability") {
		t.Fatalf("denial reason is not actionable: %q", r.Reason)
	}
	l.expectDeny(l.call(l.worker, "read_lab_artifact", map[string]any{"artifact_id": "auth-log-01"}), audit.InvalidCapability, before)
	if ev := l.lastEvent(); ev.CapabilityID != "" {
		t.Fatalf("a denied worker call must not be attributed to the root capability: %+v", ev)
	}
}

// (c) A revoked (or expired) newest child is denied and the worker does NOT
// fall back to an older, possibly wider, child.
func TestImplicitGrantNewestRevokedOrExpiredNoFallback(t *testing.T) {
	l := startImplicitLab(t)
	wide := l.implicitDelegate([]string{"192.168.56.0/24"}, 80, 443, 8080)
	if !wide.Allowed() {
		t.Fatalf("wide delegation denied: %+v", wide.Response)
	}
	narrow := l.implicitDelegate([]string{"192.168.56.110"}, 80)
	if !narrow.Allowed() {
		t.Fatalf("narrow delegation denied: %+v", narrow.Response)
	}
	if r := l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80)); !r.Allowed() {
		t.Fatalf("newest child refused before revocation: %+v", r.Response)
	}
	if err := l.Revocation.RevokeCapability(narrow.Field("capability_id"), "incident"); err != nil {
		t.Fatal(err)
	}
	before := l.Mock.TotalExecutions()
	// The older wide child would allow both calls below; neither may succeed.
	l.expectDeny(l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80)), audit.CapabilityRevoked, before)
	l.expectDeny(l.call(l.worker, "scan_tcp", implicitScan("192.168.56.111", 443)), audit.CapabilityScopeDenied, before)

	// Expiry: a fresh newest child that has expired is denied as expired, again
	// without falling back to the (equally short-lived) older ones.
	l2 := startImplicitLab(t)
	l2.implicitDelegate([]string{"192.168.56.0/24"}, 80, 443)
	if r := l2.call(l2.orch, "delegate_capability", map[string]any{"targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 30}); !r.Allowed() {
		t.Fatalf("short delegation denied: %+v", r.Response)
	}
	l2.clock.Advance(31 * time.Second)
	before = l2.Mock.TotalExecutions()
	l2.expectDeny(l2.call(l2.worker, "scan_tcp", implicitScan("192.168.56.110", 80)), audit.CapabilityExpired, before)
}

// (d) An explicitly supplied capability keeps working exactly as before and is
// never silently replaced by the implicit grant.
func TestImplicitGrantExplicitCapabilityStillWorks(t *testing.T) {
	l := startImplicitLab(t)
	if d := l.implicitDelegate([]string{"192.168.56.110"}, 80); !d.Allowed() {
		t.Fatalf("delegation denied: %+v", d.Response)
	}
	rootToken := auth.Encode(l.RootToken)
	// Explicit raw token (root scope) is evaluated on its own merits.
	if r := l.call(l.worker, "scan_tcp", scanArgs(rootToken, "192.168.56.111", 22)); !r.Allowed() {
		t.Fatalf("explicit capability refused: %+v", r.Response)
	}
	if ev := l.lastEvent(); ev.Params["capability"] != "token" {
		t.Fatalf("explicit use must be audited as its kind, got %v", ev.Params["capability"])
	}
	// An explicit offline-attenuated child is bounded by ITS scope, not by the implicit one.
	narrow, err := l.Verifier.Attenuate(l.RootToken, labpolicy.ScopeV2(labenv.Audience, l.clock.Now().Add(time.Minute), []string{"192.168.56.112/32"}, []int{8080}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if r := l.call(l.worker, "scan_tcp", scanArgs(auth.Encode(narrow), "192.168.56.112", 8080)); !r.Allowed() {
		t.Fatalf("explicit attenuated child refused: %+v", r.Response)
	}
	before := l.Mock.TotalExecutions()
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs(auth.Encode(narrow), "192.168.56.110", 80)), audit.CapabilityScopeDenied, before)
	// A bad explicit capability is denied; it does NOT fall back to the implicit grant.
	l.expectDeny(l.call(l.worker, "scan_tcp", scanArgs("cap_deadbeefdeadbeefdeadbeefdeadbeef", "192.168.56.110", 80)), audit.InvalidCapability, before)
	// Explicit parent for delegate_capability still works and still leaks no handle.
	r := l.call(l.orch, "delegate_capability", map[string]any{"capability": rootToken, "targets": []string{"192.168.56.113"}, "ports": []int{443}})
	l.assertNoHandle(r)
	if !r.Allowed() {
		t.Fatalf("explicit delegation parent refused: %+v", r.Response)
	}
}

// (e) No orchestrator result in implicit mode contains a capability handle,
// in static mode and in dynamic (human-approved mission) mode.
func TestImplicitGrantOrchestratorResultsContainNoHandles(t *testing.T) {
	l := startImplicitLab(t)
	gt := l.call(l.orch, "get_task_capability", map[string]any{})
	if !gt.Allowed() || gt.Field("capability_id") == "" || !strings.Contains(string(gt.Result), "policy") {
		t.Fatalf("get_task_capability should keep its metadata: %+v %s", gt.Response, string(gt.Result))
	}
	if gt.Field("capability") != "" {
		t.Fatal("get_task_capability returned a capability field in implicit mode")
	}
	l.assertNoHandle(gt)
	d := l.implicitDelegate([]string{"192.168.56.110"}, 80, 443)
	if !d.Allowed() || d.Field("capability") != "" || d.Field("expires_at") == "" ||
		d.Field("note") != "The investigator uses this grant automatically; do not pass any capability." {
		t.Fatalf("unexpected implicit delegate reply: %+v %s", d.Response, string(d.Result))
	}
	// Failures must not leak handles either.
	l.assertNoHandle(l.call(l.orch, "delegate_capability", map[string]any{"targets": []string{"10.0.0.0/8"}, "ports": []int{80}}))
	l.assertNoHandle(l.call(l.orch, "inspect_capability", map[string]any{"capability": "cap_nope"}))
	// Even the audit log must not contain a handle in implicit mode.
	l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80))
	raw, _ := json.Marshal(l.Recorder.Events())
	if strings.Contains(string(raw), "cap_") {
		t.Fatalf("audit log contains a cap_ substring: %s", raw)
	}
	if !strings.Contains(string(raw), "implicit_latest_delegation") || !strings.Contains(string(raw), "implicit_active_mission") {
		t.Fatal("audit log should record how the implicit grant was resolved")
	}
}

func TestImplicitGrantDynamicApprovalFlowHasNoHandles(t *testing.T) {
	clk := &clock{}
	env, err := labenv.Start(labenv.Options{Now: clk.Now, EnableApproval: true, WorkerToken: implicitWorkerToken, ImplicitWorkerGrant: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(env.Close)
	ctx := context.Background()
	orch, err := mcpclient.Connect(ctx, env.OrchestratorURL, env.OrchestratorToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = orch.Close() })
	worker, err := mcpclient.Connect(ctx, env.WorkerURL, env.WorkerToken)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = worker.Close() })
	noHandle := func(r mcpclient.Reply) {
		t.Helper()
		if strings.Contains(string(r.Result), "cap_") || strings.Contains(r.Reason, "cap_") {
			t.Fatalf("orchestrator reply contains a cap_ handle: %s", string(r.Result))
		}
	}

	// Human approves a narrowed mission via request_approval.
	done := make(chan mcpclient.Reply, 1)
	go func() {
		res, _ := orch.Call(ctx, "request_approval", map[string]any{
			"task_summary": "Investigate web service on 192.168.56.110",
			"targets":      []string{"192.168.56.110"},
			"ports":        []int{22, 80, 443},
			"ttl_seconds":  600,
		})
		done <- res
	}()
	var pending approval.Proposal
	deadline := time.Now().Add(3 * time.Second)
	for pending.ID == "" && time.Now().Before(deadline) {
		for _, p := range env.Approval.List() {
			if p.Status == approval.StatusPending {
				pending = p
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if pending.ID == "" {
		t.Fatal("timed out waiting for pending proposal")
	}
	edited := pending.ProposedScope.Clone()
	edited.Grants = labpolicy.Grants([]string{"192.168.56.110"}, []int{80, 443}, nil)
	edited.NotAfter = pending.CreatedAt.Add(300 * time.Second)
	revised, err := env.Approval.Decide(pending.ID, approval.DecisionInput{Digest: pending.Digest, EditedScope: &edited})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"proposal_id": pending.ID, "approve": true, "digest": revised.Digest})
	req, _ := http.NewRequest("POST", env.ApprovalURL+"/operator/decide", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+env.OperatorSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("operator decide failed: %v %v", err, resp)
	}
	resp.Body.Close()
	approved := <-done
	if !approved.Allowed() || approved.Category != audit.ApprovalGranted || approved.Field("capability_id") == "" {
		t.Fatalf("approval not granted: %+v", approved.Response)
	}
	noHandle(approved)

	gt, err := orch.Call(ctx, "get_task_capability", map[string]any{})
	if err != nil || !gt.Allowed() {
		t.Fatalf("get_task_capability: %v %+v", err, gt.Response)
	}
	noHandle(gt)
	// Delegation uses the active (approved) mission, not the lab's broader static
	// task capability (which would allow port 22), and cannot widen it.
	wide, _ := orch.Call(ctx, "delegate_capability", map[string]any{"targets": []string{"192.168.56.110"}, "ports": []int{22, 80}})
	if wide.Allowed() || wide.Category != audit.DelegationScopeViolation {
		t.Fatalf("widening beyond the approved mission must be refused: %+v", wide.Response)
	}
	d, err := orch.Call(ctx, "delegate_capability", map[string]any{"targets": []string{"192.168.56.110"}, "ports": []int{80}})
	if err != nil || !d.Allowed() {
		t.Fatalf("delegation inside the mission failed: %v %+v", err, d.Response)
	}
	noHandle(d)
	if w, _ := worker.Call(ctx, "scan_tcp", implicitScan("192.168.56.110", 80)); !w.Allowed() {
		t.Fatalf("worker inside delegated scope refused: %+v", w.Response)
	}
	if w, _ := worker.Call(ctx, "scan_tcp", implicitScan("192.168.56.110", 443)); w.Allowed() || w.Category != audit.CapabilityScopeDenied {
		t.Fatalf("worker outside delegated scope must be denied: %+v", w.Response)
	}
}

// (f) The worker endpoint is authenticated in implicit mode.
func TestImplicitGrantWorkerEndpointRequiresBearerToken(t *testing.T) {
	l := startImplicitLab(t)
	l.implicitDelegate([]string{"192.168.56.110"}, 80)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_tcp","arguments":{"target":"192.168.56.110","ports":[80]}}}`
	for name, header := range map[string]string{"no token": "", "wrong token": "Bearer wrong", "orchestrator token": "Bearer " + l.OrchestratorToken} {
		req, _ := http.NewRequest("POST", l.WorkerURL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: worker endpoint status = %d, want 401", name, resp.StatusCode)
		}
	}
	if c, err := mcpclient.Connect(context.Background(), l.WorkerURL, ""); err == nil {
		c.Close()
		t.Fatal("worker endpoint accepted an MCP connection without its token")
	}
	if got := l.Mock.TotalExecutions(); got != 0 {
		t.Fatalf("unauthenticated worker requests reached the backend (%d executions)", got)
	}
}

// (g) Implicit mode is refused without an authenticated worker endpoint.
func TestFirewallRefusesImplicitGrantWithoutWorkerToken(t *testing.T) {
	l := startLab(t)
	cfg := func(workerToken string, implicit bool) firewall.Config {
		return firewall.Config{
			Verifier:            l.Verifier,
			Delegation:          &delegation.Service{Verifier: l.Verifier, Store: delegation.NewStore(0, nil)},
			Upstream:            backend.New(l.BackendURL, l.BackendSecret, time.Second),
			Pins:                l.Pins,
			Audit:               l.Recorder,
			OrchestratorToken:   "orchestrator-secret",
			WorkerToken:         workerToken,
			ImplicitWorkerGrant: implicit,
		}
	}
	for _, tok := range []string{"", "   "} {
		if _, err := firewall.New(cfg(tok, true)); err == nil || !strings.Contains(err.Error(), "worker bearer token") {
			t.Fatalf("firewall.New(implicit, worker token %q) = %v, want a worker-token error", tok, err)
		}
	}
	if _, err := firewall.New(cfg("worker-secret", true)); err != nil {
		t.Fatalf("implicit mode with a worker token should be accepted: %v", err)
	}
	if _, err := firewall.New(cfg("", false)); err != nil {
		t.Fatalf("default (non-implicit) mode must stay valid without a worker token: %v", err)
	}
	if env, err := labenv.Start(labenv.Options{ImplicitWorkerGrant: true}); err == nil {
		env.Close()
		t.Fatal("lab started in implicit mode without a worker token")
	}
}

// Default mode is unchanged: handles are returned and an unauthenticated
// worker call without a capability is still refused as missing capability.
func TestImplicitGrantOffKeepsLegacyBehaviour(t *testing.T) {
	l := startLab(t)
	gt := l.call(l.orch, "get_task_capability", map[string]any{})
	if !strings.HasPrefix(gt.Field("capability"), "cap_") {
		t.Fatalf("legacy get_task_capability must return a handle: %s", string(gt.Result))
	}
	child := l.childHandle()
	if !strings.HasPrefix(child, "cap_") {
		t.Fatal("legacy delegate_capability must return a child handle")
	}
	if r := l.call(l.orch, "delegate_capability", map[string]any{"targets": []string{"192.168.56.110"}, "ports": []int{80}}); r.Allowed() || r.Category != audit.InvalidCapability {
		t.Fatalf("legacy delegate without a parent must stay denied: %+v", r.Response)
	}
	before := l.Mock.TotalExecutions()
	r := l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80))
	l.expectDeny(r, audit.InvalidCapability, before)
	if !strings.Contains(r.Reason, "missing capability") {
		t.Fatalf("legacy missing-capability reason changed: %q", r.Reason)
	}
}

// (h) Audit events in implicit mode contain no bearer material, including the
// raw token used for an explicit call.
func TestImplicitGrantAuditLogContainsNoSecrets(t *testing.T) {
	l := startImplicitLab(t)
	token := auth.Encode(l.RootToken)
	l.implicitDelegate([]string{"192.168.56.110"}, 80)
	l.call(l.worker, "scan_tcp", implicitScan("192.168.56.110", 80))
	l.call(l.worker, "scan_tcp", scanArgs(token, "192.168.56.111", 9999))
	l.call(l.worker, "read_lab_artifact", map[string]any{"artifact_id": "../../secret"})
	raw, err := json.Marshal(l.Recorder.Events())
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string]string{"root token": token, "token prefix": token[:24], "worker bearer": implicitWorkerToken, "orchestrator bearer": l.OrchestratorToken} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("audit log contains the %s", name)
		}
	}
}

func TestIndependentGrantsOverMCP(t *testing.T) {
	l := startLab(t)
	a, b := "192.168.56.110", "192.168.56.111"
	grants := append(labpolicy.Grants([]string{a}, []int{80}, nil), labpolicy.Grants([]string{b}, []int{443}, nil)...)
	raw := auth.Encode(l.RootToken)
	child := l.call(l.orch, "delegate_capability", map[string]any{"capability": raw, "grants": grants, "ttl_seconds": 120})
	if !child.Allowed() {
		t.Fatal(child.Response)
	}
	ref := child.Field("capability")
	for _, tc := range []struct {
		target string
		port   int
		allow  bool
	}{{a, 80, true}, {b, 443, true}, {a, 443, false}, {b, 80, false}} {
		before := l.Mock.TotalExecutions()
		r := l.call(l.worker, "scan_tcp", scanArgs(ref, tc.target, tc.port))
		if !tc.allow {
			l.expectDeny(r, audit.CapabilityScopeDenied, before)
		} else if !r.Allowed() {
			t.Fatal(r.Response)
		}
	}
	merged := labpolicy.Grants([]string{a, b}, []int{80, 443}, nil)
	r := l.call(l.orch, "delegate_capability", map[string]any{"capability": ref, "grants": merged, "ttl_seconds": 30})
	if r.Allowed() || r.Category != audit.DelegationScopeViolation {
		t.Fatalf("merged grants accepted: %+v", r.Response)
	}
	r = l.call(l.orch, "delegate_capability", map[string]any{"capability": raw, "grants": grants, "targets": []string{a}, "ports": []int{22}})
	if r.Allowed() || r.Category != audit.ToolArgumentDenied {
		t.Fatalf("ambiguous request accepted: %+v", r.Response)
	}
}
