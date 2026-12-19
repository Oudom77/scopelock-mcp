package approval

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

func publishAndOpenTestManifest(t *testing.T, m *registry.Manifest, issuerPub ed25519.PublicKey) *registry.Manifest {
	t.Helper()
	dir := t.TempDir()
	adminPub, adminPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	regPath := filepath.Join(dir, "registry.json")
	anchorPath := filepath.Join(dir, "latest")
	if err := m.Publish(regPath, anchorPath, adminPriv); err != nil {
		t.Fatalf("publish manifest: %v", err)
	}
	opened, err := registry.Open(regPath, anchorPath, adminPub, issuerPub)
	if err != nil {
		t.Fatalf("open signed manifest: %v", err)
	}
	return opened
}

func int64Ptr(v int64) *int64 { return &v }

func mustReviewTool(t *testing.T, m *registry.Manifest, op string, p profile.Profile) {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Review(op, raw); err != nil {
		t.Fatalf("review %s: %v", op, err)
	}
}

func TestOperatorToolsAuthRequired(t *testing.T) {
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	m := registry.New()
	if err := m.AddSource("demo", registry.Source{URL: "https://mcp.example.invalid/mcp", AllowAnonymous: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Discover("demo", &mcp.Tool{
		Name:        "ping",
		Description: "Ping tool",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	signed := publishAndOpenTestManifest(t, m, pub)
	pm, err := signed.Profiles()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-test",
		Profiles:  pm,
	})
	if err != nil {
		t.Fatal(err)
	}
	gwSec := strings.Repeat("1", 64)
	opSec := strings.Repeat("2", 64)
	uiSec := strings.Repeat("3", 64)
	pin := "73918264"
	auditPath := filepath.Join(t.TempDir(), "audit.log")

	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  gwSec,
		OperatorSecret: opSec,
		HostUISecret:   uiSec,
		OperatorPIN:    pin,
		AuditLogPath:   auditPath,
		Registry:       signed,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated, gateway bearer, and bad bearer must all be refused.
	for _, tc := range []struct {
		name   string
		header string
	}{
		{"anonymous", ""},
		{"gateway_bearer", "Bearer " + gwSec},
		{"wrong_bearer", "Bearer " + strings.Repeat("9", 64)},
	} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/tools", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: GET /operator/tools returned %d, want 401", tc.name, resp.StatusCode)
		}
	}

	// Write methods are refused (read-only endpoint).
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req, _ := http.NewRequest(method, ts.URL+"/operator/tools", nil)
		req.Header.Set("Authorization", "Bearer "+opSec)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /operator/tools returned %d, want 405", method, resp.StatusCode)
		}
	}

	// Operator bearer succeeds and surfaces allow_anonymous=true for the anonymous HTTP upstream.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/tools", nil)
	req.Header.Set("Authorization", "Bearer "+opSec)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("operator bearer GET /operator/tools returned %d, want 200", resp.StatusCode)
	}
	var toolsResp OperatorToolsResponse
	if err := json.NewDecoder(resp.Body).Decode(&toolsResp); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(toolsResp.Tools) != 1 || !toolsResp.Tools[0].AllowAnonymous {
		t.Fatalf("expected allow_anonymous=true on anonymous HTTP upstream tool, got %+v", toolsResp.Tools)
	}

	// Host UI bearer succeeds and records an audit event without leaking secret.
	uiReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/tools", nil)
	uiReq.Header.Set("Authorization", "Bearer "+uiSec)
	uiResp, err := http.DefaultClient.Do(uiReq)
	if err != nil {
		t.Fatal(err)
	}
	uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("host-ui bearer GET /operator/tools returned %d, want 200", uiResp.StatusCode)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), `"/operator/tools"`) || strings.Contains(string(auditBytes), uiSec) {
		t.Fatalf("unexpected host-ui audit log: %s", auditBytes)
	}

	// Operator session cookie succeeds.
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	loginResp, err := noRedir.PostForm(ts.URL+"/login", url.Values{"credential": {pin}})
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if len(loginResp.Cookies()) == 0 {
		t.Fatalf("expected session cookie on login")
	}
	ckReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/tools", nil)
	ckReq.AddCookie(loginResp.Cookies()[0])
	ckResp, err := http.DefaultClient.Do(ckReq)
	if err != nil {
		t.Fatal(err)
	}
	ckResp.Body.Close()
	if ckResp.StatusCode != http.StatusOK {
		t.Fatalf("operator cookie GET /operator/tools returned %d, want 200", ckResp.StatusCode)
	}
}

func TestOperatorToolsRegistryJSONAndAllowedValues(t *testing.T) {
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}

	m := registry.New()
	if err := m.AddSource("repo", registry.Source{
		URL:        "https://repo.example.invalid/mcp",
		Credential: "repo.secret",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Enabled tool with restricted, passthrough (bounded), and forbidden arguments.
	inspectTool := &mcp.Tool{
		Name:        "inspect_log",
		Description: "Inspect repository log entries",
		InputSchema: json.RawMessage(`{
			"$schema":"https://json-schema.org/draft/2020-12/schema",
			"type":"object",
			"properties":{
				"path":{"type":"string","title":"Path"},
				"max_count":{"type":"integer","minimum":1,"maximum":100,"title":"Max Count"},
				"start_timestamp":{"anyOf":[{"type":"string"},{"type":"null"}],"title":"Start Timestamp"}
			},
			"required":["path"]
		}`),
	}
	if err := m.Discover("repo", inspectTool); err != nil {
		t.Fatal(err)
	}
	inspectFP, err := toolcontract.Fingerprint(inspectTool)
	if err != nil {
		t.Fatal(err)
	}
	mustReviewTool(t, m, "repo/inspect_log", profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: "repo", Name: "inspect_log"},
		Contract:       inspectFP,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":            {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"max_count":       {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(50)},
			"start_timestamp": {Bind: "forbidden"},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "Inspect log", Fields: []string{"path"}},
	})
	if err := m.Enable("repo/inspect_log"); err != nil {
		t.Fatal(err)
	}

	// 2. Quarantined tool with a required unsupported property (blocked).
	quarantinedTool := &mcp.Tool{
		Name:        "delete_branch",
		Description: "Delete a repository branch",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"filter":{"anyOf":[{"type":"string"},{"type":"integer"}]}
			},
			"required":["filter"]
		}`),
	}
	if err := m.Discover("repo", quarantinedTool); err != nil {
		t.Fatal(err)
	}
	quarantinedFP, err := toolcontract.Fingerprint(quarantinedTool)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Disabled tool.
	disabledTool := &mcp.Tool{
		Name:        "list_tags",
		Description: "List repository tags",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{"path":{"type":"string"}},
			"required":["path"]
		}`),
	}
	if err := m.Discover("repo", disabledTool); err != nil {
		t.Fatal(err)
	}
	disabledFP, err := toolcontract.Fingerprint(disabledTool)
	if err != nil {
		t.Fatal(err)
	}
	mustReviewTool(t, m, "repo/list_tags", profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: "repo", Name: "list_tags"},
		Contract:       disabledFP,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "List tags", Fields: []string{"path"}},
	})
	if err := m.Enable("repo/list_tags"); err != nil {
		t.Fatal(err)
	}
	if err := m.Disable("repo/list_tags"); err != nil {
		t.Fatal(err)
	}

	// 4. Runtime-drifted tool (enabled in manifest, drift marker in state/disabled).
	driftedTool := &mcp.Tool{
		Name:        "read_blob",
		Description: "Read a git blob",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{"path":{"type":"string"}},
			"required":["path"]
		}`),
	}
	if err := m.Discover("repo", driftedTool); err != nil {
		t.Fatal(err)
	}
	driftedFP, err := toolcontract.Fingerprint(driftedTool)
	if err != nil {
		t.Fatal(err)
	}
	mustReviewTool(t, m, "repo/read_blob", profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: "repo", Name: "read_blob"},
		Contract:       driftedFP,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "Read blob", Fields: []string{"path"}},
	})
	if err := m.Enable("repo/read_blob"); err != nil {
		t.Fatal(err)
	}

	signed := publishAndOpenTestManifest(t, m, pub)
	pm, err := signed.Profiles()
	if err != nil {
		t.Fatal(err)
	}

	inspectProf, ok := pm.Lookup(policy.ToolKey{Upstream: "repo", Tool: "inspect_log"})
	if !ok {
		t.Fatal("missing enabled inspect_log profile")
	}
	inspectDigest, err := inspectProf.Digest()
	if err != nil {
		t.Fatal(err)
	}

	driftedProf, ok := pm.Lookup(policy.ToolKey{Upstream: "repo", Tool: "read_blob"})
	if !ok {
		t.Fatal("missing enabled read_blob profile")
	}
	driftedDigest, err := driftedProf.Digest()
	if err != nil {
		t.Fatal(err)
	}

	disabledDir := t.TempDir()
	markerFile := filepath.Join(disabledDir, strings.TrimPrefix(driftedDigest, "sha256:"))
	if err := os.WriteFile(markerFile, []byte(`"repo/read_blob"`), 0600); err != nil {
		t.Fatal(err)
	}

	// Root policy (ceiling) grants docs and src for repo/inspect_log.
	rootGrant := policy.Grant{
		Tool:     policy.ToolKey{Upstream: "repo", Tool: "inspect_log"},
		Contract: inspectFP,
		Profile:  inspectDigest,
		Constraints: map[string]policy.Constraint{
			"path": {Primitive: "path_prefix", Values: []string{"docs", "src"}},
		},
	}
	ceil := &Ceiling{
		Audience:           "scopelock-test",
		Grants:             []policy.Grant{rootGrant},
		MaxTTL:             30 * time.Minute,
		MaxTTLString:       "30m",
		MaxDelegationDepth: IntPtr(1),
	}

	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	svc, err := NewService(ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-test",
		Profiles:  pm,
		Ceiling:   ceil,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	opSec := strings.Repeat("b", 64)
	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  strings.Repeat("a", 64),
		OperatorSecret: opSec,
		Registry:       signed,
		DisabledDir:    disabledDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	fetchTools := func() OperatorToolsResponse {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/tools", nil)
		req.Header.Set("Authorization", "Bearer "+opSec)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /operator/tools status=%d", resp.StatusCode)
		}
		var out OperatorToolsResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	got := fetchTools()
	if !got.RegistryLoaded {
		t.Fatal("expected registry_loaded=true")
	}
	if len(got.Tools) != 4 {
		t.Fatalf("got %d tools, want 4: %+v", len(got.Tools), got.Tools)
	}

	byOp := map[string]OperatorToolView{}
	for _, tv := range got.Tools {
		byOp[tv.Operation] = tv
	}

	// Verify enabled tool with restricted, passthrough, forbidden, and root policy allowed values.
	en, ok := byOp["repo/inspect_log"]
	if !ok {
		t.Fatal("missing repo/inspect_log")
	}
	if en.PublicName != "repo__inspect_log" || en.Status != "enabled" || en.Effect != "read" || en.EffectSummary != "READ (read-only)" || en.AllowAnonymous {
		t.Fatalf("unexpected enabled tool header: %+v", en)
	}
	if en.ContractHash != inspectFP || en.ProfileDigest != inspectDigest {
		t.Fatalf("hash mismatch: got contract=%s profile=%s, want contract=%s profile=%s", en.ContractHash, en.ProfileDigest, inspectFP, inspectDigest)
	}
	if en.AdminCommand != "scopelock-admin add repo --tools inspect_log" {
		t.Fatalf("unexpected admin command: %q", en.AdminCommand)
	}
	if en.AllowedSource != "root_policy" || !slices.Equal(en.AllowedValues["path"], []string{"docs", "src"}) {
		t.Fatalf("unexpected root policy allowed values: source=%q vals=%+v", en.AllowedSource, en.AllowedValues)
	}

	argsByName := map[string]OperatorToolArgView{}
	for _, a := range en.Arguments {
		argsByName[a.Name] = a
	}
	if a := argsByName["path"]; a.BindingKind != "restricted" || a.Primitive != "path_prefix" || !slices.Equal(a.AllowedValues, []string{"docs", "src"}) {
		t.Fatalf("unexpected restricted arg path: %+v", a)
	}
	if a := argsByName["max_count"]; a.BindingKind != "not_restricted" || !a.NotRestricted || a.Bounds != "int 1..50" {
		t.Fatalf("unexpected passthrough arg max_count: %+v", a)
	}
	if a := argsByName["start_timestamp"]; a.BindingKind != "forbidden" || !a.Forbidden || !strings.Contains(a.Summary, "never sent") {
		t.Fatalf("unexpected forbidden arg start_timestamp: %+v", a)
	}
	if len(en.NotRestricted) != 1 || !strings.Contains(en.NotRestricted[0], "max_count") || !strings.Contains(en.NotRestricted[0], "int 1..50") {
		t.Fatalf("unexpected not_restricted list: %+v", en.NotRestricted)
	}
	if !slices.Equal(en.ForbiddenArgs, []string{"start_timestamp"}) {
		t.Fatalf("unexpected forbidden_args: %+v", en.ForbiddenArgs)
	}

	// Verify quarantined / blocked tool.
	q, ok := byOp["repo/delete_branch"]
	if !ok {
		t.Fatal("missing repo/delete_branch")
	}
	if q.PublicName != "repo__delete_branch" || q.Status != "quarantined" || q.ContractHash != quarantinedFP || q.ProfileDigest != "" {
		t.Fatalf("unexpected quarantined tool header: %+v", q)
	}
	if !q.Unsupported || !q.Blocked || len(q.BlockedReasons) == 0 {
		t.Fatalf("expected quarantined tool to be marked unsupported/blocked with reason: %+v", q)
	}

	// Verify disabled and drifted statuses.
	if byOp["repo/list_tags"].Status != "disabled" {
		t.Fatalf("repo/list_tags status = %q, want disabled", byOp["repo/list_tags"].Status)
	}
	if byOp["repo/read_blob"].Status != "drifted" {
		t.Fatalf("repo/read_blob status = %q, want drifted", byOp["repo/read_blob"].Status)
	}

	// Arm an active mission narrowing repo/inspect_log to ["docs"] only and verify allowed values update.
	narrowGrant := policy.Grant{
		Tool:     policy.ToolKey{Upstream: "repo", Tool: "inspect_log"},
		Contract: inspectFP,
		Profile:  inspectDigest,
		Constraints: map[string]policy.Constraint{
			"path": {Primitive: "path_prefix", Values: []string{"docs"}},
		},
	}
	prop, err := svc.Submit(ProposalInput{
		TaskSummary: "Read docs log",
		Grants:      []policy.Grant{narrowGrant},
		TTLSeconds:  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Decide(prop.ID, DecisionInput{Approve: true, Digest: prop.Digest}); err != nil {
		t.Fatal(err)
	}

	afterMission := fetchTools()
	var enAfter OperatorToolView
	for _, tv := range afterMission.Tools {
		if tv.Operation == "repo/inspect_log" {
			enAfter = tv
		}
	}
	if enAfter.AllowedSource != "active_mission" || !slices.Equal(enAfter.AllowedValues["path"], []string{"docs"}) {
		t.Fatalf("expected active_mission allowed values [docs], got source=%q vals=%+v", enAfter.AllowedSource, enAfter.AllowedValues)
	}
}

func TestOperatorToolsEscapingScriptESCAndBidi(t *testing.T) {
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}

	evilDesc := `Safe? <script>alert("xss")</script> ` + "\x1b[31mRED\x1b[0m \x1b]0;title\x07 \u009b2J \u202eevil\u2066iso\u2069\u200f\u061c"
	evilProp := `<script>x</script>` + "\x1b[31m\u202eprop\u2066name\u2069"

	m := registry.New()
	if err := m.AddSource("evil", registry.Source{URL: "https://evil.example.invalid/mcp", Credential: "evil.secret"}); err != nil {
		t.Fatal(err)
	}
	tool := &mcp.Tool{
		Name:        "sketchy",
		Description: evilDesc,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				evilProp: map[string]any{
					"type":        "string",
					"description": "desc " + evilDesc,
				},
			},
			"required": []string{evilProp},
		},
	}
	if err := m.Discover("evil", tool); err != nil {
		t.Fatal(err)
	}

	// Also add an enabled tool whose upstream description carries <script>, ESC, and bidi.
	enabledEvil := &mcp.Tool{
		Name:        "read_note",
		Description: evilDesc,
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string"},
			},
			"required": []string{"path"},
		},
	}
	if err := m.Discover("evil", enabledEvil); err != nil {
		t.Fatal(err)
	}
	enabledFP, err := toolcontract.Fingerprint(enabledEvil)
	if err != nil {
		t.Fatal(err)
	}
	mustReviewTool(t, m, "evil/read_note", profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: "evil", Name: "read_note"},
		Contract:       enabledFP,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path": {Bind: "constrained", Primitive: "path_prefix", Required: true},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "Read note", Fields: []string{"path"}},
	})
	if err := m.Enable("evil/read_note"); err != nil {
		t.Fatal(err)
	}

	signed := publishAndOpenTestManifest(t, m, pub)
	pm, err := signed.Profiles()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-test",
		Profiles:  pm,
	})
	if err != nil {
		t.Fatal(err)
	}
	opSec := strings.Repeat("d", 64)
	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  strings.Repeat("c", 64),
		OperatorSecret: opSec,
		Registry:       signed,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Verify GET /operator/tools raw response and decoded JSON values.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/operator/tools", nil)
	req.Header.Set("Authorization", "Bearer "+opSec)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /operator/tools status=%d", resp.StatusCode)
	}
	var rawBuf strings.Builder
	var buf [4096]byte
	for {
		n, rerr := resp.Body.Read(buf[:])
		if n > 0 {
			rawBuf.Write(buf[:n])
		}
		if rerr != nil {
			break
		}
	}
	rawBody := rawBuf.String()

	// Raw HTTP JSON must not contain unescaped <script>, raw ESC/BEL/CSI, or raw bidi runes.
	for _, forbidden := range []string{
		"<script", "</script",
		"\x1b", `\u001b`, "\x07", `\u0007`,
		"\u009b", "\u202e", "\u2066", "\u2069", "\u200f", "\u061c",
	} {
		if strings.Contains(rawBody, forbidden) {
			t.Fatalf("raw /operator/tools JSON leaked %q:\n%s", forbidden, rawBody)
		}
	}

	var decoded OperatorToolsResponse
	if err := json.Unmarshal([]byte(rawBody), &decoded); err != nil {
		t.Fatalf("decode /operator/tools JSON: %v", err)
	}
	if len(decoded.Tools) != 2 {
		t.Fatalf("got %d tools, want 2", len(decoded.Tools))
	}

	// Walk every decoded string across all tools and confirm zero raw control or bidi runes exist.
	checkClean := func(label, s string) {
		t.Helper()
		for _, r := range s {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || isBidiControl(r) {
				t.Fatalf("%s contains raw control/bidi rune U+%04X: %q", label, r, s)
			}
		}
	}
	byOp := map[string]OperatorToolView{}
	for _, tv := range decoded.Tools {
		byOp[tv.Operation] = tv
		checkClean(tv.Operation+".operation", tv.Operation)
		checkClean(tv.Operation+".public_name", tv.PublicName)
		checkClean(tv.Operation+".description", tv.Description)
		checkClean(tv.Operation+".effect_summary", tv.EffectSummary)
		checkClean(tv.Operation+".admin_command", tv.AdminCommand)
		for _, s := range tv.NotRestricted {
			checkClean(tv.Operation+".not_restricted", s)
		}
		for _, s := range tv.ForbiddenArgs {
			checkClean(tv.Operation+".forbidden_args", s)
		}
		for _, s := range tv.BlockedReasons {
			checkClean(tv.Operation+".blocked_reasons", s)
		}
		for _, a := range tv.Arguments {
			checkClean(tv.Operation+".arg.name", a.Name)
			checkClean(tv.Operation+".arg.summary", a.Summary)
			checkClean(tv.Operation+".arg.bounds", a.Bounds)
			checkClean(tv.Operation+".arg.reason", a.Reason)
		}
	}

	// Assert visible escape markers appear in both descriptions and the malicious property name.
	for _, op := range []string{"evil/sketchy", "evil/read_note"} {
		tv := byOp[op]
		for _, want := range []string{`\x1b`, `\u202e`, `\u2066`, `\u2069`} {
			if !strings.Contains(tv.Description, want) {
				t.Fatalf("%s sanitized description missing visible escape %q: %q", op, want, tv.Description)
			}
		}
	}
	sketchy := byOp["evil/sketchy"]
	if len(sketchy.Arguments) != 1 {
		t.Fatalf("expected 1 argument on evil/sketchy, got %+v", sketchy.Arguments)
	}
	for _, want := range []string{`\x1b`, `\u202e`, `\u2066`, `\u2069`} {
		if !strings.Contains(sketchy.Arguments[0].Name, want) {
			t.Fatalf("sanitized property name missing visible escape %q: %q", want, sketchy.Arguments[0].Name)
		}
	}

	// 2. Verify dashboard HTML serves the Tools tab and uses textContent (never innerHTML)
	//    in Tools rendering functions.
	dashReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	dashReq.Header.Set("Authorization", "Bearer "+opSec)
	dashResp, err := http.DefaultClient.Do(dashReq)
	if err != nil {
		t.Fatal(err)
	}
	defer dashResp.Body.Close()
	if dashResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", dashResp.StatusCode)
	}
	var htmlBuf strings.Builder
	for {
		n, rerr := dashResp.Body.Read(buf[:])
		if n > 0 {
			htmlBuf.Write(buf[:n])
		}
		if rerr != nil {
			break
		}
	}
	html := htmlBuf.String()
	for _, want := range []string{`id="tabBtnTools"`, `id="tabTools"`, `id="toolDetailCard"`, `scopelock-admin add`, `Not restricted by ScopeLock`, `allow_anonymous`, `ANONYMOUS HTTP`} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard HTML missing %q", want)
		}
	}
	// Extract renderToolsTab + renderToolDetail JS and confirm no innerHTML is used.
	start := strings.Index(html, "function renderToolsTab()")
	end := strings.Index(html, "function formatMMSS(")
	if start < 0 || end <= start {
		t.Fatal("could not locate Tools tab rendering JS in dashboard HTML")
	}
	toolsJS := html[start:end]
	if strings.Contains(toolsJS, "innerHTML") {
		t.Fatalf("Tools tab rendering JS must never use innerHTML:\n%s", toolsJS)
	}
	if !strings.Contains(toolsJS, "textContent") {
		t.Fatalf("Tools tab rendering JS must populate text via textContent")
	}
}
