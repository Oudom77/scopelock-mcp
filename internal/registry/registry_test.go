package registry_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/profile/profiletest"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func encoded(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	must(t, err)
	return raw
}

const scan = "lab/scan_tcp"
const read = "other/read_lab_artifact"

func fixture(t *testing.T) *registry.Manifest {
	m := registry.New()
	live := profiletest.LiveLabTools(t)
	for _, id := range []string{"lab", "other"} {
		must(t, m.AddSource(id, registry.Source{URL: "http://" + id + "/mcp", Credential: id + ".secret"}))
		for _, tool := range live {
			op := id + "/" + tool.Name
			must(t, m.Discover(id, tool))
			p, _ := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: tool.Name})
			p.Tool.Upstream = id
			must(t, m.Review(op, encoded(t, p)))
			must(t, m.Enable(op))
		}
	}
	return m
}
func TestReviewLifecycle(t *testing.T) {
	m := registry.New()
	must(t, m.AddSource("lab", registry.Source{URL: "http://example/mcp", Credential: "lab.secret"}))
	tool := profiletest.LiveLabTools(t)["scan_tcp"]
	must(t, m.Discover("lab", tool))
	if m.Tools[scan].State != registry.Quarantined || m.Enable(scan) == nil {
		t.Fatal("auto enrollment")
	}
	var buf bytes.Buffer
	must(t, registry.Preview(&buf, "lab", tool))
	for _, s := range []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations", "target", "ports"} {
		if !strings.Contains(buf.String(), `"`+s+`"`) {
			t.Fatalf("incomplete review missing %s", s)
		}
	}
	if strings.Count(buf.String(), "UNREVIEWED") != 2 {
		t.Fatal(buf.String())
	}
	p, _ := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: tool.Name})
	missing := p.Clone()
	delete(missing.Arguments, "ports")
	missing.Card.Fields = []string{"target"}
	if m.Review(scan, encoded(t, missing)) == nil || m.Enable(scan) == nil {
		t.Fatal("unbound argument enabled")
	}
	missing.Arguments["ports"] = profile.ArgSpec{Bind: "UNREVIEWED"}
	if m.Review(scan, encoded(t, missing)) == nil {
		t.Fatal("scaffold accepted")
	}
	must(t, m.Review(scan, encoded(t, p)))
	if m.Tools[scan].State != registry.Reviewed {
		t.Fatal("review is not enable")
	}
	must(t, m.Enable(scan))
	if m.Remove(scan) == nil {
		t.Fatal("removed while enabled")
	}
	must(t, m.Disable(scan))
	must(t, m.Remove(scan))
	if m.Tools[scan].State != registry.Removed || m.Enable(scan) == nil {
		t.Fatal("removed tool resurrected")
	}
}

func TestManifestIntegrity(t *testing.T) {
	admin, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	issuer, _, err := ed25519.GenerateKey(nil)
	must(t, err)
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest")
	anchor := filepath.Join(dir, "trusted")
	m := fixture(t)
	must(t, m.Publish(path, anchor, key))
	raw, err := os.ReadFile(path)
	must(t, err)
	load := func(pub ed25519.PublicKey) error { _, err := registry.Open(path, anchor, pub, issuer); return err }
	must(t, load(admin))
	if load(issuer) == nil {
		t.Fatal("issuer accepted as admin")
	}
	wrong, _, err := ed25519.GenerateKey(nil)
	must(t, err)
	if load(wrong) == nil {
		t.Fatal("wrong key")
	}
	if _, err := registry.Open(path, anchor, admin, admin); err == nil {
		t.Fatal("key reuse")
	}
	for _, bad := range [][]byte{bytes.ReplaceAll(raw, []byte("other.secret"), []byte("rogue.secret")), encoded(t, m), nil} {
		must(t, os.WriteFile(path, bad, 0600))
		if load(admin) == nil {
			t.Fatal("tamper accepted")
		}
	}
	must(t, os.WriteFile(path, raw, 0600))
	must(t, m.Disable(scan))
	must(t, m.Publish(path, anchor, key))
	must(t, load(admin))
	must(t, os.WriteFile(path, raw, 0600))
	if load(admin) == nil {
		t.Fatal("rollback accepted")
	}
	must(t, os.Remove(anchor))
	if load(admin) == nil {
		t.Fatal("missing anchor accepted")
	}
}

func TestMixedTokenIsolation(t *testing.T) {
	now := time.Now()
	pub, key, err := auth.GenerateIssuerKey()
	must(t, err)
	profiles, err := fixture(t).Profiles()
	must(t, err)
	request := func(pm *policy.ProfileMap, id string) policy.Request {
		r, err := policy.Extract(pm, policy.ToolKey{Upstream: id, Tool: "read_lab_artifact"}, []byte(`{"artifact_id":"auth-log-01"}`), now)
		must(t, err)
		return r
	}
	sc := policy.ScopeV2{Version: 2, Audience: "test", NotAfter: now.Add(time.Minute), Grants: []policy.Grant{request(profiles, "lab").Grant(), request(profiles, "other").Grant()}}
	tok, err := auth.Issue(key, "test", sc, profiles)
	must(t, err)
	for _, what := range []string{"endpoint", "credential", "contract", "profile", "version", "removed"} {
		t.Run(what, func(t *testing.T) {
			m := fixture(t)
			e := m.Tools[read]
			source := m.Upstreams["other"]
			switch what {
			case "endpoint":
				source.URL = "http://new/mcp"
			case "credential":
				source.Credential = "other2.secret"
			case "contract":
				e.Definition.Title = "changed"
				e.Profile.Contract, err = toolcontract.Fingerprint(e.Definition)
				must(t, err)
			case "profile":
				e.Profile.Output.MaxBytes--
			case "version":
				e.PolicyVersion++
			case "removed":
				must(t, m.Disable(read))
				must(t, m.Remove(read))
			}
			m.Upstreams["other"] = source
			live, err := m.Profiles()
			must(t, err)
			v, err := auth.NewVerifier(pub, "test", live)
			must(t, err)
			_, err = v.Authorize(tok, request(live, "lab"))
			must(t, err)
			changed := request(profiles, "other")
			if what != "removed" {
				changed = request(live, "other")
			}
			if _, err = v.Authorize(tok, changed); err == nil {
				t.Fatal("stale authority survived")
			}
			if _, err = auth.Issue(key, "test", sc, live); err == nil {
				t.Fatal("issued stale grant")
			}
			child := sc.Clone()
			child.Grants = child.Grants[:1]
			narrow, err := v.Attenuate(tok, child)
			must(t, err)
			_, err = v.Authorize(narrow, request(live, "lab"))
			must(t, err)
		})
	}
}

func TestScaffoldAndScalarPort(t *testing.T) {
	m := registry.New()
	must(t, m.AddSource("local", registry.Source{Command: []string{"standin"}}))
	tool := &mcp.Tool{Name: "getInfo", InputSchema: json.RawMessage(`{"type":"object","properties":{"port":{"type":"integer"},"configPath":{"type":"string"},"host":{"type":"string"}}}`)}
	var buf bytes.Buffer
	must(t, registry.Preview(&buf, "local", tool))
	var review struct{ Scaffold profile.Profile }
	must(t, json.Unmarshal(buf.Bytes(), &review))
	p := review.Scaffold
	for name, want := range map[string]string{"port": "int_set", "configPath": "path_prefix", "host": "cidr"} {
		arg := p.Arguments[name]
		if arg.Bind != "UNREVIEWED" || arg.Primitive != want {
			t.Fatal(arg)
		}
		arg.Bind = "constrained"
		p.Arguments[name] = arg
	}
	must(t, m.Discover("local", tool))
	must(t, m.Review("local/getInfo", encoded(t, p)))
	must(t, m.Enable("local/getInfo"))
	pm, err := m.Profiles()
	must(t, err)
	req, err := policy.Extract(pm, policy.ToolKey{Upstream: "local", Tool: "getInfo"}, []byte(`{"port":80,"configPath":"dir/file","host":"192.0.2.2"}`), time.Now())
	must(t, err)
	if !bytes.Contains(req.Args.CanonicalJSON, []byte(`"port":80`)) || req.Grant().Constraints["port"].Values[0] != "80" {
		t.Fatal(req)
	}
}

func TestFixedModeAndFreeFormCommand(t *testing.T) {
	m := registry.New()
	must(t, m.AddSource("local", registry.Source{Command: []string{"standin"}}))
	tool := &mcp.Tool{Name: "run_command", InputSchema: json.RawMessage(`{
		"type":"object","properties":{
			"command":{"type":"string"},
			"mode":{"type":"string","enum":["preview","check"]}
		}}`)}
	must(t, m.Discover("local", tool))
	var buf bytes.Buffer
	must(t, registry.Preview(&buf, "local", tool))
	var review struct{ Scaffold profile.Profile }
	must(t, json.Unmarshal(buf.Bytes(), &review))
	p := review.Scaffold
	for field, primitive := range map[string]string{"command": "exact", "mode": "enum"} {
		spec := p.Arguments[field]
		if spec.Bind != "UNREVIEWED" || spec.Primitive != primitive {
			t.Fatalf("%s: %+v", field, spec)
		}
		spec.Bind = "constrained"
		p.Arguments[field] = spec
	}
	bad := p.Clone()
	mode := bad.Arguments["mode"]
	mode.Enum = []string{"other"}
	bad.Arguments["mode"] = mode
	if m.Review("local/run_command", encoded(t, bad)) == nil {
		t.Fatal("accepted undeclared mode")
	}
	must(t, m.Review("local/run_command", encoded(t, p)))
}

func TestNoInlineCredentials(t *testing.T) {
	for _, src := range []registry.Source{
		{URL: "https://user:pass@example.invalid/mcp"},
		{URL: "https://example.invalid/mcp?token=test"},
		{URL: "https://example.invalid/mcp", Credential: "../private.secret"},
		{Command: []string{"program", "--api-key=sample"}},
		{Command: []string{"program", "--token", "sample"}},
	} {
		if registry.New().AddSource("local", src) == nil {
			t.Error("accepted inline credential or unsafe ref")
		}
	}
}

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

func TestCheckBindingsMatrix(t *testing.T) {
	reviewTool := func(t *testing.T, toolName, schemaJSON string, args map[string]profile.ArgSpec, cardFields []string) error {
		t.Helper()
		m := registry.New()
		must(t, m.AddSource("local", registry.Source{Command: []string{"standin"}}))
		tool := &mcp.Tool{Name: toolName, InputSchema: json.RawMessage(schemaJSON)}
		must(t, m.Discover("local", tool))
		fp, err := toolcontract.Fingerprint(tool)
		must(t, err)
		p := profile.Profile{
			ProfileVersion: profile.ProfileVersion,
			Tool:           profile.ToolRef{Upstream: "local", Name: toolName},
			Contract:       fp,
			Effect:         "read",
			Arguments:      args,
			Output:         profile.OutputSpec{MaxBytes: 65536},
			Card:           profile.CardSpec{Verb: "Call " + toolName, Fields: cardFields},
		}
		return m.Review("local/"+toolName, encoded(t, p))
	}

	pathSpec := profile.ArgSpec{Bind: "constrained", Primitive: "path_prefix", Required: true}

	cases := []struct {
		name       string
		tool       string
		schema     string
		args       map[string]profile.ArgSpec
		cardFields []string
		wantOK     bool
	}{
		// Forbidden bindings
		{
			name:       "forbidden_optional_anyof",
			tool:       "log_view",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"start_timestamp":{"anyOf":[{"type":"string"},{"type":"null"}],"default":null}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "start_timestamp": {Bind: "forbidden"}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "forbidden_optional_object_and_array",
			tool:       "inspect",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"meta":{"type":"object","properties":{"k":{"type":"string"}}},"tags":{"type":"array","items":{"type":"string"}}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "meta": {Bind: "forbidden"}, "tags": {Bind: "forbidden"}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "forbidden_optional_enum_and_command",
			tool:       "inspect",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"mode":{"type":"string","enum":["a","b"]},"shell":{"type":"string"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "mode": {Bind: "forbidden"}, "shell": {Bind: "forbidden"}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "forbidden_schema_required_string_refused",
			tool:       "inspect",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"req":{"type":"string"}},"required":["path","req"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "req": {Bind: "forbidden"}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "forbidden_schema_required_anyof_refused",
			tool:       "inspect",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"req":{"anyOf":[{"type":"string"},{"type":"null"}]}},"required":["path","req"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "req": {Bind: "forbidden"}},
			cardFields: []string{"path"},
			wantOK:     false,
		},

		// Integer passthrough
		{
			name:       "passthrough_int_within_schema_bounds",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer","minimum":1,"maximum":100,"default":10}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(50)}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "passthrough_int_at_safe_limits",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"offset":{"type":"integer"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "offset": {Bind: "passthrough", Type: "int", Min: int64Ptr(profile.MinSafeInt), Max: int64Ptr(profile.MaxSafeInt)}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "passthrough_int_below_schema_minimum_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer","minimum":1}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(0), Max: int64Ptr(50)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_above_schema_maximum_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer","maximum":100}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(101)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_exclusive_bounds_accepted",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer","exclusiveMinimum":0,"exclusiveMaximum":10}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(9)}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "passthrough_int_exclusive_bounds_violated_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer","exclusiveMinimum":0,"exclusiveMaximum":10}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(0), Max: int64Ptr(9)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_outside_safe_max_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(0), Max: int64Ptr(profile.MaxSafeInt + 1)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_outside_safe_min_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(profile.MinSafeInt - 1), Max: int64Ptr(10)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_missing_max_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(1)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_missing_min_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Max: int64Ptr(10)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_min_gt_max_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"head":{"type":"integer"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "head": {Bind: "passthrough", Type: "int", Min: int64Ptr(10), Max: int64Ptr(5)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_int_on_number_schema_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"ratio":{"type":"number"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "ratio": {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(10)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},

		// String passthrough
		{
			name:       "passthrough_string_max_len_limit",
			tool:       "save_doc",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "content": {Bind: "passthrough", Type: "string", MaxLen: intPtr(65536), Required: true}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "passthrough_string_over_65536_refused",
			tool:       "save_doc",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "content": {Bind: "passthrough", Type: "string", MaxLen: intPtr(65537)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_string_missing_max_len_refused",
			tool:       "save_doc",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "content": {Bind: "passthrough", Type: "string"}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_string_within_schema_maxLength",
			tool:       "save_doc",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string","maxLength":256}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "content": {Bind: "passthrough", Type: "string", MaxLen: intPtr(256)}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "passthrough_string_exceeding_schema_maxLength_refused",
			tool:       "save_doc",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string","maxLength":256}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "content": {Bind: "passthrough", Type: "string", MaxLen: intPtr(257)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_string_on_integer_schema_refused",
			tool:       "save_doc",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"count":{"type":"integer"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "count": {Bind: "passthrough", Type: "string", MaxLen: intPtr(16)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},

		// Boolean passthrough
		{
			name:       "passthrough_bool_accepted",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"verbose":{"type":"boolean"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "verbose": {Bind: "passthrough", Type: "bool"}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "passthrough_bool_on_string_schema_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"verbose":{"type":"string"}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "verbose": {Bind: "passthrough", Type: "bool"}},
			cardFields: []string{"path"},
			wantOK:     false,
		},

		// Enum string passthrough
		{
			name:       "passthrough_enum_with_allowlist_accepted",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"format":{"type":"string","enum":["json","text","yaml"]}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "format": {Bind: "passthrough", Type: "string", MaxLen: intPtr(16), Enum: []string{"json", "text"}}},
			cardFields: []string{"path"},
			wantOK:     true,
		},
		{
			name:       "passthrough_enum_without_allowlist_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"format":{"type":"string","enum":["json","text"]}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "format": {Bind: "passthrough", Type: "string", MaxLen: intPtr(16)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_enum_undeclared_value_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"format":{"type":"string","enum":["json","text"]}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "format": {Bind: "passthrough", Type: "string", MaxLen: intPtr(16), Enum: []string{"xml"}}},
			cardFields: []string{"path"},
			wantOK:     false,
		},

		// Arrays and objects refused as passthrough
		{
			name:       "passthrough_array_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"items":{"type":"array","items":{"type":"string"}}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "items": {Bind: "passthrough", Type: "string", MaxLen: intPtr(64)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},
		{
			name:       "passthrough_object_refused",
			tool:       "read_file",
			schema:     `{"type":"object","properties":{"path":{"type":"string"},"opts":{"type":"object","properties":{"k":{"type":"string"}}}},"required":["path"]}`,
			args:       map[string]profile.ArgSpec{"path": pathSpec, "opts": {Bind: "passthrough", Type: "string", MaxLen: intPtr(64)}},
			cardFields: []string{"path"},
			wantOK:     false,
		},

		// Command/shell/script fields stay exact only
		{
			name:       "command_field_passthrough_refused",
			tool:       "exec_helper",
			schema:     `{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`,
			args:       map[string]profile.ArgSpec{"command": {Bind: "passthrough", Type: "string", MaxLen: intPtr(64), Required: true}},
			cardFields: []string{},
			wantOK:     false,
		},
		{
			name:       "shell_description_passthrough_refused",
			tool:       "helper",
			schema:     `{"type":"object","properties":{"payload":{"type":"string","description":"shell snippet to execute"}},"required":["payload"]}`,
			args:       map[string]profile.ArgSpec{"payload": {Bind: "passthrough", Type: "string", MaxLen: intPtr(64), Required: true}},
			cardFields: []string{},
			wantOK:     false,
		},
		{
			name:       "script_tool_name_passthrough_refused",
			tool:       "run_script",
			schema:     `{"type":"object","properties":{"body":{"type":"string"}},"required":["body"]}`,
			args:       map[string]profile.ArgSpec{"body": {Bind: "passthrough", Type: "string", MaxLen: intPtr(64), Required: true}},
			cardFields: []string{},
			wantOK:     false,
		},
		{
			name:       "command_field_exact_accepted",
			tool:       "exec_helper",
			schema:     `{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`,
			args:       map[string]profile.ArgSpec{"command": {Bind: "constrained", Primitive: "exact", Required: true}},
			cardFields: []string{"command"},
			wantOK:     true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := reviewTool(t, tc.tool, tc.schema, tc.args, tc.cardFields)
			if tc.wantOK && err != nil {
				t.Fatalf("expected accept, got error: %v", err)
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("expected refusal, got nil error")
			}
		})
	}
}

func TestScaffoldKeepsConstrainedDefaults(t *testing.T) {
	tool := &mcp.Tool{
		Name: "inspect_log",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"path":{"type":"string"},
				"content":{"type":"string"},
				"max_count":{"type":"integer","minimum":1,"maximum":100,"default":10},
				"verbose":{"type":"boolean"},
				"start_timestamp":{"anyOf":[{"type":"string"},{"type":"null"}],"default":null},
				"command":{"type":"string"}
			},
			"required":["path"]
		}`),
	}
	var buf bytes.Buffer
	must(t, registry.Preview(&buf, "local", tool))
	var doc struct{ Scaffold profile.Profile }
	must(t, json.Unmarshal(buf.Bytes(), &doc))
	wantPrimitives := map[string]string{
		"path":            "path_prefix",
		"content":         "exact",
		"max_count":       "",
		"verbose":         "",
		"start_timestamp": "",
		"command":         "exact",
	}
	for field, wantPrim := range wantPrimitives {
		spec, ok := doc.Scaffold.Arguments[field]
		if !ok {
			t.Fatalf("missing scaffold argument %q", field)
		}
		if spec.Bind != "UNREVIEWED" || spec.Primitive != wantPrim {
			t.Fatalf("%s: got %+v, want Bind=UNREVIEWED Primitive=%q", field, spec, wantPrim)
		}
		if spec.MaxLen != nil || spec.Min != nil || spec.Max != nil {
			t.Fatalf("%s: scaffold must not silently populate passthrough bounds: %+v", field, spec)
		}
	}
}

func TestManifestSigningCoversPassthroughAndForbidden(t *testing.T) {
	adminPub, adminKey, err := ed25519.GenerateKey(nil)
	must(t, err)
	issuerPub, issuerKey, err := auth.GenerateIssuerKey()
	must(t, err)

	tool := &mcp.Tool{
		Name: "read_entry",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"path":{"type":"string"},
				"max_count":{"type":"integer","minimum":1,"maximum":100},
				"note":{"type":"string","maxLength":256},
				"start_timestamp":{"anyOf":[{"type":"string"},{"type":"null"}]}
			},
			"required":["path"]
		}`),
	}
	fp, err := toolcontract.Fingerprint(tool)
	must(t, err)
	makeManifest := func(maxCount int64, noteLen int) *registry.Manifest {
		m := registry.New()
		must(t, m.AddSource("local", registry.Source{Command: []string{"standin"}}))
		must(t, m.Discover("local", tool))
		p := profile.Profile{
			ProfileVersion: profile.ProfileVersion,
			Tool:           profile.ToolRef{Upstream: "local", Name: "read_entry"},
			Contract:       fp,
			Effect:         "read",
			Arguments: map[string]profile.ArgSpec{
				"path":            {Bind: "constrained", Primitive: "path_prefix", Required: true},
				"max_count":       {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(maxCount)},
				"note":            {Bind: "passthrough", Type: "string", MaxLen: intPtr(noteLen)},
				"start_timestamp": {Bind: "forbidden"},
			},
			Output: profile.OutputSpec{MaxBytes: 65536},
			Card:   profile.CardSpec{Verb: "Read entry", Fields: []string{"path"}},
		}
		must(t, m.Review("local/read_entry", encoded(t, p)))
		must(t, m.Enable("local/read_entry"))
		return m
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	anchor := filepath.Join(dir, "latest")
	m := makeManifest(50, 100)
	must(t, m.Publish(path, anchor, adminKey))
	raw, err := os.ReadFile(path)
	must(t, err)

	// Valid manifest loads cleanly.
	loaded, err := registry.Open(path, anchor, adminPub, issuerPub)
	must(t, err)

	// Tampering with any passthrough bound or forbidden binding in the signed manifest
	// must cause gateway startup (registry.Open) to fail closed.
	for name, tampered := range map[string][]byte{
		"int_max_bound":     bytes.ReplaceAll(raw, []byte(`"max":50`), []byte(`"max":99`)),
		"string_max_len":    bytes.ReplaceAll(raw, []byte(`"max_len":100`), []byte(`"max_len":200`)),
		"forbidden_to_pass": bytes.ReplaceAll(raw, []byte(`"forbidden"`), []byte(`"passthrough"`)),
	} {
		t.Run("tamper_"+name, func(t *testing.T) {
			if bytes.Equal(tampered, raw) {
				t.Fatalf("test fixture did not mutate manifest for %s", name)
			}
			must(t, os.WriteFile(path, tampered, 0600))
			if _, err := registry.Open(path, anchor, adminPub, issuerPub); err == nil {
				t.Fatalf("gateway opened tampered manifest (%s)", name)
			}
		})
	}
	must(t, os.WriteFile(path, raw, 0600))

	// A legitimately re-reviewed bound change also changes the profile digest,
	// invalidating previously issued tokens.
	pmOld, err := loaded.Profiles()
	must(t, err)
	now := time.Now()
	reqOld, err := policy.Extract(pmOld, policy.ToolKey{Upstream: "local", Tool: "read_entry"}, []byte(`{"path":"docs/a.md","max_count":10}`), now)
	must(t, err)
	sc := policy.ScopeV2{Version: 2, Audience: "test", NotAfter: now.Add(time.Minute), Grants: []policy.Grant{reqOld.Grant()}}
	tok, err := auth.Issue(issuerKey, "test", sc, pmOld)
	must(t, err)

	pmNew, err := makeManifest(60, 100).Profiles()
	must(t, err)
	reqNew, err := policy.Extract(pmNew, policy.ToolKey{Upstream: "local", Tool: "read_entry"}, []byte(`{"path":"docs/a.md","max_count":10}`), now)
	must(t, err)
	v, err := auth.NewVerifier(issuerPub, "test", pmNew)
	must(t, err)
	if _, err := v.Authorize(tok, reqNew); err == nil {
		t.Fatal("stale token survived passthrough bound change")
	}
}

func TestApprovalCardWordingForPassthroughAndForbidden(t *testing.T) {
	tool := &mcp.Tool{
		Name: "read_entry",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"path":{"type":"string"},
				"max_count":{"type":"integer","minimum":1,"maximum":100},
				"note":{"type":"string","maxLength":256},
				"format":{"type":"string","enum":["json","text"]},
				"verbose":{"type":"boolean"},
				"start_timestamp":{"anyOf":[{"type":"string"},{"type":"null"}]}
			},
			"required":["path"]
		}`),
	}
	fp, err := toolcontract.Fingerprint(tool)
	must(t, err)
	m := registry.New()
	must(t, m.AddSource("local", registry.Source{Command: []string{"standin"}}))
	must(t, m.Discover("local", tool))
	p := profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: "local", Name: "read_entry"},
		Contract:       fp,
		Effect:         "read",
		Arguments: map[string]profile.ArgSpec{
			"path":            {Bind: "constrained", Primitive: "path_prefix", Required: true},
			"max_count":       {Bind: "passthrough", Type: "int", Min: int64Ptr(1), Max: int64Ptr(50)},
			"note":            {Bind: "passthrough", Type: "string", MaxLen: intPtr(128)},
			"format":          {Bind: "passthrough", Type: "string", MaxLen: intPtr(16), Enum: []string{"json", "text"}},
			"verbose":         {Bind: "passthrough", Type: "bool"},
			"start_timestamp": {Bind: "forbidden"},
		},
		Output: profile.OutputSpec{MaxBytes: 65536},
		Card:   profile.CardSpec{Verb: "Read entry", Fields: []string{"path"}},
	}
	must(t, m.Review("local/read_entry", encoded(t, p)))
	must(t, m.Enable("local/read_entry"))
	pm, err := m.Profiles()
	must(t, err)

	now := time.Now()
	req, err := policy.Extract(pm, policy.ToolKey{Upstream: "local", Tool: "read_entry"}, []byte(`{"path":"docs/a.md","max_count":10,"note":"hello","format":"json","verbose":true}`), now)
	must(t, err)
	sc, err := (policy.ScopeV2{Version: 2, Audience: "test", NotAfter: now.Add(time.Minute), Grants: []policy.Grant{req.Grant()}}).Normalize(pm)
	must(t, err)

	card := approval.RenderCard(policy.ScopeV2{}, sc, pm)
	if card.Mode != "diff" || len(card.Add) != 1 {
		t.Fatalf("unexpected card: %+v", card)
	}
	gv := card.Add[0]
	if len(gv.Fields) != 1 || gv.Fields[0].Field != "path" || gv.Fields[0].Primitive != "path_prefix" {
		t.Fatalf("constrained fields polluted: %+v", gv.Fields)
	}
	for _, want := range []string{
		"Read entry",
		`format: not restricted by ScopeLock (bounded: string max_len=16 enum=["json", "text"])`,
		"max_count: not restricted by ScopeLock (bounded: int 1..50)",
		"note: not restricted by ScopeLock (bounded: string max_len=128)",
		"verbose: not restricted by ScopeLock (bounded: bool)",
		"start_timestamp: never sent",
	} {
		if !strings.Contains(gv.Verb, want) {
			t.Errorf("card verb missing %q:\n%s", want, gv.Verb)
		}
		if !strings.Contains(gv.Summary(), want) {
			t.Errorf("card summary missing %q:\n%s", want, gv.Summary())
		}
	}
}

func TestScaffoldAbsPathPrefixSuggestion(t *testing.T) {
	tool := &mcp.Tool{
		Name: "inspect_tree",
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"repo_path":{"type":"string","description":"The path to the Git repository."},
				"abs_path":{"type":"string"},
				"file_path":{"type":"string","description":"Absolute path to the target file."},
				"log_path":{"type":"string","examples":["/var/log/service.log"]},
				"target_path":{"type":"string","format":"absolute-path"},
				"path":{"type":"string","description":"Repository-relative file path"},
				"configPath":{"type":"string"}
			},
			"required":["repo_path","path"]
		}`),
	}
	var buf bytes.Buffer
	must(t, registry.Preview(&buf, "local", tool))
	var doc struct{ Scaffold profile.Profile }
	must(t, json.Unmarshal(buf.Bytes(), &doc))
	want := map[string]string{
		"repo_path":   "abs_path_prefix",
		"abs_path":    "abs_path_prefix",
		"file_path":   "abs_path_prefix",
		"log_path":    "abs_path_prefix",
		"target_path": "abs_path_prefix",
		"path":        "path_prefix",
		"configPath":  "path_prefix",
	}
	for field, wantPrim := range want {
		spec, ok := doc.Scaffold.Arguments[field]
		if !ok {
			t.Fatalf("missing scaffold argument %q", field)
		}
		if spec.Bind != "UNREVIEWED" || spec.Primitive != wantPrim {
			t.Errorf("%s: got Bind=%q Primitive=%q, want Bind=UNREVIEWED Primitive=%q", field, spec.Bind, spec.Primitive, wantPrim)
		}
	}
}
