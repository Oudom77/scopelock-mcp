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
