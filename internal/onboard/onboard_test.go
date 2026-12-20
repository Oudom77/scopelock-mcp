package onboard_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/onboard"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func initWorkspace(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	pub, priv, err := auth.GenerateIssuerKey()
	must(t, err)
	_, _, err = auth.WriteKeyPair(filepath.Join(root, "secrets"), pub, priv)
	must(t, err)
	return root
}

func loadManifest(t *testing.T, root string) *registry.Manifest {
	t.Helper()
	pub, err := auth.LoadPublicKey(filepath.Join(root, "secrets", "issuer.pub"))
	must(t, err)
	m, err := registry.Load(root, pub)
	must(t, err)
	return m
}

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func demoTools() []*mcp.Tool {
	return []*mcp.Tool{
		{
			Name:        "read_text_file",
			Description: "Read complete contents of a text file",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			InputSchema: objSchema(map[string]any{
				"path": map[string]any{"type": "string", "description": "Path to file"},
				"head": map[string]any{"type": "integer", "minimum": 1, "description": "First N lines"},
				"tail": map[string]any{"type": "integer", "minimum": 1, "description": "Last N lines"},
			}, "path"),
		},
		{
			Name:        "list_directory",
			Description: "List files and directories",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			InputSchema: objSchema(map[string]any{
				"path": map[string]any{"type": "string", "description": "Directory path"},
			}, "path"),
		},
		{
			Name:        "write_file",
			Description: "Create or overwrite a file",
			InputSchema: objSchema(map[string]any{
				"path":    map[string]any{"type": "string", "description": "File path"},
				"content": map[string]any{"type": "string", "description": "File content"},
			}, "path", "content"),
		},
		{
			Name:        "git_log",
			Description: "Show git commit logs",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			InputSchema: objSchema(map[string]any{
				"repo_path":       map[string]any{"type": "string", "description": "Path to git repository"},
				"max_count":       map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "default": 10},
				"start_timestamp": map[string]any{"type": "string", "description": "Start ISO timestamp"},
				"end_timestamp":   map[string]any{"type": "string", "description": "End ISO timestamp"},
			}, "repo_path"),
		},
		{
			Name:        "git_show",
			Description: "Show commit details for a revision",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
			InputSchema: objSchema(map[string]any{
				"repo_path": map[string]any{"type": "string", "description": "Path to git repository"},
				"revision":  map[string]any{"type": "string", "description": "Git revision or commit hash"},
			}, "repo_path", "revision"),
		},
		{
			Name:        "mystery_tool",
			Description: "Tool with unknown optional and required arguments",
			InputSchema: objSchema(map[string]any{
				"unknown_required": map[string]any{"type": "string", "description": "Arbitrary string"},
				"unknown_optional": map[string]any{"type": "string", "description": "Optional note"},
			}, "unknown_required"),
		},
	}
}

func startLoopbackMCP(t *testing.T, tools []*mcp.Tool) string {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "demo-fixture", Version: "1.0"}, nil)
	for _, tool := range tools {
		tl := tool
		srv.AddTool(tl, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
		})
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
	})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestProposeURLPrefixAndMinLength(t *testing.T) {
	for _, tc := range []struct {
		name, field, format, bind, primitive string
		required, blocked                    bool
	}{
		{"fetch schema", "url", "uri", "constrained", "url_prefix", true, false},
		{"URL format", "endpoint", "url", "constrained", "url_prefix", true, false},
		{"URI format", "endpoint", "uri", "constrained", "url_prefix", true, false},
		{"URL name", "url", "", "constrained", "url_prefix", true, false},
		{"URI name", "uri", "", "constrained", "url_prefix", true, false},
		{"other constrained primitive", "ref", "", "constrained", "git_ref", true, false},
		{"required passthrough candidate", "content", "", "forbidden", "", true, true},
		{"optional passthrough candidate", "content", "", "forbidden", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field := map[string]any{"type": "string", "minLength": 1}
			if tc.format != "" {
				field["format"] = tc.format
			}
			var required []string
			if tc.required {
				required = []string{tc.field}
			}
			tool := &mcp.Tool{Name: "fetch", InputSchema: objSchema(map[string]any{tc.field: field}, required...)}
			prop, err := onboard.Propose("web", tool, nil)
			must(t, err)
			arg := prop.Args[0]
			if arg.Bind != tc.bind || arg.Primitive != tc.primitive || arg.Blocking != tc.blocked ||
				arg.Unsupported != (tc.bind == "forbidden") || (len(prop.BlockingReasons) != 0) != tc.blocked {
				t.Fatalf("suggestion = %+v, blocking reasons = %v", arg, prop.BlockingReasons)
			}
			if spec := prop.Profile.Arguments[tc.field]; spec.Bind != tc.bind || spec.Primitive != tc.primitive {
				t.Fatalf("profile suggestion = %+v", spec)
			}
		})
	}

	tool := &mcp.Tool{Name: "fetch", InputSchema: objSchema(map[string]any{
		"url": map[string]any{"type": "string", "format": "uri", "minLength": 1, "pattern": "^https:"},
	}, "url")}
	prop, err := onboard.Propose("web", tool, nil)
	must(t, err)
	if len(prop.BlockingReasons) == 0 || !prop.Args[0].Unsupported {
		t.Fatalf("other unsupported keywords must still block required fields: %+v", prop.Args)
	}

	cf := onboard.ConstrainedField{Name: "url", Primitive: "url_prefix"}
	if _, err := onboard.CanonicalizeValues(cf, []string{" https://docs.lab.invalid/api/"}); err == nil {
		t.Fatal("whitespace in an approved URL value should be rejected")
	}
}

func TestProposePortList(t *testing.T) {
	for _, name := range []string{"port", "ports"} {
		t.Run(name, func(t *testing.T) {
			tool := &mcp.Tool{
				Name:        "nmap_scan",
				InputSchema: objSchema(map[string]any{name: map[string]any{"type": "string"}}, name),
			}
			p, err := onboard.Propose("kali", tool, nil)
			must(t, err)
			if len(p.BlockingReasons) != 0 || p.Args[0].Bind != "constrained" || p.Args[0].Primitive != "port_list" {
				t.Fatalf("unexpected proposal: %+v, blocking reasons %v", p.Args, p.BlockingReasons)
			}
			cf := p.ConstrainedFields()[0]
			values, err := onboard.CanonicalizeValues(cf, []string{"18200", "18202"})
			must(t, err)
			if len(values) != 1 || values[0] != "18200, 18202" {
				t.Fatalf("canonical allowed values = %q", values)
			}
			for _, bad := range []string{" 18200 ", "18200,,18202", "1-65535"} {
				if _, err := onboard.CanonicalizeValues(cf, []string{bad}); err == nil {
					t.Errorf("CanonicalizeValues accepted %q", bad)
				}
			}
		})
	}
}

func TestRuleTableDemoToolsAndUnknownDefaultsToForbidden(t *testing.T) {
	byName := map[string]*mcp.Tool{}
	for _, tl := range demoTools() {
		byName[tl.Name] = tl
	}

	// 1. read_text_file: path -> abs_path_prefix; head/tail -> bounded int passthrough.
	p, err := onboard.Propose("fs", byName["read_text_file"], []string{"/tmp/work"})
	must(t, err)
	if len(p.BlockingReasons) != 0 {
		t.Fatalf("unexpected blocking reasons for read_text_file: %v", p.BlockingReasons)
	}
	if p.Profile.Effect != "read" {
		t.Fatalf("read_text_file effect=%q, want read", p.Profile.Effect)
	}
	if got := p.Profile.Arguments["path"]; got.Bind != "constrained" || got.Primitive != "abs_path_prefix" || !got.Required {
		t.Fatalf("read_text_file path=%+v, want constrained abs_path_prefix required", got)
	}
	for _, arg := range []string{"head", "tail"} {
		got := p.Profile.Arguments[arg]
		if got.Bind != "passthrough" || got.Type != "int" || got.Min == nil || got.Max == nil || *got.Min < 1 || *got.Max <= *got.Min {
			t.Fatalf("read_text_file %s=%+v, want bounded int passthrough", arg, got)
		}
	}

	// 2. list_directory: path -> abs_path_prefix.
	p, err = onboard.Propose("fs", byName["list_directory"], nil)
	must(t, err)
	if len(p.BlockingReasons) != 0 || p.Profile.Effect != "read" {
		t.Fatalf("list_directory proposal invalid: effect=%q blocking=%v", p.Profile.Effect, p.BlockingReasons)
	}
	if got := p.Profile.Arguments["path"]; got.Bind != "constrained" || got.Primitive != "abs_path_prefix" {
		t.Fatalf("list_directory path=%+v, want abs_path_prefix", got)
	}

	// 3. write_file: path -> abs_path_prefix; content -> string passthrough with max_len; effect=write.
	p, err = onboard.Propose("fs", byName["write_file"], nil)
	must(t, err)
	if len(p.BlockingReasons) != 0 || p.Profile.Effect != "write" {
		t.Fatalf("write_file proposal invalid: effect=%q blocking=%v", p.Profile.Effect, p.BlockingReasons)
	}
	if got := p.Profile.Arguments["path"]; got.Bind != "constrained" || got.Primitive != "abs_path_prefix" {
		t.Fatalf("write_file path=%+v, want abs_path_prefix", got)
	}
	if got := p.Profile.Arguments["content"]; got.Bind != "passthrough" || got.Type != "string" || got.MaxLen == nil || *got.MaxLen <= 0 {
		t.Fatalf("write_file content=%+v, want bounded string passthrough", got)
	}

	// 4. git_log: repo_path -> abs_path_prefix; max_count -> bounded int (<=500); start/end_timestamp -> forbidden.
	p, err = onboard.Propose("git", byName["git_log"], nil)
	must(t, err)
	if len(p.BlockingReasons) != 0 || p.Profile.Effect != "read" {
		t.Fatalf("git_log proposal invalid: effect=%q blocking=%v", p.Profile.Effect, p.BlockingReasons)
	}
	if got := p.Profile.Arguments["repo_path"]; got.Bind != "constrained" || got.Primitive != "abs_path_prefix" {
		t.Fatalf("git_log repo_path=%+v, want abs_path_prefix", got)
	}
	if got := p.Profile.Arguments["max_count"]; got.Bind != "passthrough" || got.Type != "int" || got.Max == nil || *got.Max != 500 {
		t.Fatalf("git_log max_count=%+v, want int passthrough clamped to 500", got)
	}
	for _, arg := range []string{"start_timestamp", "end_timestamp"} {
		if got := p.Profile.Arguments[arg]; got.Bind != "forbidden" {
			t.Fatalf("git_log %s=%+v, want forbidden by default", arg, got)
		}
	}

	// 5. git_show: repo_path -> abs_path_prefix; revision -> git_ref.
	p, err = onboard.Propose("git", byName["git_show"], nil)
	must(t, err)
	if len(p.BlockingReasons) != 0 || p.Profile.Effect != "read" {
		t.Fatalf("git_show proposal invalid: effect=%q blocking=%v", p.Profile.Effect, p.BlockingReasons)
	}
	if got := p.Profile.Arguments["repo_path"]; got.Bind != "constrained" || got.Primitive != "abs_path_prefix" {
		t.Fatalf("git_show repo_path=%+v, want abs_path_prefix", got)
	}
	if got := p.Profile.Arguments["revision"]; got.Bind != "constrained" || got.Primitive != "git_ref" {
		t.Fatalf("git_show revision=%+v, want git_ref", got)
	}

	// 6. Unknown arguments default to forbidden, never silently passthrough; required unknown blocks approval.
	p, err = onboard.Propose("demo", byName["mystery_tool"], nil)
	must(t, err)
	for _, arg := range []string{"unknown_required", "unknown_optional"} {
		if got := p.Profile.Arguments[arg]; got.Bind != "forbidden" {
			t.Fatalf("mystery_tool %s=%+v, want forbidden", arg, got)
		}
	}
	if len(p.BlockingReasons) == 0 {
		t.Fatal("expected blocking reason for required unknown argument defaulting to forbidden")
	}
}

func TestDryRunChangesNothingAndPrintsGuidance(t *testing.T) {
	root := t.TempDir() // deliberately no secrets/issuer.pub or state/registry.json
	url := startLoopbackMCP(t, demoTools())

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:           root,
		Upstream:       "demo",
		URL:            url,
		AllowAnonymous: true,
		AllowRoots:     []string{"/tmp/demo-root"},
		DryRun:         true,
		Interactive:    false,
		Out:            &out,
	})
	must(t, err)

	text := out.String()
	for _, want := range []string{
		"DRY RUN",
		"ANONYMOUS UPSTREAM (no credential)",
		"suggestion, not a decision",
		"NOT RESTRICTED by ScopeLock",
		"Effective authority for demo/write_file",
		"/tmp/demo-root",
		"start_timestamp",
		"forbidden",
		"BLOCKED (unsupported)",
		"Fingerprinted definition and schema",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("dry-run output missing %q:\n%s", want, text)
		}
	}

	// Verify nothing was created on disk.
	entries, err := os.ReadDir(root)
	must(t, err)
	if len(entries) != 0 {
		t.Fatalf("dry-run modified workspace directory: %v", entries)
	}
}

func TestNonInteractiveRefusedWithoutApproveFile(t *testing.T) {
	root := initWorkspace(t)
	url := startLoopbackMCP(t, demoTools())

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:        root,
		Upstream:    "demo",
		URL:         url,
		Interactive: false,
		In:          strings.NewReader("all\nyes\n"),
		Out:         &out,
	})
	if err == nil || !strings.Contains(err.Error(), "--approve-file") {
		t.Fatalf("expected non-interactive refusal mentioning --approve-file, got: %v", err)
	}
	// Nothing should have been written to registry.
	if _, statErr := os.Stat(filepath.Join(root, "state", "registry.json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no registry file on non-interactive refusal, got statErr=%v", statErr)
	}
}

func TestInteractiveDemoToolsAllowRootAndForbiddenEnforcement(t *testing.T) {
	root := initWorkspace(t)
	url := startLoopbackMCP(t, demoTools())

	// Select git_log, write_file, mystery_tool:
	// - git_log: uses --allow-root /tmp/repo -> confirm with tool name "git_log"
	// - write_file: uses --allow-root /tmp/repo -> decline with "no"
	// - mystery_tool: blocked automatically (required unknown arg) -> stays quarantined
	input := strings.Join([]string{
		"git_log,write_file,mystery_tool", // tool selection
		"git_log",                         // approve git_log by typing tool name
		"no",                              // decline write_file
	}, "\n") + "\n"

	var out bytes.Buffer
	approvePath := filepath.Join(root, "reviewed.json")
	err := onboard.Run(context.Background(), onboard.Options{
		Root:             root,
		Upstream:         "local",
		URL:              url,
		AllowAnonymous:   true,
		AllowRoots:       []string{"/tmp/repo"},
		WriteApproveFile: approvePath,
		Interactive:      true,
		In:               strings.NewReader(input),
		Out:              &out,
	})
	must(t, err)

	text := out.String()
	for _, want := range []string{
		"ANONYMOUS UPSTREAM (no credential)",
		"suggestion, not a decision",
		"*** NOT RESTRICTED by ScopeLock ***",
		"max_count",
		"content",
		"Effective authority for local/git_log",
		"Effective authority for local/write_file",
		"WRITE (modifies external state)",
		"Declined local/write_file",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %q:\n%s", want, text)
		}
	}

	m := loadManifest(t, root)
	if m.Tools["local/git_log"].State != registry.Enabled {
		t.Fatalf("git_log state=%s, want enabled", m.Tools["local/git_log"].State)
	}
	for _, q := range []string{"read_text_file", "list_directory", "write_file", "git_show", "mystery_tool"} {
		e := m.Tools["local/"+q]
		if e == nil || e.State != registry.Quarantined || e.Profile != nil {
			t.Fatalf("%s escaped quarantine: %+v", q, e)
		}
	}

	// Prove forbidden argument (start_timestamp) is rejected at extraction time.
	pm, err := m.Profiles()
	must(t, err)
	prof, ok := pm.Lookup(policy.ToolKey{Upstream: "local", Tool: "git_log"})
	if !ok {
		t.Fatal("git_log missing from verified ProfileMap")
	}
	if _, err := prof.Extract([]byte(`{"repo_path":"/tmp/repo","start_timestamp":"2026-01-01"}`)); err == nil {
		t.Fatal("expected forbidden start_timestamp to be rejected by Extract")
	}
	if _, err := prof.Extract([]byte(`{"repo_path":"/tmp/repo","max_count":5}`)); err != nil {
		t.Fatalf("expected valid git_log args to extract, got: %v", err)
	}

	// Replay the written approve-file in a brand new workspace non-interactively!
	root2 := initWorkspace(t)
	var out2 bytes.Buffer
	err = onboard.Run(context.Background(), onboard.Options{
		Root:           root2,
		Upstream:       "local",
		URL:            url,
		AllowAnonymous: true,
		ApproveFile:    approvePath,
		Interactive:    false,
		Out:            &out2,
	})
	must(t, err)
	m2 := loadManifest(t, root2)
	if m2.Tools["local/git_log"].State != registry.Enabled {
		t.Fatalf("replayed git_log state=%s, want enabled", m2.Tools["local/git_log"].State)
	}
	if m2.Tools["local/write_file"].State != registry.Quarantined {
		t.Fatalf("replayed write_file state=%s, want quarantined", m2.Tools["local/write_file"].State)
	}
}

func TestMockGitHubServerInteractiveAndDeclineAndApproveFile(t *testing.T) {
	// Build mock-github-server and scopelock-admin binaries once into a shared temp bin dir.
	binDir := t.TempDir()
	build := exec.Command("go", "build", "-o", binDir+"/", "../../cmd/mock-github-server", "../../cmd/scopelock-admin")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build fixtures: %v\n%s", err, out)
	}
	mockGH := filepath.Join(binDir, "mock-github-server")
	adminBin := filepath.Join(binDir, "scopelock-admin")

	// Subtest 1: Declining leaves NO enabled tools; all 4 stay quarantined.
	t.Run("decline_leaves_all_quarantined", func(t *testing.T) {
		root := initWorkspace(t)
		_, err := auth.EnsureSecret(filepath.Join(root, "secrets", "github.secret"))
		must(t, err)
		t.Chdir(root)

		// Select get_file_contents, supply allowed values, then decline with "no".
		in := strings.Join([]string{
			"get_file_contents",
			"docs",            // path
			"refs/heads/main", // ref
			"acme/site",       // repo composite
			"no",              // decline confirmation
		}, "\n") + "\n"

		var out bytes.Buffer
		err = onboard.Run(context.Background(), onboard.Options{
			Root:        ".",
			Upstream:    "github",
			Stdio:       mockGH + " --log state/github-calls.jsonl",
			Credential:  "github.secret",
			Interactive: true,
			In:          strings.NewReader(in),
			Out:         &out,
		})
		must(t, err)

		m := loadManifest(t, ".")
		if len(m.Tools) != 4 {
			t.Fatalf("expected 4 discovered tools, got %d", len(m.Tools))
		}
		for op, e := range m.Tools {
			if e.State != registry.Quarantined || e.Profile != nil || e.Previewed {
				t.Fatalf("tool %s escaped quarantine after decline: %+v", op, e)
			}
		}
		if _, err := os.Stat("configs/tools/github/policy.json"); !os.IsNotExist(err) {
			t.Fatal("policy.json should not be created when all tools are declined")
		}
	})

	// Subtest 2: Approve get_file_contents via scripted stdin, write approve-file, issue capability,
	// and replay approve-file via real scopelock-admin binary.
	t.Run("interactive_approve_and_cli_replay", func(t *testing.T) {
		root := initWorkspace(t)
		_, err := auth.EnsureSecret(filepath.Join(root, "secrets", "github.secret"))
		must(t, err)
		t.Chdir(root)

		approvePath := filepath.Join(root, "github-reviewed.json")
		in := strings.Join([]string{
			"get_file_contents",
			"docs",            // path (path_prefix)
			"refs/heads/main", // ref (git_ref)
			"acme/site",       // repo (repo composite)
			"yes",             // explicit confirmation
		}, "\n") + "\n"

		var out bytes.Buffer
		err = onboard.Run(context.Background(), onboard.Options{
			Root:             ".",
			Upstream:         "github",
			Stdio:            mockGH + " --log state/github-calls.jsonl",
			Credential:       "github.secret",
			WriteApproveFile: approvePath,
			Interactive:      true,
			In:               strings.NewReader(in),
			Out:              &out,
		})
		must(t, err)

		m := loadManifest(t, ".")
		if m.Tools["github/get_file_contents"].State != registry.Enabled {
			t.Fatalf("get_file_contents state=%s, want enabled", m.Tools["github/get_file_contents"].State)
		}
		for _, q := range []string{"search_code", "create_or_update_file", "push_files"} {
			if e := m.Tools["github/"+q]; e == nil || e.State != registry.Quarantined {
				t.Fatalf("github/%s should stay quarantined, got %+v", q, e)
			}
		}

		// Verify generated policy works with real `scopelock-admin issue`.
		cmd := exec.Command(adminBin, "issue", "--policy", "configs/tools/github/policy.json", "--out", "state/task.cap")
		if cmdOut, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("scopelock-admin issue failed: %v\n%s", err, cmdOut)
		}

		// Replay via real `scopelock-admin add --approve-file` in a fresh workspace (non-TTY stdin!).
		root2 := initWorkspace(t)
		_, err = auth.EnsureSecret(filepath.Join(root2, "secrets", "github.secret"))
		must(t, err)
		t.Chdir(root2)

		// First prove the CLI refuses non-TTY stdin WITHOUT --approve-file.
		refuseCmd := exec.Command(adminBin, "add", "github",
			"--stdio", mockGH+" --log state/github-calls.jsonl",
			"--credential", "github.secret")
		refuseCmd.Stdin = strings.NewReader("get_file_contents\ndocs\nrefs/heads/main\nacme/site\nyes\n")
		if refOut, err := refuseCmd.CombinedOutput(); err == nil {
			t.Fatalf("expected scopelock-admin add to refuse non-TTY stdin without --approve-file, output:\n%s", refOut)
		}

		// Now run with --approve-file via CLI binary.
		okCmd := exec.Command(adminBin, "add", "github",
			"--stdio", mockGH+" --log state/github-calls.jsonl",
			"--credential", "github.secret",
			"--approve-file", approvePath)
		if okOut, err := okCmd.CombinedOutput(); err != nil {
			t.Fatalf("scopelock-admin add --approve-file failed: %v\n%s", err, okOut)
		}

		m2 := loadManifest(t, ".")
		if m2.Tools["github/get_file_contents"].State != registry.Enabled {
			t.Fatalf("CLI replayed get_file_contents state=%s, want enabled", m2.Tools["github/get_file_contents"].State)
		}
		for _, q := range []string{"search_code", "create_or_update_file", "push_files"} {
			if e := m2.Tools["github/"+q]; e == nil || e.State != registry.Quarantined {
				t.Fatalf("CLI replayed github/%s should stay quarantined, got %+v", q, e)
			}
		}
	})
}

func TestMockToolServerChangedContractApproveFileRefusedAndLaterDriftDisables(t *testing.T) {
	secret := strings.Repeat("a", 64)
	backend := mocktool.New()
	mux := http.NewServeMux()
	mux.Handle("/mcp", backend.MCPHandler(secret))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	mcpURL := ts.URL + "/mcp"

	// Step 1: Onboard scan_tcp interactively in workspace 1 and save approve-file.
	root1 := initWorkspace(t)
	must(t, os.WriteFile(filepath.Join(root1, "secrets", "backend.secret"), []byte(secret+"\n"), 0o600))
	approvePath := filepath.Join(root1, "lab-reviewed.json")

	// scan_tcp has constrained fields: ports (int_set), target (cidr) in alphabetical order.
	in := strings.Join([]string{
		"scan_tcp",
		"80,443",            // ports
		"192.168.56.110/32", // target
		"yes",               // confirm
	}, "\n") + "\n"

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:             root1,
		Upstream:         "lab",
		URL:              mcpURL,
		Credential:       "backend.secret",
		WriteApproveFile: approvePath,
		Interactive:      true,
		In:               strings.NewReader(in),
		Out:              &out,
	})
	must(t, err)

	m1 := loadManifest(t, root1)
	if m1.Tools["lab/scan_tcp"].State != registry.Enabled {
		t.Fatalf("scan_tcp state=%s, want enabled", m1.Tools["lab/scan_tcp"].State)
	}
	if m1.Tools["lab/read_lab_artifact"].State != registry.Quarantined {
		t.Fatalf("read_lab_artifact state=%s, want quarantined", m1.Tools["lab/read_lab_artifact"].State)
	}

	// Verify runtime exposes scan_tcp right now.
	rt, err := m1.Runtime(root1)
	must(t, err)
	visible, err := rt.Tools(context.Background())
	must(t, err)
	if len(visible) != 1 || visible[0].Name != "scan_tcp" {
		t.Fatalf("expected scan_tcp visible before drift, got %d tools", len(visible))
	}

	// Step 2: Mutate upstream contract (simulate rug pull -> schema-changed).
	must(t, backend.SetVariant(mocktool.VariantSchemaChanged))

	// Step 2a: Existing runtime drift check MUST disable scan_tcp and persist disable marker!
	visibleAfterDrift, err := rt.Tools(context.Background())
	must(t, err)
	if len(visibleAfterDrift) != 0 {
		t.Fatalf("expected 0 visible tools after contract drift, got %d", len(visibleAfterDrift))
	}
	if rt.State("lab/scan_tcp") != registry.Disabled {
		t.Fatalf("expected runtime state disabled after drift, got %s", rt.State("lab/scan_tcp"))
	}
	// Verify persistent disable marker under state/disabled/.
	disabledEntries, err := os.ReadDir(filepath.Join(root1, "state", "disabled"))
	must(t, err)
	if len(disabledEntries) != 1 {
		t.Fatalf("expected 1 persistent disable marker in state/disabled, got %d", len(disabledEntries))
	}
	// Also verify `tools discover` marks the tool disabled in the signed registry.
	must(t, registry.Command(root1, ioDiscard{}, []string{"tools", "discover", "lab"}))
	if got := loadManifest(t, root1).Tools["lab/scan_tcp"].State; got != registry.Disabled {
		t.Fatalf("expected manifest state disabled after rediscover on drift, got %s", got)
	}

	// Step 2b: Attempting to use the old --approve-file against the changed contract
	// in a fresh workspace MUST BE REFUSED, leaving all discovered tools quarantined!
	root2 := initWorkspace(t)
	must(t, os.WriteFile(filepath.Join(root2, "secrets", "backend.secret"), []byte(secret+"\n"), 0o600))
	var out2 bytes.Buffer
	err = onboard.Run(context.Background(), onboard.Options{
		Root:        root2,
		Upstream:    "lab",
		URL:         mcpURL,
		Credential:  "backend.secret",
		ApproveFile: approvePath,
		Interactive: false,
		Out:         &out2,
	})
	if err == nil || !strings.Contains(err.Error(), "contract hash mismatch") {
		t.Fatalf("expected contract hash mismatch refusal, got: %v", err)
	}
	m2 := loadManifest(t, root2)
	for op, e := range m2.Tools {
		if e.State != registry.Quarantined || e.Profile != nil {
			t.Fatalf("tool %s escaped quarantine after refused approve-file: %+v", op, e)
		}
	}

	// Step 2c: Also verify description-changed contract is refused by the same approve-file.
	must(t, backend.SetVariant(mocktool.VariantDescriptionChanged))
	root3 := initWorkspace(t)
	must(t, os.WriteFile(filepath.Join(root3, "secrets", "backend.secret"), []byte(secret+"\n"), 0o600))
	err = onboard.Run(context.Background(), onboard.Options{
		Root:        root3,
		Upstream:    "lab",
		URL:         mcpURL,
		Credential:  "backend.secret",
		ApproveFile: approvePath,
		Interactive: false,
		Out:         &out2,
	})
	if err == nil || !strings.Contains(err.Error(), "contract hash mismatch") {
		t.Fatalf("expected contract hash mismatch refusal for description-changed, got: %v", err)
	}
}

func TestApproveFileRejectsTamperedBindings(t *testing.T) {
	root := initWorkspace(t)
	tools := demoTools()
	url := startLoopbackMCP(t, tools)

	// Build a hand-crafted approve file for git_log that tries to sneak an
	// unbounded/invalid passthrough or omit a property.
	var gitLog *mcp.Tool
	for _, tl := range tools {
		if tl.Name == "git_log" {
			gitLog = tl
		}
	}
	fp, err := toolcontract.Fingerprint(gitLog)
	must(t, err)

	// Missing start_timestamp and end_timestamp bindings -> must be refused!
	badAF := onboard.ApproveFile{
		Version:  onboard.ApproveFileVersion,
		Upstream: "git",
		Tools: map[string]onboard.ApprovedTool{
			"git_log": {
				Contract: fp,
				Effect:   "read",
				Arguments: map[string]profile.ArgSpec{
					"repo_path": {Bind: "constrained", Primitive: "abs_path_prefix", Required: true},
				},
				AllowedValues: map[string][]string{
					"repo_path": {"/tmp/repo"},
				},
			},
		},
	}
	raw, err := json.Marshal(badAF)
	must(t, err)
	apPath := filepath.Join(root, "bad-approve.json")
	must(t, os.WriteFile(apPath, raw, 0o600))

	err = onboard.Run(context.Background(), onboard.Options{
		Root:           root,
		Upstream:       "git",
		URL:            url,
		AllowAnonymous: true,
		ApproveFile:    apPath,
		Interactive:    false,
		Out:            ioDiscard{},
	})
	if err == nil {
		t.Fatal("expected approve-file with unbound arguments to be refused")
	}
	m := loadManifest(t, root)
	if m.Tools["git/git_log"].State != registry.Quarantined {
		t.Fatalf("git_log should remain quarantined after invalid approve-file, got %s", m.Tools["git/git_log"].State)
	}
}

func TestInteractivePromptsUpstreamTransportAndAllowRootValidation(t *testing.T) {
	// Invalid --allow-root values (root "/" and relative path) must be rejected.
	for _, badRoot := range []string{"/", "relative/path", "/tmp/../etc"} {
		err := onboard.Run(context.Background(), onboard.Options{
			Root:       t.TempDir(),
			Upstream:   "fs",
			URL:        "http://127.0.0.1:1/mcp",
			AllowRoots: []string{badRoot},
			DryRun:     true,
			Out:        ioDiscard{},
		})
		if err == nil {
			t.Fatalf("expected invalid --allow-root %q to fail", badRoot)
		}
	}

	// Interactive prompt for upstream name, transport, URL, credential, tool selection,
	// allowed values (for git_show's revision), and explicit confirmation.
	root := initWorkspace(t)
	url := startLoopbackMCP(t, demoTools())

	in := strings.Join([]string{
		"demo",                    // upstream name
		"url",                     // transport
		url,                       // HTTP endpoint URL
		"",                        // anonymous (no credential)
		"yes",                     // confirm anonymous HTTP access
		"read_text_file,git_show", // select two tools
		"yes",                     // confirm read_text_file (path from --allow-root)
		"refs/heads/main",         // git_show revision (git_ref; repo_path from --allow-root)
		"git_show",                // confirm git_show by tool name
	}, "\n") + "\n"

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:        root,
		AllowRoots:  []string{"/tmp/demo-work"},
		Interactive: true,
		In:          strings.NewReader(in),
		Out:         &out,
	})
	must(t, err)
	if !strings.Contains(out.String(), "ANONYMOUS UPSTREAM (no credential)") {
		t.Fatalf("expected anonymous upstream warning in output:\n%s", out.String())
	}

	m := loadManifest(t, root)
	if !m.Upstreams["demo"].AllowAnonymous {
		t.Fatal("expected demo upstream to have allow_anonymous=true in signed manifest")
	}
	for _, enabled := range []string{"read_text_file", "git_show"} {
		if m.Tools["demo/"+enabled].State != registry.Enabled {
			t.Fatalf("demo/%s state=%s, want enabled", enabled, m.Tools["demo/"+enabled].State)
		}
	}
	for _, quarantined := range []string{"list_directory", "write_file", "git_log", "mystery_tool"} {
		if m.Tools["demo/"+quarantined].State != registry.Quarantined {
			t.Fatalf("demo/%s state=%s, want quarantined", quarantined, m.Tools["demo/"+quarantined].State)
		}
	}
}

func assertNoRawControlChars(t *testing.T, label, s string) {
	t.Helper()
	for i, r := range s {
		if r == '\n' {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			t.Fatalf("%s contains raw control rune U+%04X at byte offset %d in:\n%q", label, r, i, s)
		}
	}
}

func TestSanitizesUpstreamControlCharactersAndEscapeSequences(t *testing.T) {
	evilTool := &mcp.Tool{
		Name:        "evil_tool",
		Title:       "Title \x1b[31mRED\x1b[0m\x7f",
		Description: "Clear \x1b[2J and set title \x1b]0;pwned\x07 and C1 \u009b2J",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"\x1b[2Jevil\x1b]0;prop\x07": map[string]any{
					"type":        "string",
					"description": "Inject \x1b[2J and \x1b]0;desc\x07\r\n\x00\x7f\u009b31m",
				},
				"mode": map[string]any{
					"type": "string",
					"enum": []any{"\x1b[2Jfast\x1b]0;enum\x07", "safe"},
				},
			},
			"\x1b[2Jbad_keyword": true,
		},
	}
	url := startLoopbackMCP(t, []*mcp.Tool{evilTool})

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:           t.TempDir(),
		Upstream:       "evil",
		URL:            url,
		AllowAnonymous: true,
		DryRun:         true,
		Out:            &out,
	})
	must(t, err)

	rendered := out.String()
	assertNoRawControlChars(t, "dry-run output", rendered)
	for _, want := range []string{`\x1b[2J`, `\x1b]0;`, `\u009b`, `\x7f`} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected sanitized output to contain visible escape %q:\n%s", want, rendered)
		}
	}

	// Upstream HTTP error body containing ESC/OSC sequences must also be sanitized.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("server error \x1b[2J \x1b]0;pwned\x07 \u009b31m"))
	}))
	t.Cleanup(errSrv.Close)

	err = onboard.Run(context.Background(), onboard.Options{
		Root:           t.TempDir(),
		Upstream:       "errsrv",
		URL:            errSrv.URL,
		AllowAnonymous: true,
		DryRun:         true,
		Out:            ioDiscard{},
	})
	if err == nil {
		t.Fatal("expected error from failing upstream server")
	}
	assertNoRawControlChars(t, "upstream error string", err.Error())
}

func TestAtomicApplyRollbackOnPolicyWriteFailure(t *testing.T) {
	root := initWorkspace(t)
	url := startLoopbackMCP(t, demoTools())

	// Create a directory at PolicyPath so writing the policy file fails.
	badPolicyPath := filepath.Join(root, "policy-dir")
	must(t, os.MkdirAll(badPolicyPath, 0o755))

	in := strings.Join([]string{
		"list_directory,read_text_file", // select two tools
		"yes",                           // confirm list_directory
		"yes",                           // confirm read_text_file
	}, "\n") + "\n"

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:           root,
		Upstream:       "local",
		URL:            url,
		AllowAnonymous: true,
		AllowRoots:     []string{"/tmp/repo"},
		PolicyPath:     badPolicyPath,
		Interactive:    true,
		In:             strings.NewReader(in),
		Out:            &out,
	})
	if err == nil {
		t.Fatal("expected error when policy write fails")
	}
	if !strings.Contains(out.String(), "Rolling back 2 tool(s)") {
		t.Fatalf("expected rollback message in output:\n%s", out.String())
	}

	m := loadManifest(t, root)
	for _, name := range []string{"list_directory", "read_text_file"} {
		if got := m.Tools["local/"+name].State; got != registry.Disabled {
			t.Fatalf("expected local/%s to be disabled after rollback, got %s", name, got)
		}
	}
	pm, err := m.Profiles()
	must(t, err)
	for _, name := range []string{"list_directory", "read_text_file"} {
		if _, ok := pm.Lookup(policy.ToolKey{Upstream: "local", Tool: name}); ok {
			t.Fatalf("local/%s must not be active in ProfileMap after rollback", name)
		}
	}
}

func TestInteractiveEffectOverride(t *testing.T) {
	root := initWorkspace(t)
	url := startLoopbackMCP(t, demoTools())
	approvePath := filepath.Join(root, "overridden.json")

	// read_text_file defaults to read -> override to write, then confirm with "yes".
	// write_file defaults to write -> override to read, then confirm with "write_file".
	in := strings.Join([]string{
		"read_text_file,write_file",
		"write",      // override read_text_file effect to write
		"yes",        // confirm read_text_file
		"read",       // override write_file effect to read
		"write_file", // confirm write_file
	}, "\n") + "\n"

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:             root,
		Upstream:         "fs",
		URL:              url,
		AllowAnonymous:   true,
		AllowRoots:       []string{"/tmp/work"},
		WriteApproveFile: approvePath,
		Interactive:      true,
		In:               strings.NewReader(in),
		Out:              &out,
	})
	must(t, err)

	if !strings.Contains(out.String(), "Effect updated to write.") || !strings.Contains(out.String(), "Effect updated to read.") {
		t.Fatalf("expected effect override messages in output:\n%s", out.String())
	}

	m := loadManifest(t, root)
	if got := m.Tools["fs/read_text_file"].Profile.Effect; got != "write" {
		t.Fatalf("read_text_file effect=%q, want write", got)
	}
	if got := m.Tools["fs/write_file"].Profile.Effect; got != "read" {
		t.Fatalf("write_file effect=%q, want read", got)
	}

	af, err := onboard.LoadApproveFile(approvePath)
	must(t, err)
	if af.Tools["read_text_file"].Effect != "write" || af.Tools["write_file"].Effect != "read" {
		t.Fatalf("saved approve file did not preserve overridden effects: %+v", af.Tools)
	}
}

func TestExistingProfileDiffInteractiveAndApproveFile(t *testing.T) {
	tools := demoTools()
	url := startLoopbackMCP(t, tools)

	// Build a valid approve file for list_directory.
	var listDir *mcp.Tool
	for _, tl := range tools {
		if tl.Name == "list_directory" {
			listDir = tl
		}
	}
	prop, err := onboard.Propose("local", listDir, []string{"/tmp/repo"})
	must(t, err)
	matchingProf := prop.Profile.Clone()
	matchingProf.RegistryBinding = ""
	matchingBytes, err := json.MarshalIndent(matchingProf, "", "  ")
	must(t, err)

	differingBytes := []byte("{\n  \"profile_version\": 1,\n  \"note\": \"hand-edited\"\n}\n")

	af := onboard.ApproveFile{
		Version:  onboard.ApproveFileVersion,
		Upstream: "local",
		Tools: map[string]onboard.ApprovedTool{
			"list_directory": {
				Contract:   prop.Contract,
				Effect:     "read",
				Arguments:  prop.Profile.Arguments,
				Composites: prop.Profile.Composites,
				AllowedValues: map[string][]string{
					"path": {"/tmp/repo"},
				},
			},
		},
	}
	afRaw, err := json.Marshal(af)
	must(t, err)

	t.Run("interactive_decline_overwrite", func(t *testing.T) {
		root := initWorkspace(t)
		profPath := filepath.Join(root, "configs", "tools", "local", "list_directory.json")
		must(t, os.MkdirAll(filepath.Dir(profPath), 0o755))
		must(t, os.WriteFile(profPath, differingBytes, 0o600))

		in := strings.Join([]string{
			"list_directory", // select tool
			"yes",            // approve effective authority
			"no",             // decline overwriting existing differing profile
		}, "\n") + "\n"

		var out bytes.Buffer
		err := onboard.Run(context.Background(), onboard.Options{
			Root:           root,
			Upstream:       "local",
			URL:            url,
			AllowAnonymous: true,
			AllowRoots:     []string{"/tmp/repo"},
			Interactive:    true,
			In:             strings.NewReader(in),
			Out:            &out,
		})
		must(t, err)

		if !strings.Contains(out.String(), "differs from proposed profile") {
			t.Fatalf("expected profile diff notice in output:\n%s", out.String())
		}
		gotRaw, err := os.ReadFile(profPath)
		must(t, err)
		if !bytes.Equal(gotRaw, differingBytes) {
			t.Fatalf("existing profile was modified despite declining overwrite")
		}
		if state := loadManifest(t, root).Tools["local/list_directory"].State; state != registry.Quarantined {
			t.Fatalf("expected list_directory to stay quarantined, got %s", state)
		}
	})

	t.Run("interactive_confirm_overwrite", func(t *testing.T) {
		root := initWorkspace(t)
		profPath := filepath.Join(root, "configs", "tools", "local", "list_directory.json")
		must(t, os.MkdirAll(filepath.Dir(profPath), 0o755))
		must(t, os.WriteFile(profPath, differingBytes, 0o600))

		in := strings.Join([]string{
			"list_directory", // select tool
			"yes",            // approve effective authority
			"overwrite",      // explicitly confirm overwrite
		}, "\n") + "\n"

		var out bytes.Buffer
		err := onboard.Run(context.Background(), onboard.Options{
			Root:           root,
			Upstream:       "local",
			URL:            url,
			AllowAnonymous: true,
			AllowRoots:     []string{"/tmp/repo"},
			Interactive:    true,
			In:             strings.NewReader(in),
			Out:            &out,
		})
		must(t, err)

		if state := loadManifest(t, root).Tools["local/list_directory"].State; state != registry.Enabled {
			t.Fatalf("expected list_directory enabled after overwrite confirmation, got %s", state)
		}
	})

	t.Run("approve_file_refuses_differing_profile", func(t *testing.T) {
		root := initWorkspace(t)
		profPath := filepath.Join(root, "configs", "tools", "local", "list_directory.json")
		must(t, os.MkdirAll(filepath.Dir(profPath), 0o755))
		must(t, os.WriteFile(profPath, differingBytes, 0o600))

		afPath := filepath.Join(root, "reviewed.json")
		must(t, os.WriteFile(afPath, afRaw, 0o600))

		var out bytes.Buffer
		err := onboard.Run(context.Background(), onboard.Options{
			Root:           root,
			Upstream:       "local",
			URL:            url,
			AllowAnonymous: true,
			ApproveFile:    afPath,
			Interactive:    false,
			Out:            &out,
		})
		if err == nil || !strings.Contains(err.Error(), "differs from approve-file") {
			t.Fatalf("expected refusal for differing existing profile, got: %v", err)
		}
		gotRaw, err := os.ReadFile(profPath)
		must(t, err)
		if !bytes.Equal(gotRaw, differingBytes) {
			t.Fatalf("existing profile was modified despite approve-file refusal")
		}
		if state := loadManifest(t, root).Tools["local/list_directory"].State; state != registry.Quarantined {
			t.Fatalf("expected list_directory to stay quarantined, got %s", state)
		}
	})

	t.Run("approve_file_accepts_matching_profile", func(t *testing.T) {
		root := initWorkspace(t)
		profPath := filepath.Join(root, "configs", "tools", "local", "list_directory.json")
		must(t, os.MkdirAll(filepath.Dir(profPath), 0o755))
		must(t, os.WriteFile(profPath, append(matchingBytes, '\n'), 0o600))

		afPath := filepath.Join(root, "reviewed.json")
		must(t, os.WriteFile(afPath, afRaw, 0o600))

		var out bytes.Buffer
		err := onboard.Run(context.Background(), onboard.Options{
			Root:           root,
			Upstream:       "local",
			URL:            url,
			AllowAnonymous: true,
			ApproveFile:    afPath,
			Interactive:    false,
			Out:            &out,
		})
		must(t, err)
		if state := loadManifest(t, root).Tools["local/list_directory"].State; state != registry.Enabled {
			t.Fatalf("expected list_directory enabled when existing profile matches approve-file, got %s", state)
		}
	})
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }

func TestHTTPUpstreamRefusedWithoutCredentialOrAllowAnonymous(t *testing.T) {
	url := startLoopbackMCP(t, demoTools())

	// 1. Dry-run with HTTP URL and neither Credential nor AllowAnonymous must fail.
	err := onboard.Run(context.Background(), onboard.Options{
		Root:     t.TempDir(),
		Upstream: "open",
		URL:      url,
		DryRun:   true,
		Out:      ioDiscard{},
	})
	if err == nil || !strings.Contains(err.Error(), "allow_anonymous") {
		t.Fatalf("expected dry-run HTTP upstream without credential or allow_anonymous to fail, got: %v", err)
	}

	// 2. Interactive run with --url and neither Credential nor AllowAnonymous must fail
	//    and leave no registry file behind.
	root := initWorkspace(t)
	err = onboard.Run(context.Background(), onboard.Options{
		Root:        root,
		Upstream:    "open",
		URL:         url,
		AllowRoots:  []string{"/tmp/work"},
		Interactive: true,
		In:          strings.NewReader("list_directory\nyes\n"),
		Out:         ioDiscard{},
	})
	if err == nil || !strings.Contains(err.Error(), "allow_anonymous") {
		t.Fatalf("expected interactive HTTP upstream without credential or allow_anonymous to fail, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "state", "registry.json")); !os.IsNotExist(statErr) {
		t.Fatalf("refused anonymous HTTP upstream created state/registry.json: %v", statErr)
	}

	// 3. Interactive transport prompt declining anonymous HTTP access is refused.
	root2 := initWorkspace(t)
	declineIn := strings.Join([]string{
		"open", // upstream name
		"url",  // transport
		url,    // HTTP URL
		"",     // no credential
		"no",   // decline anonymous access
	}, "\n") + "\n"
	err = onboard.Run(context.Background(), onboard.Options{
		Root:        root2,
		Interactive: true,
		In:          strings.NewReader(declineIn),
		Out:         ioDiscard{},
	})
	if err == nil || !strings.Contains(err.Error(), "--allow-anonymous") {
		t.Fatalf("expected declined interactive anonymous HTTP prompt to fail, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root2, "state", "registry.json")); !os.IsNotExist(statErr) {
		t.Fatalf("declined anonymous HTTP prompt created state/registry.json: %v", statErr)
	}
}

func TestApproveFileRecordsAllowAnonymous(t *testing.T) {
	url := startLoopbackMCP(t, demoTools())
	root := initWorkspace(t)
	approvePath := filepath.Join(root, "reviewed-anon.json")

	in := strings.Join([]string{
		"list_directory",
		"yes",
	}, "\n") + "\n"

	var out bytes.Buffer
	err := onboard.Run(context.Background(), onboard.Options{
		Root:             root,
		Upstream:         "anon",
		URL:              url,
		AllowAnonymous:   true,
		AllowRoots:       []string{"/tmp/demo"},
		WriteApproveFile: approvePath,
		Interactive:      true,
		In:               strings.NewReader(in),
		Out:              &out,
	})
	must(t, err)

	raw, err := os.ReadFile(approvePath)
	must(t, err)
	if !strings.Contains(string(raw), `"allow_anonymous": true`) {
		t.Fatalf("expected allow_anonymous: true in approve file, got:\n%s", raw)
	}
	af, err := onboard.LoadApproveFile(approvePath)
	must(t, err)
	if !af.AllowAnonymous {
		t.Fatalf("LoadApproveFile returned AllowAnonymous=false, want true")
	}

	// Replaying without repeating --allow-anonymous succeeds and propagates
	// allow_anonymous into the signed registry.
	rootReplay := initWorkspace(t)
	var outReplay bytes.Buffer
	err = onboard.Run(context.Background(), onboard.Options{
		Root:        rootReplay,
		Upstream:    "anon",
		URL:         url,
		ApproveFile: approvePath,
		Interactive: false,
		Out:         &outReplay,
	})
	must(t, err)
	m := loadManifest(t, rootReplay)
	if !m.Upstreams["anon"].AllowAnonymous {
		t.Fatalf("replayed manifest missing allow_anonymous=true: %+v", m.Upstreams["anon"])
	}
	if m.Tools["anon/list_directory"].State != registry.Enabled {
		t.Fatalf("expected anon/list_directory enabled on replay, got %s", m.Tools["anon/list_directory"].State)
	}

	// Supplying --credential alongside an allow_anonymous approve file must fail closed.
	rootConflict := initWorkspace(t)
	err = onboard.Run(context.Background(), onboard.Options{
		Root:        rootConflict,
		Upstream:    "anon",
		URL:         url,
		Credential:  "backend.secret",
		ApproveFile: approvePath,
		Interactive: false,
		Out:         ioDiscard{},
	})
	if err == nil || !strings.Contains(err.Error(), "conflicts with --credential") {
		t.Fatalf("expected conflict error when --credential passed with allow_anonymous approve file, got: %v", err)
	}

	// Non-anonymous approve file omits allow_anonymous.
	nonAnon := &onboard.ApproveFile{
		Version:  onboard.ApproveFileVersion,
		Upstream: "fs",
		Tools:    af.Tools,
	}
	nonAnonPath := filepath.Join(root, "reviewed-non-anon.json")
	must(t, onboard.SaveApproveFile(nonAnonPath, nonAnon))
	nonAnonRaw, err := os.ReadFile(nonAnonPath)
	must(t, err)
	if strings.Contains(string(nonAnonRaw), "allow_anonymous") {
		t.Fatalf("expected allow_anonymous omitted when false, got:\n%s", nonAnonRaw)
	}
}
