package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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

const endpoint = "http://127.0.0.1/mcp"

type lab struct {
	now  time.Time
	key  ed25519.PrivateKey
	br   *broker.Broker
	mock *mocktool.Server
	pins *toolcontract.Pins
	gw   *firewall.Gateway
	log  *audit.Recorder
}

func (l *lab) clock() time.Time { return l.now }

func newLab(t *testing.T) *lab {
	pub, key, err := auth.GenerateIssuerKey()
	check(t, err)
	l := &lab{now: epoch, key: key, log: &audit.Recorder{}}
	v, err := auth.NewVerifier(pub, "lab", labpolicy.Profiles())
	check(t, err)
	reg, err := session.NewRegistry("", l.clock)
	check(t, err)
	rev, err := revocation.New("", l.clock)
	check(t, err)
	l.br, err = broker.New(v, reg, rev, 5*time.Minute, l.clock)
	check(t, err)
	return l
}

func (l *lab) gateway(t *testing.T, client *approval.Client) {
	l.startGateway(t, firewall.Config{
		ApprovalClient: client, Revocation: l.br.Revocation,
		Delegation: &delegation.Service{Verifier: l.br.Verifier, Store: delegation.NewStore(0, l.clock), Now: l.clock},
	})
}

func (l *lab) startGateway(t *testing.T, cfg firewall.Config) {
	l.mock = mocktool.New()
	httpClient := httptest.NewTestServer(t, l.mock.MCPHandler("backend")).Client()
	up := backend.NewWithTransport(endpoint, "backend", 5*time.Second, httpClient.Transport.(*http.Transport))
	tools, err := up.ListTools(t.Context())
	check(t, err)
	l.pins, err = toolcontract.NewPins(endpoint, tools, l.now)
	check(t, err)
	cfg.Broker, cfg.Verifier, cfg.Audit = l.br, l.br.Verifier, l.log
	cfg.Upstream, cfg.Pins, cfg.Now, cfg.OrchestratorToken = up, l.pins, l.clock, "orch"
	l.gw, err = firewall.New(cfg)
	check(t, err)
}

func (l *lab) root(t *testing.T, sc policy.ScopeV2) (session.Session, string, broker.GrantView) {
	root, bearer, err := l.br.Sessions.CreateRoot("mission", "", time.Hour)
	check(t, err)
	if sc.NotAfter.IsZero() {
		sc.NotAfter = l.now.Add(120 * time.Second)
	}
	if sc.ContextID == "" {
		sc.ContextID = root.ContextID
	}
	token, err := auth.Issue(l.key, "lab", sc, labpolicy.Profiles())
	check(t, err)
	view, err := l.br.BindRoot(root, token, sc.NotAfter, sc)
	check(t, err)
	return root, bearer, view
}

type firewallInput struct {
	Tool            string
	Args            json.RawMessage
	Raw             string
	Scope           fixtureScope
	Variant, Action string
	Seconds         int
	Forwarded       json.RawMessage
	Credential      string
	Delegates       []struct {
		Artifact string
		TTL      int
	}
}

func runFirewall(t *testing.T, raw json.RawMessage) outcome {
	in := decode[firewallInput](t, raw)
	l := newLab(t)
	var resp firewall.Response
	if in.Credential != "" {
		resp = l.workerCall(t, in)
	} else {
		resp = l.hostCall(t, in)
	}
	records := l.mock.Records()
	if resp.Decision == audit.Allow {
		if !resp.BackendExecuted || len(records) != 1 || records[0].Tool != in.Tool || records[0].RequestID != resp.RequestID || resp.RequestID == "" {
			t.Fatal("missing correlated execution")
		}
		if in.Forwarded != nil {
			data, err := json.Marshal(records[0].Args)
			check(t, err)
			if !reflect.DeepEqual(decode[any](t, data), decode[any](t, in.Forwarded)) {
				t.Fatalf("forwarded %s, want %s", data, in.Forwarded)
			}
		}
	} else if len(records) != 0 || resp.BackendExecuted {
		t.Fatal("unexpected backend dispatch")
	}
	reason := resp.Category
	if in.Credential != "" && resp.Decision == audit.Deny {
		reason += " / " + resp.Reason
	}
	return outcome{resp.Decision, reason}
}

func (l *lab) hostCall(t *testing.T, in firewallInput) firewall.Response {
	l.gateway(t, nil)
	root, bearer, view := l.root(t, in.Scope.ScopeV2)
	if in.Variant != "" {
		check(t, l.mock.SetVariant(in.Variant))
	}
	if in.Raw != "" {
		in.Args = []byte(in.Raw)
	}
	switch in.Action {
	case "unpin":
		delete(l.pins.Tools, in.Tool)
	case "revoke":
		check(t, l.br.RevokeGrant(view.GrantID, "test"))
	case "bad-session":
		bearer = "invalid"
	case "", "rotate", "close":
	default:
		t.Fatal("unknown action")
	}
	l.now = l.now.Add(time.Duration(in.Seconds) * time.Second)
	return l.gw.HostCall(t.Context(), bearer, in.Tool, in.Args, func(policy.Request) firewall.Selection {
		switch in.Action {
		case "rotate":
			_, err := l.br.Sessions.RotateToken(root.ID)
			check(t, err)
		case "close":
			check(t, l.br.Sessions.Close(root.ID))
		}
		return firewall.Selection{GrantID: view.GrantID}
	})
}

func runContract(t *testing.T, raw json.RawMessage) outcome {
	in := decode[struct{ Action, Tool, Variant, Unpin string }](t, raw)
	switch in.Action {
	case "pin":
		// backend.New clones the default *http.Transport. Supply Go's in-memory
		// dialer only for this serial command test, restoring it even on failure.
		secret := strings.Repeat("x", 32)
		t.Setenv("SCOPELOCK_BACKEND_SECRET", secret)
		original := http.DefaultTransport
		defer func() { http.DefaultTransport = original }()
		http.DefaultTransport = httptest.NewTestServer(t, mocktool.New().MCPHandler(secret)).Client().Transport
		path := filepath.Join(t.TempDir(), "pins.json")
		if err := pin([]string{"--upstream", endpoint, "--out", path}); err != nil {
			if _, e := os.Stat(path); !os.IsNotExist(e) {
				t.Fatal("unexpected pin file")
			}
			return outcome{"deny", err.Error()}
		}
		pins, err := toolcontract.Load(path)
		check(t, err)
		var names []string
		for name := range pins.Tools {
			names = append(names, name)
		}
		slices.Sort(names)
		return outcome{"pinned", strings.Join(names, ",")}
	case "discover":
		l := newLab(t)
		l.gateway(t, nil)
		if in.Variant != "" {
			check(t, l.mock.SetVariant(in.Variant))
		}
		delete(l.pins.Tools, in.Unpin)
		tools, err := l.gw.ProtectedTools(t.Context())
		if err != nil {
			return outcome{"deny", err.Error()}
		}
		var names []string
		for _, tool := range tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		return outcome{"allow", strings.Join(names, ",")}
	case "check":
		tool := &mcp.Tool{Name: in.Tool, Title: "Lab", Description: "test", InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)}
		pins, err := toolcontract.NewPins(endpoint, []*mcp.Tool{tool}, epoch)
		check(t, err)
		switch in.Variant {
		case "same":
		case "reordered":
			tool.InputSchema = json.RawMessage(`{ "properties": {}, "type": "object" }`)
		case "missing":
			tool = nil
		case "unpinned":
			delete(pins.Tools, in.Tool)
		case "renamed":
			tool.Name = "different"
		case "title":
			tool.Title += "!"
		case "description":
			tool.Description += "!"
		case "input":
			tool.InputSchema = map[string]string{"type": "string"}
		case "output":
			tool.OutputSchema = map[string]string{"type": "object"}
		case "annotations":
			tool.Annotations = &mcp.ToolAnnotations{ReadOnlyHint: true}
		default:
			t.Fatal("unknown contract mutation")
		}
		result := pins.Check(in.Tool, tool)
		if result.OK() {
			return outcome{"allow", result.Status}
		}
		return outcome{"deny", result.Status}
	default:
		t.Fatal("unknown contract action")
	}
	return outcome{}
}

func TestPinOnlyReviewedTools(t *testing.T) {
	secret := strings.Repeat("x", 32)
	t.Setenv("SCOPELOCK_BACKEND_SECRET", secret)
	mock := mocktool.New()
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	http.DefaultTransport = httptest.NewTestServer(t, mock.MCPHandler(secret)).Client().Transport
	path := filepath.Join(t.TempDir(), "pins.json")
	args := []string{"--upstream", endpoint, "--out", path, "--tool", policy.OpReadLabArtifact}
	check(t, pin(args))
	pins, err := toolcontract.Load(path)
	check(t, err)
	if _, ok := pins.Tools[policy.OpReadLabArtifact]; !ok || len(pins.Tools) != 1 {
		t.Fatal("unreviewed tool pinned")
	}
	args = append(args, "--tool", policy.OpScanTCP)
	check(t, pin(args))
	pins, err = toolcontract.Load(path)
	check(t, err)
	if len(pins.Tools) != 2 {
		t.Fatal("explicit lab bootstrap failed")
	}
	check(t, mock.SetVariant(mocktool.VariantDescriptionChanged))
	if err := pin(args); err == nil {
		t.Fatal("new definition pinned without a matching reviewed profile")
	}
}
