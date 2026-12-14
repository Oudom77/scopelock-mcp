// Package labenv assembles a complete ScopeLock lab on loopback: an
// authenticated mock tool backend, an authenticated gateway with freshly
// generated keys, pinned contracts and an issued task capability. It uses the
// same constructors as the real binaries, so the integration tests and the
// standalone demo exercise production code paths over real HTTP and real MCP.
package labenv

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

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

// Audience is the audience used by the lab gateway.
const Audience = "scopelock-lab-gateway"

// DefaultRootScope is the example administrator policy: scan_tcp on
// 192.168.56.0/24 ports 22/80/443/8080 plus two lab artifacts, for 30 minutes.
func DefaultRootScope(now time.Time) policy.Scope {
	return policy.Scope{
		Networks:  []netip.Prefix{netip.MustParsePrefix("192.168.56.0/24")},
		Ports:     []uint16{22, 80, 443, 8080},
		Artifacts: []string{"auth-log-01", "web-access-01"},
		NotAfter:  now.Add(30 * time.Minute),
	}
}

// Options customizes Start.
type Options struct {
	// Now is the gateway clock (defaults to time.Now).
	Now func() time.Time
	// AuditWriter additionally receives JSON-line audit events.
	AuditWriter io.Writer
	// AuditSink, if non-nil, replaces the default Recorder sink (useful for
	// testing audit-sink failures).
	AuditSink audit.Sink
	// OrchestratorToken protects /orchestrator/mcp (auto-generated if empty).
	OrchestratorToken string
	// WorkerToken optionally protects /worker/mcp at the HTTP transport layer.
	WorkerToken string
	// BackendSecret protects the upstream mock backend (auto-generated if empty).
	BackendSecret string
	// ControlSecret protects the demo control plane (defaults to BackendSecret).
	ControlSecret string
	// Dir holds state files (task.cap, revoked.json, sessions.json).
	Dir string
	// MaxInvalidAttempts configures the bounded denial rate limiter (0 = default 20).
	MaxInvalidAttempts int
	// EnableApproval spins up the out-of-process trusted approval server and
	// wires it into the gateway so dynamic request_approval calls work.
	EnableApproval bool
	// ImplicitWorkerGrant turns on the gateway's implicit-grant mode (no
	// capability handles in model context). It requires WorkerToken; Start
	// returns the gateway's error otherwise.
	ImplicitWorkerGrant bool
}

// Env is a running lab.
type Env struct {
	Mock       *mocktool.Server
	Recorder   *audit.Recorder
	Verifier   *auth.Verifier
	Pins       *toolcontract.Pins
	Revocation *revocation.Store
	Sessions   *session.Registry
	Broker     *broker.Broker
	Approval   *approval.Service

	// RevocationFile is the path to the persisted revocation store.
	RevocationFile string

	// IssuerKey is exposed for tests that play the administrator. The
	// gateway itself is constructed without it.
	IssuerKey ed25519.PrivateKey
	// RootToken is the serialized task capability.
	RootToken []byte

	OrchestratorToken     string
	WorkerToken           string
	BackendSecret         string
	ControlSecret         string
	GatewayApprovalSecret string
	OperatorSecret        string

	BackendURL      string // upstream MCP endpoint
	ControlURL      string // upstream demo control plane
	GatewayURL      string // gateway base URL
	ApprovalURL     string // trusted out-of-process approval server URL
	OrchestratorURL string
	WorkerURL       string

	backendSrv, controlSrv, gatewaySrv, approvalSrv *http.Server
	tmp                                             string
}

func serve(h http.Handler) (*http.Server, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return srv, "http://" + ln.Addr().String(), nil
}

// Start brings up backend and gateway and performs the administrator's
// setup steps (key generation, secret generation, contract pinning, root
// capability issuance).
func Start(opts Options) (*Env, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	e := &Env{Mock: mocktool.New(), Recorder: &audit.Recorder{}}
	var err error
	fail := func(err error) (*Env, error) {
		e.Close()
		return nil, err
	}

	e.OrchestratorToken = opts.OrchestratorToken
	if e.OrchestratorToken == "" {
		if e.OrchestratorToken, err = auth.GenerateSecret(); err != nil {
			return fail(err)
		}
	}
	e.WorkerToken = opts.WorkerToken
	e.BackendSecret = opts.BackendSecret
	if e.BackendSecret == "" {
		if e.BackendSecret, err = auth.GenerateSecret(); err != nil {
			return fail(err)
		}
	}
	e.ControlSecret = opts.ControlSecret
	if e.ControlSecret == "" {
		e.ControlSecret = e.BackendSecret
	}

	if e.backendSrv, e.BackendURL, err = serve(e.Mock.MCPHandler(e.BackendSecret)); err != nil {
		return fail(err)
	}
	if e.controlSrv, e.ControlURL, err = serve(e.Mock.ControlHandler(e.ControlSecret)); err != nil {
		return fail(err)
	}

	// --- administrator: keys, pins, root capability ---
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		return fail(err)
	}
	e.IssuerKey = priv
	upstream := backend.New(e.BackendURL, e.BackendSecret, 5*time.Second)
	tools, err := upstream.ListTools(context.Background())
	if err != nil {
		return fail(err)
	}
	if e.Pins, err = toolcontract.NewPins(e.BackendURL, tools, now()); err != nil {
		return fail(err)
	}
	if e.RootToken, err = auth.Issue(priv, Audience, DefaultRootScope(now())); err != nil {
		return fail(err)
	}
	dir := opts.Dir
	if dir == "" {
		if e.tmp, err = os.MkdirTemp("", "scopelock-lab-"); err != nil {
			return fail(err)
		}
		dir = e.tmp
	}
	capFile := filepath.Join(dir, "task.cap")
	if err := os.WriteFile(capFile, []byte(auth.Encode(e.RootToken)+"\n"), 0o600); err != nil {
		return fail(err)
	}

	// --- gateway: public key only ---
	if e.Verifier, err = auth.NewVerifier(pub, Audience); err != nil {
		return fail(err)
	}
	e.RevocationFile = filepath.Join(dir, "revoked.json")
	if e.Revocation, err = revocation.New(e.RevocationFile, now); err != nil {
		return fail(err)
	}
	if e.Sessions, err = session.NewRegistry(filepath.Join(dir, "sessions.json"), now); err != nil {
		return fail(err)
	}
	if e.Broker, err = broker.New(e.Verifier, e.Sessions, e.Revocation, 5*time.Minute, now); err != nil {
		return fail(err)
	}
	var sink audit.Sink = e.Recorder
	if opts.AuditSink != nil {
		sink = opts.AuditSink
	} else if opts.AuditWriter != nil {
		sink = audit.Multi{e.Recorder, audit.NewJSONSink(opts.AuditWriter)}
	}
	var approvalClient *approval.Client
	if opts.EnableApproval {
		if e.GatewayApprovalSecret, err = auth.GenerateSecret(); err != nil {
			return fail(err)
		}
		if e.OperatorSecret, err = auth.GenerateSecret(); err != nil {
			return fail(err)
		}
		ceil := &approval.Ceiling{
			Audience:           Audience,
			Networks:           []string{"192.168.56.0/24"},
			Ports:              []int{22, 80, 443, 8080},
			Artifacts:          []string{"auth-log-01", "web-access-01"},
			MaxTTL:             30 * time.Minute,
			MaxTTLString:       "30m",
			MaxDelegationDepth: approval.IntPtr(2),
		}
		e.Approval, err = approval.NewService(approval.ServiceConfig{
			IssuerKey:  priv,
			Audience:   Audience,
			Ceiling:    ceil,
			StatePath:  filepath.Join(dir, "proposals.json"),
			Revocation: e.Revocation,
			Now:        now,
		})
		if err != nil {
			return fail(err)
		}
		appHTTP, err := approval.NewHTTPServer(approval.ServerConfig{
			Service:        e.Approval,
			GatewaySecret:  e.GatewayApprovalSecret,
			OperatorSecret: e.OperatorSecret,
		})
		if err != nil {
			return fail(err)
		}
		if e.approvalSrv, e.ApprovalURL, err = serve(appHTTP.Handler()); err != nil {
			return fail(err)
		}
		if approvalClient, err = approval.NewClient(e.ApprovalURL, e.GatewayApprovalSecret); err != nil {
			return fail(err)
		}
	}

	gw, err := firewall.New(firewall.Config{
		Verifier: e.Verifier,
		Delegation: &delegation.Service{
			Verifier:           e.Verifier,
			Store:              delegation.NewStore(0, now),
			MaxTTL:             5 * time.Minute,
			TaskCapabilityFile: capFile,
			Now:                now,
		},
		ApprovalClient:    approvalClient,
		Broker:            e.Broker,
		Revocation:        e.Revocation,
		Limiter:           firewall.NewDenialLimiter(opts.MaxInvalidAttempts, 10*time.Second, 15*time.Second, 1024, now),
		Upstream:          upstream,
		Pins:              e.Pins,
		Audit:             sink,
		Now:               now,
		OrchestratorToken: e.OrchestratorToken,
		WorkerToken:       e.WorkerToken,

		ImplicitWorkerGrant: opts.ImplicitWorkerGrant,
	})
	if err != nil {
		return fail(err)
	}
	if e.gatewaySrv, e.GatewayURL, err = serve(gw.Handler()); err != nil {
		return fail(err)
	}
	e.OrchestratorURL = e.GatewayURL + firewall.PathOrchestrator
	e.WorkerURL = e.GatewayURL + firewall.PathWorker
	return e, nil
}

// StopBackend shuts the upstream MCP server down, simulating an outage.
func (e *Env) StopBackend() error {
	if e.backendSrv == nil {
		return errors.New("backend is not running")
	}
	err := e.backendSrv.Close()
	e.backendSrv = nil
	return err
}

// Close stops every server and removes temporary files.
func (e *Env) Close() {
	for _, s := range []*http.Server{e.gatewaySrv, e.approvalSrv, e.backendSrv, e.controlSrv} {
		if s != nil {
			_ = s.Close()
		}
	}
	if e.tmp != "" {
		_ = os.RemoveAll(e.tmp)
	}
}
