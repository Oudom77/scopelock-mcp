// Command scopelock-gateway is the ScopeLock MCP authorization firewall.
//
// It holds the issuer PUBLIC key, the administrator's pinned tool contracts,
// the upstream backend connection secret, and (optionally) the task capability
// file. It never holds the issuer private key.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"scopelock-mcp/internal/adapter"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/registry"

	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envBool reports whether key is set to a true-ish value (1, true, yes, on).
func envBool(key string) bool {
	return envBoolDefault(key, false)
}

// envBoolDefault parses a boolean environment variable, returning fallback if unset.
func envBoolDefault(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "":
		return fallback
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func loadSecret(envKey, path string) (string, error) {
	if v := os.Getenv(envKey); v != "" {
		return auth.ValidateSecret(v)
	}
	return auth.LoadSecret(path)
}

func main() {
	listen := flag.String("listen", env("SCOPELOCK_LISTEN", "127.0.0.1:8090"), "address to listen on")
	pubFile := flag.String("issuer-pub", env("SCOPELOCK_ISSUER_PUB_FILE", "secrets/issuer.pub"), "issuer public key file")
	capFile := flag.String("task-capability", env("SCOPELOCK_TASK_CAPABILITY_FILE", "state/task.cap"), "administrator-issued task capability file")
	revFile := flag.String("revocations", env("SCOPELOCK_REVOCATIONS_FILE", "state/revoked.json"), "trusted revocation state file (fail-closed if corrupted)")
	sessFile := flag.String("sessions", env("SCOPELOCK_SESSIONS_FILE", "state/sessions.json"), "trusted session registry file")
	approvalURL := flag.String("approval-url", env("SCOPELOCK_APPROVAL_URL", ""), "optional trusted out-of-process approval server URL (e.g. http://127.0.0.1:8095)")
	approvalSecretFile := flag.String("approval-secret-file", env("SCOPELOCK_GATEWAY_APPROVAL_SECRET_FILE", "secrets/gateway-approval.secret"), "bearer secret file for authenticating to the approval server")
	orchTokenFile := flag.String("orch-token-file", env("SCOPELOCK_ORCH_TOKEN_FILE", "secrets/orch.secret"), "required bearer token file for /orchestrator/mcp")
	workerTokenFile := flag.String("worker-token-file", env("SCOPELOCK_WORKER_TOKEN_FILE", ""), "optional bearer token file for /worker/mcp")
	audience := flag.String("audience", env("SCOPELOCK_AUDIENCE", "scopelock-lab-gateway"), "audience this gateway accepts capabilities for")
	auditFile := flag.String("audit-log", env("SCOPELOCK_AUDIT_LOG", ""), "also append audit events to this file")
	maxTTL := flag.Duration("max-delegation-ttl", 5*time.Minute, "maximum lifetime of delegated capabilities")
	hostAdapter := flag.Bool("host-adapter", false, "enable authenticated host API on loopback")
	implicitGrant := flag.Bool("implicit-worker-grant", envBool("SCOPELOCK_IMPLICIT_WORKER_GRANT"), "implicit grant mode: no capability handle enters model context; worker calls without a capability use the newest delegated child (requires a worker bearer token)")
	requireBrokerSession := flag.Bool("require-broker-session", envBoolDefault("SCOPELOCK_REQUIRE_BROKER_SESSION", true), "require an authenticated brokered, context-bound session on /worker/mcp (refuse legacy bearer handles, raw Biscuits, and --implicit-worker-grant)")
	root := flag.String("registry-root", ".", "directory containing the signed registry and admin trust anchor")
	agentCeilingFile := flag.String("agent-ceilings", env("SCOPELOCK_AGENT_CEILINGS", "configs/agent-ceilings.json"), "optional OpenCode child agent ceilings JSON")
	rootCeilingFile := flag.String("ceiling", env("SCOPELOCK_CEILING_POLICY", "configs/root-policy.json"), "administrator root policy used to validate agent ceilings")
	flag.Parse()

	if err := run(*listen, *root, *pubFile, *capFile, *revFile, *sessFile, *approvalURL, *approvalSecretFile, *orchTokenFile, *workerTokenFile, *audience, *auditFile, *agentCeilingFile, *rootCeilingFile, *maxTTL, *implicitGrant, *hostAdapter, *requireBrokerSession); err != nil {
		log.Fatalf("scopelock-gateway: %v", err)
	}
}

func startRegistry(root string, pub ed25519.PublicKey) (*registry.Runtime, error) {
	m, err := registry.Load(root, pub)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	return m.Runtime(root)
}

func run(listen, root, pubFile, capFile, revFile, sessFile, approvalURL, approvalSecretFile, orchTokenFile, workerTokenFile, audience, auditFile, agentCeilingFile, rootCeilingFile string, maxTTL time.Duration, implicitGrant, hostAdapter, requireBrokerSession bool) error {
	var pub ed25519.PublicKey
	var err error
	if hexKey := os.Getenv("SCOPELOCK_ISSUER_PUBLIC_KEY"); hexKey != "" {
		pub, err = auth.ParsePublicKey(hexKey)
	} else {
		pub, err = auth.LoadPublicKey(pubFile)
	}
	if err != nil {
		return fmt.Errorf("issuer public key: %w", err)
	}
	rt, err := startRegistry(root, pub)
	if err != nil {
		return err
	}
	ceilings, err := approval.LoadAgentCeilings(agentCeilingFile, rootCeilingFile, rt.Profiles())
	if err != nil {
		return fmt.Errorf("agent ceilings: %w", err)
	}
	verifier, err := auth.NewVerifier(pub, audience, rt.Profiles())
	if err != nil {
		return err
	}
	orchToken, err := loadSecret("SCOPELOCK_ORCH_TOKEN", orchTokenFile)
	if err != nil {
		return fmt.Errorf("orchestrator bearer token required (run \"scopelock-admin secrets\" first?): %w", err)
	}
	var workerToken string
	if workerTokenFile != "" || os.Getenv("SCOPELOCK_WORKER_TOKEN") != "" {
		workerToken, err = loadSecret("SCOPELOCK_WORKER_TOKEN", workerTokenFile)
		if err != nil {
			return fmt.Errorf("worker bearer token: %w", err)
		}
	}

	var out io.Writer = os.Stdout
	if auditFile != "" {
		f, err := os.OpenFile(auditFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		out = io.MultiWriter(os.Stdout, f)
	}

	revStore, err := revocation.New(revFile, time.Now)
	if err != nil {
		return fmt.Errorf("revocation store: %w", err)
	}
	sessReg, err := session.NewRegistry(sessFile, time.Now)
	if err != nil {
		return fmt.Errorf("session registry: %w", err)
	}
	credBroker, err := broker.New(verifier, sessReg, revStore, maxTTL, time.Now)
	if err != nil {
		return err
	}

	var approvalClient *approval.Client
	if approvalURL != "" {
		gwAppSecret, err := loadSecret("SCOPELOCK_GATEWAY_APPROVAL_SECRET", approvalSecretFile)
		if err != nil {
			return fmt.Errorf("gateway approval secret required when --approval-url is set: %w", err)
		}
		approvalClient, err = approval.NewClient(approvalURL, gwAppSecret)
		if err != nil {
			return err
		}
	}

	gw, err := firewall.New(firewall.Config{
		Verifier: verifier,
		Delegation: &delegation.Service{
			Verifier:           verifier,
			Store:              delegation.NewStore(0, nil),
			MaxTTL:             maxTTL,
			TaskCapabilityFile: capFile,
		},
		ApprovalClient:    approvalClient,
		Broker:            credBroker,
		Revocation:        revStore,
		Limiter:           firewall.NewDenialLimiter(20, 10*time.Second, 15*time.Second, 1024, time.Now),
		Registry:          rt,
		Audit:             audit.NewJSONSink(out),
		OrchestratorToken: orchToken,
		WorkerToken:       workerToken,

		ImplicitWorkerGrant:  implicitGrant,
		RequireBrokerSession: requireBrokerSession,
		AllowLegacyBearer:    !requireBrokerSession,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rt.Watch(ctx)
	var hostHandler http.Handler
	if hostAdapter {
		host, _, err := net.SplitHostPort(listen)
		if err != nil || (!net.ParseIP(host).IsLoopback() && host != "localhost") {
			return errors.New("--host-adapter requires a loopback listener")
		}
		home, err := auth.HostHome()
		if err != nil {
			return err
		}
		secret, err := auth.EnsureHostSecret(filepath.Join(home, "adapter.secret"))
		if err != nil {
			return fmt.Errorf("adapter secret: %w", err)
		}
		hostHandler, err = adapter.NewWithAgentCeilings(ctx, gw, secret, ceilings)
		if err != nil {
			return err
		}
	}
	writeTimeout := 30 * time.Second
	if approvalClient != nil {
		writeTimeout = approval.MaxProposalTTL + 30*time.Second
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           gw.HandlerWithAdapter(hostHandler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				credBroker.PurgeExpired(5 * time.Minute)
				_, _ = sessReg.PurgeExpired(10 * time.Minute)
			}
		}
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()

	log.Printf("scopelock-gateway listening on http://%s", listen)
	log.Printf("  orchestrator endpoint: %s (bearer auth required)", firewall.PathOrchestrator)
	log.Printf("  worker endpoint:       %s (Biscuit capability required)", firewall.PathWorker)
	log.Printf("  signed registry loaded for audience %s", audience)
	if requireBrokerSession {
		log.Printf("  worker session mode:   BROKERED CONTEXT-BOUND ONLY (legacy bearer handles and raw tokens disabled)")
	} else {
		log.Printf("  worker session mode:   LEGACY BEARER ALLOWED (--require-broker-session=false)")
	}
	if implicitGrant {
		log.Printf("  implicit worker grant: ENABLED (no capability handles in model context; worker calls use the newest delegated child)")
	}
	if approvalURL != "" {
		log.Printf("  dynamic approval server: %s (enabled)", approvalURL)
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
