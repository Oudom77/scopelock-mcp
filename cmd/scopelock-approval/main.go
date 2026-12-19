// Command scopelock-approval is ScopeLock's trusted out-of-process human
// approval console and Ed25519 Biscuit signer.
//
// Security boundary:
//   - Holds secrets/issuer.key (never exposed to OpenCode or scopelock-gateway).
//   - Authenticates the human operator via secrets/approval.secret OR the
//     ephemeral operator PIN printed ONLY to this terminal.
//   - Authenticates scopelock-gateway separately via secrets/gateway-approval.secret,
//     which permits submitting and waiting on proposals ONLY — never approving.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadSecret(envKey, path string) (string, error) {
	if v := os.Getenv(envKey); v != "" {
		return auth.ValidateSecret(v)
	}
	return auth.LoadSecret(path)
}

func main() {
	listen := flag.String("listen", env("SCOPELOCK_APPROVAL_LISTEN", "127.0.0.1:8095"), "loopback address for the approval console and API")
	keyFile := flag.String("key", env("SCOPELOCK_ISSUER_KEY_FILE", "secrets/issuer.key"), "issuer Ed25519 private key file")
	ceilingFile := flag.String("ceiling", env("SCOPELOCK_CEILING_POLICY", "configs/root-policy.json"), "administrator maximum ceiling policy JSON (empty disables ceiling)")
	audience := flag.String("audience", env("SCOPELOCK_AUDIENCE", "scopelock-lab-gateway"), "Biscuit audience to issue capabilities for")
	stateFile := flag.String("state", env("SCOPELOCK_APPROVAL_STATE", "state/proposals.json"), "atomic SHA-256-verified proposal log file")
	revFile := flag.String("revocations", env("SCOPELOCK_REVOCATIONS_FILE", "state/revoked.json"), "shared fail-closed revocation store for one-click revoke")
	auditLog := flag.String("audit-log", env("SCOPELOCK_AUDIT_LOG", "audit.log"), "gateway JSONL audit log for plain-English live activity timeline")
	execLog := flag.String("exec-log", env("SCOPELOCK_EXEC_LOG", "state/backend-exec.jsonl"), "independent backend execution JSONL log for timeline correlation")
	gatewaySecretFile := flag.String("gateway-secret-file", env("SCOPELOCK_GATEWAY_APPROVAL_SECRET_FILE", "secrets/gateway-approval.secret"), "bearer secret shared ONLY with scopelock-gateway")
	operatorSecretFile := flag.String("operator-secret-file", env("SCOPELOCK_APPROVAL_SECRET_FILE", "secrets/approval.secret"), "out-of-band human operator approval secret")
	hostUIFile := flag.String("host-ui-secret", "", "optional native approval UI bearer secret file")
	openBrowser := flag.Bool("open-browser", false, "automatically open the one-time unlocked Mission Control dashboard in the browser")
	root := flag.String("registry-root", ".", "directory containing signed registry and admin public key")
	flag.Parse()

	if err := run(*listen, *root, *keyFile, *ceilingFile, *audience, *stateFile, *revFile, *auditLog, *execLog, *gatewaySecretFile, *operatorSecretFile, *hostUIFile, *openBrowser); err != nil {
		log.Fatalf("scopelock-approval: %v", err)
	}
}

func buildServer(listen, root, keyFile, ceilingFile, audience, statePath, revPath, auditLog, execLog, gatewaySecretFile, operatorSecretFile, hostUIFile string) (*approval.HTTPServer, string, error) {
	priv, err := auth.LoadPrivateKey(keyFile)
	if err != nil {
		return nil, "", fmt.Errorf("issuer private key: %w", err)
	}
	gwSecret, err := loadSecret("SCOPELOCK_GATEWAY_APPROVAL_SECRET", gatewaySecretFile)
	if err != nil {
		return nil, "", fmt.Errorf("gateway approval secret (run \"scopelock-admin secrets\" first?): %w", err)
	}
	opSecret, err := loadSecret("SCOPELOCK_APPROVAL_SECRET", operatorSecretFile)
	if err != nil {
		return nil, "", fmt.Errorf("operator approval secret (run \"scopelock-admin secrets\" first?): %w", err)
	}

	var hostUISecret string
	if hostUIFile != "" {
		hostUISecret, err = auth.LoadHostSecret(hostUIFile)
		if err != nil {
			return nil, "", fmt.Errorf("host UI secret: %w", err)
		}
	}

	m, err := registry.Load(root, priv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, "", err
	}
	profiles, err := m.Profiles()
	if err != nil {
		return nil, "", err
	}
	var ceil *approval.Ceiling
	if strings.TrimSpace(ceilingFile) != "" {
		ceil, err = approval.LoadCeilingFor(ceilingFile, profiles)
		if err != nil {
			return nil, "", fmt.Errorf("ceiling policy: %w", err)
		}
		if ceil.Audience != "" && audience == "" {
			audience = ceil.Audience
		}
	}

	var revStore *revocation.Store
	if strings.TrimSpace(revPath) != "" {
		revStore, err = revocation.New(revPath, time.Now)
		if err != nil {
			return nil, "", fmt.Errorf("revocation store: %w", err)
		}
	}

	pin, err := generatePIN(8)
	if err != nil {
		return nil, "", err
	}

	baseURL := "http://" + listen
	svc, err := approval.NewService(approval.ServiceConfig{
		IssuerKey: priv, Profiles: profiles,
		Audience:   audience,
		Ceiling:    ceil,
		StatePath:  statePath,
		Revocation: revStore,
		Now:        time.Now,
		OnProposal: func(p approval.Proposal) {
			url := baseURL + "/#" + p.ID
			log.Printf("\n================ SCOPELOCK APPROVAL REQUEST ================\n"+
				"  Proposal: %s (expires %s)\n"+
				"  Task:     %s\n"+
				"  Scope:    %v digest=%s\n"+
				"  Review:   %s\n"+
				"============================================================\n",
				p.ID, p.ExpiresAt.Format(time.RFC3339), p.TaskSummary,
				p.Diff, p.Digest, url)
		},
	})
	if err != nil {
		return nil, "", err
	}

	srv, err := approval.NewHTTPServer(approval.ServerConfig{
		Service:        svc,
		PublicBaseURL:  baseURL,
		GatewaySecret:  gwSecret,
		OperatorSecret: opSecret,
		HostUISecret:   hostUISecret,
		OperatorPIN:    pin,
		AuditLogPath:   auditLog,
		ExecLogPath:    execLog,
		Registry:       m,
		DisabledDir:    filepath.Join(root, "state", "disabled"),
	})
	if err != nil {
		return nil, "", err
	}
	return srv, pin, nil
}

func run(listen, root, keyFile, ceilingFile, audience, statePath, revPath, auditLog, execLog, gatewaySecretFile, operatorSecretFile, hostUIFile string, openBrowser bool) error {
	srv, pin, err := buildServer(listen, root, keyFile, ceilingFile, audience, statePath, revPath, auditLog, execLog, gatewaySecretFile, operatorSecretFile, hostUIFile)
	if err != nil {
		return err
	}
	baseURL := "http://" + listen

	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      approval.MaxProposalTTL + 30*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	magicURL := srv.MagicLoginURL()
	log.Printf("scopelock-approval listening on %s", baseURL)
	log.Printf("  One-Click Auto-Login URL (single-use, no PIN needed): %s", magicURL)
	log.Printf("  Fallback Operator PIN (human only, NEVER give to OpenCode): %s", pin)
	if openBrowser {
		go func() {
			time.Sleep(350 * time.Millisecond)
			tryOpenBrowser(magicURL)
		}()
	}
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func generatePIN(digits int) (string, error) {
	var sb strings.Builder
	ten := big.NewInt(10)
	for range digits {
		n, err := rand.Int(rand.Reader, ten)
		if err != nil {
			return "", err
		}
		sb.WriteByte(byte('0' + n.Int64()))
	}
	return sb.String(), nil
}

func tryOpenBrowser(url string) {
	// Support macOS, WSL2 Windows host browsers, and Linux desktop openers.
	var candidates [][]string
	if runtime.GOOS == "darwin" {
		candidates = [][]string{{"open", url}}
	} else {
		candidates = [][]string{
			{"wslview", url},
			{"explorer.exe", url},
			{"xdg-open", url},
		}
	}
	for _, cmdArgs := range candidates {
		if _, err := exec.LookPath(cmdArgs[0]); err == nil {
			if err := exec.Command(cmdArgs[0], cmdArgs[1:]...).Start(); err == nil {
				return
			}
		}
	}
}
