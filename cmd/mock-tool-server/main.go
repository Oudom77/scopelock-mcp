// Command mock-tool-server is the protected demonstration backend. It serves
// authenticated MCP on one listener and an authenticated demo control plane on
// another, so the two can be placed on different networks.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/mocktool"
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
	listen := flag.String("listen", env("SCOPELOCK_MOCK_LISTEN", "127.0.0.1:9000"), "MCP listen address (reachable by the gateway only)")
	control := flag.String("control-listen", env("SCOPELOCK_MOCK_CONTROL_LISTEN", "127.0.0.1:9001"), "demo control-plane listen address (empty to disable)")
	secretFile := flag.String("secret-file", env("SCOPELOCK_BACKEND_SECRET_FILE", "secrets/backend.secret"), "bearer secret file required on /mcp")
	controlSecretFile := flag.String("control-secret-file", env("SCOPELOCK_CONTROL_SECRET_FILE", ""), "optional separate bearer secret file for demo control plane (defaults to --secret-file)")
	execLogFile := flag.String("exec-log", env("SCOPELOCK_EXEC_LOG", ""), "optional independent JSONL file recording every actual backend execution")
	flag.Parse()

	secret, err := loadSecret("SCOPELOCK_BACKEND_SECRET", *secretFile)
	if err != nil {
		log.Fatalf("mock-tool-server: backend secret required (run \"scopelock-admin secrets\" first?): %v", err)
	}
	controlSecret := secret
	if *controlSecretFile != "" || os.Getenv("SCOPELOCK_CONTROL_SECRET") != "" {
		controlSecret, err = loadSecret("SCOPELOCK_CONTROL_SECRET", *controlSecretFile)
		if err != nil {
			log.Fatalf("mock-tool-server: control secret invalid: %v", err)
		}
	}

	backend := mocktool.New()
	if *execLogFile != "" {
		f, err := os.OpenFile(*execLogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatalf("mock-tool-server: opening exec log: %v", err)
		}
		defer f.Close()
		backend.SetExecLog(f)
		log.Printf("mock-tool-server: independent execution log -> %s", *execLogFile)
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", backend.MCPHandler(secret))

	errc := make(chan error, 2)
	serve := func(addr string, h http.Handler) {
		srv := &http.Server{
			Addr:              addr,
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
		}
		errc <- srv.ListenAndServe()
	}
	go serve(*listen, mux)
	log.Printf("mock-tool-server: authenticated MCP on http://%s/mcp (simulated tools only)", *listen)
	if *control != "" {
		go serve(*control, backend.ControlHandler(controlSecret))
		log.Printf("mock-tool-server: authenticated demo control plane on http://%s (GET /status, POST /contract)", *control)
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "mock-tool-server:", err)
		os.Exit(1)
	}
}
