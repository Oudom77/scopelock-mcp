// Command scopelock is the unified, user-friendly CLI launcher for ScopeLock MCP.
//
// It automates first-run setup (Ed25519 keys, connection secrets, and upstream
// tool-contract pinning), supervises the separate trusted processes
// (mock-tool-server, scopelock-approval, scopelock-gateway), and launches
// OpenCode cleanly without requiring users to manage environment variables or
// stale background daemons by hand.
//
// Security boundaries are preserved:
//   - scopelock-approval, scopelock-gateway, and mock-tool-server run as
//     separate OS processes with least-privilege flags/files.
//   - OpenCode receives ONLY SCOPELOCK_ORCH_TOKEN in its environment — never
//     issuer.key, approval.secret, gateway-approval.secret, or backend.secret.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"scopelock-mcp/internal/approval"
)

const (
	defaultBackendAddr  = "127.0.0.1:9000"
	defaultControlAddr  = "127.0.0.1:9001"
	defaultGatewayAddr  = "127.0.0.1:8090"
	defaultApprovalAddr = "127.0.0.1:8095"
)

var (
	pinRegexp      = regexp.MustCompile(`Operator PIN[^:]*:\s*([0-9]{6,12})`)
	magicURLRegexp = regexp.MustCompile(`Auto-Login URL[^:]*:\s*(http://\S+)`)
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "up", "start":
		err = cmdUp(args)
	case "opencode", "run":
		err = cmdOpenCode(args)
	case "status":
		err = cmdStatus()
	case "logs":
		err = cmdLogs(args)
	case "mission":
		err = cmdMission(args)
	case "demo":
		err = runSibling("scopelock-demo", args)
	case "revoke":
		err = runSibling("scopelock-admin", append([]string{"revoke"}, args...))
	case "inspect":
		err = runSibling("scopelock-admin", append([]string{"inspect"}, args...))
	case "setup":
		err = ensureBootstrapped()
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "scopelock %s: %v\n", cmd, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`ScopeLock MCP — unified CLI launcher

Usage:
  scopelock up [--static] [--no-browser]
      Auto-bootstrap keys/secrets/pins and run backend (:9000), trusted
      approval console (:8095), and MCP gateway (:8090). Ctrl+C stops all.

  scopelock opencode [-- ...opencode args]
      Launch OpenCode cleanly with SCOPELOCK_ORCH_TOKEN injected and stale
      OpenCode daemons refreshed. If ScopeLock services are not already
      running, starts them automatically and stops them when OpenCode exits.

  scopelock status
      Check health of the running backend, approval console, and gateway.

  scopelock logs [-n 20] [--follow]
      Show the plain-English live activity timeline correlating gateway
      decisions with independent backend execution records.

  scopelock mission --targets 192.168.56.0/24 --ports 80,443 [--artifacts ...] [--ttl 1800]
      Arm a signed Active Mission Biscuit directly from the terminal (no
      browser needed; auto-revokes any superseded mission).

  scopelock demo
      Run the 18-step deterministic end-to-end security demonstration.

  scopelock revoke --id <capability-id> [--reason "..."]
      Revoke a capability, session, or context live without restarting gateway.

  scopelock setup
      One-time bootstrap only (keys, secrets, pinned tool contracts).`)
}

// resolveSibling locates a sibling binary next to scopelock (e.g. ./bin/) or on PATH.
func resolveSibling(name string) (string, error) {
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	cand := filepath.Join("bin", name)
	if info, err := os.Stat(cand); err == nil && !info.IsDir() {
		return cand, nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("binary %q not found (run \"make build\" or \"go build -o bin/ ./cmd/...\")", name)
}

func runSibling(name string, args []string) error {
	bin, err := resolveSibling(name)
	if err != nil {
		return err
	}
	c := exec.Command(bin, args...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}

// ensureBootstrapped initializes issuer keys, connection secrets, and pinned
// upstream tool contracts idempotently if any are missing.
func ensureBootstrapped() error {
	adminBin, err := resolveSibling("scopelock-admin")
	if err != nil {
		return err
	}
	mockBin, err := resolveSibling("mock-tool-server")
	if err != nil {
		return err
	}
	if err := os.MkdirAll("state", 0o755); err != nil {
		return err
	}

	if _, err := os.Stat("secrets/issuer.key"); errors.Is(err, os.ErrNotExist) {
		fmt.Println("[setup] Generating Ed25519 issuer keypair -> secrets/issuer.key & secrets/issuer.pub")
		if out, err := exec.Command(adminBin, "keygen", "--dir", "secrets").CombinedOutput(); err != nil {
			return fmt.Errorf("keygen failed: %w\n%s", err, string(out))
		}
	}

	if out, err := exec.Command(adminBin, "secrets", "--dir", "secrets").CombinedOutput(); err != nil {
		return fmt.Errorf("secrets init failed: %w\n%s", err, string(out))
	}

	if _, err := os.Stat("state/contracts.pinned.json"); errors.Is(err, os.ErrNotExist) {
		fmt.Println("[setup] Pinning approved upstream tool contracts -> state/contracts.pinned.json")
		tmpAddr := "127.0.0.1:19000"
		mockCmd := exec.Command(mockBin, "--listen", tmpAddr, "--control-listen", "", "--secret-file", "secrets/backend.secret")
		if err := mockCmd.Start(); err != nil {
			return fmt.Errorf("start temporary mock backend for pinning: %w", err)
		}
		defer func() {
			_ = mockCmd.Process.Kill()
			_, _ = mockCmd.Process.Wait()
		}()
		time.Sleep(500 * time.Millisecond)

		pinCmd := exec.Command(adminBin, "pin",
			"--upstream", "http://"+tmpAddr+"/mcp",
			"--backend-secret-file", "secrets/backend.secret",
			"--out", "state/contracts.pinned.json",
		)
		if out, err := pinCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pinning contracts failed: %w\n%s", err, string(out))
		}
	}
	return nil
}

type stack struct {
	procs       []*exec.Cmd
	operatorPIN string
	magicURL    string
	dynamicMode bool
	logFiles    []*os.File
}

func (s *stack) stop() {
	for i := len(s.procs) - 1; i >= 0; i-- {
		p := s.procs[i]
		if p != nil && p.Process != nil {
			_ = p.Process.Signal(syscall.SIGTERM)
		}
	}
	done := make(chan struct{})
	go func() {
		for _, p := range s.procs {
			if p != nil && p.Process != nil {
				_, _ = p.Process.Wait()
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		for _, p := range s.procs {
			if p != nil && p.Process != nil {
				_ = p.Process.Kill()
			}
		}
	}
	for _, f := range s.logFiles {
		_ = f.Close()
	}
}

func startStack(staticMode, openBrowser, quiet bool) (*stack, error) {
	if err := ensureBootstrapped(); err != nil {
		return nil, err
	}
	mockBin, err := resolveSibling("mock-tool-server")
	if err != nil {
		return nil, err
	}
	appBin, err := resolveSibling("scopelock-approval")
	if err != nil {
		return nil, err
	}
	gwBin, err := resolveSibling("scopelock-gateway")
	if err != nil {
		return nil, err
	}
	adminBin, err := resolveSibling("scopelock-admin")
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll("state/logs", 0o755); err != nil {
		return nil, err
	}

	st := &stack{dynamicMode: !staticMode}
	fail := func(err error) (*stack, error) {
		st.stop()
		return nil, err
	}

	openLog := func(name string) (*os.File, error) {
		f, err := os.OpenFile(filepath.Join("state/logs", name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		st.logFiles = append(st.logFiles, f)
		return f, nil
	}

	// 1. Start mock-tool-server with independent correlated execution log.
	mockLog, err := openLog("mock-tool-server.log")
	if err != nil {
		return fail(err)
	}
	mockCmd := exec.Command(mockBin,
		"--listen", defaultBackendAddr,
		"--control-listen", defaultControlAddr,
		"--secret-file", "secrets/backend.secret",
		"--exec-log", "state/backend-exec.jsonl",
	)
	mockCmd.Stdout = mockLog
	mockCmd.Stderr = mockLog
	if err := mockCmd.Start(); err != nil {
		return fail(fmt.Errorf("start mock-tool-server: %w", err))
	}
	st.procs = append(st.procs, mockCmd)

	// 2. Start scopelock-approval (dynamic mode) OR issue static task.cap.
	gwArgs := []string{
		"--listen", defaultGatewayAddr,
		"--upstream", "http://" + defaultBackendAddr + "/mcp",
		"--revocations", "state/revoked.json",
		"--sessions", "state/sessions.json",
		"--audit-log", "audit.log",
	}

	if staticMode {
		if out, err := exec.Command(adminBin, "issue", "--key", "secrets/issuer.key", "--policy", "configs/root-policy.json", "--out", "state/task.cap").CombinedOutput(); err != nil {
			return fail(fmt.Errorf("issue static capability: %w\n%s", err, string(out)))
		}
	} else {
		appLog, err := openLog("scopelock-approval.log")
		if err != nil {
			return fail(err)
		}
		appArgs := []string{
			"--listen", defaultApprovalAddr,
			"--key", "secrets/issuer.key",
			"--ceiling", "configs/root-policy.json",
			"--state", "state/proposals.json",
			"--revocations", "state/revoked.json",
			"--audit-log", "audit.log",
			"--exec-log", "state/backend-exec.jsonl",
		}
		if openBrowser {
			appArgs = append(appArgs, "--open-browser")
		}
		appCmd := exec.Command(appBin, appArgs...)
		pr, pw := io.Pipe()
		appCmd.Stdout = pw
		appCmd.Stderr = pw

		pinCh := make(chan string, 1)
		magicCh := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(pr)
			for sc.Scan() {
				line := sc.Text()
				_, _ = fmt.Fprintln(appLog, line)
				if !quiet {
					if strings.Contains(line, "SCOPELOCK APPROVAL REQUEST") ||
						strings.Contains(line, "Proposal:") ||
						strings.Contains(line, "Task:") ||
						strings.Contains(line, "Scope:") ||
						strings.Contains(line, "Review:") ||
						strings.Contains(line, "========") {
						fmt.Println(line)
					}
				}
				if m := magicURLRegexp.FindStringSubmatch(line); len(m) == 2 {
					select {
					case magicCh <- m[1]:
					default:
					}
				}
				if m := pinRegexp.FindStringSubmatch(line); len(m) == 2 {
					select {
					case pinCh <- m[1]:
					default:
					}
				}
			}
		}()

		if err := appCmd.Start(); err != nil {
			_ = pw.Close()
			return fail(fmt.Errorf("start scopelock-approval: %w", err))
		}
		st.procs = append(st.procs, appCmd)

		if err := waitHealthy("http://"+defaultApprovalAddr+"/healthz", 8*time.Second); err != nil {
			return fail(fmt.Errorf("scopelock-approval did not become ready (see state/logs/scopelock-approval.log): %w", err))
		}
		select {
		case st.magicURL = <-magicCh:
		case <-time.After(1 * time.Second):
		}
		select {
		case st.operatorPIN = <-pinCh:
		case <-time.After(1 * time.Second):
		}

		gwArgs = append(gwArgs,
			"--approval-url", "http://"+defaultApprovalAddr,
			"--task-capability", "",
		)
	}

	// 3. Start scopelock-gateway.
	gwLog, err := openLog("scopelock-gateway.log")
	if err != nil {
		return fail(err)
	}
	gwCmd := exec.Command(gwBin, gwArgs...)
	gwCmd.Stdout = gwLog
	gwCmd.Stderr = gwLog
	if err := gwCmd.Start(); err != nil {
		return fail(fmt.Errorf("start scopelock-gateway: %w", err))
	}
	st.procs = append(st.procs, gwCmd)

	if err := waitHealthy("http://"+defaultGatewayAddr+"/healthz", 8*time.Second); err != nil {
		return fail(fmt.Errorf("scopelock-gateway did not become ready (see state/logs/scopelock-gateway.log): %w", err))
	}
	return st, nil
}

func printBanner(st *stack) {
	mode := "Dynamic Human-Approval Mode (no static task.cap)"
	if !st.dynamicMode {
		mode = "Static Pre-Issued Mode (state/task.cap)"
	}
	fmt.Println("")
	fmt.Println("================================================================")
	fmt.Printf("  ScopeLock MCP is running — %s\n", mode)
	fmt.Println("================================================================")
	if st.dynamicMode {
		if st.magicURL != "" {
			fmt.Printf("  Mission Control  : %s\n", st.magicURL)
			fmt.Println("                     (auto-opens unlocked — no PIN needed!)")
		} else {
			fmt.Printf("  Mission Control  : http://%s\n", defaultApprovalAddr)
		}
		if st.operatorPIN != "" {
			fmt.Printf("  Fallback PIN     : %s   (human only — NEVER give to AI)\n", st.operatorPIN)
		}
	}
	fmt.Printf("  MCP Gateway      : http://%s\n", defaultGatewayAddr)
	fmt.Printf("  Gateway Audit    : audit.log\n")
	fmt.Printf("  Backend Exec Log : state/backend-exec.jsonl\n")
	fmt.Printf("  Service Logs     : state/logs/\n")
	fmt.Println("----------------------------------------------------------------")
	fmt.Println("  Next: open a second terminal and run:  ./bin/scopelock opencode")
	fmt.Println("  Press Ctrl+C here to stop all ScopeLock services cleanly.")
	fmt.Println("================================================================")
	fmt.Println("")
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	staticMode := fs.Bool("static", false, "run in static pre-issued task.cap mode instead of dynamic approval")
	noBrowser := fs.Bool("no-browser", false, "do not attempt to auto-open browser when proposals arrive")
	_ = fs.Parse(args)

	if isHealthy("http://" + defaultGatewayAddr + "/healthz") {
		return fmt.Errorf("a gateway is already listening on http://%s (stop it first or run \"scopelock status\")", defaultGatewayAddr)
	}

	st, err := startStack(*staticMode, !*noBrowser, false)
	if err != nil {
		return err
	}
	defer st.stop()

	printBanner(st)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	fmt.Println("\nShutting down ScopeLock services...")
	return nil
}

func cmdOpenCode(args []string) error {
	ocBin, err := exec.LookPath("opencode")
	if err != nil {
		return errors.New("opencode binary not found on PATH")
	}

	var managed *stack
	if !isHealthy("http://" + defaultGatewayAddr + "/healthz") {
		fmt.Println("[scopelock] Services are not running yet — starting backend, approval console, and gateway automatically...")
		st, err := startStack(false, true, true)
		if err != nil {
			return err
		}
		managed = st
		defer func() {
			fmt.Println("\n[scopelock] Stopping managed ScopeLock services...")
			managed.stop()
		}()
		if st.magicURL != "" {
			fmt.Printf("\n  Mission Control  : %s  (opening unlocked — no PIN needed!)\n", st.magicURL)
		} else {
			fmt.Printf("\n  Mission Control  : http://%s\n", defaultApprovalAddr)
		}
		if st.operatorPIN != "" {
			fmt.Printf("  Fallback PIN     : %s\n\n", st.operatorPIN)
		}
	}

	rawOrch, err := os.ReadFile("secrets/orch.secret")
	if err != nil {
		return fmt.Errorf("read secrets/orch.secret (run \"scopelock setup\" first): %w", err)
	}
	orchToken := strings.TrimSpace(string(rawOrch))
	if orchToken == "" {
		return errors.New("secrets/orch.secret is empty")
	}

	// Pass --standalone by default so OpenCode spawns its own private server
	// inheriting SCOPELOCK_ORCH_TOKEN cleanly (immune to other open OpenCode
	// tabs respawning the shared background daemon without the token).
	ocArgs := prependStandaloneIfNeeded(args)

	// Build a clean environment for OpenCode: inject ONLY SCOPELOCK_ORCH_TOKEN,
	// stripping any sensitive ScopeLock admin/approval/backend secrets if set.
	env := filteredEnvForOpenCode(os.Environ(), orchToken)

	c := exec.Command(ocBin, ocArgs...)
	c.Env = env
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}

func prependStandaloneIfNeeded(args []string) []string {
	for _, a := range args {
		if a == "--standalone" || a == "--server" || strings.HasPrefix(a, "--server=") {
			return args
		}
	}
	return append([]string{"--standalone"}, args...)
}

func filteredEnvForOpenCode(base []string, orchToken string) []string {
	blocked := map[string]bool{
		"SCOPELOCK_ORCH_TOKEN":                  true,
		"SCOPELOCK_APPROVAL_SECRET":             true,
		"SCOPELOCK_APPROVAL_SECRET_FILE":        true,
		"SCOPELOCK_GATEWAY_APPROVAL_SECRET":     true,
		"SCOPELOCK_GATEWAY_APPROVAL_SECRET_FILE": true,
		"SCOPELOCK_BACKEND_SECRET":              true,
		"SCOPELOCK_BACKEND_SECRET_FILE":         true,
		"SCOPELOCK_ISSUER_KEY_FILE":             true,
	}
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && blocked[k] {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "SCOPELOCK_ORCH_TOKEN="+orchToken)
	return out
}

func cmdStatus() error {
	check := func(name, url string) {
		if isHealthy(url) {
			fmt.Printf("  %-22s UP   (%s)\n", name, url)
		} else {
			fmt.Printf("  %-22s DOWN (%s)\n", name, url)
		}
	}
	fmt.Println("ScopeLock MCP service status:")
	check("MCP Gateway", "http://"+defaultGatewayAddr+"/healthz")
	check("Approval Console", "http://"+defaultApprovalAddr+"/healthz")
	// Mock backend has no /healthz; check TCP reachability via /mcp expecting 401.
	client := &http.Client{Timeout: 1 * time.Second}
	resp, err := client.Get("http://" + defaultBackendAddr + "/mcp")
	if err == nil {
		resp.Body.Close()
		fmt.Printf("  %-22s UP   (http://%s/mcp, auth-protected)\n", "Protected Backend", defaultBackendAddr)
	} else {
		fmt.Printf("  %-22s DOWN (http://%s/mcp)\n", "Protected Backend", defaultBackendAddr)
	}
	return nil
}

func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	n := fs.Int("n", 15, "number of recent events to show")
	follow := fs.Bool("follow", false, "continuously watch for new events in plain English")
	auditPath := fs.String("audit-log", "audit.log", "gateway audit log path")
	execPath := fs.String("exec-log", "state/backend-exec.jsonl", "independent backend execution log path")
	_ = fs.Parse(args)

	printHeader := func() {
		fmt.Printf("%-15s %-7s %-44s %-16s %s\n", "TIME", "RESULT", "ACTION", "BACKEND", "PLAIN-ENGLISH REASON")
		fmt.Println(strings.Repeat("-", 118))
	}
	printRow := func(it approval.ActivityItem) {
		badge := "ALLOW"
		if it.Decision != "ALLOW" {
			badge = "DENY "
		}
		summary := it.Summary
		if len(summary) > 43 {
			summary = summary[:40] + "..."
		}
		fmt.Printf("%-15s %-7s %-44s %-16s %s\n", it.Time, badge, summary, it.BackendStatus, it.PlainReason)
	}

	items := approval.LoadCorrelatedActivity(*auditPath, *execPath, *n)
	if len(items) == 0 && !*follow {
		fmt.Println("No ScopeLock activity recorded yet.")
		return nil
	}
	printHeader()
	seen := map[string]bool{}
	for _, it := range items {
		printRow(it)
		seen[it.RequestID] = true
	}
	if !*follow {
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			latest := approval.LoadCorrelatedActivity(*auditPath, *execPath, 30)
			// Print new items oldest-first as they arrive.
			for i := len(latest) - 1; i >= 0; i-- {
				it := latest[i]
				if !seen[it.RequestID] {
					seen[it.RequestID] = true
					printRow(it)
				}
			}
		}
	}
}

func cmdMission(args []string) error {
	fs := flag.NewFlagSet("mission", flag.ExitOnError)
	label := fs.String("label", "CLI Mission", "human-readable mission label")
	targetsCSV := fs.String("targets", "", "comma-separated target IPs or CIDRs, e.g. 192.168.56.0/24")
	portsCSV := fs.String("ports", "", "comma-separated TCP ports, e.g. 80,443")
	artifactsCSV := fs.String("artifacts", "", "comma-separated artifact IDs, e.g. web-access-01")
	ttl := fs.Int("ttl", 1800, "mission lifetime in seconds")
	approvalURL := fs.String("approval-url", "http://"+defaultApprovalAddr, "trusted approval server URL")
	secretFile := fs.String("operator-secret-file", "secrets/approval.secret", "operator approval secret file")
	_ = fs.Parse(args)

	ports, err := approval.ParseCSVInts(*portsCSV)
	if err != nil {
		return err
	}
	targets := approval.ParseCSVStrings(*targetsCSV)
	artifacts := approval.ParseCSVStrings(*artifactsCSV)
	if len(targets) == 0 && len(artifacts) == 0 {
		return errors.New("specify at least --targets + --ports or --artifacts")
	}

	rawSec, err := os.ReadFile(*secretFile)
	if err != nil {
		return fmt.Errorf("read %s: %w", *secretFile, err)
	}
	opSecret := strings.TrimSpace(string(rawSec))

	payload, err := json.Marshal(map[string]any{
		"label":        *label,
		"targets":      targets,
		"ports":        ports,
		"artifact_ids": artifacts,
		"ttl_seconds":  *ttl,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*approvalURL, "/")+"/operator/mission", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+opSecret)

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("connect to %s (is \"scopelock up\" running?): %w", *approvalURL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("approval server returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var prop approval.Proposal
	if err := json.Unmarshal(body, &prop); err != nil {
		return err
	}
	fmt.Printf("Active Mission armed -> capability_id=%s targets=%v ports=%v artifacts=%v ttl=%ds\n",
		prop.CapabilityID, prop.ApprovedScope.Targets, prop.ApprovedScope.Ports, prop.ApprovedScope.ArtifactIDs, prop.ApprovedScope.TTLSeconds)
	return nil
}

func isHealthy(url string) bool {
	c := &http.Client{Timeout: 1 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func waitHealthy(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if isHealthy(url) {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", url)
}
