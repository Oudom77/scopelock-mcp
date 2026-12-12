// Command scopelock is the unified, user-friendly CLI launcher for ScopeLock MCP.
//
// It resolves the repository workspace root automatically, automates first-run
// bootstrapping (Ed25519 keys, connection secrets, and upstream tool-contract
// pinning), verifies port availability before startup, supervises the separate
// trusted processes (mock-tool-server, scopelock-approval, scopelock-gateway),
// redacts sensitive credentials from disk logs, and launches OpenCode cleanly
// in --standalone mode.
//
// Security boundaries are preserved:
//   - scopelock-approval, scopelock-gateway, and mock-tool-server run as
//     separate OS processes with least-privilege flags and stripped SCOPELOCK_*
//     environments.
//   - OpenCode receives ONLY SCOPELOCK_ORCH_TOKEN — never issuer.key,
//     approval.secret, gateway-approval.secret, backend.secret, or control.secret.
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
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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
		root, rerr := resolveWorkspaceRoot()
		if rerr != nil {
			err = rerr
		} else {
			err = ensureBootstrapped(root)
		}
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
  scopelock up [--static] [--no-browser] [--fresh]
      Auto-bootstrap keys/secrets/pins and run backend (:9000), trusted
      approval console (:8095), and MCP gateway (:8090). Ctrl+C stops all.
      Pass --fresh to clear previous demo logs/proposals (keeps secrets).

  scopelock opencode [-- ...opencode args]
      Launch OpenCode cleanly in --standalone mode with SCOPELOCK_ORCH_TOKEN
      injected. Auto-starts ScopeLock services if not running and stops them
      cleanly when OpenCode exits.

  scopelock status
      Check health of the running backend, approval console, and gateway.

  scopelock logs [-n 20] [--follow]
      Show the plain-English chronological activity timeline correlating
      gateway decisions with independent backend execution records.

  scopelock mission --targets 192.168.56.0/24 --ports 80,443 [--artifacts ...] [--ttl 1800]
      Arm a signed Active Mission Biscuit directly from the terminal (no
      browser needed; auto-revokes any superseded mission).

  scopelock demo
      Run the 18-step deterministic end-to-end security demonstration.

  scopelock revoke --id <capability-id> [--reason "..."]
      Revoke a capability, session, or context live without restarting gateway.

  scopelock inspect --pub secrets/issuer.pub --in state/task.cap
      Verify and dump a Biscuit capability's blocks.

  scopelock setup
      One-time bootstrap only (keys, secrets, pinned tool contracts).`)
}

// resolveWorkspaceRoot locates the ScopeLock repository root (containing
// configs/root-policy.json) by walking up from CWD or checking the parent of bin/.
func resolveWorkspaceRoot() (string, error) {
	hasMarker := func(dir string) bool {
		_, err := os.Stat(filepath.Join(dir, "configs", "root-policy.json"))
		return err == nil
	}
	if wd, err := os.Getwd(); err == nil {
		cur := wd
		for range 8 {
			if hasMarker(cur) {
				return cur, nil
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if exe, err := os.Executable(); err == nil {
		binDir := filepath.Dir(exe)
		for _, cand := range []string{binDir, filepath.Dir(binDir)} {
			if hasMarker(cand) {
				return cand, nil
			}
		}
	}
	return "", errors.New("could not locate ScopeLock workspace root (expected configs/root-policy.json); run from inside the scopelock-mcp repository")
}

// resolveSibling locates a sibling binary next to scopelock (e.g. ./bin/) or on PATH.
func resolveSibling(name string) (string, error) {
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	if root, err := resolveWorkspaceRoot(); err == nil {
		cand := filepath.Join(root, "bin", name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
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
	if root, rerr := resolveWorkspaceRoot(); rerr == nil {
		c.Dir = root
	}
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}

// ensureBootstrapped initializes issuer keys, connection secrets, and pinned
// upstream tool contracts idempotently if any are missing.
func ensureBootstrapped(root string) error {
	adminBin, err := resolveSibling("scopelock-admin")
	if err != nil {
		return err
	}
	mockBin, err := resolveSibling("mock-tool-server")
	if err != nil {
		return err
	}
	secretsDir := filepath.Join(root, "secrets")
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return err
	}

	if _, err := os.Stat(filepath.Join(secretsDir, "issuer.key")); errors.Is(err, os.ErrNotExist) {
		fmt.Println("[setup] Generating Ed25519 issuer keypair -> secrets/issuer.key & secrets/issuer.pub")
		if out, err := exec.Command(adminBin, "keygen", "--dir", secretsDir).CombinedOutput(); err != nil {
			return fmt.Errorf("keygen failed: %w\n%s", err, string(out))
		}
	}

	if out, err := exec.Command(adminBin, "secrets", "--dir", secretsDir).CombinedOutput(); err != nil {
		return fmt.Errorf("secrets init failed: %w\n%s", err, string(out))
	}

	pinsPath := filepath.Join(stateDir, "contracts.pinned.json")
	if _, err := os.Stat(pinsPath); errors.Is(err, os.ErrNotExist) {
		fmt.Println("[setup] Pinning approved upstream tool contracts -> state/contracts.pinned.json")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("pick ephemeral port for pinning: %w", err)
		}
		tmpAddr := ln.Addr().String()
		_ = ln.Close()

		backendSecretPath := filepath.Join(secretsDir, "backend.secret")
		mockCmd := exec.Command(mockBin, "--listen", tmpAddr, "--control-listen", "", "--secret-file", backendSecretPath)
		mockCmd.Env = strippedScopeLockEnv(os.Environ())
		if err := mockCmd.Start(); err != nil {
			return fmt.Errorf("start temporary mock backend for pinning: %w", err)
		}
		defer func() {
			_ = mockCmd.Process.Kill()
			_, _ = mockCmd.Process.Wait()
		}()
		if err := waitBackendReady("http://"+tmpAddr+"/mcp", 5*time.Second); err != nil {
			return fmt.Errorf("temporary mock backend failed to start: %w", err)
		}

		pinCmd := exec.Command(adminBin, "pin",
			"--upstream", "http://"+tmpAddr+"/mcp",
			"--backend-secret-file", backendSecretPath,
			"--out", pinsPath,
		)
		pinCmd.Env = strippedScopeLockEnv(os.Environ())
		if out, err := pinCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("pinning contracts failed: %w\n%s", err, string(out))
		}
	}
	return nil
}

type managedProc struct {
	name    string
	cmd     *exec.Cmd
	logPath string
	done    chan error
}

type stack struct {
	root        string
	procs       []*managedProc
	operatorPIN string
	magicURL    string
	dynamicMode bool
	openBrowser bool
	pipeW       *io.PipeWriter
	pipeWG      sync.WaitGroup
	logFiles    []*os.File
}

func (s *stack) stop() {
	for i := len(s.procs) - 1; i >= 0; i-- {
		p := s.procs[i]
		if p != nil && p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
		}
	}
	deadline := time.After(3 * time.Second)
	for _, p := range s.procs {
		if p == nil || p.done == nil {
			continue
		}
		select {
		case <-p.done:
		case <-deadline:
			if p.cmd != nil && p.cmd.Process != nil {
				_ = p.cmd.Process.Kill()
				<-p.done
			}
		}
	}
	if s.pipeW != nil {
		_ = s.pipeW.Close()
	}
	s.pipeWG.Wait()
	for _, f := range s.logFiles {
		_ = f.Close()
	}
}

func checkPortsAvailable(addrs []string) error {
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("port %s is already in use (stop the existing process or run \"scopelock status\")", addr)
		}
		_ = ln.Close()
	}
	return nil
}

func redactSensitiveLogLine(line string) string {
	if magicURLRegexp.MatchString(line) {
		return "  One-Click Auto-Login URL: [redacted from disk log]"
	}
	if pinRegexp.MatchString(line) {
		return "  Fallback Operator PIN: [redacted from disk log]"
	}
	return line
}

func tailLog(path string, maxLines int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}

func startStack(root string, staticMode, openBrowser, quiet, fresh bool) (*stack, error) {
	if err := ensureBootstrapped(root); err != nil {
		return nil, err
	}

	ports := []string{defaultBackendAddr, defaultControlAddr, defaultGatewayAddr}
	if !staticMode {
		ports = append(ports, defaultApprovalAddr)
	}
	if err := checkPortsAvailable(ports); err != nil {
		return nil, err
	}

	if fresh {
		for _, p := range []string{
			filepath.Join(root, "audit.log"),
			filepath.Join(root, "state", "backend-exec.jsonl"),
			filepath.Join(root, "state", "proposals.json"),
			filepath.Join(root, "state", "revoked.json"),
		} {
			_ = os.Remove(p)
		}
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

	logsDir := filepath.Join(root, "state", "logs")
	if err := os.MkdirAll(logsDir, 0o700); err != nil {
		return nil, err
	}

	st := &stack{root: root, dynamicMode: !staticMode, openBrowser: openBrowser}
	fail := func(err error) (*stack, error) {
		st.stop()
		return nil, err
	}

	openLog := func(name string) (*os.File, string, error) {
		p := filepath.Join(logsDir, name)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, "", err
		}
		st.logFiles = append(st.logFiles, f)
		return f, p, nil
	}

	startProc := func(name string, cmd *exec.Cmd, logPath string) (*managedProc, error) {
		cmd.Dir = root
		cmd.Env = strippedScopeLockEnv(os.Environ())
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("start %s: %w", name, err)
		}
		mp := &managedProc{name: name, cmd: cmd, logPath: logPath, done: make(chan error, 1)}
		go func() {
			mp.done <- cmd.Wait()
		}()
		st.procs = append(st.procs, mp)
		return mp, nil
	}

	// 1. Start mock-tool-server with independent correlated execution log.
	mockLog, mockLogPath, err := openLog("mock-tool-server.log")
	if err != nil {
		return fail(err)
	}
	mockCmd := exec.Command(mockBin,
		"--listen", defaultBackendAddr,
		"--control-listen", defaultControlAddr,
		"--secret-file", filepath.Join(root, "secrets", "backend.secret"),
		"--exec-log", filepath.Join(root, "state", "backend-exec.jsonl"),
	)
	mockCmd.Stdout = mockLog
	mockCmd.Stderr = mockLog
	mockProc, err := startProc("mock-tool-server", mockCmd, mockLogPath)
	if err != nil {
		return fail(err)
	}
	if err := waitWithProc(mockProc, func() bool { return isBackendReady("http://" + defaultBackendAddr + "/mcp") }, 6*time.Second); err != nil {
		return fail(err)
	}

	// 2. Start scopelock-approval (dynamic mode) OR issue static task.cap.
	gwArgs := []string{
		"--listen", defaultGatewayAddr,
		"--upstream", "http://" + defaultBackendAddr + "/mcp",
		"--issuer-pub", filepath.Join(root, "secrets", "issuer.pub"),
		"--pins", filepath.Join(root, "state", "contracts.pinned.json"),
		"--orch-token-file", filepath.Join(root, "secrets", "orch.secret"),
		"--backend-secret-file", filepath.Join(root, "secrets", "backend.secret"),
		"--revocations", filepath.Join(root, "state", "revoked.json"),
		"--sessions", filepath.Join(root, "state", "sessions.json"),
		"--audit-log", filepath.Join(root, "audit.log"),
	}

	if staticMode {
		issueCmd := exec.Command(adminBin, "issue",
			"--key", filepath.Join(root, "secrets", "issuer.key"),
			"--policy", filepath.Join(root, "configs", "root-policy.json"),
			"--out", filepath.Join(root, "state", "task.cap"),
		)
		issueCmd.Dir = root
		issueCmd.Env = strippedScopeLockEnv(os.Environ())
		if out, err := issueCmd.CombinedOutput(); err != nil {
			return fail(fmt.Errorf("issue static capability: %w\n%s", err, string(out)))
		}
		gwArgs = append(gwArgs, "--task-capability", filepath.Join(root, "state", "task.cap"))
	} else {
		appLog, appLogPath, err := openLog("scopelock-approval.log")
		if err != nil {
			return fail(err)
		}
		appArgs := []string{
			"--listen", defaultApprovalAddr,
			"--key", filepath.Join(root, "secrets", "issuer.key"),
			"--ceiling", filepath.Join(root, "configs", "root-policy.json"),
			"--state", filepath.Join(root, "state", "proposals.json"),
			"--revocations", filepath.Join(root, "state", "revoked.json"),
			"--audit-log", filepath.Join(root, "audit.log"),
			"--exec-log", filepath.Join(root, "state", "backend-exec.jsonl"),
			"--gateway-secret-file", filepath.Join(root, "secrets", "gateway-approval.secret"),
			"--operator-secret-file", filepath.Join(root, "secrets", "approval.secret"),
		}
		if openBrowser {
			appArgs = append(appArgs, "--open-browser")
		}
		appCmd := exec.Command(appBin, appArgs...)
		pr, pw := io.Pipe()
		st.pipeW = pw
		appCmd.Stdout = pw
		appCmd.Stderr = pw

		pinCh := make(chan string, 1)
		magicCh := make(chan string, 1)
		st.pipeWG.Add(1)
		go func() {
			defer st.pipeWG.Done()
			sc := bufio.NewScanner(pr)
			for sc.Scan() {
				line := sc.Text()
				// Security: redact magic login URL & Operator PIN before writing to disk logs!
				_, _ = fmt.Fprintln(appLog, redactSensitiveLogLine(line))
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

		appProc, err := startProc("scopelock-approval", appCmd, appLogPath)
		if err != nil {
			return fail(err)
		}
		if err := waitWithProc(appProc, func() bool { return isHealthy("http://" + defaultApprovalAddr + "/healthz") }, 8*time.Second); err != nil {
			return fail(err)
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
			"--approval-secret-file", filepath.Join(root, "secrets", "gateway-approval.secret"),
			"--task-capability", "",
		)
	}

	// 3. Start scopelock-gateway.
	gwLog, gwLogPath, err := openLog("scopelock-gateway.log")
	if err != nil {
		return fail(err)
	}
	gwCmd := exec.Command(gwBin, gwArgs...)
	gwCmd.Stdout = gwLog
	gwCmd.Stderr = gwLog
	gwProc, err := startProc("scopelock-gateway", gwCmd, gwLogPath)
	if err != nil {
		return fail(err)
	}
	if err := waitWithProc(gwProc, func() bool { return isHealthy("http://" + defaultGatewayAddr + "/healthz") }, 8*time.Second); err != nil {
		return fail(err)
	}
	return st, nil
}

func printBanner(st *stack) {
	mode := "Dynamic Mission-Control Mode (zero popups inside active mission)"
	if !st.dynamicMode {
		mode = "Static Pre-Issued Mode (state/task.cap)"
	}
	fmt.Println("")
	fmt.Println("================================================================")
	fmt.Printf("  ScopeLock MCP is running — %s\n", mode)
	fmt.Println("================================================================")
	if st.dynamicMode {
		if st.openBrowser {
			fmt.Printf("  Mission Control  : http://%s  (auto-opened unlocked in browser)\n", defaultApprovalAddr)
		} else if st.magicURL != "" {
			fmt.Printf("  Auto-Login URL   : %s  (single-use, expires in 2m)\n", st.magicURL)
		} else {
			fmt.Printf("  Mission Control  : http://%s\n", defaultApprovalAddr)
		}
		if st.operatorPIN != "" {
			fmt.Printf("  Fallback PIN     : %s   (5-try lockout; NEVER give to AI)\n", st.operatorPIN)
		}
	}
	fmt.Printf("  MCP Gateway      : http://%s\n", defaultGatewayAddr)
	fmt.Printf("  Plain Logs CLI   : ./bin/scopelock logs --follow\n")
	fmt.Printf("  Arm Mission CLI  : ./bin/scopelock mission --targets 192.168.56.0/24 --ports 80,443\n")
	fmt.Println("----------------------------------------------------------------")
	fmt.Println("  Next: open a second terminal and run:  ./bin/scopelock opencode")
	fmt.Println("  Press Ctrl+C here to stop all ScopeLock services cleanly.")
	fmt.Println("================================================================")
	fmt.Println("")
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	staticMode := fs.Bool("static", false, "run in static pre-issued task.cap mode instead of dynamic approval")
	noBrowser := fs.Bool("no-browser", false, "do not auto-open the unlocked Mission Control dashboard at startup")
	fresh := fs.Bool("fresh", false, "clear old audit.log, backend-exec.jsonl, proposals.json, and revoked.json before starting")
	_ = fs.Parse(args)

	root, err := resolveWorkspaceRoot()
	if err != nil {
		return err
	}

	st, err := startStack(root, *staticMode, !*noBrowser, false, *fresh)
	if err != nil {
		return err
	}
	defer st.stop()

	printBanner(st)

	// Monitor both OS signals and unexpected child crashes.
	crashCh := make(chan string, len(st.procs))
	for _, p := range st.procs {
		p := p
		go func() {
			err := <-p.done
			crashCh <- fmt.Sprintf("%s exited unexpectedly (%v)\n%s", p.name, err, tailLog(p.logPath, 15))
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	select {
	case <-ctx.Done():
		fmt.Println("\nShutting down ScopeLock services...")
		return nil
	case msg := <-crashCh:
		return errors.New(msg)
	}
}

func cmdOpenCode(args []string) error {
	ocBin, err := exec.LookPath("opencode")
	if err != nil {
		return errors.New("opencode binary not found on PATH")
	}
	root, err := resolveWorkspaceRoot()
	if err != nil {
		return err
	}

	var managed *stack
	if !isHealthy("http://" + defaultGatewayAddr + "/healthz") {
		fmt.Println("[scopelock] Services are not running — starting backend, Mission Control (:8095), and gateway (:8090)...")
		st, err := startStack(root, false, true, true, false)
		if err != nil {
			return err
		}
		managed = st
		defer func() {
			fmt.Println("\n[scopelock] Stopping managed ScopeLock services...")
			managed.stop()
		}()
		fmt.Printf("  Mission Control  : http://%s  (opening unlocked in browser)\n", defaultApprovalAddr)
	}

	rawOrch, err := os.ReadFile(filepath.Join(root, "secrets", "orch.secret"))
	if err != nil {
		return fmt.Errorf("read secrets/orch.secret (run \"scopelock setup\" first): %w", err)
	}
	orchToken := strings.TrimSpace(string(rawOrch))
	if orchToken == "" {
		return errors.New("secrets/orch.secret is empty")
	}

	ocArgs := buildOpenCodeArgs(args)
	env := filteredEnvForOpenCode(os.Environ(), orchToken)

	c := exec.Command(ocBin, ocArgs...)
	c.Dir = root
	c.Env = env
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr

	// Catch SIGTERM so managed child processes are cleaned up cleanly if the
	// wrapper is terminated externally (leave SIGINT to OpenCode's TTY).
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	if err := c.Start(); err != nil {
		return err
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- c.Wait() }()

	select {
	case err := <-waitCh:
		return err
	case <-sigCh:
		_ = c.Process.Signal(syscall.SIGTERM)
		<-waitCh
		return nil
	}
}

func buildOpenCodeArgs(args []string) []string {
	// Strip a leading "--" separator if passed (e.g. `scopelock opencode -- --model ...`).
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	for _, a := range args {
		if a == "--standalone" || a == "--server" || strings.HasPrefix(a, "--server=") ||
			a == "--help" || a == "-h" || a == "--version" || a == "-v" {
			return args
		}
	}
	return append([]string{"--standalone"}, args...)
}

// strippedScopeLockEnv removes all SCOPELOCK_* environment variables so child
// processes never accidentally inherit unrelated secrets from the caller shell.
func strippedScopeLockEnv(base []string) []string {
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(k, "SCOPELOCK_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func filteredEnvForOpenCode(base []string, orchToken string) []string {
	out := strippedScopeLockEnv(base)
	return append(out, "SCOPELOCK_ORCH_TOKEN="+orchToken)
}

func cmdStatus() error {
	allUp := true
	check := func(name, url string) {
		if isHealthy(url) {
			fmt.Printf("  %-22s UP   (%s)\n", name, url)
		} else {
			allUp = false
			fmt.Printf("  %-22s DOWN (%s)\n", name, url)
		}
	}
	fmt.Println("ScopeLock MCP service status:")
	check("MCP Gateway", "http://"+defaultGatewayAddr+"/healthz")
	check("Mission Control", "http://"+defaultApprovalAddr+"/healthz")
	if isBackendReady("http://" + defaultBackendAddr + "/mcp") {
		fmt.Printf("  %-22s UP   (http://%s/mcp, auth-protected)\n", "Protected Backend", defaultBackendAddr)
	} else {
		allUp = false
		fmt.Printf("  %-22s DOWN (http://%s/mcp)\n", "Protected Backend", defaultBackendAddr)
	}
	if !allUp {
		return errors.New("one or more ScopeLock services are down")
	}
	return nil
}

func cmdLogs(args []string) error {
	root, _ := resolveWorkspaceRoot()
	defaultAudit := "audit.log"
	defaultExec := filepath.Join("state", "backend-exec.jsonl")
	if root != "" {
		defaultAudit = filepath.Join(root, "audit.log")
		defaultExec = filepath.Join(root, "state", "backend-exec.jsonl")
	}

	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	n := fs.Int("n", 15, "number of recent events to show")
	follow := fs.Bool("follow", false, "continuously watch for new events in plain English")
	auditPath := fs.String("audit-log", defaultAudit, "gateway audit log path")
	execPath := fs.String("exec-log", defaultExec, "independent backend execution log path")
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
	// Print chronologically (oldest top -> newest bottom) so --follow appends naturally.
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		printRow(it)
		seen[it.RequestID] = true
	}
	if !*follow {
		return nil
	}
	if len(items) == 0 {
		fmt.Println("(waiting for ScopeLock activity... press Ctrl+C to quit)")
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
	root, _ := resolveWorkspaceRoot()
	defaultSecret := filepath.Join("secrets", "approval.secret")
	if root != "" {
		defaultSecret = filepath.Join(root, "secrets", "approval.secret")
	}

	fs := flag.NewFlagSet("mission", flag.ExitOnError)
	label := fs.String("label", "CLI Mission", "human-readable mission label")
	targetsCSV := fs.String("targets", "", "comma-separated target IPs or CIDRs, e.g. 192.168.56.0/24")
	portsCSV := fs.String("ports", "", "comma-separated TCP ports, e.g. 80,443")
	artifactsCSV := fs.String("artifacts", "", "comma-separated artifact IDs, e.g. web-access-01")
	ttl := fs.Int("ttl", 1800, "mission lifetime in seconds")
	approvalURL := fs.String("approval-url", "http://"+defaultApprovalAddr, "trusted approval server URL")
	secretFile := fs.String("operator-secret-file", defaultSecret, "operator approval secret file")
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
	if (len(targets) > 0) != (len(ports) > 0) {
		return errors.New("--targets and --ports must be provided together for scan_tcp")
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
		var ae struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &ae) == nil && ae.Error != "" {
			return errors.New(ae.Error)
		}
		return fmt.Errorf("approval server returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var prop approval.Proposal
	if err := json.Unmarshal(body, &prop); err != nil {
		return err
	}
	fmt.Printf("Active Mission armed -> capability_id=%s targets=%v ports=%v artifacts=%v ttl=%ds (previous mission auto-revoked)\n",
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

func isBackendReady(url string) bool {
	c := &http.Client{Timeout: 1 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return false
	}
	resp.Body.Close()
	// Protected mock-tool-server rejects unauthenticated GET /mcp with 401.
	return resp.StatusCode == http.StatusUnauthorized
}

func waitBackendReady(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if isBackendReady(url) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for backend %s", url)
}

func waitWithProc(p *managedProc, ready func() bool, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ready() {
			return nil
		}
		select {
		case err := <-p.done:
			return fmt.Errorf("%s exited during startup (%v):\n%s", p.name, err, tailLog(p.logPath, 15))
		case <-time.After(120 * time.Millisecond):
		}
	}
	return fmt.Errorf("timeout waiting for %s to become ready:\n%s", p.name, tailLog(p.logPath, 15))
}
