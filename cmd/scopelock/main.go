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
//   - Native approvals trust the OpenCode runtime and plugin. Only the
//     approval service receives the host UI file flag. The gateway reads
//     its separate adapter credential from SCOPELOCK_HOME.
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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/auth"
)

type addresses struct {
	backend, control, gateway, approval string
}

const defaultGatewayPort = "8090"

func readDotEnv(root string) (map[string]string, error) {
	values := make(map[string]string)
	if root == "" {
		return values, nil
	}
	f, err := os.Open(filepath.Join(root, ".env"))
	if errors.Is(err, os.ErrNotExist) {
		return values, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		values[strings.TrimSpace(key)] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read .env: %w", err)
	}
	return values, nil
}

func resolveAddresses(root string) (addresses, error) {
	values, err := readDotEnv(root)
	if err != nil {
		return addresses{}, err
	}
	var a addresses
	seen := make(map[uint64]string)
	for _, setting := range []struct {
		key, fallback string
		dest          *string
	}{
		{"SCOPELOCK_BACKEND_PORT", "9000", &a.backend},
		{"SCOPELOCK_MOCK_CONTROL_PORT", "9001", &a.control},
		{"SCOPELOCK_GATEWAY_PORT", defaultGatewayPort, &a.gateway},
		{"SCOPELOCK_APPROVAL_PORT", "8095", &a.approval},
	} {
		value, ok := os.LookupEnv(setting.key)
		if !ok {
			value, ok = values[setting.key]
			if !ok {
				value = setting.fallback
			}
		}
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return addresses{}, fmt.Errorf("%s must be a port in 1..65535, got %q", setting.key, value)
		}
		if other, exists := seen[port]; exists {
			return addresses{}, fmt.Errorf("%s and %s both use port %d; choose distinct ports", other, setting.key, port)
		}
		seen[port] = setting.key
		*setting.dest = fmt.Sprintf("127.0.0.1:%d", port)
	}
	return a, nil
}

func checkOpenCodeURLs(root, gateway string) error {
	data, err := os.ReadFile(filepath.Join(root, "opencode.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read opencode.json: %w", err)
	}
	var config struct {
		MCP struct {
			Servers map[string]struct{ URL string }
		}
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("parse opencode.json: %w", err)
	}
	_, hasOrch := config.MCP.Servers["scopelock_orch"]
	_, hasWorker := config.MCP.Servers["scopelock_tools"]
	if (!hasOrch && !hasWorker) || gateway == "127.0.0.1:"+defaultGatewayPort {
		return nil
	}
	orch := "http://" + gateway + "/orchestrator/mcp"
	worker := "http://" + gateway + "/worker/mcp"
	if config.MCP.Servers["scopelock_orch"].URL == orch && config.MCP.Servers["scopelock_tools"].URL == worker {
		return nil
	}
	return fmt.Errorf("update both URLs in opencode.json for SCOPELOCK_GATEWAY_PORT: scopelock_orch = %s, scopelock_tools = %s", orch, worker)
}

// stopGracePeriod is how long stack.stop waits after SIGTERM before force-killing
// remaining children. A variable so tests can shorten it.
var stopGracePeriod = 3 * time.Second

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
	var a addresses
	var err error
	switch cmd {
	case "up", "start", "status", "mission", "missions", "login", "stop":
		// Remote operator commands can run outside a workspace.
		root, _ := resolveWorkspaceRoot()
		a, err = resolveAddresses(root)
		if err != nil {
			fmt.Fprintln(os.Stderr, "scopelock:", err)
			os.Exit(1)
		}
	case "opencode", "run":
		if !wantsOpenCodeHelp(args) {
			root, _ := resolveWorkspaceRoot()
			a, err = resolveAddresses(root)
			if err != nil {
				fmt.Fprintln(os.Stderr, "scopelock:", err)
				os.Exit(1)
			}
		}
	}
	switch cmd {
	case "up", "start":
		err = a.cmdUp(args)
	case "opencode", "run":
		err = a.cmdOpenCode(args)
	case "status":
		err = a.cmdStatus()
	case "logs":
		err = cmdLogs(args)
	case "mission":
		err = a.cmdMission(args)
	case "missions":
		err = a.cmdMissions(args)
	case "login":
		err = a.cmdLogin(args)
	case "stop":
		err = a.cmdStop()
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
		fmt.Fprintf(os.Stderr, "scopelock: unknown command %q (see the list below)\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		// A wrapped tool (scopelock-admin, scopelock-demo, opencode) already
		// printed its own error; just propagate its exit code.
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "scopelock %s: %v\n", cmd, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`ScopeLock MCP — unified CLI launcher

Usage:
  scopelock up [--static] [--no-browser] [--fresh]
      Auto-bootstrap keys/secrets/pins and run backend, trusted
      approval console, and MCP gateway. Ctrl+C stops all.
      Pass --fresh to clear previous demo logs/proposals (keeps secrets
      and the revocation list, so revoked capabilities stay revoked).

  scopelock opencode [-- ...opencode args]
      Launch OpenCode in --standalone mode wired to ScopeLock Flow (/adapter/v1)
      without placing secrets in OpenCode's environment. Auto-starts ScopeLock
      services if not running and stops them cleanly when OpenCode exits.

  scopelock stop
      Cleanly stop services started by "scopelock up" or "scopelock opencode"
      (from any terminal).

  scopelock status
      Check health of the running backend, approval console, and gateway.

  scopelock login [--no-browser]
      Open Mission Control with a fresh single-use login link (use this if
      the startup link was already used, expired, or the browser never opened).

  scopelock logs [-n 20] [--follow]
      Show the plain-English chronological activity timeline correlating
      gateway decisions with independent backend execution records.

  scopelock mission --targets 192.168.56.0/24 --ports 80,443 [--artifacts ...] [--ttl 1800]
      Arm a signed Active Mission Biscuit directly from the terminal (no
      browser needed; auto-revokes any superseded mission).

  scopelock missions [--all] [--json] [--approval-url URL] [--operator-secret-file PATH]
      List active missions/grants and their capability IDs (pass --all to
      include pending, denied, expired, and revoked records, or --json for
      raw JSON).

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

// managedProc is one supervised child process. exited is closed exactly once
// when the process has been reaped, so any number of goroutines (the crash
// monitor in cmdUp AND stack.stop) can wait on it safely. waitErr is valid
// only after exited is closed.
type managedProc struct {
	name    string
	cmd     *exec.Cmd
	logPath string
	exited  chan struct{}
	waitErr error
}

// launchManaged starts cmd and reaps it in the background.
func launchManaged(name string, cmd *exec.Cmd, logPath string) (*managedProc, error) {
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	mp := &managedProc{name: name, cmd: cmd, logPath: logPath, exited: make(chan struct{})}
	go func() {
		mp.waitErr = cmd.Wait()
		close(mp.exited)
	}()
	return mp, nil
}

// watchCrashes reports the first managed process that exits on its own.
// It never consumes anything stop() depends on.
func (s *stack) watchCrashes() <-chan string {
	crashCh := make(chan string, len(s.procs))
	for _, p := range s.procs {
		go func() {
			<-p.exited
			crashCh <- fmt.Sprintf("%s exited unexpectedly (%v)\n%s", p.name, p.waitErr, tailLog(p.logPath, 15))
		}()
	}
	return crashCh
}

type stack struct {
	root        string
	pidFile     string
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
	// One shared grace period for all children; after it expires, every
	// remaining child is force-killed. Waiting on the closed-once exited
	// channel can never block forever once the process is dead.
	grace := time.NewTimer(stopGracePeriod)
	defer grace.Stop()
	expired := false
	for _, p := range s.procs {
		if p == nil || p.exited == nil {
			continue
		}
		if !expired {
			select {
			case <-p.exited:
				continue
			case <-grace.C:
				expired = true
			}
		}
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		<-p.exited
	}
	if s.pipeW != nil {
		_ = s.pipeW.Close()
	}
	s.removePIDFile()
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

// Keep native and legacy launch flags separate. In particular the gateway
// must never receive the UI credential, even as a command-line argument.
func hostFlags(home string) (gateway, approval []string) {
	if home == "" {
		return []string{"--implicit-worker-grant"}, nil
	}
	return []string{"--host-adapter"}, []string{"--host-ui-secret", filepath.Join(home, "host-ui.secret")}
}

func (a addresses) startStack(root string, staticMode, openBrowser, quiet, fresh bool, hostHome string) (*stack, error) {
	if err := ensureBootstrapped(root); err != nil {
		return nil, err
	}

	ports := []string{a.backend, a.control, a.gateway}
	if !staticMode {
		ports = append(ports, a.approval)
	}
	if err := checkPortsAvailable(ports); err != nil {
		return nil, err
	}

	if fresh {
		for _, p := range []string{
			filepath.Join(root, "audit.log"),
			filepath.Join(root, "state", "backend-exec.jsonl"),
			filepath.Join(root, "state", "proposals.json"),
			// state/revoked.json is deliberately KEPT: deleting it would make
			// previously revoked, still-unexpired capabilities valid again.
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
		if name == "scopelock-gateway" && hostHome != "" {
			cmd.Env = append(cmd.Env, "SCOPELOCK_HOME="+hostHome)
		}
		mp, err := launchManaged(name, cmd, logPath)
		if err != nil {
			return nil, err
		}
		st.procs = append(st.procs, mp)
		return mp, nil
	}

	// 1. Start mock-tool-server with independent correlated execution log.
	mockLog, mockLogPath, err := openLog("mock-tool-server.log")
	if err != nil {
		return fail(err)
	}
	mockCmd := exec.Command(mockBin,
		"--listen", a.backend,
		"--control-listen", a.control,
		"--secret-file", filepath.Join(root, "secrets", "backend.secret"),
		"--exec-log", filepath.Join(root, "state", "backend-exec.jsonl"),
	)
	mockCmd.Stdout = mockLog
	mockCmd.Stderr = mockLog
	mockProc, err := startProc("mock-tool-server", mockCmd, mockLogPath)
	if err != nil {
		return fail(err)
	}
	if err := waitWithProc(mockProc, func() bool { return isBackendReady("http://" + a.backend + "/mcp") }, 6*time.Second); err != nil {
		return fail(err)
	}

	// 2. Start scopelock-approval (dynamic mode) OR issue static task.cap.
	gwArgs := []string{
		"--listen", a.gateway,
		"--upstream", "http://" + a.backend + "/mcp",
		"--issuer-pub", filepath.Join(root, "secrets", "issuer.pub"),
		"--pins", filepath.Join(root, "state", "contracts.pinned.json"),
		"--orch-token-file", filepath.Join(root, "secrets", "orch.secret"),
		"--worker-token-file", filepath.Join(root, "secrets", "worker.secret"),
		"--backend-secret-file", filepath.Join(root, "secrets", "backend.secret"),
		"--revocations", filepath.Join(root, "state", "revoked.json"),
		"--sessions", filepath.Join(root, "state", "sessions.json"),
		"--audit-log", filepath.Join(root, "audit.log"),
	}

	gatewayFlags, approvalFlags := hostFlags(hostHome)
	gwArgs = append(gwArgs, gatewayFlags...)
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
			"--listen", a.approval,
			"--key", filepath.Join(root, "secrets", "issuer.key"),
			"--ceiling", filepath.Join(root, "configs", "root-policy.json"),
			"--state", filepath.Join(root, "state", "proposals.json"),
			"--revocations", filepath.Join(root, "state", "revoked.json"),
			"--audit-log", filepath.Join(root, "audit.log"),
			"--exec-log", filepath.Join(root, "state", "backend-exec.jsonl"),
			"--gateway-secret-file", filepath.Join(root, "secrets", "gateway-approval.secret"),
			"--operator-secret-file", filepath.Join(root, "secrets", "approval.secret"),
		}
		appArgs = append(appArgs, approvalFlags...)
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
		if err := waitWithProc(appProc, func() bool { return isHealthy("http://" + a.approval + "/healthz") }, 8*time.Second); err != nil {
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
			"--approval-url", "http://"+a.approval,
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
	if err := waitWithProc(gwProc, func() bool { return isHealthy("http://" + a.gateway + "/healthz") }, 8*time.Second); err != nil {
		return fail(err)
	}
	st.writePIDFile(filepath.Join(root, "state", "scopelock.pid"))
	return st, nil
}

func (a addresses) printBanner(st *stack) {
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
			fmt.Printf("  Mission Control  : http://%s  (auto-opened unlocked in browser)\n", a.approval)
		} else if st.magicURL != "" {
			fmt.Printf("  Auto-Login URL   : %s  (single-use, expires in 2m)\n", st.magicURL)
		} else {
			fmt.Printf("  Mission Control  : http://%s\n", a.approval)
		}
		if st.operatorPIN != "" {
			fmt.Printf("  Fallback PIN     : %s   (5-try lockout; NEVER give to AI)\n", st.operatorPIN)
		}
	}
	fmt.Printf("  MCP Gateway      : http://%s\n", a.gateway)
	fmt.Printf("  Plain Logs CLI   : ./bin/scopelock logs --follow\n")
	if st.dynamicMode {
		fmt.Printf("  Re-open Console  : ./bin/scopelock login   (fresh single-use link)\n")
	}
	fmt.Printf("  Arm Mission CLI  : ./bin/scopelock mission --targets 192.168.56.0/24 --ports 80,443\n")
	fmt.Println("----------------------------------------------------------------")
	fmt.Println("  Next: open a second terminal and run:  ./bin/scopelock opencode")
	fmt.Println("  Press Ctrl+C here (or run: ./bin/scopelock stop) to stop all services.")
	fmt.Println("================================================================")
	fmt.Println("")
}

func (a addresses) cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	staticMode := fs.Bool("static", false, "run in static pre-issued task.cap mode instead of dynamic approval")
	noBrowser := fs.Bool("no-browser", false, "do not auto-open the unlocked Mission Control dashboard at startup")
	fresh := fs.Bool("fresh", false, "clear old audit.log, backend-exec.jsonl, and proposals.json before starting (revocations are kept)")
	_ = fs.Parse(args)

	root, err := resolveWorkspaceRoot()
	if err != nil {
		return err
	}

	st, err := a.startStack(root, *staticMode, !*noBrowser, false, *fresh, "")
	if err != nil {
		return err
	}
	defer st.stop()

	a.printBanner(st)

	// Monitor both OS signals and unexpected child crashes.
	crashCh := st.watchCrashes()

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

func wantsOpenCodeHelp(args []string) bool {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	for _, a := range args {
		if a == "--help" || a == "-h" || a == "--version" || a == "-v" {
			return true
		}
	}
	return false
}

func openCodeUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: scopelock opencode [-- ...opencode args]

Launch OpenCode in --standalone mode wired to ScopeLock Flow (/adapter/v1).
Auto-starts the backend, Mission Control, and gateway (with --host-adapter)
if not already running, and stops them when OpenCode exits. No ScopeLock
secrets are placed in OpenCode's environment.

Environment overrides:
  SCOPELOCK_HOME           Host secrets directory (default ~/.config/scopelock)
  SCOPELOCK_GATEWAY_PORT   Gateway port (default 8090)
  SCOPELOCK_APPROVAL_PORT  Mission Control port (default 8095)
  SCOPELOCK_BACKEND_PORT   Protected backend port (default 9000)

Examples:
  scopelock opencode
  scopelock opencode -- --model scripted/mock-a

For OpenCode's own flags and version, run "opencode --help" or "opencode --version".`)
}

func checkHostAdapter(gatewayAddr, adapterSecret string) error {
	req, err := http.NewRequest(http.MethodGet, "http://"+gatewayAddr+"/adapter/v1/tools", nil)
	if err != nil {
		return err
	}
	if adapterSecret != "" {
		req.Header.Set("Authorization", "Bearer "+adapterSecret)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("check host adapter at http://%s/adapter/v1/tools: %w", gatewayAddr, err)
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return fmt.Errorf("gateway at http://%s is running without the host adapter (/adapter/v1/tools returned 404); stop it (for example \"scopelock stop\") and re-run \"scopelock opencode\"", gatewayAddr)
	case http.StatusUnauthorized:
		return fmt.Errorf("gateway at http://%s rejected the host adapter secret from SCOPELOCK_HOME (/adapter/v1/tools returned 401); restart the gateway with the same SCOPELOCK_HOME", gatewayAddr)
	default:
		return nil
	}
}

func (a addresses) cmdOpenCode(args []string) error {
	return a.runOpenCode(args, os.Stdout)
}

func (a addresses) runOpenCode(args []string, out io.Writer) error {
	if wantsOpenCodeHelp(args) {
		openCodeUsage(out)
		return nil
	}
	root, err := resolveWorkspaceRoot()
	if err != nil {
		return err
	}

	if err := checkOpenCodeURLs(root, a.gateway); err != nil {
		return err
	}
	ocBin, err := exec.LookPath("opencode")
	if err != nil {
		return errors.New("opencode binary not found on PATH")
	}
	home, err := auth.HostHome()
	if err != nil {
		return err
	}
	adapterSecret, err := auth.EnsureHostSecret(filepath.Join(home, "adapter.secret"))
	if err != nil {
		return err
	}
	uiSecret, err := auth.EnsureHostSecret(filepath.Join(home, "host-ui.secret"))
	if err != nil {
		return err
	}
	if adapterSecret == uiSecret {
		return errors.New("adapter and host UI secrets must be distinct")
	}
	var managed *stack
	if !isHealthy("http://" + a.gateway + "/healthz") {
		fmt.Fprintf(out, "[scopelock] Starting backend (%s), Mission Control (%s), and gateway (%s)...\n", a.backend, a.approval, a.gateway)
		st, err := a.startStack(root, false, true, true, false, home)
		if err != nil {
			return err
		}
		managed = st
		defer func() {
			fmt.Fprintln(out, "\n[scopelock] Stopping managed ScopeLock services...")
			managed.stop()
		}()
		fmt.Fprintf(out, "  Mission Control  : http://%s  (opening unlocked in browser)\n", a.approval)
		fmt.Fprintln(out, "  Browser didn't open, or you closed the tab? In another terminal run:  ./bin/scopelock login")
	} else if err := checkHostAdapter(a.gateway, adapterSecret); err != nil {
		return err
	}

	ocArgs := buildOpenCodeArgs(args)
	env := filteredEnvForOpenCode(os.Environ(), home, a)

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

func envLookup(base []string, key string) (string, bool) {
	prefix := key + "="
	var val string
	var found bool
	for _, kv := range base {
		if strings.HasPrefix(kv, prefix) {
			val = kv[len(prefix):]
			found = true
		}
	}
	return val, found
}

// filteredEnvForOpenCode strips every SCOPELOCK_* variable from the caller's
// environment and injects only non-secret Flow configuration (SCOPELOCK_HOME,
// SCOPELOCK_ADAPTER_URL, SCOPELOCK_APPROVAL_URL). Caller-supplied
// SCOPELOCK_ADAPTER_URL / SCOPELOCK_APPROVAL_URL are preserved if non-empty.
// No ScopeLock secret or bearer token is ever placed in OpenCode's environment.
func filteredEnvForOpenCode(base []string, home string, a addresses) []string {
	out := strippedScopeLockEnv(base)
	if home != "" {
		out = append(out, "SCOPELOCK_HOME="+home)
	}
	if v, ok := envLookup(base, "SCOPELOCK_ADAPTER_URL"); ok && strings.TrimSpace(v) != "" {
		out = append(out, "SCOPELOCK_ADAPTER_URL="+v)
	} else if a.gateway != "" {
		out = append(out, "SCOPELOCK_ADAPTER_URL=http://"+a.gateway)
	}
	if v, ok := envLookup(base, "SCOPELOCK_APPROVAL_URL"); ok && strings.TrimSpace(v) != "" {
		out = append(out, "SCOPELOCK_APPROVAL_URL="+v)
	} else if a.approval != "" {
		out = append(out, "SCOPELOCK_APPROVAL_URL=http://"+a.approval)
	}
	return out
}

func (a addresses) cmdStatus() error {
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
	check("MCP Gateway", "http://"+a.gateway+"/healthz")
	check("Mission Control", "http://"+a.approval+"/healthz")
	if isBackendReady("http://" + a.backend + "/mcp") {
		fmt.Printf("  %-22s UP   (http://%s/mcp, auth-protected)\n", "Protected Backend", a.backend)
	} else {
		allUp = false
		fmt.Printf("  %-22s DOWN (http://%s/mcp)\n", "Protected Backend", a.backend)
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

func defaultOperatorSecretPath() string {
	if root, err := resolveWorkspaceRoot(); err == nil && root != "" {
		return filepath.Join(root, "secrets", "approval.secret")
	}
	return filepath.Join("secrets", "approval.secret")
}

func (a addresses) cmdMission(args []string) error {
	defaultSecret := defaultOperatorSecretPath()

	fs := flag.NewFlagSet("mission", flag.ExitOnError)
	label := fs.String("label", "CLI Mission", "human-readable mission label")
	targetsCSV := fs.String("targets", "", "comma-separated target IPs or CIDRs, e.g. 192.168.56.0/24")
	portsCSV := fs.String("ports", "", "comma-separated TCP ports, e.g. 80,443")
	artifactsCSV := fs.String("artifacts", "", "comma-separated artifact IDs, e.g. web-access-01")
	ttl := fs.Int("ttl", 1800, "mission lifetime in seconds")
	approvalURL := fs.String("approval-url", "http://"+a.approval, "trusted approval server URL")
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
	body, err := operatorPOST(*approvalURL, *secretFile, "/operator/mission", payload)
	if err != nil {
		return err
	}
	var prop approval.Proposal
	if err := json.Unmarshal(body, &prop); err != nil {
		return err
	}
	fmt.Printf("Active Mission armed -> capability_id=%s targets=%v ports=%v artifacts=%v ttl=%ds (previous mission auto-revoked)\n",
		prop.CapabilityID, prop.ApprovedScope.Targets, prop.ApprovedScope.Ports, prop.ApprovedScope.ArtifactIDs, prop.ApprovedScope.TTLSeconds)
	return nil
}

func (a addresses) cmdMissions(args []string) error {
	err := a.runMissions(args, os.Stdout, time.Now())
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func (a addresses) runMissions(args []string, out io.Writer, now time.Time) error {
	fs := flag.NewFlagSet("missions", flag.ContinueOnError)
	showAll := fs.Bool("all", false, "include pending, denied, expired, and revoked records")
	asJSON := fs.Bool("json", false, "print the raw JSON response from the approval server")
	approvalURL := fs.String("approval-url", "http://"+a.approval, "trusted approval server URL")
	secretFile := fs.String("operator-secret-file", defaultOperatorSecretPath(), "operator approval secret file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	body, err := operatorRequest(http.MethodGet, *approvalURL, *secretFile, "/operator/proposals", nil)
	if err != nil {
		return err
	}
	if *asJSON {
		if _, err := out.Write(body); err != nil {
			return err
		}
		if len(body) > 0 && body[len(body)-1] != '\n' {
			_, err = out.Write([]byte{'\n'})
			return err
		}
		return nil
	}
	var resp approval.OperatorListResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("decode approval server response: %w", err)
	}
	return renderMissions(out, resp, *showAll, now)
}

func renderMissions(w io.Writer, resp approval.OperatorListResponse, showAll bool, now time.Time) error {
	proposals := make([]approval.OperatorProposalView, 0, len(resp.Proposals)+1)
	foundActive := false
	for _, p := range resp.Proposals {
		if resp.ActiveMission.Active && resp.ActiveMission.CapabilityID != "" && p.CapabilityID == resp.ActiveMission.CapabilityID {
			p.IsActiveMission = true
			foundActive = true
		}
		proposals = append(proposals, p)
	}
	if resp.ActiveMission.Active && resp.ActiveMission.CapabilityID != "" && !foundActive {
		scopeCopy := resp.ActiveMission.Scope
		exp := now.Add(time.Duration(resp.ActiveMission.RemainingSeconds) * time.Second)
		proposals = append([]approval.OperatorProposalView{{
			Proposal: approval.Proposal{
				Status:              approval.StatusConsumed,
				ContextID:           resp.ActiveMission.ContextID,
				CapabilityID:        resp.ActiveMission.CapabilityID,
				ApprovedScope:       &scopeCopy,
				CapabilityExpiresAt: &exp,
				TaskSummary:         "Active Mission",
			},
			CapabilityRemainingSeconds: resp.ActiveMission.RemainingSeconds,
			IsActiveMission:            true,
		}}, proposals...)
	}

	rows := make([]approval.OperatorProposalView, 0, len(proposals))
	for _, p := range proposals {
		if showAll || isActiveGrant(p, now) {
			rows = append(rows, p)
		}
	}
	if len(rows) == 0 {
		if showAll {
			_, err := fmt.Fprintln(w, "No missions or proposals found.")
			return err
		}
		_, err := fmt.Fprintln(w, "No active missions.")
		return err
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tCAPABILITY ID\tCONTEXT\tSCOPE\tEXPIRES\tLABEL/TASK")
	for _, p := range rows {
		status := formatMissionStatus(p, now)
		capID := p.CapabilityID
		if capID == "" {
			capID = "-"
		}
		ctxID := p.ContextID
		if ctxID == "" {
			ctxID = "-"
		}
		sc := p.ProposedScope
		if p.ApprovedScope != nil {
			sc = *p.ApprovedScope
		}
		scopeStr := formatCompactScope(sc)
		expiresStr := formatMissionExpiry(p, now)
		label := sanitizeTableCell(p.TaskSummary, 60)
		if label == "" {
			label = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", status, capID, ctxID, scopeStr, expiresStr, label)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, "\nrevoke with: scopelock revoke --id <capability-id>")
	return err
}

func isProposalExpired(p approval.OperatorProposalView, now time.Time) bool {
	if p.Status == approval.StatusExpired || p.CapabilityExpired {
		return true
	}
	if p.CapabilityExpiresAt != nil && !now.Before(*p.CapabilityExpiresAt) {
		return true
	}
	return false
}

func isActiveGrant(p approval.OperatorProposalView, now time.Time) bool {
	if p.Status != approval.StatusApproved && p.Status != approval.StatusConsumed {
		return false
	}
	if p.Revoked || isProposalExpired(p, now) {
		return false
	}
	return true
}

func formatMissionStatus(p approval.OperatorProposalView, now time.Time) string {
	switch {
	case p.Revoked:
		return "REVOKED"
	case p.Status == approval.StatusDenied:
		return "DENIED"
	case isProposalExpired(p, now):
		return "EXPIRED"
	case p.Status == approval.StatusPending:
		return "PENDING"
	case p.IsActiveMission:
		return "ACTIVE (mission)"
	case p.Status == approval.StatusApproved || p.Status == approval.StatusConsumed:
		return "APPROVED"
	default:
		if p.Status == "" {
			return "-"
		}
		return strings.ToUpper(p.Status)
	}
}

func formatCompactScope(sc approval.CanonicalScope) string {
	var parts []string
	if len(sc.Targets) > 0 {
		parts = append(parts, strings.Join(sc.Targets, ","))
	}
	if len(sc.Ports) > 0 {
		ps := make([]string, len(sc.Ports))
		for i, port := range sc.Ports {
			ps[i] = strconv.Itoa(port)
		}
		parts = append(parts, "ports="+strings.Join(ps, ","))
	}
	if len(sc.ArtifactIDs) > 0 {
		parts = append(parts, "artifacts="+strings.Join(sc.ArtifactIDs, ","))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func formatMissionExpiry(p approval.OperatorProposalView, now time.Time) string {
	var exp time.Time
	var isCap bool
	switch {
	case p.CapabilityExpiresAt != nil && !p.CapabilityExpiresAt.IsZero():
		exp = *p.CapabilityExpiresAt
		isCap = true
	case p.Status == approval.StatusDenied:
		return "-"
	case !p.ExpiresAt.IsZero():
		exp = p.ExpiresAt
	default:
		return "-"
	}
	expLocal := exp.Local()
	nowLocal := now.Local()
	timeFmt := "2006-01-02 15:04:05"
	if expLocal.Year() == nowLocal.Year() && expLocal.YearDay() == nowLocal.YearDay() {
		timeFmt = "15:04:05"
	}
	timeStr := expLocal.Format(timeFmt)

	expired := (isCap && p.CapabilityExpired) || p.Status == approval.StatusExpired || !now.Before(exp)
	if expired {
		return timeStr + " (expired)"
	}
	return fmt.Sprintf("%s (%s)", timeStr, formatRelativeDuration(exp.Sub(now)))
}

func formatRelativeDuration(d time.Duration) string {
	if d <= 0 {
		return "expired"
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		sec := int(d / time.Second)
		if sec < 1 {
			sec = 1
		}
		return fmt.Sprintf("in %ds", sec)
	}
	if d < time.Hour {
		return fmt.Sprintf("in %dm", int(d/time.Minute))
	}
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	if m == 0 {
		return fmt.Sprintf("in %dh", h)
	}
	return fmt.Sprintf("in %dh%dm", h, m)
}

func sanitizeTableCell(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if maxRunes > 3 {
		runes := []rune(s)
		if len(runes) > maxRunes {
			return string(runes[:maxRunes-3]) + "..."
		}
	}
	return s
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
		case <-p.exited:
			return fmt.Errorf("%s exited during startup (%v):\n%s", p.name, p.waitErr, tailLog(p.logPath, 15))
		case <-time.After(120 * time.Millisecond):
		}
	}
	return fmt.Errorf("timeout waiting for %s to become ready:\n%s", p.name, tailLog(p.logPath, 15))
}

// writePIDFile records the launcher's PID so "scopelock stop" can shut the
// stack down from another terminal. Best effort: failure only disables stop.
func (s *stack) writePIDFile(path string) {
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err == nil {
		s.pidFile = path
	}
}

// removePIDFile deletes the PID file only if it still names this process.
func (s *stack) removePIDFile() {
	if s.pidFile == "" {
		return
	}
	if pid, err := readPIDFile(s.pidFile); err == nil && pid == os.Getpid() {
		_ = os.Remove(s.pidFile)
	}
	s.pidFile = ""
}

func readPIDFile(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("malformed pid file %s", path)
	}
	return pid, nil
}

// processAlive reports whether pid exists. On Linux it also checks the
// process is a scopelock launcher, so a stale file whose PID was reused by an
// unrelated program is never signalled.
func processAlive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil || p.Signal(syscall.Signal(0)) != nil {
		return false
	}
	if cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		argv0, _, _ := bytes.Cut(cmdline, []byte{0})
		return filepath.Base(string(argv0)) == "scopelock"
	}
	return true
}

func (a addresses) cmdStop() error {
	root, err := resolveWorkspaceRoot()
	if err != nil {
		return err
	}
	pidPath := filepath.Join(root, "state", "scopelock.pid")
	pid, err := readPIDFile(pidPath)
	if err != nil || !processAlive(pid) {
		if err == nil {
			_ = os.Remove(pidPath) // stale
		}
		if isHealthy("http://"+a.gateway+"/healthz") || isHealthy("http://"+a.approval+"/healthz") {
			return errors.New("ScopeLock services are running but were not started by \"scopelock up\"/\"scopelock opencode\" (e.g. \"make run\"); stop them in their own terminal")
		}
		fmt.Println("ScopeLock is not running.")
		return nil
	}
	p, _ := os.FindProcess(pid)
	if err := p.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal launcher (pid %d): %w", pid, err)
	}
	fmt.Printf("Stopping ScopeLock (launcher pid %d)...\n", pid)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !processAlive(pid) {
			fmt.Println("All ScopeLock services stopped.")
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("launcher pid %d did not exit within 10s", pid)
}

func (a addresses) cmdLogin(args []string) error {
	defaultSecret := defaultOperatorSecretPath()
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	noBrowser := fs.Bool("no-browser", false, "print the link instead of opening the browser")
	approvalURL := fs.String("approval-url", "http://"+a.approval, "trusted approval server URL")
	secretFile := fs.String("operator-secret-file", defaultSecret, "operator approval secret file")
	_ = fs.Parse(args)

	body, err := operatorPOST(*approvalURL, *secretFile, "/operator/magic-link", nil)
	if err != nil {
		return err
	}
	var ml approval.MagicLinkResponse
	if err := json.Unmarshal(body, &ml); err != nil {
		return err
	}
	expires := ml.ExpiresAt.Local().Format("15:04:05")
	if !*noBrowser && openBrowser(ml.URL) {
		fmt.Printf("Opened Mission Control in your browser (single-use link, valid until %s).\n", expires)
		return nil
	}
	fmt.Printf("Open this single-use link to unlock Mission Control (valid until %s):\n  %s\n", expires, ml.URL)
	return nil
}

// operatorRequest calls an operator-only approval endpoint using
// secrets/approval.secret and returns the response body, turning API errors
// into readable messages.
func operatorRequest(method, approvalURL, secretFile, path string, payload []byte) ([]byte, error) {
	rawSec, err := os.ReadFile(secretFile)
	if err != nil {
		return nil, fmt.Errorf("read %s (run \"scopelock setup\" first?): %w", secretFile, err)
	}
	secret := strings.TrimSpace(string(rawSec))
	if secret == "" {
		return nil, fmt.Errorf("%s is empty", secretFile)
	}
	var bodyReader io.Reader
	if len(payload) > 0 {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(method, strings.TrimRight(approvalURL, "/")+path, bodyReader)
	if err != nil {
		return nil, err
	}
	if len(payload) > 0 || method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to %s (is \"scopelock up\" running?): %w", approvalURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read response from %s: %w", approvalURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		var ae struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &ae) == nil && ae.Error != "" {
			if resp.StatusCode == http.StatusUnauthorized {
				return nil, fmt.Errorf("authentication failed (HTTP 401): %s (check %s)", ae.Error, secretFile)
			}
			return nil, errors.New(ae.Error)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("authentication failed (HTTP 401): check %s", secretFile)
		}
		return nil, fmt.Errorf("approval server returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

// operatorPOST calls a POST operator-only approval endpoint using
// secrets/approval.secret.
func operatorPOST(approvalURL, secretFile, path string, payload []byte) ([]byte, error) {
	return operatorRequest(http.MethodPost, approvalURL, secretFile, path, payload)
}

// openBrowser tries macOS, WSL2 (Windows host browser), and Linux desktop openers.
func openBrowser(url string) bool {
	candidates := [][]string{{"wslview", url}, {"explorer.exe", url}, {"xdg-open", url}}
	if runtime.GOOS == "darwin" {
		candidates = [][]string{{"open", url}}
	}
	for _, c := range candidates {
		if _, err := exec.LookPath(c[0]); err == nil && exec.Command(c[0], c[1:]...).Start() == nil {
			return true
		}
	}
	return false
}
