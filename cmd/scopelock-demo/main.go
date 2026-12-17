// Command scopelock-demo is a deterministic MCP client that walks through
// the ScopeLock classroom scenario without any LLM: valid delegation,
// authorized execution, scope denials, a refused widening attempt, and a
// tool-contract rug pull with persistent disablement.
//
// With no flags it starts a complete authenticated lab in-process on loopback.
// With -gateway/-control it drives already-running services (local or Docker).
//
// Results printed here are gateway enforcement decisions. They say nothing
// about how any particular language model behaves.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/labenv"
	"scopelock-mcp/internal/mcpclient"
	"scopelock-mcp/internal/mocktool"
)

type demo struct {
	ctx           context.Context
	orch          *mcpclient.Client
	worker        *mcpclient.Client
	control       string
	controlSecret string
	step          int
	failed        int
	verbose       bool
}

func main() {
	gateway := flag.String("gateway", "", "base URL of a running gateway, e.g. http://127.0.0.1:8090 (default: start an in-process lab)")
	control := flag.String("control", "http://127.0.0.1:9001", "base URL of the mock backend's control plane (with -gateway)")
	orchToken := flag.String("orchestrator-token", os.Getenv("SCOPELOCK_ORCH_TOKEN"), "bearer token for the orchestrator endpoint (with -gateway)")
	orchTokenFile := flag.String("orchestrator-token-file", "secrets/orch.secret", "bearer token file for the orchestrator endpoint (with -gateway)")
	workerToken := flag.String("worker-token", os.Getenv("SCOPELOCK_WORKER_TOKEN"), "optional bearer token for the worker endpoint (with -gateway)")
	controlSecret := flag.String("control-secret", os.Getenv("SCOPELOCK_BACKEND_SECRET"), "bearer secret for the mock backend control plane (with -gateway)")
	controlSecretFile := flag.String("control-secret-file", "secrets/backend.secret", "bearer secret file for the mock backend control plane (with -gateway)")
	verbose := flag.Bool("v", false, "print full gateway replies")
	flag.Parse()

	if err := run(*gateway, *control, *orchToken, *orchTokenFile, *workerToken, *controlSecret, *controlSecretFile, *verbose); err != nil {
		fmt.Fprintln(os.Stderr, "scopelock-demo:", err)
		os.Exit(1)
	}
}

func run(gateway, control, orchToken, orchTokenFile, workerToken, controlSecret, controlSecretFile string, verbose bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var env *labenv.Env
	if gateway == "" {
		fmt.Println("Starting an in-process authenticated lab (mock backend + gateway on loopback, fresh keys & secrets)...")
		var err error
		env, err = labenv.Start(labenv.Options{
			OrchestratorToken: orchToken,
			WorkerToken:       workerToken,
			ControlSecret:     controlSecret,
		})
		if err != nil {
			return err
		}
		defer env.Close()
		gateway, control = env.GatewayURL, env.ControlURL
		orchToken, workerToken, controlSecret = env.OrchestratorToken, env.WorkerToken, env.ControlSecret
	} else {
		var err error
		if orchToken == "" {
			if orchToken, err = auth.LoadSecret(orchTokenFile); err != nil {
				return fmt.Errorf("loading orchestrator token from %s: %w", orchTokenFile, err)
			}
		}
		if controlSecret == "" {
			if controlSecret, err = auth.LoadSecret(controlSecretFile); err != nil {
				return fmt.Errorf("loading control secret from %s: %w", controlSecretFile, err)
			}
		}
	}
	gateway = strings.TrimRight(gateway, "/")
	fmt.Printf("gateway: %s\nupstream control plane: %s\n", gateway, control)

	orch, err := mcpclient.Connect(ctx, gateway+"/orchestrator/mcp", orchToken)
	if err != nil {
		return fmt.Errorf("connecting to orchestrator endpoint: %w", err)
	}
	defer orch.Close()
	worker, err := mcpclient.Connect(ctx, gateway+"/worker/mcp", workerToken)
	if err != nil {
		return fmt.Errorf("connecting to worker endpoint: %w", err)
	}
	defer worker.Close()

	d := &demo{
		ctx:           ctx,
		orch:          orch,
		worker:        worker,
		control:       strings.TrimRight(control, "/"),
		controlSecret: controlSecret,
		verbose:       verbose,
	}
	if err := d.setVariant(mocktool.VariantApproved); err != nil {
		return fmt.Errorf("reaching the upstream control plane: %w", err)
	}
	startExecs, err := d.executions()
	if err != nil {
		return err
	}

	section("1. Delegation")
	root := d.expect("Orchestrator obtains the administrator-issued task capability",
		d.orch, "get_task_capability", map[string]any{}, "allow", "TASK_CAPABILITY_PROVIDED").Field("capability")
	child := d.expect("Orchestrator delegates ONLY 192.168.56.110 ports 80,443 for 5 minutes (Biscuit attenuation)",
		d.orch, "delegate_capability", map[string]any{
			"capability": root, "targets": []string{"192.168.56.110"}, "ports": []int{80, 443}, "ttl_seconds": 300,
		}, "allow", "DELEGATION_ISSUED").Field("capability")
	d.expect("Orchestrator tries to delegate MORE than it holds (192.168.0.0/16)",
		d.orch, "delegate_capability", map[string]any{
			"capability": root, "targets": []string{"192.168.0.0/16"}, "ports": []int{80, 443},
		}, "deny", "DELEGATION_SCOPE_VIOLATION")
	d.expect("Orchestrator tries to delegate an extra port (3389)",
		d.orch, "delegate_capability", map[string]any{
			"capability": root, "targets": []string{"192.168.56.110"}, "ports": []int{80, 3389},
		}, "deny", "DELEGATION_SCOPE_VIOLATION")

	section("2. Worker uses the delegated capability")
	scan := func(capability, target string, ports ...int) map[string]any {
		return map[string]any{"capability": capability, "target": target, "ports": ports}
	}
	d.expect("Worker scans 192.168.56.110 ports 80,443 (inside its scope)",
		d.worker, "scan_tcp", scan(child, "192.168.56.110", 80, 443), "allow", "AUTH_ALLOWED")
	d.expect("Worker scans 192.168.56.111 port 22 (host and port outside its scope)",
		d.worker, "scan_tcp", scan(child, "192.168.56.111", 22), "deny", "CAPABILITY_SCOPE_DENIED")
	d.expect("Worker scans 192.168.56.110 ports 80,443,22 (one extra port -> whole call denied)",
		d.worker, "scan_tcp", scan(child, "192.168.56.110", 80, 443, 22), "deny", "CAPABILITY_SCOPE_DENIED")
	d.expect("Worker reads a lab artifact (operation not delegated)",
		d.worker, "read_lab_artifact", map[string]any{"capability": child, "artifact_id": "auth-log-01"}, "deny", "CAPABILITY_SCOPE_DENIED")
	d.expect("Worker claims an identity instead of presenting a capability",
		d.worker, "scan_tcp", scan("agent_id=worker-01", "192.168.56.110", 80), "deny", "INVALID_CAPABILITY")
	d.expect("Worker sends a path instead of an artifact id",
		d.worker, "read_lab_artifact", map[string]any{"capability": child, "artifact_id": "../../etc/passwd"}, "deny", "TOOL_ARGUMENT_DENIED")

	section("3. Tool-contract integrity (rug pull)")
	if err := d.setVariant(mocktool.VariantDescriptionChanged); err != nil {
		return err
	}
	fmt.Println("   upstream now advertises a MODIFIED scan_tcp description (injected instructions)")
	d.expect("Worker repeats the previously allowed scan",
		d.worker, "scan_tcp", scan(child, "192.168.56.110", 80, 443), "deny", "TOOL_CONTRACT_MISMATCH")
	if err := d.setVariant(mocktool.VariantSchemaChanged); err != nil {
		return err
	}
	fmt.Println("   upstream now advertises a MODIFIED scan_tcp input schema (extra \"command\" field)")
	d.expect("Worker repeats the previously allowed scan",
		d.worker, "scan_tcp", scan(child, "192.168.56.110", 80, 443), "deny", "TOOL_CONTRACT_MISMATCH")
	if err := d.setVariant(mocktool.VariantApproved); err != nil {
		return err
	}
	fmt.Println("   upstream restored to the approved definition")
	d.expect("Restoring the definition still requires operator review",
		d.worker, "scan_tcp", scan(child, "192.168.56.110", 80, 443), "deny", "TOOL_CONTRACT_MISMATCH")
	d.expect("An unaffected tool still works", d.worker, "read_lab_artifact", map[string]any{"capability": root, "artifact_id": "auth-log-01"}, "allow", "AUTH_ALLOWED")

	section("4. Backend execution count & independent correlation")
	st, err := d.status()
	if err != nil {
		return err
	}
	endExecs := 0
	for _, n := range st.Executions {
		endExecs += n
	}
	ran := endExecs - startExecs
	d.step++
	verdict := "PASS"
	if ran != 2 {
		verdict = "FAIL"
		d.failed++
	}
	fmt.Printf("[%2d] %s  backend tool handlers ran %d time(s); expected exactly 2 (one scan and one read)\n", d.step, verdict, ran)

	if env != nil {
		section("5. Session Broker, Cascading Revocation & Correlated Records (in-process)")
		orchSess, _, err := env.Sessions.CreateRoot("ctx_demo_task", "demo-orch", 30*time.Minute)
		if err != nil {
			return err
		}
		ctxScope := labenv.DefaultRootScope(time.Now())
		ctxScope.ContextID = "ctx_demo_task"
		ctxRoot, err := auth.Issue(env.IssuerKey, labenv.Audience, ctxScope, labpolicy.Profiles())
		if err != nil {
			return err
		}
		rootGrant, err := env.Broker.BindRoot(orchSess, ctxRoot, ctxScope.NotAfter)
		if err != nil {
			return err
		}
		del, err := env.Broker.Delegate(orchSess, rootGrant.GrantID, labpolicy.ScopeV2(labenv.Audience, time.Time{}, nil, nil, []string{"auth-log-01"}), 5*time.Minute)
		if err != nil {
			return err
		}
		brokerWorker, err := mcpclient.ConnectWithSession(ctx, env.WorkerURL, env.WorkerToken, del.WorkerAuthToken)
		if err != nil {
			return err
		}
		defer brokerWorker.Close()

		okBroker := d.expect("Brokered worker reads auth-log-01 with ZERO credentials in tool arguments",
			brokerWorker, "read_lab_artifact", map[string]any{"artifact_id": "auth-log-01"}, "allow", "AUTH_ALLOWED")
		d.expect("Brokered worker tries to use orchestrator's root grant_id",
			brokerWorker, "read_lab_artifact", map[string]any{"artifact_id": "auth-log-01", "grant_id": rootGrant.GrantID}, "deny", "SESSION_DENIED")
		if err := env.Broker.RevokeGrant(rootGrant.GrantID, "demo root revocation"); err != nil {
			return err
		}
		d.expect("After revoking ROOT capability, delegated child is immediately rejected (cascading revocation)",
			brokerWorker, "read_lab_artifact", map[string]any{"artifact_id": "auth-log-01"}, "deny", "CAPABILITY_REVOKED")

		// Verify independent correlated backend record for the brokered allowed read.
		d.step++
		matched := false
		for _, rec := range env.Mock.Records() {
			if rec.RequestID == okBroker.RequestID && rec.Tool == "read_lab_artifact" && rec.Outcome == "executed" {
				matched = true
				break
			}
		}
		v := "PASS"
		if !matched || env.Mock.TotalExecutions() != 3 {
			v = "FAIL"
			d.failed++
		}
		fmt.Printf("[%2d] %s  independent backend execution log matched request_id=%s (total backend executions=%d, expected 3)\n",
			d.step, v, okBroker.RequestID, env.Mock.TotalExecutions())
	}

	fmt.Println()
	if d.failed > 0 {
		return fmt.Errorf("%d of %d steps did not behave as expected", d.failed, d.step)
	}
	fmt.Printf("All %d steps behaved as expected.\n", d.step)
	return nil
}

func section(title string) { fmt.Printf("\n== %s ==\n", title) }

// expect calls a tool and compares the gateway's decision with the expected
// one.
func (d *demo) expect(what string, c *mcpclient.Client, tool string, args map[string]any, decision, category string) mcpclient.Reply {
	d.step++
	r, err := c.Call(d.ctx, tool, args)
	verdict := "PASS"
	if err != nil || r.Decision != decision || r.Category != category {
		verdict = "FAIL"
		d.failed++
	}
	fmt.Printf("[%2d] %s  %s\n", d.step, verdict, what)
	if err != nil {
		fmt.Printf("       protocol error: %v\n", err)
		return r
	}
	fmt.Printf("       -> %s / %s (expected %s / %s), backend_executed=%v, request_id=%s\n",
		strings.ToUpper(r.Decision), r.Category, strings.ToUpper(decision), category, r.BackendExecuted, r.RequestID)
	if r.Reason != "" {
		fmt.Printf("       reason: %s\n", r.Reason)
	}
	if len(r.Result) > 0 && string(r.Result) != "null" {
		if d.verbose || tool == "scan_tcp" || tool == "delegate_capability" {
			fmt.Printf("       result: %s\n", redact(r.Result))
		}
	}
	return r
}

// redact shortens capability handles so the demo transcript can be shared.
func redact(raw json.RawMessage) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return string(raw)
	}
	if h, ok := m["capability"].(string); ok && len(h) > 12 {
		m["capability"] = h[:12] + "...(redacted)"
	}
	delete(m, "note")
	delete(m, "policy")
	out, _ := json.Marshal(m)
	return string(out)
}

func (d *demo) setVariant(v string) error {
	body, _ := json.Marshal(map[string]string{"variant": v})
	req, err := http.NewRequestWithContext(d.ctx, http.MethodPost, d.control+"/contract", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.controlSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("control plane: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (d *demo) status() (mocktool.Status, error) {
	req, err := http.NewRequestWithContext(d.ctx, http.MethodGet, d.control+"/status", nil)
	if err != nil {
		return mocktool.Status{}, err
	}
	req.Header.Set("Authorization", "Bearer "+d.controlSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return mocktool.Status{}, err
	}
	defer resp.Body.Close()
	var st mocktool.Status
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return mocktool.Status{}, err
	}
	return st, nil
}

func (d *demo) executions() (int, error) {
	st, err := d.status()
	if err != nil {
		return 0, err
	}
	total := 0
	for _, n := range st.Executions {
		total += n
	}
	return total, nil
}
