// Command scopelock-admin is the trusted administrator's tool. It is the
// only program that ever touches the issuer private key, and it is never run
// by, or exposed to, an AI agent.
//
//	scopelock-admin keygen     generate the issuer key pair
//	scopelock-admin secrets    generate transport bearer secrets (backend, orchestrator, worker, approval)
//	scopelock-admin issue      sign a root (task) capability from a policy file
//	scopelock-admin pin        review and pin the upstream's tool contracts
//	scopelock-admin attenuate  narrow a capability offline (issuer public key required)
//	scopelock-admin inspect    verify a capability and print its blocks
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"scopelock-mcp/internal/strictjson"
	"sort"
	"strconv"
	"strings"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/onboard"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/toolcontract"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if os.Args[1] == "upstream" || os.Args[1] == "tools" {
		if err := registry.Command(".", os.Stdout, os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	cmds := map[string]func([]string) error{
		"add":       addCmd,
		"keygen":    keygen,
		"secrets":   initSecrets,
		"issue":     issue,
		"pin":       pin,
		"attenuate": attenuate,
		"inspect":   inspect,
		"revoke":    revokeCmd,
	}
	run, ok := cmds[os.Args[1]]
	if !ok {
		usage()
		os.Exit(2)
	}
	if err := run(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "scopelock-admin:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: scopelock-admin <command> [flags]

commands:
  add        guided onboarding for an HTTP or stdio MCP server (discover, review, bind, enable)
  upstream   add or remove a named HTTP or stdio server
  tools      discover, review, bind, enable, list, disable or remove tools
  keygen     generate the issuer Ed25519 key pair (private key stays with the administrator)
  secrets    generate bearer connection secrets for backend, orchestrator and worker endpoints
  issue      sign a root capability from a policy file
  pin        fetch, display and pin the upstream MCP server's tool contracts
  attenuate  append a restriction block to a capability, offline, without any key
  inspect    verify a capability's signatures and print its blocks
  revoke     revoke a capability (cascades root->children), session, or context

run "scopelock-admin <command> -h" for flags`)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := fs.String("dir", "secrets", "directory for issuer.key and issuer.pub")
	_ = fs.Parse(args)
	pub, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		return err
	}
	privPath, pubPath, err := auth.WriteKeyPair(*dir, pub, priv)
	if err != nil {
		return err
	}
	fmt.Printf("issuer private key: %s   (administrator only - never give this to the gateway or an agent)\n", privPath)
	fmt.Printf("issuer public key:  %s   (give this to the gateway)\n", pubPath)
	return nil
}

func initSecrets(args []string) error {
	fs := flag.NewFlagSet("secrets", flag.ExitOnError)
	dir := fs.String("dir", "secrets", "directory for connection secret files")
	_ = fs.Parse(args)
	for _, name := range []string{"backend.secret", "orch.secret", "approval.secret", "gateway-approval.secret", "worker.secret"} {
		path := filepath.Join(*dir, name)
		if _, err := auth.EnsureSecret(path); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Printf("connection secret ready: %s\n", path)
	}
	return nil
}

// policyFile is the administrator's root policy (see configs/root-policy.json).
type policyFile struct {
	Grants    []policy.Grant `json:"grants,omitempty"`
	Audience  string         `json:"audience"`
	ContextID string         `json:"context_id,omitempty"`
	Networks  []string       `json:"networks"`
	Ports     []int          `json:"ports"`
	Artifacts []string       `json:"artifacts"`
	TTL       string         `json:"ttl"`
}

func registryProfiles(pub ed25519.PublicKey) (*policy.ProfileMap, error) {
	m, err := registry.Load(".", pub)
	if err != nil {
		return nil, err
	}
	return m.Profiles()
}

func loadPolicy(path string, now time.Time, pm *policy.ProfileMap) (string, policy.ScopeV2, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", policy.ScopeV2{}, err
	}
	var pf policyFile
	if err := strictjson.Decode(raw, &pf); err != nil {
		return "", policy.ScopeV2{}, fmt.Errorf("%s: %w", path, err)
	}
	ttl, err := time.ParseDuration(pf.TTL)
	if err != nil || ttl <= 0 {
		return "", policy.ScopeV2{}, fmt.Errorf("%s: ttl must be a positive duration such as \"30m\"", path)
	}
	scope := labpolicy.ScopeV2(pf.Audience, now.Add(ttl), pf.Networks, pf.Ports, pf.Artifacts)
	scope.ContextID = pf.ContextID
	scope.Grants = append(labpolicy.BindSelection(pm, scope.Grants), pf.Grants...)
	scope, err = scope.Normalize(pm)
	if err != nil && pf.Grants == nil {
		return "", policy.ScopeV2{}, errors.New(labpolicy.IssueReason(err))
	}
	return pf.Audience, scope, err
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, mode)
}

func issue(args []string) error {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	keyPath := fs.String("key", "secrets/issuer.key", "issuer private key file")
	policyPath := fs.String("policy", "configs/root-policy.json", "root policy file")
	out := fs.String("out", "state/task.cap", "where to write the task capability (read by the gateway)")
	_ = fs.Parse(args)

	priv, err := auth.LoadPrivateKey(*keyPath)
	if err != nil {
		return fmt.Errorf("loading issuer key (run \"scopelock-admin keygen\" first?): %w", err)
	}
	pm, err := registryProfiles(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	audience, scope, err := loadPolicy(*policyPath, time.Now(), pm)
	if err != nil {
		return err
	}
	token, err := auth.Issue(priv, audience, scope, pm)
	if err != nil {
		return err
	}
	if err := writeFile(*out, []byte(auth.Encode(token)+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Printf("issued root capability -> %s\n", *out)
	fmt.Printf("  audience:   %s\n", audience)
	for _, g := range scope.Grants {
		fmt.Printf("  %s/%s %v\n", g.Tool.Upstream, g.Tool.Tool, g.Constraints)
	}
	fmt.Printf("  expires:    %s\n", scope.NotAfter.Local().Format(time.RFC1123))
	return nil
}

func pin(args []string) error {
	fs := flag.NewFlagSet("pin", flag.ExitOnError)
	upstream := fs.String("upstream", "http://127.0.0.1:9000/mcp", "upstream MCP endpoint to review")
	secretFile := fs.String("backend-secret-file", "secrets/backend.secret", "upstream backend bearer secret file")
	out := fs.String("out", "state/contracts.pinned.json", "pin file to write (stored with the gateway)")
	selected := map[string]bool{}
	fs.Func("tool", "explicitly accept one reviewed tool (repeat per tool)", func(name string) error {
		if selected[name] || name == "" {
			return errors.New("invalid or duplicate tool")
		}
		selected[name] = true
		return nil
	})
	_ = fs.Parse(args)
	if len(selected) == 0 {
		return errors.New("per-tool review required")
	}
	var secret string
	var err error
	if envSec := os.Getenv("SCOPELOCK_BACKEND_SECRET"); envSec != "" {
		secret, err = auth.ValidateSecret(envSec)
	} else {
		secret, err = auth.LoadSecret(*secretFile)
	}
	if err != nil {
		return fmt.Errorf("loading backend secret (run \"scopelock-admin secrets\" first?): %w", err)
	}

	tools, err := backend.New(*upstream, secret, 10*time.Second).ListTools(context.Background())
	if err != nil {
		return err
	}
	reviewed := tools[:0]
	for _, t := range tools {
		if !selected[t.Name] {
			continue
		}
		p, ok := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: t.Name})
		digest, err := toolcontract.Fingerprint(t)
		if !ok || err != nil || digest != p.Contract {
			return fmt.Errorf("unreviewed tool contract: %s", t.Name)
		}
		reviewed = append(reviewed, t)
	}
	if len(reviewed) != len(selected) {
		return errors.New("reviewed tool missing or ambiguous")
	}
	tools = reviewed
	if len(tools) == 0 {
		return errors.New("upstream advertises no tools")
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	pins, err := toolcontract.NewPins(*upstream, tools, time.Now())
	if err != nil {
		return err
	}
	fmt.Println("Review these upstream tool definitions. Pinning them means you approve them.")
	for _, t := range tools {
		if err := registry.Preview(os.Stdout, "lab", t); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0755); err != nil {
		return err
	}
	if err := pins.Save(*out); err != nil {
		return err
	}
	fmt.Printf("\npinned %d tool contract(s) -> %s\n", len(tools), *out)
	return nil
}

func attenuate(args []string) error {
	fs := flag.NewFlagSet("attenuate", flag.ExitOnError)
	in := fs.String("in", "state/task.cap", "capability to narrow")
	out := fs.String("out", "", "output file (default: print to stdout)")
	targets := fs.String("targets", "", "comma-separated IPs/CIDRs the child may scan")
	ports := fs.String("ports", "", "comma-separated TCP ports the child may scan")
	arts := fs.String("artifacts", "", "comma-separated artifact ids the child may read")
	ttl := fs.Duration("ttl", 5*time.Minute, "child lifetime")
	pubPath := fs.String("pub", "secrets/issuer.pub", "issuer public key file")
	audience := fs.String("audience", "scopelock-lab-gateway", "gateway audience")
	_ = fs.Parse(args)

	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	parent, err := auth.Decode(string(raw))
	if err != nil {
		return err
	}
	pub, err := auth.LoadPublicKey(*pubPath)
	if err != nil {
		return err
	}
	pm, err := registryProfiles(pub)
	if err != nil {
		return err
	}
	verifier, err := auth.NewVerifier(pub, *audience, pm)
	if err != nil {
		return err
	}
	info, err := verifier.Inspect(parent)
	if err != nil {
		return err
	}
	var nums []int
	for _, p := range splitList(*ports) {
		n, err := strconv.Atoi(p)
		if err != nil {
			return err
		}
		nums = append(nums, n)
	}
	scope := labpolicy.ScopeV2(*audience, time.Now().Add(*ttl), splitList(*targets), nums, splitList(*arts))
	scope.Grants = labpolicy.BindSelection(pm, scope.Grants)
	scope.ContextID = info.Scope.ContextID
	scope.AllowedRole = info.Scope.AllowedRole
	scope.MaxDelegationDepth = info.Scope.MaxDelegationDepth
	child, err := verifier.Attenuate(parent, scope)
	if err != nil {
		return err
	}
	text := auth.Encode(child) + "\n"
	if *out == "" {
		fmt.Print(text)
		return nil
	}
	fmt.Fprintf(os.Stderr, "attenuated capability (no issuer key used) -> %s\n", *out)
	return writeFile(*out, []byte(text), 0o600)
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func inspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	in := fs.String("in", "state/task.cap", "capability file")
	pubPath := fs.String("pub", "secrets/issuer.pub", "issuer public key file")
	audience := fs.String("audience", "scopelock-lab-gateway", "audience to verify for")
	_ = fs.Parse(args)

	pub, err := auth.LoadPublicKey(*pubPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	token, err := auth.Decode(string(raw))
	if err != nil {
		return err
	}
	pm, err := registryProfiles(pub)
	if err != nil {
		return err
	}
	v, err := auth.NewVerifier(pub, *audience, pm)
	if err != nil {
		return err
	}
	info, err := v.Inspect(token)
	if err != nil {
		return err
	}
	fmt.Printf("signature chain: valid\ncapability id:   %s\nroot id:         %s\ndelegation depth: %d\n\n%s\n",
		info.ID, info.RootID, info.Depth, info.Dump)
	return nil
}

func revokeCmd(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	revFile := fs.String("revocations", "state/revoked.json", "trusted revocation state file")
	capID := fs.String("id", "", "capability or root capability ID to revoke (16+ hex chars; revoking root cascades to all children)")
	sessID := fs.String("session", "", "session ID to revoke")
	ctxID := fs.String("context", "", "authorization context ID to revoke")
	reason := fs.String("reason", "revoked by administrator", "human-readable revocation reason")
	_ = fs.Parse(args)

	if *capID == "" && *sessID == "" && *ctxID == "" {
		return errors.New("specify at least one of --id, --session, or --context")
	}
	store, err := revocation.New(*revFile, time.Now)
	if err != nil {
		return err
	}
	if *capID != "" {
		if err := store.RevokeCapability(*capID, *reason); err != nil {
			return err
		}
		fmt.Printf("revoked capability id %s in %s\n", *capID, *revFile)
	}
	if *sessID != "" {
		if err := store.RevokeSession(*sessID, *reason); err != nil {
			return err
		}
		fmt.Printf("revoked session %s in %s\n", *sessID, *revFile)
	}
	if *ctxID != "" {
		if err := store.RevokeContext(*ctxID, *reason); err != nil {
			return err
		}
		fmt.Printf("revoked context %s in %s\n", *ctxID, *revFile)
	}
	return nil
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func addCmd(args []string) error {
	var positional string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional = args[0]
		args = args[1:]
	}

	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: scopelock-admin add [upstream] [flags]

Guided onboarding for an MCP upstream server: connects the server, discovers
and quarantines its tools, proposes deterministic argument bindings, shows
unrestricted arguments and effective authority, and runs bind/enable only after
explicit per-tool confirmation (or a re-validated --approve-file).

flags:`)
		fs.PrintDefaults()
	}
	nameFlag := fs.String("name", "", "upstream name (optional if passed as positional argument)")
	urlFlag := fs.String("url", "", "HTTP(S) MCP endpoint URL")
	stdioFlag := fs.String("stdio", "", "stdio program and space-separated arguments (no shell)")
	credFlag := fs.String("credential", "", "optional basename of .secret file under secrets/")
	allowAnonymous := fs.Bool("allow-anonymous", false, "explicitly allow an unauthenticated HTTP upstream (reviewed and signed in manifest)")
	callTimeout := fs.Int("call-timeout", 0, "per-upstream call timeout in seconds (default 10, allowed 1..300)")
	var allowRoots []string
	fs.Func("allow-root", "allowed absolute directory prefix for abs_path_prefix arguments (repeatable)", func(v string) error {
		allowRoots = append(allowRoots, v)
		return nil
	})
	toolsFlag := fs.String("tools", "", "optional comma-separated tool names to review")
	policyFlag := fs.String("policy", "", "policy file path to write (default: configs/tools/<upstream>/policy.json)")
	audienceFlag := fs.String("audience", "", "policy audience (default: scopelock-lab-gateway)")
	ttlFlag := fs.String("ttl", "", "policy TTL duration (default: 30m)")
	approveFile := fs.String("approve-file", "", "reviewed JSON approval file for non-interactive onboarding (re-validated against live contracts)")
	writeApproveFile := fs.String("write-approve-file", "", "save reviewed approvals to a JSON file for reproducible replay")
	dryRun := fs.Bool("dry-run", false, "discover and print proposals and effective authority without modifying any files")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("unexpected extra positional arguments")
	}
	if fs.NArg() == 1 {
		if positional != "" {
			return errors.New("upstream name specified more than once")
		}
		positional = fs.Arg(0)
	}
	upstream := *nameFlag
	if positional != "" {
		if upstream != "" && upstream != positional {
			return errors.New("conflicting upstream name in positional argument and --name")
		}
		upstream = positional
	}

	return onboard.Run(context.Background(), onboard.Options{
		Root:               ".",
		Upstream:           upstream,
		URL:                *urlFlag,
		Stdio:              *stdioFlag,
		Credential:         *credFlag,
		AllowAnonymous:     *allowAnonymous,
		CallTimeoutSeconds: *callTimeout,
		AllowRoots:         allowRoots,
		Tools:              splitList(*toolsFlag),
		PolicyPath:         *policyFlag,
		Audience:           *audienceFlag,
		TTL:                *ttlFlag,
		ApproveFile:        *approveFile,
		WriteApproveFile:   *writeApproveFile,
		DryRun:             *dryRun,
		Interactive:        isTerminal(os.Stdin),
		In:                 os.Stdin,
		Out:                os.Stdout,
	})
}
