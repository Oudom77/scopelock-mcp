package onboard

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/strictjson"
)

const (
	defaultAudience = "scopelock-lab-gateway"
	defaultTTL      = "30m"
)

// Options configures one invocation of the guided onboarding workflow.
type Options struct {
	Root             string
	Upstream         string
	URL              string
	Stdio            string
	Credential       string
	AllowRoots       []string
	Tools            []string
	PolicyPath       string
	Audience         string
	TTL              string
	ApproveFile      string
	WriteApproveFile string
	DryRun           bool
	Interactive      bool
	In               io.Reader
	Out              io.Writer
}

type policyFileDoc struct {
	Audience  string         `json:"audience"`
	ContextID string         `json:"context_id,omitempty"`
	TTL       string         `json:"ttl"`
	Grants    []policy.Grant `json:"grants"`
	Networks  []string       `json:"networks,omitempty"`
	Ports     []int          `json:"ports,omitempty"`
	Artifacts []string       `json:"artifacts,omitempty"`
}

// Run executes the guided onboarding workflow for one upstream MCP server.
func Run(ctx context.Context, opts Options) error {
	if opts.Root == "" {
		opts.Root = "."
	}
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if !opts.Interactive && opts.ApproveFile == "" && !opts.DryRun {
		return errors.New("onboard: non-interactive input refused without --approve-file <reviewed.json> (or --dry-run)")
	}

	// Validate --allow-root upfront; never guess or accept invalid paths.
	allowRoots, err := validateAllowRoots(opts.AllowRoots)
	if err != nil {
		return err
	}

	// Load and structurally validate --approve-file before connecting or writing.
	var af *ApproveFile
	if opts.ApproveFile != "" {
		af, err = LoadApproveFile(opts.ApproveFile)
		if err != nil {
			return err
		}
		if opts.Upstream != "" && opts.Upstream != af.Upstream {
			return fmt.Errorf("onboard: upstream %q does not match approve file upstream %q", opts.Upstream, af.Upstream)
		}
		opts.Upstream = af.Upstream
		if opts.Audience == "" && af.Audience != "" {
			opts.Audience = af.Audience
		}
		if opts.TTL == "" && af.TTL != "" {
			opts.TTL = af.TTL
		}
	}

	if opts.Audience == "" {
		opts.Audience = defaultAudience
	}
	if opts.TTL == "" {
		opts.TTL = defaultTTL
	}
	ttlDur, err := time.ParseDuration(opts.TTL)
	if err != nil || ttlDur <= 0 {
		return fmt.Errorf("onboard: ttl must be a positive duration such as %q", defaultTTL)
	}

	var reader *bufio.Reader
	if opts.In != nil {
		reader = bufio.NewReader(opts.In)
	}

	// Step 1: Resolve upstream name and transport.
	upstream := strings.TrimSpace(opts.Upstream)
	if upstream == "" {
		if !opts.Interactive || reader == nil {
			return errors.New("onboard: upstream name is required")
		}
		upstream, err = promptLine(reader, opts.Out, "Upstream name (lowercase, e.g. fs, git, github): ")
		if err != nil {
			return err
		}
		if upstream == "" {
			return errors.New("onboard: upstream name is required")
		}
	}

	// Load existing manifest if one already exists on disk.
	var issuerPub ed25519.PublicKey
	var existingManifest *registry.Manifest
	regPath := filepath.Join(opts.Root, "state", "registry.json")
	if !opts.DryRun {
		issuerPub, err = auth.LoadPublicKey(filepath.Join(opts.Root, "secrets", "issuer.pub"))
		if err != nil {
			return fmt.Errorf("onboard: loading issuer public key (run \"scopelock-admin keygen\" first?): %w", err)
		}
		if _, statErr := os.Lstat(regPath); statErr == nil {
			existingManifest, err = registry.Load(opts.Root, issuerPub)
			if err != nil {
				return err
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
	} else {
		if pub, pubErr := auth.LoadPublicKey(filepath.Join(opts.Root, "secrets", "issuer.pub")); pubErr == nil {
			issuerPub = pub
			if _, statErr := os.Lstat(regPath); statErr == nil {
				existingManifest, _ = registry.Load(opts.Root, issuerPub)
			}
		}
	}

	var src registry.Source
	upstreamExists := false
	if existingManifest != nil {
		if existing, ok := existingManifest.Upstreams[upstream]; ok {
			upstreamExists = true
			src = existing
			// If flags were also supplied, ensure they match the registered source.
			if opts.URL != "" || opts.Stdio != "" || opts.Credential != "" {
				want := registry.Source{
					URL:        opts.URL,
					Command:    strings.Fields(opts.Stdio),
					Credential: opts.Credential,
				}
				if want.URL != existing.URL || !slices.Equal(want.Command, existing.Command) || want.Credential != existing.Credential {
					return fmt.Errorf("onboard: upstream %q is already registered with a different transport or credential", upstream)
				}
			}
		}
	}

	if !upstreamExists {
		urlVal := strings.TrimSpace(opts.URL)
		stdioVal := strings.TrimSpace(opts.Stdio)
		credVal := strings.TrimSpace(opts.Credential)
		if urlVal != "" && stdioVal != "" {
			return errors.New("onboard: specify either --stdio or --url, not both")
		}
		if urlVal == "" && stdioVal == "" {
			if !opts.Interactive || reader == nil {
				return errors.New("onboard: specify --stdio or --url for a new upstream")
			}
			transport, err := promptLine(reader, opts.Out, "Transport (stdio or url): ")
			if err != nil {
				return err
			}
			switch strings.ToLower(transport) {
			case "stdio":
				stdioVal, err = promptLine(reader, opts.Out, "Stdio command (program and space-separated args, no shell): ")
				if err != nil {
					return err
				}
			case "url", "http", "https":
				urlVal, err = promptLine(reader, opts.Out, "HTTP(S) MCP endpoint URL: ")
				if err != nil {
					return err
				}
			default:
				return fmt.Errorf("onboard: unsupported transport %q (want stdio or url)", transport)
			}
			if credVal == "" {
				credVal, err = promptLine(reader, opts.Out, "Credential .secret basename under secrets/ (leave empty for anonymous): ")
				if err != nil {
					return err
				}
			}
		}
		src = registry.Source{
			URL:        urlVal,
			Command:    strings.Fields(stdioVal),
			Credential: credVal,
		}
		opts.URL = urlVal
		opts.Stdio = stdioVal
		opts.Credential = credVal
	}

	// Step 2: Connect and discover tools.
	// In non-dry-run mode, use the exact registry commands so every new tool
	// immediately enters quarantine in the signed manifest.
	liveByName := map[string]*mcp.Tool{}
	statusByTool := map[string]string{}
	var toolNames []string

	if opts.DryRun {
		tools, err := registry.DiscoverLive(ctx, opts.Root, upstream, src)
		if err != nil {
			return err
		}
		for _, t := range tools {
			liveByName[t.Name] = t
			toolNames = append(toolNames, t.Name)
			state := string(registry.Quarantined)
			if existingManifest != nil {
				if e := existingManifest.Tools[upstream+"/"+t.Name]; e != nil {
					state = string(e.State)
				}
			}
			statusByTool[t.Name] = state
		}
	} else {
		if !upstreamExists {
			addArgs := []string{"upstream", "add", upstream}
			if src.URL != "" {
				addArgs = append(addArgs, "--url", src.URL)
			}
			if len(src.Command) > 0 {
				addArgs = append(addArgs, "--stdio", strings.Join(src.Command, " "))
			}
			if src.Credential != "" {
				addArgs = append(addArgs, "--credential", src.Credential)
			}
			if err := registry.Command(opts.Root, io.Discard, addArgs); err != nil {
				return err
			}
		}
		if err := registry.Command(opts.Root, io.Discard, []string{"tools", "discover", upstream}); err != nil {
			return err
		}
		m, err := registry.Load(opts.Root, issuerPub)
		if err != nil {
			return err
		}
		existingManifest = m
		prefix := upstream + "/"
		for op, e := range m.Tools {
			if !strings.HasPrefix(op, prefix) || e == nil || e.Definition == nil {
				continue
			}
			name := strings.TrimPrefix(op, prefix)
			liveByName[name] = e.Definition
			toolNames = append(toolNames, name)
			statusByTool[name] = string(e.State)
		}
	}
	slices.Sort(toolNames)

	if len(toolNames) == 0 {
		fmt.Fprintf(opts.Out, "Upstream %q advertised no tools.\n", upstream)
		return nil
	}

	// Build deterministic proposals for all discovered tools for display.
	proposals := make(map[string]*Proposal, len(toolNames))
	initialRows := make([]statusRow, 0, len(toolNames))
	for _, name := range toolNames {
		prop, err := Propose(upstream, liveByName[name], allowRoots)
		if err != nil {
			return err
		}
		proposals[name] = prop
		initialRows = append(initialRows, statusRow{
			Tool:    name,
			Status:  statusByTool[name],
			Effect:  prop.Profile.Effect,
			Summary: summarizeProposal(prop),
		})
	}

	transportLabel := "http"
	if len(src.Command) > 0 {
		transportLabel = "stdio"
	}
	modeNote := "all new tools quarantined until approved"
	if opts.DryRun {
		modeNote = "DRY RUN — no files or registry entries will be modified"
	}
	fmt.Fprintf(opts.Out, "Upstream: %s (%s) — %d tool(s) discovered (%s)\n",
		upstream, transportLabel, len(toolNames), modeNote)
	renderStatusTable(opts.Out, "Discovered tools:", initialRows)

	type approvedRecord struct {
		ToolName    string
		Profile     *profile.Profile
		Constraints map[string]policy.Constraint
	}
	var approved []approvedRecord

	switch {
	case af != nil:
		// Non-interactive (or dry-run) --approve-file path.
		// Pre-validate every entry atomically before modifying any tool state.
		afToolNames := make([]string, 0, len(af.Tools))
		for name := range af.Tools {
			afToolNames = append(afToolNames, name)
		}
		slices.Sort(afToolNames)

		type validatedEntry struct {
			name        string
			live        *mcp.Tool
			prof        *profile.Profile
			constraints map[string]policy.Constraint
		}
		validated := make([]validatedEntry, 0, len(afToolNames))
		for _, name := range afToolNames {
			live := liveByName[name]
			if !opts.DryRun && statusByTool[name] != "" && statusByTool[name] != string(registry.Quarantined) {
				return fmt.Errorf("onboard: tool %s/%s is %s (expected quarantined)", upstream, name, statusByTool[name])
			}
			prof, constraints, err := ValidateApprovedTool(upstream, name, af.Tools[name], live)
			if err != nil {
				return err
			}
			validated = append(validated, validatedEntry{
				name:        name,
				live:        live,
				prof:        prof,
				constraints: constraints,
			})
		}

		for _, ve := range validated {
			if err := renderToolDefinition(opts.Out, upstream, ve.live, ve.prof.Contract); err != nil {
				return err
			}
			renderUnrestrictedAndUnsupported(opts.Out, ve.prof, nil)
			renderEffectiveAuthority(opts.Out, upstream, ve.prof, ve.constraints, false)
			statusByTool[ve.name] = "approved"
			if opts.DryRun {
				fmt.Fprintf(opts.Out, "\n[dry-run] Validated %s/%s from approve file; no changes made.\n", upstream, ve.name)
				continue
			}
			if err := applyToolApproval(opts.Root, opts.Out, upstream, ve.name, ve.prof); err != nil {
				return err
			}
			statusByTool[ve.name] = string(registry.Enabled)
			approved = append(approved, approvedRecord{
				ToolName:    ve.name,
				Profile:     ve.prof,
				Constraints: ve.constraints,
			})
		}

	case opts.DryRun:
		// Dry-run without approve file: inspect selected (or all) tools and change nothing.
		selected, err := selectDryRunTools(toolNames, opts.Tools)
		if err != nil {
			return err
		}
		for _, name := range selected {
			prop := proposals[name]
			if err := renderToolDefinition(opts.Out, upstream, prop.Tool, prop.Contract); err != nil {
				return err
			}
			renderProposal(opts.Out, prop)
			statusByTool[name] = "proposed"
			renderUnrestrictedAndUnsupported(opts.Out, &prop.Profile, prop)

			previewConstraints := map[string]policy.Constraint{}
			for _, cf := range prop.ConstrainedFields() {
				if cf.Primitive == "abs_path_prefix" && len(allowRoots) > 0 {
					previewConstraints[cf.Name] = policy.Constraint{
						Primitive: cf.Primitive,
						Values:    slices.Clone(allowRoots),
					}
				}
			}
			renderEffectiveAuthority(opts.Out, upstream, &prop.Profile, previewConstraints, true)
			fmt.Fprintf(opts.Out, "\n[dry-run] No changes made for %s/%s.\n", upstream, name)
		}

	default:
		// Interactive review & per-tool explicit confirmation path.
		if reader == nil {
			return errors.New("onboard: interactive mode requires an input reader")
		}
		var quarantined []string
		for _, name := range toolNames {
			if statusByTool[name] == string(registry.Quarantined) {
				quarantined = append(quarantined, name)
			}
		}
		if len(quarantined) == 0 {
			fmt.Fprintf(opts.Out, "\nNo quarantined tools to review for upstream %q.\n", upstream)
			return nil
		}

		selected, err := selectInteractiveTools(reader, opts.Out, quarantined, opts.Tools)
		if err != nil {
			return err
		}
		if len(selected) == 0 {
			fmt.Fprintln(opts.Out, "No tools selected; all discovered tools remain quarantined.")
			return nil
		}

		for _, name := range selected {
			prop := proposals[name]
			if err := renderToolDefinition(opts.Out, upstream, prop.Tool, prop.Contract); err != nil {
				return err
			}
			renderProposal(opts.Out, prop)
			statusByTool[name] = "proposed"
			renderUnrestrictedAndUnsupported(opts.Out, &prop.Profile, prop)

			if len(prop.BlockingReasons) > 0 {
				fmt.Fprintf(opts.Out, "\nCannot approve %s/%s with proposed bindings (blocking issues above); leaving quarantined.\n", upstream, name)
				statusByTool[name] = string(registry.Quarantined)
				continue
			}

			constraints, skipped, err := collectAllowedValues(reader, opts.Out, prop, allowRoots)
			if err != nil {
				return err
			}
			if skipped {
				fmt.Fprintf(opts.Out, "Skipped %s/%s — remains quarantined.\n", upstream, name)
				statusByTool[name] = string(registry.Quarantined)
				continue
			}

			renderEffectiveAuthority(opts.Out, upstream, &prop.Profile, constraints, false)

			prompt := fmt.Sprintf("\nApprove and enable %s/%s? Type \"yes\" or %q to confirm (anything else declines): ",
				upstream, name, name)
			ans, err := promptLineAllowEOF(reader, opts.Out, prompt)
			if err != nil {
				return err
			}
			if ans != "yes" && ans != name {
				fmt.Fprintf(opts.Out, "Declined %s/%s — remains quarantined.\n", upstream, name)
				statusByTool[name] = string(registry.Quarantined)
				continue
			}

			statusByTool[name] = "approved"
			if err := applyToolApproval(opts.Root, opts.Out, upstream, name, &prop.Profile); err != nil {
				return err
			}
			statusByTool[name] = string(registry.Enabled)
			approved = append(approved, approvedRecord{
				ToolName:    name,
				Profile:     prop.Profile.Clone(),
				Constraints: constraints,
			})
		}
	}

	// Step 8: Write policy file (and optional approve file) for enabled tools.
	var policyWritten string
	if !opts.DryRun && len(approved) > 0 {
		m, err := registry.Load(opts.Root, issuerPub)
		if err != nil {
			return err
		}
		pm, err := m.Profiles()
		if err != nil {
			return err
		}

		newGrants := make([]policy.Grant, 0, len(approved))
		approveOut := &ApproveFile{
			Version:  ApproveFileVersion,
			Upstream: upstream,
			Audience: opts.Audience,
			TTL:      opts.TTL,
			Tools:    make(map[string]ApprovedTool, len(approved)),
		}
		for _, rec := range approved {
			k := policy.ToolKey{Upstream: upstream, Tool: rec.ToolName}
			verified, ok := pm.Lookup(k)
			if !ok {
				return fmt.Errorf("onboard: enabled tool %s/%s missing from verified registry profiles", upstream, rec.ToolName)
			}
			digest, err := verified.Digest()
			if err != nil {
				return err
			}
			newGrants = append(newGrants, policy.Grant{
				Tool:        k,
				Profile:     digest,
				Contract:    verified.Contract,
				Constraints: rec.Constraints,
			})
			approveOut.Tools[rec.ToolName] = ApprovedToolFromProfile(rec.Profile, rec.Constraints)
		}

		policyPath := opts.PolicyPath
		if policyPath == "" {
			policyPath = filepath.Join(opts.Root, "configs", "tools", upstream, "policy.json")
		} else if !filepath.IsAbs(policyPath) {
			policyPath = filepath.Join(opts.Root, policyPath)
		}
		if err := writePolicyFile(policyPath, opts.Audience, opts.TTL, ttlDur, newGrants, pm); err != nil {
			return err
		}
		policyWritten = policyPath

		if opts.WriteApproveFile != "" {
			apPath := opts.WriteApproveFile
			if !filepath.IsAbs(apPath) {
				apPath = filepath.Join(opts.Root, apPath)
			}
			if err := SaveApproveFile(apPath, approveOut); err != nil {
				return err
			}
			fmt.Fprintf(opts.Out, "\nApprove file written to %s\n", apPath)
		}
	}

	// Print final status table.
	finalRows := make([]statusRow, 0, len(toolNames))
	var pm *policy.ProfileMap
	if !opts.DryRun && issuerPub != nil {
		if m, err := registry.Load(opts.Root, issuerPub); err == nil {
			pm, _ = m.Profiles()
		}
	}
	for _, name := range toolNames {
		summary := summarizeProposal(proposals[name])
		eff := proposals[name].Profile.Effect
		if statusByTool[name] == string(registry.Enabled) && pm != nil {
			if p, ok := pm.Lookup(policy.ToolKey{Upstream: upstream, Tool: name}); ok {
				digest, _ := p.Digest()
				eff = p.Effect
				summary = "profile=" + digest
			}
		} else if statusByTool[name] == string(registry.Quarantined) {
			eff = "-"
		}
		finalRows = append(finalRows, statusRow{
			Tool:    name,
			Status:  statusByTool[name],
			Effect:  eff,
			Summary: summary,
		})
	}
	renderStatusTable(opts.Out, fmt.Sprintf("Final status for upstream %q:", upstream), finalRows)

	if policyWritten != "" {
		fmt.Fprintf(opts.Out, "\nPolicy written to %s\n", policyWritten)
		fmt.Fprintf(opts.Out, "Next: scopelock-admin issue --policy %s --out state/task.cap\n", policyWritten)
	}
	return nil
}

// applyToolApproval runs the exact manual registry commands (tools review,
// write configs/tools/<upstream>/<tool>.json, tools bind, tools enable).
func applyToolApproval(root string, out io.Writer, upstream, toolName string, prof *profile.Profile) error {
	op := upstream + "/" + toolName
	if err := registry.Command(root, io.Discard, []string{"tools", "review", op}); err != nil {
		return err
	}
	clean := prof.Clone()
	clean.RegistryBinding = ""
	raw, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return err
	}
	profilePath := filepath.Join(root, "configs", "tools", upstream, toolName+".json")
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(profilePath, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if err := registry.Command(root, out, []string{"tools", "bind", op}); err != nil {
		return err
	}
	return registry.Command(root, out, []string{"tools", "enable", op})
}

func writePolicyFile(path, audience, ttlStr string, ttlDur time.Duration, newGrants []policy.Grant, pm *policy.ProfileMap) error {
	doc := policyFileDoc{
		Audience: audience,
		TTL:      ttlStr,
	}
	if raw, err := os.ReadFile(path); err == nil {
		var existing policyFileDoc
		if decErr := strictjson.Decode(raw, &existing); decErr == nil {
			doc = existing
			if doc.Audience == "" {
				doc.Audience = audience
			}
			if doc.TTL == "" {
				doc.TTL = ttlStr
			}
		}
	}

	replaced := make(map[policy.ToolKey]bool, len(newGrants))
	for _, g := range newGrants {
		replaced[g.Tool] = true
	}
	merged := make([]policy.Grant, 0, len(doc.Grants)+len(newGrants))
	for _, g := range doc.Grants {
		if !replaced[g.Tool] {
			merged = append(merged, g)
		}
	}
	merged = append(merged, newGrants...)
	doc.Grants = merged

	// Validate the policy grants against the live verified ProfileMap before writing.
	scope := policy.ScopeV2{
		Version:   policy.ScopeV2Version,
		Audience:  doc.Audience,
		ContextID: doc.ContextID,
		NotAfter:  time.Now().Add(ttlDur),
		Grants:    doc.Grants,
	}
	if _, err := scope.Normalize(pm); err != nil {
		return fmt.Errorf("onboard: generated policy validation failed: %w", err)
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

func validateAllowRoots(roots []string) ([]string, error) {
	if len(roots) == 0 {
		return nil, nil
	}
	prim := primitive.AbsPathPrefix{}
	seen := make(map[string]struct{}, len(roots))
	out := make([]string, 0, len(roots))
	for _, r := range roots {
		canon, err := prim.Canonical(strings.TrimSpace(r))
		if err != nil {
			return nil, fmt.Errorf("onboard: invalid --allow-root %q: %w", r, err)
		}
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	slices.Sort(out)
	return out, nil
}

func selectDryRunTools(available, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return available, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, name := range requested {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !slices.Contains(available, name) {
			return nil, fmt.Errorf("onboard: requested tool %q not advertised by upstream", name)
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, nil
}

func selectInteractiveTools(r *bufio.Reader, w io.Writer, quarantined, requested []string) ([]string, error) {
	if len(requested) > 0 {
		var out []string
		seen := map[string]bool{}
		for _, name := range requested {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if !slices.Contains(quarantined, name) {
				return nil, fmt.Errorf("onboard: tool %q is not quarantined", name)
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
		return out, nil
	}

	for {
		line, err := promptLineAllowEOF(r, w, "\nSelect tools to review (comma-separated names, \"all\", or empty to exit): ")
		if err != nil {
			return nil, err
		}
		if line == "" || strings.EqualFold(line, "none") {
			return nil, nil
		}
		if strings.EqualFold(line, "all") {
			return slices.Clone(quarantined), nil
		}
		parts := splitCSV(line)
		var out []string
		seen := map[string]bool{}
		bad := ""
		for _, p := range parts {
			if !slices.Contains(quarantined, p) {
				bad = p
				break
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		if bad != "" {
			fmt.Fprintf(w, "Unknown or non-quarantined tool %q. Available: %s\n", bad, strings.Join(quarantined, ", "))
			continue
		}
		return out, nil
	}
}

func collectAllowedValues(r *bufio.Reader, w io.Writer, prop *Proposal, allowRoots []string) (map[string]policy.Constraint, bool, error) {
	cfields := prop.ConstrainedFields()
	constraints := make(map[string]policy.Constraint, len(cfields))
	for _, cf := range cfields {
		if cf.Primitive == "abs_path_prefix" && len(allowRoots) > 0 {
			constraints[cf.Name] = policy.Constraint{
				Primitive: cf.Primitive,
				Values:    slices.Clone(allowRoots),
			}
			continue
		}
		for {
			prompt := fmt.Sprintf("Allowed values for %s (%s; %s, comma-separated, or \"skip\"): ",
				cf.Name, cf.Primitive, primitiveHint(cf))
			line, err := promptLineAllowEOF(r, w, prompt)
			if err != nil {
				return nil, false, err
			}
			if line == "" || strings.EqualFold(line, "skip") {
				return nil, true, nil
			}
			canon, err := CanonicalizeValues(cf, splitCSV(line))
			if err != nil {
				fmt.Fprintf(w, "  Invalid value: %v\n", err)
				continue
			}
			constraints[cf.Name] = policy.Constraint{
				Primitive: cf.Primitive,
				Values:    canon,
			}
			break
		}
	}
	return constraints, false, nil
}

func primitiveHint(cf ConstrainedField) string {
	switch cf.Primitive {
	case "abs_path_prefix":
		return "absolute path e.g. /workspace/project"
	case "path_prefix":
		return "relative path e.g. docs"
	case "git_ref":
		return "refs/heads/main, refs/tags/v1, or 40-hex SHA"
	case "repo":
		return "owner/name or owner/*"
	case "cidr":
		return "IP or CIDR e.g. 192.168.56.110/32"
	case "int_set":
		return "ports 1..65535 e.g. 80,443"
	case "id_set":
		return "identifier e.g. auth-log-01"
	case "hostname":
		return "hostname or *.example.org"
	case "enum":
		if len(cf.Enum) > 0 {
			return "subset of [" + strings.Join(cf.Enum, ", ") + "]"
		}
		return "allowed enum value(s)"
	case "exact":
		return "exact literal string"
	default:
		return "allowed value(s)"
	}
}

func promptLine(r *bufio.Reader, w io.Writer, prompt string) (string, error) {
	fmt.Fprint(w, prompt)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	line = strings.TrimSpace(line)
	if errors.Is(err, io.EOF) && line == "" {
		return "", io.EOF
	}
	return line, nil
}

func promptLineAllowEOF(r *bufio.Reader, w io.Writer, prompt string) (string, error) {
	fmt.Fprint(w, prompt)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
