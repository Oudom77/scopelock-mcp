package onboard

import (
	"bufio"
	"bytes"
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

// runRegistryCommand and writePolicyFileFn point to the production registry
// command and policy writer; package-internal tests may wrap them to inject
// failures during atomic commit / rollback tests.
var (
	runRegistryCommand = registry.Command
	writePolicyFileFn  = writePolicyFile
)

// Options configures one invocation of the guided onboarding workflow.
type Options struct {
	Root               string
	Upstream           string
	URL                string
	Stdio              string
	Credential         string
	AllowAnonymous     bool
	CallTimeoutSeconds int
	AllowRoots         []string
	Tools              []string
	PolicyPath         string
	Audience           string
	TTL                string
	ApproveFile        string
	WriteApproveFile   string
	DryRun             bool
	Interactive        bool
	In                 io.Reader
	Out                io.Writer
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

type stagedTool struct {
	ToolName    string
	Live        *mcp.Tool
	Profile     *profile.Profile
	Constraints map[string]policy.Constraint
}

// Run executes the guided onboarding workflow for one upstream MCP server.
func Run(ctx context.Context, opts Options) error {
	if err := run(ctx, opts); err != nil {
		return sanitizeErr(err)
	}
	return nil
}

func run(ctx context.Context, opts Options) error {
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
		if af.AllowAnonymous {
			if strings.TrimSpace(opts.Credential) != "" {
				return errors.New("onboard: approve file specifies allow_anonymous, which conflicts with --credential")
			}
			opts.AllowAnonymous = true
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
			if opts.URL != "" || opts.Stdio != "" || opts.Credential != "" || opts.AllowAnonymous {
				want := registry.Source{
					URL:            opts.URL,
					Command:        strings.Fields(opts.Stdio),
					Credential:     opts.Credential,
					AllowAnonymous: opts.AllowAnonymous,
				}
				if want.URL != existing.URL || !slices.Equal(want.Command, existing.Command) || want.Credential != existing.Credential || want.AllowAnonymous != existing.AllowAnonymous {
					return fmt.Errorf("onboard: upstream %q is already registered with a different transport or credential", upstream)
				}
			}
			if opts.CallTimeoutSeconds != 0 && opts.CallTimeoutSeconds != existing.CallTimeoutSeconds {
				return fmt.Errorf("onboard: upstream %q is already registered with call_timeout_seconds=%d", upstream, existing.CallTimeoutSeconds)
			}
		}
	}

	if !upstreamExists {
		urlVal := strings.TrimSpace(opts.URL)
		stdioVal := strings.TrimSpace(opts.Stdio)
		credVal := strings.TrimSpace(opts.Credential)
		allowAnon := opts.AllowAnonymous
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
				if urlVal != "" {
					credVal, err = promptLine(reader, opts.Out, "Credential .secret basename under secrets/ (leave empty only if anonymous): ")
				} else {
					credVal, err = promptLine(reader, opts.Out, "Credential .secret basename under secrets/ (leave empty for none): ")
				}
				if err != nil {
					return err
				}
			}
			if urlVal != "" && credVal == "" && !allowAnon {
				ans, err := promptLine(reader, opts.Out, "No credential provided for HTTP upstream. Allow anonymous access? (type \"yes\" to confirm): ")
				if err != nil {
					return err
				}
				if strings.EqualFold(strings.TrimSpace(ans), "yes") {
					allowAnon = true
				} else {
					return errors.New("onboard: HTTP upstream requires --credential or explicit --allow-anonymous")
				}
			}
		}
		src = registry.Source{
			URL:                urlVal,
			Command:            strings.Fields(stdioVal),
			Credential:         credVal,
			AllowAnonymous:     allowAnon,
			CallTimeoutSeconds: opts.CallTimeoutSeconds,
		}
		opts.URL = urlVal
		opts.Stdio = stdioVal
		opts.Credential = credVal
		opts.AllowAnonymous = allowAnon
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
			if src.AllowAnonymous {
				addArgs = append(addArgs, "--allow-anonymous")
			}
			if src.CallTimeoutSeconds != 0 {
				addArgs = append(addArgs, "--call-timeout", fmt.Sprintf("%d", src.CallTimeoutSeconds))
			}
			if err := runRegistryCommand(opts.Root, io.Discard, addArgs); err != nil {
				return err
			}
		}
		if err := runRegistryCommand(opts.Root, io.Discard, []string{"tools", "discover", upstream}); err != nil {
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
		if src.AllowAnonymous {
			fmt.Fprintf(opts.Out, "*** WARNING: ANONYMOUS UPSTREAM (no credential) — %s has allow_anonymous=true in the signed manifest ***\n", safe(upstream))
		}
		fmt.Fprintf(opts.Out, "Upstream %q advertised no tools.\n", safe(upstream))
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
		safe(upstream), transportLabel, len(toolNames), modeNote)
	if src.AllowAnonymous {
		fmt.Fprintf(opts.Out, "*** WARNING: ANONYMOUS UPSTREAM (no credential) — %s has allow_anonymous=true in the signed manifest ***\n", safe(upstream))
	}
	renderStatusTable(opts.Out, "Discovered tools:", initialRows)

	// Phase 1: Review, validate, and stage all selected tools BEFORE touching
	// any profile file, binding, enable, or policy file.
	var staged []stagedTool

	switch {
	case af != nil:
		// Non-interactive (or dry-run) --approve-file path.
		afToolNames := make([]string, 0, len(af.Tools))
		for name := range af.Tools {
			afToolNames = append(afToolNames, name)
		}
		slices.Sort(afToolNames)

		for _, name := range afToolNames {
			live := liveByName[name]
			if !opts.DryRun && statusByTool[name] != "" && statusByTool[name] != string(registry.Quarantined) {
				return fmt.Errorf("onboard: tool %s/%s is %s (expected quarantined)", upstream, name, statusByTool[name])
			}
			prof, constraints, err := ValidateApprovedTool(upstream, name, af.Tools[name], live)
			if err != nil {
				return err
			}
			// Check existing profile file on disk: refuse in non-interactive mode if it differs.
			profPath, existingRaw, proposedRaw, differs, err := existingProfileDiff(opts.Root, upstream, name, prof)
			if err != nil {
				return err
			}
			if differs {
				renderProfileDiff(opts.Out, profPath, existingRaw, proposedRaw)
				return fmt.Errorf("onboard: existing profile %s differs from approve-file for %s/%s; refusing to overwrite", profPath, upstream, name)
			}
			staged = append(staged, stagedTool{
				ToolName:    name,
				Live:        live,
				Profile:     prof,
				Constraints: constraints,
			})
		}

		for _, st := range staged {
			if err := renderToolDefinition(opts.Out, upstream, st.Live, st.Profile.Contract); err != nil {
				return err
			}
			renderUnrestrictedAndUnsupported(opts.Out, st.Profile, nil)
			renderEffectiveAuthority(opts.Out, upstream, st.Profile, st.Constraints, false)
			statusByTool[st.ToolName] = "approved"
			if opts.DryRun {
				fmt.Fprintf(opts.Out, "\n[dry-run] Validated %s/%s from approve file; no changes made.\n", safe(upstream), safe(st.ToolName))
			}
		}
		if opts.DryRun {
			staged = nil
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
			fmt.Fprintf(opts.Out, "\n[dry-run] No changes made for %s/%s.\n", safe(upstream), safe(name))
		}

	default:
		// Interactive review, optional effect override, existing profile check,
		// and per-tool explicit confirmation — staged before commit.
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
			fmt.Fprintf(opts.Out, "\nNo quarantined tools to review for upstream %q.\n", safe(upstream))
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
				fmt.Fprintf(opts.Out, "\nCannot approve %s/%s with proposed bindings (blocking issues above); leaving quarantined.\n",
					safe(upstream), safe(name))
				statusByTool[name] = string(registry.Quarantined)
				continue
			}

			constraints, skipped, err := collectAllowedValues(reader, opts.Out, prop, allowRoots)
			if err != nil {
				return err
			}
			if skipped {
				fmt.Fprintf(opts.Out, "Skipped %s/%s — remains quarantined.\n", safe(upstream), safe(name))
				statusByTool[name] = string(registry.Quarantined)
				continue
			}

			candidate := prop.Profile.Clone()
			confirmed, err := confirmInteractiveTool(reader, opts.Out, upstream, name, candidate, constraints)
			if err != nil {
				return err
			}
			if !confirmed {
				fmt.Fprintf(opts.Out, "Declined %s/%s — remains quarantined.\n", safe(upstream), safe(name))
				statusByTool[name] = string(registry.Quarantined)
				continue
			}

			// If an existing profile file differs, show it and require explicit overwrite confirmation.
			profPath, existingRaw, proposedRaw, differs, err := existingProfileDiff(opts.Root, upstream, name, candidate)
			if err != nil {
				return err
			}
			if differs {
				renderProfileDiff(opts.Out, profPath, existingRaw, proposedRaw)
				owPrompt := fmt.Sprintf("Overwrite existing profile %s? Type \"yes\" or \"overwrite\" to confirm (anything else keeps existing file and leaves tool quarantined): ", safe(profPath))
				owAns, err := promptLineAllowEOF(reader, opts.Out, owPrompt)
				if err != nil {
					return err
				}
				if owAns != "yes" && owAns != "overwrite" {
					fmt.Fprintf(opts.Out, "Kept existing profile — %s/%s remains quarantined.\n", safe(upstream), safe(name))
					statusByTool[name] = string(registry.Quarantined)
					continue
				}
			}

			// Validate staged profile and allowed values right away before moving on.
			verified, err := validateStagedTool(upstream, name, candidate, prop.Tool, constraints)
			if err != nil {
				return err
			}
			statusByTool[name] = "approved"
			staged = append(staged, stagedTool{
				ToolName:    name,
				Live:        prop.Tool,
				Profile:     verified,
				Constraints: constraints,
			})
		}
	}

	// Phase 2 & 3: Pre-validate staged batch + policy metadata, then commit
	// atomically with automatic rollback (`tools disable`) on any failure.
	var policyWritten string
	if !opts.DryRun && len(staged) > 0 {
		policyPath := opts.PolicyPath
		if policyPath == "" {
			policyPath = filepath.Join(opts.Root, "configs", "tools", upstream, "policy.json")
		} else if !filepath.IsAbs(policyPath) {
			policyPath = filepath.Join(opts.Root, policyPath)
		}

		// Pre-flight validate every staged profile, allowed values, and existing policy doc.
		if err := preflightStage(upstream, policyPath, opts.Audience, opts.TTL, staged); err != nil {
			return err
		}

		var enabledOps []string
		for _, st := range staged {
			op := upstream + "/" + st.ToolName
			if err := applyToolApproval(opts.Root, opts.Out, upstream, st.ToolName, st.Profile); err != nil {
				rbErr := rollbackEnabled(opts.Root, opts.Out, enabledOps)
				if rbErr != nil {
					return fmt.Errorf("onboard: failed to bind/enable %s (%w); rollback errors: %v", op, err, rbErr)
				}
				return fmt.Errorf("onboard: failed to bind/enable %s (%w); rolled back %d enabled tool(s)", op, err, len(enabledOps))
			}
			enabledOps = append(enabledOps, op)
			statusByTool[st.ToolName] = string(registry.Enabled)
		}

		// Reload verified profiles from the signed registry, build grants, and write policy.
		commitPolicy := func() error {
			m, err := registry.Load(opts.Root, issuerPub)
			if err != nil {
				return err
			}
			pm, err := m.Profiles()
			if err != nil {
				return err
			}

			newGrants := make([]policy.Grant, 0, len(staged))
			approveOut := &ApproveFile{
				Version:        ApproveFileVersion,
				Upstream:       upstream,
				AllowAnonymous: src.AllowAnonymous,
				Audience:       opts.Audience,
				TTL:            opts.TTL,
				Tools:          make(map[string]ApprovedTool, len(staged)),
			}
			for _, st := range staged {
				k := policy.ToolKey{Upstream: upstream, Tool: st.ToolName}
				verified, ok := pm.Lookup(k)
				if !ok {
					return fmt.Errorf("onboard: enabled tool %s/%s missing from verified registry profiles", upstream, st.ToolName)
				}
				digest, err := verified.Digest()
				if err != nil {
					return err
				}
				newGrants = append(newGrants, policy.Grant{
					Tool:        k,
					Profile:     digest,
					Contract:    verified.Contract,
					Constraints: st.Constraints,
				})
				approveOut.Tools[st.ToolName] = ApprovedToolFromProfile(st.Profile, st.Constraints)
			}

			if err := writePolicyFileFn(policyPath, opts.Audience, opts.TTL, ttlDur, newGrants, pm); err != nil {
				return err
			}
			if opts.WriteApproveFile != "" {
				apPath := opts.WriteApproveFile
				if !filepath.IsAbs(apPath) {
					apPath = filepath.Join(opts.Root, apPath)
				}
				if err := SaveApproveFile(apPath, approveOut); err != nil {
					return err
				}
				fmt.Fprintf(opts.Out, "\nApprove file written to %s\n", safe(apPath))
			}
			return nil
		}

		if err := commitPolicy(); err != nil {
			rbErr := rollbackEnabled(opts.Root, opts.Out, enabledOps)
			if rbErr != nil {
				return fmt.Errorf("onboard: policy write failed (%w); rollback errors: %v", err, rbErr)
			}
			return fmt.Errorf("onboard: policy write failed (%w); rolled back %d enabled tool(s)", err, len(enabledOps))
		}
		policyWritten = policyPath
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
	renderStatusTable(opts.Out, fmt.Sprintf("Final status for upstream %q:", safe(upstream)), finalRows)

	if policyWritten != "" {
		fmt.Fprintf(opts.Out, "\nPolicy written to %s\n", safe(policyWritten))
		fmt.Fprintf(opts.Out, "Next: scopelock-admin issue --policy %s --out state/task.cap\n", safe(policyWritten))
	}
	return nil
}

// confirmInteractiveTool renders Effective Authority, lets the administrator
// override the suggested effect ("read" or "write") before approval, and
// requires an explicit typed confirmation ("yes" or the tool name).
func confirmInteractiveTool(r *bufio.Reader, w io.Writer, upstream, toolName string, candidate *profile.Profile, constraints map[string]policy.Constraint) (bool, error) {
	for {
		renderEffectiveAuthority(w, upstream, candidate, constraints, false)
		prompt := fmt.Sprintf("\nApprove %s/%s? Type \"yes\" or %q to confirm, \"read\"/\"write\" to change effect, or anything else to decline: ",
			safe(upstream), safe(toolName), safe(toolName))
		ans, err := promptLineAllowEOF(r, w, prompt)
		if err != nil {
			return false, err
		}
		switch {
		case ans == "yes":
			return true, nil
		case ans == "effect read" || (ans == "read" && (toolName != "read" || candidate.Effect != "read")):
			candidate.Effect = "read"
			fmt.Fprintln(w, "Effect updated to read.")
		case ans == "effect write" || (ans == "write" && (toolName != "write" || candidate.Effect != "write")):
			candidate.Effect = "write"
			fmt.Fprintln(w, "Effect updated to write.")
		case ans == toolName:
			return true, nil
		default:
			return false, nil
		}
	}
}

func validateStagedTool(upstream, toolName string, prof *profile.Profile, live *mcp.Tool, constraints map[string]policy.Constraint) (*profile.Profile, error) {
	clean := prof.Clone()
	clean.RegistryBinding = ""
	raw, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	verified, err := profile.LoadForTool(upstream, raw, live)
	if err != nil {
		return nil, fmt.Errorf("onboard: staged profile validation failed for %s/%s: %w", upstream, toolName, err)
	}
	if err := registry.CheckBindings(verified, live); err != nil {
		return nil, fmt.Errorf("onboard: staged binding validation failed for %s/%s: %w", upstream, toolName, err)
	}
	allowed := make(map[string][]string, len(constraints))
	for k, c := range constraints {
		allowed[k] = c.Values
	}
	if _, err := ValidateAllowedValues(verified, allowed); err != nil {
		return nil, fmt.Errorf("onboard: staged allowed values validation failed for %s/%s: %w", upstream, toolName, err)
	}
	return verified, nil
}

func preflightStage(upstream, policyPath, audience, ttlStr string, staged []stagedTool) error {
	for _, st := range staged {
		if _, err := validateStagedTool(upstream, st.ToolName, st.Profile, st.Live, st.Constraints); err != nil {
			return err
		}
	}
	// If an existing regular policy file is present, verify it decodes strictly
	// and that merging the staged grants will not exceed MaxGrantsV2.
	if fi, err := os.Stat(policyPath); err == nil && !fi.IsDir() {
		raw, err := os.ReadFile(policyPath)
		if err != nil {
			return fmt.Errorf("onboard: read existing policy %s: %w", policyPath, err)
		}
		var existing policyFileDoc
		if err := strictjson.Decode(raw, &existing); err != nil {
			return fmt.Errorf("onboard: existing policy %s is invalid: %w", policyPath, err)
		}
		keys := map[policy.ToolKey]bool{}
		for _, g := range existing.Grants {
			keys[g.Tool] = true
		}
		for _, st := range staged {
			keys[policy.ToolKey{Upstream: upstream, Tool: st.ToolName}] = true
		}
		if len(keys) > policy.MaxGrantsV2 {
			return fmt.Errorf("onboard: merged policy would have %d grants (max %d)", len(keys), policy.MaxGrantsV2)
		}
	} else if len(staged) > policy.MaxGrantsV2 {
		return fmt.Errorf("onboard: staged policy has %d grants (max %d)", len(staged), policy.MaxGrantsV2)
	}
	if audience == "" {
		return errors.New("onboard: audience must be non-empty")
	}
	if d, err := time.ParseDuration(ttlStr); err != nil || d <= 0 {
		return fmt.Errorf("onboard: invalid ttl %q", ttlStr)
	}
	return nil
}

func existingProfileDiff(root, upstream, toolName string, prof *profile.Profile) (string, []byte, []byte, bool, error) {
	profilePath := filepath.Join(root, "configs", "tools", upstream, toolName+".json")
	clean := prof.Clone()
	clean.RegistryBinding = ""
	proposedPretty, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return profilePath, nil, nil, false, err
	}
	proposedPretty = append(proposedPretty, '\n')

	existingRaw, err := os.ReadFile(profilePath)
	if errors.Is(err, os.ErrNotExist) {
		return profilePath, nil, proposedPretty, false, nil
	}
	if err != nil {
		return profilePath, nil, proposedPretty, false, err
	}

	// Compare semantically as canonical profile JSON so harmless formatting
	// differences do not trigger false mismatches, while any field change does.
	proposedCompact, err := json.Marshal(clean)
	if err != nil {
		return profilePath, existingRaw, proposedPretty, true, err
	}
	var existingProf profile.Profile
	if err := strictjson.Decode(existingRaw, &existingProf); err != nil {
		return profilePath, existingRaw, proposedPretty, true, nil
	}
	existingClean := existingProf.Clone()
	existingClean.RegistryBinding = ""
	existingCompact, err := json.Marshal(existingClean)
	if err != nil {
		return profilePath, existingRaw, proposedPretty, true, nil
	}
	return profilePath, existingRaw, proposedPretty, !bytes.Equal(existingCompact, proposedCompact), nil
}

// rollbackEnabled disables every tool that was enabled in this run (in reverse
// order) via the existing `tools disable` registry command path.
func rollbackEnabled(root string, out io.Writer, enabledOps []string) error {
	if len(enabledOps) == 0 {
		return nil
	}
	fmt.Fprintf(out, "\nRolling back %d tool(s) enabled in this run...\n", len(enabledOps))
	var errs []string
	for i := len(enabledOps) - 1; i >= 0; i-- {
		op := enabledOps[i]
		if err := runRegistryCommand(root, io.Discard, []string{"tools", "disable", op}); err != nil {
			errs = append(errs, fmt.Sprintf("disable %s: %v", op, err))
			fmt.Fprintf(out, "  FAILED to disable %s: %s\n", safe(op), safe(err.Error()))
		} else {
			fmt.Fprintf(out, "  disabled %s\n", safe(op))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// applyToolApproval runs the exact manual registry commands (tools review,
// write configs/tools/<upstream>/<tool>.json, tools bind, tools enable).
func applyToolApproval(root string, out io.Writer, upstream, toolName string, prof *profile.Profile) error {
	op := upstream + "/" + toolName
	if err := runRegistryCommand(root, io.Discard, []string{"tools", "review", op}); err != nil {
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
	var bindOut bytes.Buffer
	if err := runRegistryCommand(root, &bindOut, []string{"tools", "bind", op}); err != nil {
		return err
	}
	if bindOut.Len() > 0 {
		fmt.Fprint(out, safeMultiline(bindOut.String()))
	}
	var enableOut bytes.Buffer
	if err := runRegistryCommand(root, &enableOut, []string{"tools", "enable", op}); err != nil {
		return err
	}
	if enableOut.Len() > 0 {
		fmt.Fprint(out, safeMultiline(enableOut.String()))
	}
	return nil
}

func writePolicyFile(path, audience, ttlStr string, ttlDur time.Duration, newGrants []policy.Grant, pm *policy.ProfileMap) error {
	doc := policyFileDoc{
		Audience: audience,
		TTL:      ttlStr,
	}
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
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

	safeAvail := make([]string, len(quarantined))
	for i, q := range quarantined {
		safeAvail[i] = safe(q)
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
			fmt.Fprintf(w, "Unknown or non-quarantined tool %q. Available: %s\n", safe(bad), strings.Join(safeAvail, ", "))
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
				safe(cf.Name), safe(cf.Primitive), safe(primitiveHint(cf)))
			line, err := promptRawLineAllowEOF(r, w, prompt)
			if err != nil {
				return nil, false, err
			}
			if command := strings.TrimSpace(line); command == "" || strings.EqualFold(command, "skip") {
				return nil, true, nil
			}
			var values []string
			if cf.Primitive == "port_list" {
				values = []string{line}
			} else {
				values = splitCSV(line)
			}
			canon, err := CanonicalizeValues(cf, values)
			if err != nil {
				fmt.Fprintf(w, "  Invalid value: %s\n", safe(err.Error()))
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
	case "url_prefix":
		return "absolute HTTP(S) URL prefix e.g. https://docs.lab.invalid/api/"
	case "git_ref":
		return "refs/heads/main, refs/tags/v1, or 40-hex SHA"
	case "repo":
		return "owner/name or owner/*"
	case "cidr":
		return "IP or CIDR e.g. 192.168.56.110/32"
	case "int_set":
		return "ports 1..65535 e.g. 80,443"
	case "port_list":
		return "ports or inclusive ranges e.g. 80-90,443"
	case "id_set":
		return "identifier e.g. auth-log-01"
	case "hostname":
		return "hostname or *.example.org"
	case "enum":
		if len(cf.Enum) > 0 {
			safeEnums := make([]string, len(cf.Enum))
			for i, v := range cf.Enum {
				safeEnums[i] = safe(v)
			}
			return "subset of [" + strings.Join(safeEnums, ", ") + "]"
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
	line, err := promptRawLineAllowEOF(r, w, prompt)
	return strings.TrimSpace(line), err
}

func promptRawLineAllowEOF(r *bufio.Reader, w io.Writer, prompt string) (string, error) {
	fmt.Fprint(w, prompt)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if content, newline := strings.CutSuffix(line, "\n"); newline {
		line = strings.TrimSuffix(content, "\r")
	}
	return line, nil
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
