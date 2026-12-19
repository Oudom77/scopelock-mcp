package approval

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/onboard"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

// OperatorToolsResponse is the JSON body of GET /operator/tools.
type OperatorToolsResponse struct {
	RegistryLoaded bool               `json:"registry_loaded"`
	Tools          []OperatorToolView `json:"tools"`
}

// OperatorToolArgView describes one argument (or composite field) of a tool
// and how ScopeLock binds it.
type OperatorToolArgView struct {
	Name          string   `json:"name"`
	BindingKind   string   `json:"binding_kind"` // "restricted", "not_restricted", "forbidden"
	Bind          string   `json:"bind,omitempty"`
	Primitive     string   `json:"primitive,omitempty"`
	Bounds        string   `json:"bounds,omitempty"`
	Summary       string   `json:"summary"`
	Required      bool     `json:"required"`
	Composite     bool     `json:"composite,omitempty"`
	CompositeOf   []string `json:"composite_of,omitempty"`
	NotRestricted bool     `json:"not_restricted,omitempty"`
	Forbidden     bool     `json:"forbidden,omitempty"`
	AllowedValues []string `json:"allowed_values,omitempty"`
	Unsupported   bool     `json:"unsupported,omitempty"`
	Reason        string   `json:"reason,omitempty"`
}

// OperatorToolView is the read-only operator view of one upstream tool in the
// signed registry trusted by the approval service at startup.
type OperatorToolView struct {
	Upstream       string                `json:"upstream"`
	AllowAnonymous bool                  `json:"allow_anonymous,omitempty"`
	Name           string                `json:"name"`
	Operation      string                `json:"operation"`
	PublicName     string                `json:"public_name"`
	Status         string                `json:"status"` // "quarantined", "enabled", "disabled", "drifted", "reviewed"
	Effect         string                `json:"effect,omitempty"`
	EffectSummary  string                `json:"effect_summary,omitempty"`
	Description    string                `json:"description,omitempty"`
	ContractHash   string                `json:"contract_hash,omitempty"`
	ProfileDigest  string                `json:"profile_digest,omitempty"`
	Arguments      []OperatorToolArgView `json:"arguments"`
	NotRestricted  []string              `json:"not_restricted"`
	ForbiddenArgs  []string              `json:"forbidden_args"`
	AllowedValues  map[string][]string   `json:"allowed_values,omitempty"`
	AllowedSource  string                `json:"allowed_source,omitempty"`
	Unsupported    bool                  `json:"unsupported,omitempty"`
	Blocked        bool                  `json:"blocked,omitempty"`
	BlockedReasons []string              `json:"blocked_reasons,omitempty"`
	AdminCommand   string                `json:"admin_command"`
}

func (s *HTTPServer) handleOperatorTools(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, buildOperatorTools(s.registry, s.disabledDir, s.svc))
}

func buildOperatorTools(m *registry.Manifest, disabledDir string, svc *Service) OperatorToolsResponse {
	resp := OperatorToolsResponse{
		RegistryLoaded: m != nil,
		Tools:          []OperatorToolView{},
	}
	if m == nil {
		return resp
	}

	pm, _ := m.Profiles()
	allowedByGrant, sourceByGrant := collectAllowedValues(svc, pm)

	ops := slices.Sorted(maps.Keys(m.Tools))
	for _, op := range ops {
		e := m.Tools[op]
		if e == nil || e.State == registry.Removed {
			continue
		}
		id, name, hasSep := strings.Cut(op, "/")
		if !hasSep {
			continue
		}
		src := m.Upstreams[id]
		k := policy.ToolKey{Upstream: id, Tool: name}
		view := OperatorToolView{
			Upstream:       sanitizeUpstreamText(id),
			AllowAnonymous: src.AllowAnonymous,
			Name:           sanitizeUpstreamText(name),
			Operation:     sanitizeUpstreamText(op),
			PublicName:    sanitizeUpstreamText(registry.PublicName(k)),
			Arguments:     []OperatorToolArgView{},
			NotRestricted: []string{},
			ForbiddenArgs: []string{},
			AdminCommand:  fmt.Sprintf("scopelock-admin add %s --tools %s", sanitizeUpstreamText(id), sanitizeUpstreamText(name)),
		}
		if e.Definition != nil && e.Definition.Description != "" {
			view.Description = sanitizeUpstreamText(e.Definition.Description)
		}

		if e.Profile != nil {
			populateReviewedTool(&view, id, src, e, pm, disabledDir)
		} else {
			populateQuarantinedTool(&view, id, e)
		}

		// Attach allowed values from active mission or root policy when the
		// grant matches this tool's operation, contract hash, and profile digest.
		if view.ProfileDigest != "" && view.ContractHash != "" {
			gk := grantLookupKey{op: op, contract: view.ContractHash, profile: view.ProfileDigest}
			if valsByField, ok := allowedByGrant[gk]; ok && len(valsByField) > 0 {
				view.AllowedValues = make(map[string][]string, len(valsByField))
				for field, vals := range valsByField {
					view.AllowedValues[sanitizeUpstreamText(field)] = slices.Clone(vals)
				}
				view.AllowedSource = sourceByGrant[gk]
				for i := range view.Arguments {
					if view.Arguments[i].BindingKind == "restricted" {
						if vals, ok := view.AllowedValues[view.Arguments[i].Name]; ok {
							view.Arguments[i].AllowedValues = slices.Clone(vals)
						}
					}
				}
			}
		}

		resp.Tools = append(resp.Tools, view)
	}
	return resp
}

func populateReviewedTool(view *OperatorToolView, upstream string, src registry.Source, e *registry.Entry, pm *policy.ProfileMap, disabledDir string) {
	prof := e.Profile
	view.Effect = sanitizeUpstreamText(prof.Effect)
	view.EffectSummary = formatEffectSummary(prof.Effect, false)
	view.ContractHash = sanitizeUpstreamText(prof.Contract)
	view.ProfileDigest = sanitizeUpstreamText(boundProfileDigest(upstream, src, e, pm))

	switch e.State {
	case registry.Enabled:
		view.Status = "enabled"
		if isDrifted(e, view.ProfileDigest, disabledDir) {
			view.Status = "drifted"
		}
	case registry.Disabled:
		view.Status = "disabled"
	case registry.Reviewed:
		view.Status = "reviewed"
	default:
		view.Status = "quarantined"
	}

	var args []OperatorToolArgView
	for _, name := range slices.Sorted(maps.Keys(prof.Composites)) {
		cspec := prof.Composites[name]
		safeName := sanitizeUpstreamText(name)
		safeFields := sanitizeSlice(cspec.Fields)
		prim := sanitizeUpstreamText(cspec.Primitive)
		args = append(args, OperatorToolArgView{
			Name:        safeName,
			BindingKind: "restricted",
			Bind:        "constrained",
			Primitive:   prim,
			Summary:     fmt.Sprintf("restricted (%s, composite of %s)", prim, strings.Join(safeFields, " + ")),
			Required:    cspec.Required,
			Composite:   true,
			CompositeOf: safeFields,
		})
	}
	for _, name := range slices.Sorted(maps.Keys(prof.Arguments)) {
		spec := prof.Arguments[name]
		safeName := sanitizeUpstreamText(name)
		switch spec.Bind {
		case "constrained":
			prim := sanitizeUpstreamText(spec.Primitive)
			av := OperatorToolArgView{
				Name:        safeName,
				BindingKind: "restricted",
				Bind:        "constrained",
				Primitive:   prim,
				Required:    spec.Required,
				Summary:     fmt.Sprintf("restricted (%s)", prim),
			}
			if spec.Primitive == "exact" {
				av.NotRestricted = true
				av.Summary = "restricted (exact — free-text literal, not restricted by ScopeLock semantically)"
				view.NotRestricted = append(view.NotRestricted,
					fmt.Sprintf("%s (exact free-text literal — not restricted by ScopeLock semantically)", safeName))
			}
			args = append(args, av)
		case "passthrough":
			bounds := sanitizeUpstreamText(registry.FormatPassthroughBounds(spec))
			args = append(args, OperatorToolArgView{
				Name:          safeName,
				BindingKind:   "not_restricted",
				Bind:          "passthrough",
				Bounds:        bounds,
				Required:      spec.Required,
				NotRestricted: true,
				Summary:       fmt.Sprintf("not restricted by ScopeLock (passthrough %s)", bounds),
			})
			view.NotRestricted = append(view.NotRestricted,
				fmt.Sprintf("%s (passthrough %s — not restricted by ScopeLock)", safeName, bounds))
		case "forbidden":
			args = append(args, OperatorToolArgView{
				Name:        safeName,
				BindingKind: "forbidden",
				Bind:        "forbidden",
				Forbidden:   true,
				Summary:     "forbidden (never sent)",
			})
			view.ForbiddenArgs = append(view.ForbiddenArgs, safeName)
		}
	}
	slices.SortFunc(args, func(a, b OperatorToolArgView) int {
		return strings.Compare(a.Name, b.Name)
	})
	view.Arguments = args
}

func populateQuarantinedTool(view *OperatorToolView, upstream string, e *registry.Entry) {
	switch e.State {
	case registry.Disabled:
		view.Status = "disabled"
	default:
		view.Status = "quarantined"
	}
	if e.Definition == nil {
		view.Unsupported = true
		view.Blocked = true
		view.BlockedReasons = []string{"missing tool definition in registry"}
		return
	}
	if fp, err := toolcontract.Fingerprint(e.Definition); err == nil {
		view.ContractHash = sanitizeUpstreamText(fp)
	}
	prop, err := onboard.Propose(upstream, e.Definition, nil)
	if err != nil {
		view.Unsupported = true
		view.Blocked = true
		view.BlockedReasons = []string{sanitizeUpstreamText(err.Error())}
		return
	}
	view.Effect = sanitizeUpstreamText(prop.Profile.Effect)
	view.EffectSummary = formatEffectSummary(prop.Profile.Effect, true)

	for _, a := range prop.Args {
		safeName := sanitizeUpstreamText(a.Name)
		reason := a.Note
		if reason == "" {
			reason = a.Reason
		}
		av := OperatorToolArgView{
			Name:        safeName,
			Bind:        sanitizeUpstreamText(a.Bind),
			Required:    a.Required,
			Composite:   a.IsComposite,
			CompositeOf: sanitizeSlice(a.CompositeOf),
			Unsupported: a.Unsupported || a.Blocking,
			Reason:      sanitizeUpstreamText(reason),
		}
		switch a.Bind {
		case "constrained":
			prim := sanitizeUpstreamText(a.Primitive)
			av.BindingKind = "restricted"
			av.Primitive = prim
			if a.IsComposite {
				av.Summary = fmt.Sprintf("restricted (%s, composite of %s)", prim, strings.Join(av.CompositeOf, " + "))
			} else if a.FreeText || a.Primitive == "exact" {
				av.NotRestricted = true
				av.Summary = "restricted (exact — free-text literal, not restricted by ScopeLock semantically)"
				view.NotRestricted = append(view.NotRestricted,
					fmt.Sprintf("%s (exact free-text literal — not restricted by ScopeLock semantically)", safeName))
			} else {
				av.Summary = fmt.Sprintf("restricted (%s)", prim)
			}
		case "passthrough":
			bounds := sanitizeUpstreamText(a.Bounds)
			av.BindingKind = "not_restricted"
			av.Bounds = bounds
			av.NotRestricted = true
			av.Summary = fmt.Sprintf("not restricted by ScopeLock (passthrough %s)", bounds)
			view.NotRestricted = append(view.NotRestricted,
				fmt.Sprintf("%s (passthrough %s — not restricted by ScopeLock)", safeName, bounds))
		case "forbidden":
			av.BindingKind = "forbidden"
			av.Forbidden = true
			av.Summary = "forbidden (never sent)"
			view.ForbiddenArgs = append(view.ForbiddenArgs, safeName)
		}
		view.Arguments = append(view.Arguments, av)
	}

	var blocked []string
	for _, r := range prop.BlockingReasons {
		blocked = append(blocked, sanitizeUpstreamText(r))
	}
	if len(blocked) > 0 {
		view.Unsupported = true
		view.Blocked = true
		view.BlockedReasons = blocked
	}
}

func isDrifted(e *registry.Entry, profileDigest, disabledDir string) bool {
	if e != nil && e.Definition != nil && e.Profile != nil {
		if fp, err := toolcontract.Fingerprint(e.Definition); err == nil && fp != e.Profile.Contract {
			return true
		}
	}
	if disabledDir != "" && profile.ValidSHA256Digest(profileDigest) {
		markerPath := filepath.Join(disabledDir, strings.TrimPrefix(profileDigest, "sha256:"))
		if _, err := os.Lstat(markerPath); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func boundProfileDigest(upstream string, src registry.Source, e *registry.Entry, pm *policy.ProfileMap) string {
	if e == nil || e.Profile == nil {
		return ""
	}
	if pm != nil {
		k := policy.ToolKey{Upstream: upstream, Tool: e.Profile.Tool.Name}
		if verified, ok := pm.Lookup(k); ok {
			if d, err := verified.Digest(); err == nil {
				return d
			}
		}
	}
	p := e.Profile.Clone()
	if p.RegistryBinding == "" && e.PolicyVersion > 0 {
		if binding, err := json.Marshal([]any{compile.SemanticsV2, upstream, src, e.PolicyVersion}); err == nil {
			p.RegistryBinding = fmt.Sprintf("sha256:%x", sha256.Sum256(binding))
		}
	}
	d, err := p.Digest()
	if err != nil {
		return ""
	}
	return d
}

func formatEffectSummary(effect string, quarantined bool) string {
	var base string
	switch effect {
	case "write":
		base = "WRITE (modifies external state)"
	case "read":
		base = "READ (read-only)"
	default:
		base = sanitizeUpstreamText(effect)
	}
	if quarantined && base != "" {
		return base + " [suggested — quarantined]"
	}
	return base
}

type grantLookupKey struct {
	op       string
	contract string
	profile  string
}

func collectAllowedValues(svc *Service, manifestPM *policy.ProfileMap) (map[grantLookupKey]map[string][]string, map[grantLookupKey]string) {
	allowed := map[grantLookupKey]map[string][]string{}
	sources := map[grantLookupKey]string{}
	if svc == nil {
		return allowed, sources
	}

	addGrants := func(grants []policy.Grant, source string, overwrite bool) {
		for _, g := range grants {
			op, err := g.Tool.OperationID()
			if err != nil {
				continue
			}
			gk := grantLookupKey{op: op, contract: g.Contract, profile: g.Profile}
			if !overwrite {
				if _, exists := sources[gk]; exists && sources[gk] != source {
					continue
				}
			}
			sources[gk] = source
			if allowed[gk] == nil {
				allowed[gk] = map[string][]string{}
			}
			for field, c := range g.Constraints {
				for _, v := range c.Values {
					sv := sanitizeUpstreamText(v)
					if !slices.Contains(allowed[gk][field], sv) {
						allowed[gk][field] = append(allowed[gk][field], sv)
					}
				}
				slices.Sort(allowed[gk][field])
			}
		}
	}

	// Prefer the active mission's grants when armed.
	if am, ok := svc.ActiveMission(); ok {
		addGrants(am.ApprovedScope.Grants, "active_mission", true)
	}

	// Fill any remaining tools from the configured root policy (ceiling).
	if ceil := svc.Ceiling(); ceil != nil {
		var maxScope policy.ScopeV2
		var err error
		if svc.profiles != nil {
			maxScope, _, _, err = ceil.parsed(svc.profiles)
		}
		if (err != nil || len(maxScope.Grants) == 0) && manifestPM != nil {
			maxScope, _, _, err = ceil.parsed(manifestPM)
		}
		if err == nil {
			addGrants(maxScope.Grants, "root_policy", false)
		}
	}

	return allowed, sources
}

func sanitizeSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = sanitizeUpstreamText(s)
	}
	return out
}

// isBidiControl reports whether r is a Unicode bidirectional override,
// embedding, isolate, or mark control character (Trojan Source / layout spoof).
func isBidiControl(r rune) bool {
	switch r {
	case 0x061C, // ARABIC LETTER MARK
		0x200E, // LEFT-TO-RIGHT MARK
		0x200F, // RIGHT-TO-LEFT MARK
		0x202A, // LEFT-TO-RIGHT EMBEDDING
		0x202B, // RIGHT-TO-LEFT EMBEDDING
		0x202C, // POP DIRECTIONAL FORMATTING
		0x202D, // LEFT-TO-RIGHT OVERRIDE
		0x202E, // RIGHT-TO-LEFT OVERRIDE
		0x2066, // LEFT-TO-RIGHT ISOLATE
		0x2067, // RIGHT-TO-LEFT ISOLATE
		0x2068, // FIRST STRONG ISOLATE
		0x2069: // POP DIRECTIONAL ISOLATE
		return true
	default:
		return false
	}
}

// sanitizeUpstreamText replaces control characters (C0 0x00..0x1F including
// ESC/CR/LF/TAB, DEL 0x7F, C1 U+0080..U+009F including 8-bit CSI U+009B),
// Unicode bidi control characters, and invalid UTF-8 bytes with visible ASCII
// escape sequences so untrusted upstream strings cannot spoof terminal or
// browser UI display.
func sanitizeUpstreamText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case (r >= 0x80 && r <= 0x9f) || isBidiControl(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}
