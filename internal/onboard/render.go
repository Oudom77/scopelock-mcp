package onboard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/toolcontract"
)

type statusRow struct {
	Tool    string
	Status  string // quarantined / proposed / approved / enabled / disabled
	Effect  string
	Summary string
}

func renderStatusTable(w io.Writer, title string, rows []statusRow) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, safe(title))
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  TOOL\tSTATUS\tEFFECT\tSUMMARY")
	for _, r := range rows {
		eff := r.Effect
		if eff == "" {
			eff = "-"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", safe(r.Tool), safe(r.Status), safe(eff), safe(r.Summary))
	}
	_ = tw.Flush()
}

func summarizeProposal(prop *Proposal) string {
	if prop == nil {
		return "-"
	}
	var restricted, unrestricted, forbidden, blocking int
	for _, a := range prop.Args {
		switch a.Bind {
		case "constrained":
			restricted++
			if a.FreeText {
				unrestricted++
			}
		case "passthrough":
			unrestricted++
		case "forbidden":
			forbidden++
		}
		if a.Blocking {
			blocking++
		}
	}
	var parts []string
	if restricted > 0 {
		parts = append(parts, fmt.Sprintf("%d restricted", restricted))
	}
	if unrestricted > 0 {
		parts = append(parts, fmt.Sprintf("%d unrestricted", unrestricted))
	}
	if forbidden > 0 {
		parts = append(parts, fmt.Sprintf("%d forbidden", forbidden))
	}
	if blocking > 0 || len(prop.BlockingReasons) > 0 {
		parts = append(parts, "BLOCKED (unsupported)")
	}
	if len(parts) == 0 {
		return "no arguments"
	}
	return strings.Join(parts, ", ")
}

func renderToolDefinition(w io.Writer, upstream string, t *mcp.Tool, contract string) error {
	def, err := toolcontract.Definition(t)
	if err != nil {
		return sanitizeErr(err)
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, def, "  ", "  "); err != nil {
		return sanitizeErr(err)
	}
	fmt.Fprintf(w, "\n=== Tool: %s/%s ===\n", safe(upstream), safe(t.Name))
	fmt.Fprintf(w, "Contract hash: %s\n", safe(contract))
	fmt.Fprintln(w, "Fingerprinted definition and schema (same as tools review):")
	fmt.Fprintf(w, "  %s\n", safeMultiline(pretty.String()))
	return nil
}

func renderProposal(w io.Writer, prop *Proposal) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Proposed bindings (suggestion, not a decision):")
	fmt.Fprintf(w, "  effect: %s (%s) [suggestion, not a decision]\n", safe(prop.Profile.Effect), safe(prop.EffectReason))
	if len(prop.Args) == 0 {
		fmt.Fprintln(w, "  (no arguments)")
		return
	}
	for _, a := range prop.Args {
		req := "optional"
		if a.Required {
			req = "required"
		}
		switch a.Bind {
		case "constrained":
			label := safe(a.Name)
			if a.IsComposite {
				safeFields := make([]string, len(a.CompositeOf))
				for i, f := range a.CompositeOf {
					safeFields[i] = safe(f)
				}
				label = fmt.Sprintf("%s (composite of %s)", safe(a.Name), strings.Join(safeFields, " + "))
			}
			fmt.Fprintf(w, "  %s: constrained (%s, %s) — %s [suggestion, not a decision]\n",
				label, safe(a.Primitive), req, safe(a.Reason))
		case "passthrough":
			fmt.Fprintf(w, "  %s: passthrough (%s, %s) — %s [suggestion, not a decision]\n",
				safe(a.Name), safe(a.Bounds), req, safe(a.Reason))
		case "forbidden":
			extra := ""
			if a.Blocking {
				extra = " [BLOCKING: required by schema]"
			}
			fmt.Fprintf(w, "  %s: forbidden (never sent) — %s%s [suggestion, not a decision]\n",
				safe(a.Name), safe(a.Reason), extra)
		}
	}
}

func renderUnrestrictedAndUnsupported(w io.Writer, prof *profile.Profile, prop *Proposal) {
	var unrestricted []string
	var unsupported []string

	if prof != nil {
		argNames := make([]string, 0, len(prof.Arguments))
		for k := range prof.Arguments {
			argNames = append(argNames, k)
		}
		slices.Sort(argNames)
		for _, name := range argNames {
			spec := prof.Arguments[name]
			switch {
			case spec.Bind == "passthrough":
				unrestricted = append(unrestricted,
					fmt.Sprintf("%s: passthrough (%s) — not restricted by ScopeLock", safe(name), safe(registry.FormatPassthroughBounds(spec))))
			case spec.Bind == "constrained" && spec.Primitive == "exact":
				unrestricted = append(unrestricted,
					fmt.Sprintf("%s: exact free-text literal — not restricted by ScopeLock semantically (review full literal)", safe(name)))
			}
		}
	}
	if prop != nil {
		for _, a := range prop.Args {
			if a.Unsupported || a.Blocking {
				note := a.Note
				if note == "" {
					note = a.Reason
				}
				unsupported = append(unsupported, fmt.Sprintf("%s: %s", safe(a.Name), safe(note)))
			}
		}
		for _, r := range prop.BlockingReasons {
			// Avoid duplicating per-argument notes already listed above.
			if !strings.HasPrefix(r, "argument ") {
				unsupported = append(unsupported, safe(r))
			}
		}
	}

	fmt.Fprintln(w)
	if len(unrestricted) > 0 {
		fmt.Fprintln(w, "*** NOT RESTRICTED by ScopeLock ***")
		for _, line := range unrestricted {
			fmt.Fprintf(w, "  - %s\n", line)
		}
	} else {
		fmt.Fprintln(w, "NOT RESTRICTED by ScopeLock: none")
	}

	if len(unsupported) > 0 {
		fmt.Fprintln(w, "*** UNSUPPORTED ARGUMENTS / SCHEMA (blocking) ***")
		for _, line := range unsupported {
			fmt.Fprintf(w, "  - %s\n", line)
		}
	}
}

func renderEffectiveAuthority(w io.Writer, upstream string, prof *profile.Profile, constraints map[string]policy.Constraint, dryRunMissing bool) {
	k := policy.ToolKey{Upstream: upstream, Tool: prof.Tool.Name}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Effective authority for %s/%s:\n", safe(upstream), safe(prof.Tool.Name))
	fmt.Fprintf(w, "  Tool:       %s/%s (public name: %s)\n", safe(upstream), safe(prof.Tool.Name), safe(registry.PublicName(k)))
	fmt.Fprintf(w, "  Contract:   %s\n", safe(prof.Contract))
	effectWord := "READ (read-only)"
	if prof.Effect == "write" {
		effectWord = "WRITE (modifies external state)"
	}
	fmt.Fprintf(w, "  Effect:     %s\n", effectWord)

	cfields := ConstrainedFieldsOf(prof)
	fmt.Fprintln(w, "  Restricted arguments:")
	if len(cfields) == 0 {
		fmt.Fprintln(w, "    - (none)")
	} else {
		for _, cf := range cfields {
			c, ok := constraints[cf.Name]
			switch {
			case ok && len(c.Values) > 0:
				safeVals := make([]string, len(c.Values))
				for i, v := range c.Values {
					safeVals[i] = safe(v)
				}
				fmt.Fprintf(w, "    - %s (%s): allowed values = [%s]\n",
					safe(cf.Name), safe(cf.Primitive), strings.Join(safeVals, ", "))
			case dryRunMissing:
				fmt.Fprintf(w, "    - %s (%s): allowed values = <required: supply via --allow-root, prompt, or --approve-file>\n",
					safe(cf.Name), safe(cf.Primitive))
			default:
				fmt.Fprintf(w, "    - %s (%s): allowed values = (none)\n", safe(cf.Name), safe(cf.Primitive))
			}
		}
	}

	var unrestricted, forbidden []string
	argNames := make([]string, 0, len(prof.Arguments))
	for name := range prof.Arguments {
		argNames = append(argNames, name)
	}
	slices.Sort(argNames)
	for _, name := range argNames {
		spec := prof.Arguments[name]
		switch spec.Bind {
		case "passthrough":
			unrestricted = append(unrestricted, fmt.Sprintf("%s (passthrough %s — not restricted by ScopeLock)", safe(name), safe(registry.FormatPassthroughBounds(spec))))
		case "constrained":
			if spec.Primitive == "exact" {
				unrestricted = append(unrestricted, fmt.Sprintf("%s (exact free-text literal — not restricted by ScopeLock semantically)", safe(name)))
			}
		case "forbidden":
			forbidden = append(forbidden, safe(name))
		}
	}

	fmt.Fprintln(w, "  Unrestricted arguments (not restricted by ScopeLock):")
	if len(unrestricted) == 0 {
		fmt.Fprintln(w, "    - (none)")
	} else {
		for _, u := range unrestricted {
			fmt.Fprintf(w, "    - %s\n", u)
		}
	}

	fmt.Fprintln(w, "  Forbidden arguments (never sent):")
	if len(forbidden) == 0 {
		fmt.Fprintln(w, "    - (none)")
	} else {
		fmt.Fprintf(w, "    - %s\n", strings.Join(forbidden, ", "))
	}
}

func renderProfileDiff(w io.Writer, path string, existingRaw, proposedRaw []byte) {
	fmt.Fprintf(w, "\nExisting profile %s differs from proposed profile:\n", safe(path))
	fmt.Fprintln(w, "--- existing:")
	fmt.Fprintf(w, "%s\n", safeMultiline(strings.TrimRight(string(existingRaw), "\n")))
	fmt.Fprintln(w, "+++ proposed:")
	fmt.Fprintf(w, "%s\n", safeMultiline(strings.TrimRight(string(proposedRaw), "\n")))
}
