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
	fmt.Fprintln(w, title)
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  TOOL\tSTATUS\tEFFECT\tSUMMARY")
	for _, r := range rows {
		eff := r.Effect
		if eff == "" {
			eff = "-"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", r.Tool, r.Status, eff, r.Summary)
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
		return err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, def, "  ", "  "); err != nil {
		return err
	}
	fmt.Fprintf(w, "\n=== Tool: %s/%s ===\n", upstream, t.Name)
	fmt.Fprintf(w, "Contract hash: %s\n", contract)
	fmt.Fprintln(w, "Fingerprinted definition and schema (same as tools review):")
	fmt.Fprintf(w, "  %s\n", pretty.String())
	return nil
}

func renderProposal(w io.Writer, prop *Proposal) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Proposed bindings (suggestion, not a decision):")
	fmt.Fprintf(w, "  effect: %s (%s) [suggestion, not a decision]\n", prop.Profile.Effect, prop.EffectReason)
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
			label := a.Name
			if a.IsComposite {
				label = fmt.Sprintf("%s (composite of %s)", a.Name, strings.Join(a.CompositeOf, " + "))
			}
			fmt.Fprintf(w, "  %s: constrained (%s, %s) — %s [suggestion, not a decision]\n",
				label, a.Primitive, req, a.Reason)
		case "passthrough":
			fmt.Fprintf(w, "  %s: passthrough (%s, %s) — %s [suggestion, not a decision]\n",
				a.Name, a.Bounds, req, a.Reason)
		case "forbidden":
			extra := ""
			if a.Blocking {
				extra = " [BLOCKING: required by schema]"
			}
			fmt.Fprintf(w, "  %s: forbidden (never sent) — %s%s [suggestion, not a decision]\n",
				a.Name, a.Reason, extra)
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
					fmt.Sprintf("%s: passthrough (%s) — not restricted by ScopeLock", name, registry.FormatPassthroughBounds(spec)))
			case spec.Bind == "constrained" && spec.Primitive == "exact":
				unrestricted = append(unrestricted,
					fmt.Sprintf("%s: exact free-text literal — not restricted by ScopeLock semantically (review full literal)", name))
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
				unsupported = append(unsupported, fmt.Sprintf("%s: %s", a.Name, note))
			}
		}
		for _, r := range prop.BlockingReasons {
			// Avoid duplicating per-argument notes already listed above.
			if !strings.HasPrefix(r, "argument ") {
				unsupported = append(unsupported, r)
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
	fmt.Fprintf(w, "Effective authority for %s/%s:\n", upstream, prof.Tool.Name)
	fmt.Fprintf(w, "  Tool:       %s/%s (public name: %s)\n", upstream, prof.Tool.Name, registry.PublicName(k))
	fmt.Fprintf(w, "  Contract:   %s\n", prof.Contract)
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
				fmt.Fprintf(w, "    - %s (%s): allowed values = [%s]\n",
					cf.Name, cf.Primitive, strings.Join(c.Values, ", "))
			case dryRunMissing:
				fmt.Fprintf(w, "    - %s (%s): allowed values = <required: supply via --allow-root, prompt, or --approve-file>\n",
					cf.Name, cf.Primitive)
			default:
				fmt.Fprintf(w, "    - %s (%s): allowed values = (none)\n", cf.Name, cf.Primitive)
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
			unrestricted = append(unrestricted, fmt.Sprintf("%s (passthrough %s — not restricted by ScopeLock)", name, registry.FormatPassthroughBounds(spec)))
		case "constrained":
			if spec.Primitive == "exact" {
				unrestricted = append(unrestricted, fmt.Sprintf("%s (exact free-text literal — not restricted by ScopeLock semantically)", name))
			}
		case "forbidden":
			forbidden = append(forbidden, name)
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
