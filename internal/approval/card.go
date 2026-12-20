package approval

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
)

type FieldView struct {
	Field     string   `json:"field"`
	Primitive string   `json:"primitive"`
	Display   []string `json:"display"`
}
type GrantView struct {
	Op     string      `json:"op"`
	Verb   string      `json:"verb"`
	Fields []FieldView `json:"fields"`
}
type Change struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}
type Card struct {
	Mode    string      `json:"mode"`
	Current []GrantView `json:"current"`
	Add     []GrantView `json:"add"`
	Changes []Change    `json:"changes"`
	Full    string      `json:"full,omitempty"`
}

func Describe(g policy.Grant, profiles *policy.ProfileMap) (GrantView, bool) {
	p, ok := profiles.Lookup(g.Tool)
	if !ok {
		return GrantView{}, false
	}
	digest, err := p.Digest()
	if err != nil || digest != g.Profile || p.Contract != g.Contract {
		return GrantView{}, false
	}
	fields := p.ConstrainedFields()
	op, err := g.Tool.OperationID()
	if err != nil {
		return GrantView{}, false
	}
	v := GrantView{Op: op, Verb: describeVerb(p), Fields: []FieldView{}}
	for _, name := range p.Card.Fields {
		c, ok := g.Constraints[name]
		if !ok {
			return GrantView{}, false
		}
		if fields[name] != c.Primitive || c.Primitive == "exact" {
			return GrantView{}, false
		}
		prim, ok := primitive.Lookup(c.Primitive)
		if !ok {
			return GrantView{}, false
		}
		values := prim.Describe(c.Values)
		// Only lossless descriptions can stand in for the actual constraints.
		sorted := slices.Clone(values)
		slices.Sort(sorted)
		if len(values) == 0 || !slices.Equal(sorted, c.Values) {
			return GrantView{}, false
		}
		v.Fields = append(v.Fields, FieldView{name, c.Primitive, values})
	}
	return v, len(v.Fields) == len(g.Constraints)
}

func describeVerb(p *profile.Profile) string {
	var passthrough, forbidden []string
	for name, spec := range p.Arguments {
		switch spec.Bind {
		case "passthrough":
			passthrough = append(passthrough, name)
		case "forbidden":
			forbidden = append(forbidden, name)
		}
	}
	if len(passthrough) == 0 && len(forbidden) == 0 {
		return p.Card.Verb
	}
	slices.Sort(passthrough)
	slices.Sort(forbidden)
	notes := make([]string, 0, len(passthrough)+len(forbidden))
	for _, name := range passthrough {
		notes = append(notes, name+": not restricted by ScopeLock (bounded: "+passthroughBounds(p.Arguments[name])+")")
	}
	for _, name := range forbidden {
		notes = append(notes, name+": never sent")
	}
	return p.Card.Verb + " [" + strings.Join(notes, "; ") + "]"
}

func passthroughBounds(spec profile.ArgSpec) string {
	switch spec.Type {
	case "int":
		if spec.Min != nil && spec.Max != nil {
			return "int " + strconv.FormatInt(*spec.Min, 10) + ".." + strconv.FormatInt(*spec.Max, 10)
		}
		return "int"
	case "string":
		parts := []string{"string"}
		if spec.MaxLen != nil {
			parts = append(parts, "max_len="+strconv.Itoa(*spec.MaxLen))
		}
		if len(spec.Enum) > 0 {
			quoted := make([]string, len(spec.Enum))
			for i, v := range spec.Enum {
				quoted[i] = strconv.Quote(v)
			}
			parts = append(parts, "enum=["+strings.Join(quoted, ", ")+"]")
		}
		return strings.Join(parts, " ")
	case "bool":
		return "bool"
	default:
		return spec.Type
	}
}

func (v GrantView) Summary() string {
	parts := []string{v.Verb, "(" + v.Op + ")"}
	for _, f := range v.Fields {
		parts = append(parts, f.Field+" "+strings.Join(f.Display, ", "))
	}
	return strings.Join(parts, " ")
}

// RenderCard receives normalized scopes. When an exact description is
// unavailable, the entire canonical proposal replaces the difference.
func RenderCard(old, next policy.ScopeV2, profiles *policy.ProfileMap) Card {
	return renderCard(old, next, profiles, false)
}

// Unedited expansions use a diff. Once edited, compare the resulting
// authority to the active mission, or to the original request if none exists.
// Derive the mode again before signing, independently of the stored card.
func (p Proposal) reviewCard(profiles *policy.ProfileMap) Card {
	var base policy.ScopeV2
	reference := p.OriginalScope
	if p.BaseScope != nil {
		base = *p.BaseScope
		reference = p.BaseScope
	}
	widened := p.OriginalScope != nil && !p.ProposedScope.SubsetOf(*reference)
	return renderCard(base, p.ProposedScope, profiles, widened)
}

func renderCard(old, next policy.ScopeV2, profiles *policy.ProfileMap, forceFull bool) Card {
	card := Card{Mode: "diff", Current: []GrantView{}, Add: []GrantView{}, Changes: []Change{}}
	full := func() Card {
		raw, err := next.CanonicalJSON()
		if err != nil {
			return Card{Mode: "invalid"}
		}
		return Card{Mode: "full", Full: string(raw), Current: []GrantView{}, Add: []GrantView{}, Changes: []Change{}}
	}
	for _, sc := range []policy.ScopeV2{old, next} {
		for _, g := range sc.Grants {
			for _, c := range g.Constraints {
				if _, ok := primitive.Lookup(c.Primitive); !ok {
					return Card{Mode: "invalid"}
				}
			}
		}
	}
	if forceFull {
		return full()
	}
	for _, g := range old.Grants {
		v, ok := Describe(g, profiles)
		if !ok {
			return full()
		}
		card.Current = append(card.Current, v)
	}
	for _, g := range next.Grants {
		v, ok := Describe(g, profiles)
		if !ok {
			return full()
		}
		if !g.CoveredBy(old.Grants) {
			card.Add = append(card.Add, v)
		}
	}
	scalar := func(name, a, b string) {
		if old.Version == 0 || a != b {
			if old.Version == 0 {
				a = ""
			}
			card.Changes = append(card.Changes, Change{name, a, b})
		}
	}
	depth := func(n *int) string {
		if n == nil {
			return "unrestricted"
		}
		return strconv.Itoa(*n)
	}
	optional := func(v string) string {
		if v == "" {
			return "unrestricted"
		}
		return strconv.Quote(v)
	}
	scalar("audience", old.Audience, next.Audience)
	scalar("expiry", old.NotAfter.Format(time.RFC3339), next.NotAfter.Format(time.RFC3339))
	scalar("delegation depth", depth(old.MaxDelegationDepth), depth(next.MaxDelegationDepth))
	scalar("role", optional(old.AllowedRole), optional(next.AllowedRole))
	scalar("context", optional(old.ContextID), optional(next.ContextID))
	return card
}

func cloneViews(views []GrantView) []GrantView {
	out := slices.Clone(views)
	for i, v := range out {
		out[i].Fields = slices.Clone(v.Fields)
		for j, f := range v.Fields {
			out[i].Fields[j].Display = slices.Clone(f.Display)
		}
	}
	return out
}

func (p Proposal) snapshot() Proposal {
	// No slice, map or pointer in the pending record may escape the lock.
	p.OriginalScope = nil
	p.AgentGrantCeilings = nil
	p.ExplicitRequirements = slices.Clone(p.ExplicitRequirements)
	p.InferredPermissions = slices.Clone(p.InferredPermissions)
	p.AmbiguousOrMissing = slices.Clone(p.AmbiguousOrMissing)
	p.ProposedScope = p.ProposedScope.Clone()
	if p.ApprovedScope != nil {
		s := p.ApprovedScope.Clone()
		p.ApprovedScope = &s
	}
	if p.BaseScope != nil {
		s := p.BaseScope.Clone()
		p.BaseScope = &s
	}
	for _, dst := range []**time.Time{&p.DecidedAt, &p.ConsumedAt, &p.CapabilityExpiresAt} {
		if *dst != nil {
			t := **dst
			*dst = &t
		}
	}
	p.Diff.Current = cloneViews(p.Diff.Current)
	p.Diff.Add = cloneViews(p.Diff.Add)
	p.Diff.Changes = slices.Clone(p.Diff.Changes)
	return p
}
