package adapter

import (
	"encoding/json"
	"strings"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/policy"
)

type scope []approval.GrantView

func (s *server) display(sc policy.ScopeV2) scope {
	out := scope{}
	for _, g := range sc.Grants {
		if v, ok := approval.Describe(g, s.broker.Verifier.Profiles()); ok {
			out = append(out, v)
		} else {
			// Preserve the entire grant, including the identity, even if the
			// primitive cannot produce a lossless human description.
			raw, _ := json.Marshal(g)
			out = append(out, approval.GrantView{Op: g.Tool.Upstream + "/" + g.Tool.Tool, Verb: "Full grant " + string(raw), Fields: []approval.FieldView{}})
		}
	}
	return out
}

func narrow(req policy.Request) policy.ScopeV2 {
	return policy.ScopeV2{Version: 2, Grants: []policy.Grant{req.Grant()}}
}

func (sc scope) summary() string {
	parts := make([]string, len(sc))
	for i, g := range sc {
		parts[i] = g.Summary()
	}
	return strings.Join(parts, " and ")
}
