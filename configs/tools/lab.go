// Package labpolicy supplies the offline issuer and the gateway with the
// same reviewed lab profiles. At dispatch the live definition must also
// match the administrator's pin and the profile contract.
package labpolicy

import (
	"embed"
	"encoding/json"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
)

//go:embed lab/*.json lab-contracts.json
var files embed.FS

var registry = load()

func Profiles() *policy.ProfileMap { return registry }

func load() *policy.ProfileMap {
	raw, err := files.ReadFile("lab-contracts.json")
	if err != nil {
		panic(err)
	}
	var tools map[string]*mcp.Tool
	if err := json.Unmarshal(raw, &tools); err != nil {
		panic(err)
	}
	var ps []*profile.Profile
	for name, tool := range tools {
		data, err := files.ReadFile("lab/" + name + ".json")
		if err != nil {
			panic(err)
		}
		p, err := profile.LoadForTool("lab", data, tool)
		if err != nil {
			panic(err)
		}
		ps = append(ps, p)
	}
	r, err := policy.NewProfileMap(ps...)
	if err != nil {
		panic(err)
	}
	return r
}

// Grants converts one lab CLI or preset selection to independent grants.
// Never use it to aggregate selections or expand an existing mission.
func Grants(networks []string, ports []int, ids []string) []policy.Grant {
	var grants []policy.Grant
	add := func(name string, values map[string][]string) {
		key := policy.ToolKey{Upstream: "lab", Tool: name}
		p, _ := registry.Lookup(key)
		digest, err := p.Digest()
		if err != nil {
			panic(err)
		}
		g := policy.Grant{Tool: key, Profile: digest, Contract: p.Contract, Constraints: map[string]policy.Constraint{}}
		for field, prim := range p.ConstrainedFields() {
			g.Constraints[field] = policy.Constraint{Primitive: prim, Values: values[field]}
		}
		grants = append(grants, g)
	}
	if len(networks)+len(ports) > 0 {
		ps := make([]string, len(ports))
		for i, v := range ports {
			ps[i] = strconv.Itoa(v)
		}
		add(policy.OpScanTCP, map[string][]string{"target": networks, "ports": ps})
	}
	if len(ids) > 0 {
		add(policy.OpReadLabArtifact, map[string][]string{"artifact_id": ids})
	}
	return grants
}

func ScopeV2(audience string, expiry time.Time, networks []string, ports []int, ids []string) policy.ScopeV2 {
	return policy.ScopeV2{Version: 2, Audience: audience, NotAfter: expiry, Grants: Grants(networks, ports, ids)}
}
