// Package labpolicy supplies the offline issuer and the gateway with the
// same reviewed lab profiles. At dispatch the live definition must also
// match the administrator's pin and the profile contract.
package labpolicy

import (
	"embed"
	"encoding/json"
	"errors"
	"scopelock-mcp/internal/primitive"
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
	tools := Definitions()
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

// Definitions returns independent copies of the reviewed offline lab contracts.
func Definitions() map[string]*mcp.Tool {
	raw, err := files.ReadFile("lab-contracts.json")
	if err != nil {
		panic(err)
	}
	var tools map[string]*mcp.Tool
	if err = json.Unmarshal(raw, &tools); err != nil {
		panic(err)
	}
	return tools
}

// BindSelection resolves the lab CLI shorthand against enabled registry
// profiles. Never rewrite identities on grants received over the wire.
func BindSelection(pm *policy.ProfileMap, grants []policy.Grant) []policy.Grant {
	for i, g := range grants {
		if p, ok := pm.Lookup(g.Tool); ok && p.Contract == g.Contract {
			grants[i].Profile, _ = p.Digest()
		}
	}
	return grants
}

// IssueReason supplies operator diagnostics for the original lab selection
// vocabulary. The generic core signals typed failures without tool wording.
func IssueReason(err error) string {
	switch {
	case errors.Is(err, policy.ErrNoGrants):
		return "scope: grants no operation"
	case errors.Is(err, policy.ErrEmptyConstraint):
		return "scope: scan_tcp needs both networks and ports"
	case errors.Is(err, policy.ErrConstraintLimit):
		return "scope: at most 64 entries per list"
	case errors.Is(err, policy.ErrDepth):
		return "scope: max_delegation_depth must be between 0 and 7"
	case errors.Is(err, policy.ErrRole):
		return "scope: invalid allowed role"
	case errors.Is(err, policy.ErrContext):
		return "scope: invalid context id"
	case errors.Is(err, primitive.ErrZeroInteger):
		return "scope: port 0 is not a valid TCP port"
	case errors.Is(err, primitive.ErrMappedPrefix):
		return "scope: IPv4-mapped IPv6 prefix length must be >= 96"
	case errors.Is(err, primitive.ErrIdentifier):
		return "scope: invalid artifact id"
	case errors.Is(err, primitive.ErrUniversal):
		return "scope"
	}
	return err.Error()
}
