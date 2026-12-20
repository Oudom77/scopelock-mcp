package approval

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/strictjson"
)

// AgentCeilings holds the validated grant limits for OpenCode child sessions.
type AgentCeilings struct {
	grants map[string][]policy.Grant
}

// LoadAgentCeilings reads an optional map from agent names to ScopeV2 grant
// lists. An absent file disables enforcement. An empty object enables it and
// denies all children.
func LoadAgentCeilings(path, rootPath string, pm *policy.ProfileMap) (*AgentCeilings, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	var grants map[string][]policy.Grant
	if err := strictjson.Decode(data, &grants); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	root, err := LoadCeilingFor(rootPath, pm)
	if err != nil {
		return nil, fmt.Errorf("root ceiling: %w", err)
	}
	parent, _, _, err := root.parsed(pm)
	if err != nil {
		return nil, err
	}
	for name, list := range grants {
		if name == "" || name != strings.TrimSpace(name) || list == nil {
			return nil, fmt.Errorf("invalid agent ceiling entry %q", name)
		}
		if len(list) == 0 {
			continue
		}
		scope := parent
		scope.Grants = list
		norm, err := scope.Normalize(pm)
		if err != nil {
			return nil, fmt.Errorf("agent %q: %w", name, err)
		}
		if !norm.SubsetOf(parent) {
			return nil, fmt.Errorf("agent %q: %w", name, ErrExceedsCeiling)
		}
		grants[name] = norm.Grants
	}
	return &AgentCeilings{grants: grants}, nil
}

// Check reports whether the agent has an entry and whether it covers the grant.
func (c *AgentCeilings) Check(agent string, grant policy.Grant) (known, covered bool) {
	grants, known := c.Limits(agent)
	return known, grant.CoveredBy(grants)
}

// Limits returns the agent's normalized grant list. Callers must treat it as read-only.
func (c *AgentCeilings) Limits(agent string) ([]policy.Grant, bool) {
	grants, known := c.grants[agent]
	return grants, known
}

// ValidateGrantCeilings requires every added or changed grant to fit each
// ceiling. Exact grants carried forward from the approved base belong to the
// shared mission and do not give the requesting child any additional authority.
func ValidateGrantCeilings(grants, base []policy.Grant, ceilings [][]policy.Grant) error {
	if len(ceilings) == 0 {
		return nil
	}
	for _, grant := range grants {
		if slices.ContainsFunc(base, func(existing policy.Grant) bool { return reflect.DeepEqual(existing, grant) }) {
			continue
		}
		for _, ceiling := range ceilings {
			if !grant.CoveredBy(ceiling) {
				return ErrExceedsCeiling
			}
		}
	}
	return nil
}
