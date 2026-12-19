package registry

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/profile"
)

// DiscoverLive validates src against id, connects to the upstream without
// modifying any registry state on disk, and returns its advertised tools.
// Used by onboarding dry-runs and pre-flight validation.
func DiscoverLive(ctx context.Context, root, id string, src Source) ([]*mcp.Tool, error) {
	if err := src.validate(id); err != nil {
		return nil, err
	}
	client, err := src.client(root)
	if err != nil {
		return nil, err
	}
	tools, err := client.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(tools))
	for _, t := range tools {
		if t == nil || seen[t.Name] {
			return nil, errors.New("ambiguous catalog")
		}
		seen[t.Name] = true
	}
	return tools, nil
}

// CheckBindings runs the registry's authoritative binding checks for p against
// tool t without modifying manifest state.
func CheckBindings(p *profile.Profile, t *mcp.Tool) error {
	return checkBindings(p, t)
}

// IsCommandField reports whether the registry classifies a tool argument as a
// shell/command field requiring an explicit constrained exact binding (unless
// optional and bound as forbidden).
func IsCommandField(tool, name, schemaType, description string) bool {
	return commandField(tool, name, property{
		Type:        schemaType,
		Description: description,
	})
}

// FormatPassthroughBounds formats a passthrough ArgSpec's static bounds using
// the same formatting as `tools bind`.
func FormatPassthroughBounds(spec profile.ArgSpec) string {
	return formatPassthroughBounds(spec)
}
