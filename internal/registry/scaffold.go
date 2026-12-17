package registry

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/internal/profile"
)

type property struct {
	Type        any
	Format      string
	Enum        []any
	Items       json.RawMessage
	Description string
}

func properties(t *mcp.Tool) (map[string]property, error) {
	var schema struct{ Properties map[string]property }
	raw, err := json.Marshal(t.InputSchema)
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &schema)
	for field, prop := range schema.Properties {
		if ts, ok := prop.Type.([]any); ok && len(ts) == 2 && slices.Contains(ts, any("array")) && slices.Contains(ts, any("null")) {
			prop.Type = "array"
			schema.Properties[field] = prop
		}
	}
	return schema.Properties, err
}
func commandField(tool, name string, prop property) bool {
	if prop.Type == "string" {
		name = tool + " " + name
	}
	name = strings.ToLower(name)
	description := strings.ToLower(prop.Description)
	for _, word := range []string{"command", "shell", "cmd", "script"} {
		if strings.Contains(name, word) || strings.Contains(description, word) {
			return true
		}
	}
	return false
}
func scaffold(id string, t *mcp.Tool, fp string) (profile.Profile, error) {
	p := profile.Profile{ProfileVersion: profile.ProfileVersion, Tool: profile.ToolRef{Upstream: id, Name: t.Name}, Contract: fp, Effect: "read", Arguments: map[string]profile.ArgSpec{}, Output: profile.OutputSpec{MaxBytes: 65536}, Card: profile.CardSpec{Verb: "Call " + t.Name}}
	props, err := properties(t)
	if err != nil {
		return p, err
	}
	for field, prop := range props {
		spec := profile.ArgSpec{Bind: "UNREVIEWED", Required: true}
		name := strings.ToLower(field)
		command := commandField(t.Name, name, prop)
		if command {
			p.Effect = "write"
		}
		switch {
		case prop.Type == "string" && len(prop.Enum) > 0:
			spec.Primitive = "enum"
			for _, v := range prop.Enum {
				s, ok := v.(string)
				if !ok {
					spec.Primitive = ""
					spec.Enum = nil
					break
				}
				spec.Enum = append(spec.Enum, s)
			}
		case command:
			if prop.Type == "string" {
				spec.Primitive = "exact"
			}
		case prop.Type == "string" && (prop.Format == "hostname" || name == "hostname"):
			spec.Primitive = "hostname"
		case prop.Type == "string" && (prop.Format == "ipv4" || prop.Format == "ipv6" || prop.Format == "cidr" || name == "target" || name == "host" || name == "ip"):
			spec.Primitive = "cidr"
		case prop.Type == "string" && strings.Contains(name, "path"):
			spec.Primitive = "path_prefix"
		case (name == "port" || name == "ports") && (prop.Type == "integer" || prop.Type == "array"):
			spec.Primitive = "int_set"
			if prop.Type == "integer" {
				spec.Type = "int"
			}
		case prop.Type == "string":
			spec.Primitive = "exact"
		}
		p.Arguments[field] = spec
		p.Card.Fields = append(p.Card.Fields, field)
	}
	slices.Sort(p.Card.Fields)
	return p, nil
}

func checkBindings(p *profile.Profile, t *mcp.Tool) error {
	props, err := properties(t)
	if err != nil {
		return err
	}
	for name, prop := range props {
		spec, direct := p.Arguments[name]
		if len(prop.Enum) == 0 && commandField(t.Name, name, prop) && (spec.Bind != "constrained" || spec.Primitive != "exact") {
			return fmt.Errorf("registry: %q requires exact", name)
		}
		if len(prop.Enum) != 0 && spec.Primitive != "enum" {
			return fmt.Errorf("registry: %q requires a reviewed enum allowlist", name)
		}
		if !direct {
			if prop.Type != "string" {
				return fmt.Errorf("registry: composite source %q must be string", name)
			}
			continue
		}
		if spec.Bind != "constrained" {
			return fmt.Errorf("registry: %q needs a constrained binding", name)
		}
		if spec.Primitive == "int_set" {
			var item property
			if prop.Type == "integer" && spec.Type == "int" || prop.Type == "array" && spec.Type == "" && json.Unmarshal(prop.Items, &item) == nil && item.Type == "integer" {
				continue
			}
			return fmt.Errorf("registry: expected an integer or integer array for %q", name)
		}
		if prop.Type != "string" {
			return fmt.Errorf("registry: unsupported schema type for %q", name)
		}
		if spec.Primitive == "enum" && len(prop.Enum) > 0 {
			for _, v := range spec.Enum {
				if !slices.Contains(prop.Enum, any(v)) {
					return fmt.Errorf("registry: undeclared enum value for %q", name)
				}
			}
		}
	}
	return nil
}
