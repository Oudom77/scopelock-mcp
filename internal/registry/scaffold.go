package registry

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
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
	Examples    []any
}

func schemaProperties(t *mcp.Tool) (map[string]property, []string, error) {
	var schema struct {
		Properties map[string]property
		Required   []string
	}
	raw, err := json.Marshal(t.InputSchema)
	if err != nil {
		return nil, nil, err
	}
	err = json.Unmarshal(raw, &schema)
	for field, prop := range schema.Properties {
		if ts, ok := prop.Type.([]any); ok && len(ts) == 2 && slices.Contains(ts, any("array")) && slices.Contains(ts, any("null")) {
			prop.Type = "array"
			schema.Properties[field] = prop
		}
	}
	return schema.Properties, schema.Required, err
}

func properties(t *mcp.Tool) (map[string]property, error) {
	props, _, err := schemaProperties(t)
	return props, err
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
func absPathField(name string, prop property) bool {
	switch name {
	case "repo_path", "repopath", "root_path", "dir_path", "directory_path", "workspace_path", "local_path":
		return true
	}
	if strings.Contains(name, "abs_path") || strings.Contains(name, "abspath") || strings.Contains(name, "absolute") {
		return true
	}
	format := strings.ToLower(prop.Format)
	if strings.Contains(format, "abs") || format == "filepath" || format == "posix-path" {
		return true
	}
	desc := strings.ToLower(prop.Description)
	for _, cue := range []string{"absolute", "full path", "starts with /", "starting with /", "leading /", "leading slash"} {
		if strings.Contains(desc, cue) {
			return true
		}
	}
	for _, ex := range prop.Examples {
		if s, ok := ex.(string); ok && strings.HasPrefix(s, "/") {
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
		case (name == "port" || name == "ports") && prop.Type == "string":
			spec.Primitive = "port_list"
		case prop.Type == "string" && (prop.Format == "hostname" || name == "hostname"):
			spec.Primitive = "hostname"
		case prop.Type == "string" && (prop.Format == "ipv4" || prop.Format == "ipv6" || prop.Format == "cidr" || name == "target" || name == "host" || name == "ip"):
			spec.Primitive = "cidr"
		case prop.Type == "string" && strings.Contains(name, "path"):
			if absPathField(name, prop) {
				spec.Primitive = "abs_path_prefix"
			} else {
				spec.Primitive = "path_prefix"
			}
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
	props, required, err := schemaProperties(t)
	if err != nil {
		return err
	}
	for name, prop := range props {
		spec, direct := p.Arguments[name]
		if direct && spec.Bind == "forbidden" {
			if slices.Contains(required, name) {
				return fmt.Errorf("registry: %q is required by schema and cannot be forbidden", name)
			}
			continue
		}
		if len(prop.Enum) == 0 && commandField(t.Name, name, prop) && (spec.Bind != "constrained" || spec.Primitive != "exact") {
			return fmt.Errorf("registry: %q requires exact", name)
		}
		if len(prop.Enum) != 0 {
			hasEnum := (spec.Bind == "constrained" && spec.Primitive == "enum") ||
				(spec.Bind == "passthrough" && spec.Type == "string" && len(spec.Enum) > 0)
			if !hasEnum {
				return fmt.Errorf("registry: %q requires a reviewed enum allowlist", name)
			}
		}
		if !direct {
			if prop.Type != "string" {
				return fmt.Errorf("registry: composite source %q must be string", name)
			}
			continue
		}
		switch spec.Bind {
		case "constrained":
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
		case "passthrough":
			if err := checkPassthroughBinding(name, prop, spec); err != nil {
				return err
			}
		default:
			return fmt.Errorf("registry: %q needs a constrained, passthrough, or forbidden binding", name)
		}
	}
	return nil
}

func checkPassthroughBinding(name string, prop property, spec profile.ArgSpec) error {
	switch spec.Type {
	case "int":
		if prop.Type != "integer" {
			return fmt.Errorf("registry: integer passthrough %q requires integer schema type", name)
		}
		if spec.Min == nil || spec.Max == nil || *spec.Min > *spec.Max {
			return fmt.Errorf("registry: integer passthrough %q requires min <= max", name)
		}
		if *spec.Min < profile.MinSafeInt || *spec.Max > profile.MaxSafeInt {
			return fmt.Errorf("registry: integer passthrough %q bounds outside safe integer range", name)
		}
	case "string":
		if prop.Type != "string" {
			return fmt.Errorf("registry: string passthrough %q requires string schema type", name)
		}
		if spec.MaxLen == nil || *spec.MaxLen <= 0 || *spec.MaxLen > 65536 {
			return fmt.Errorf("registry: string passthrough %q requires max_len in 1..65536", name)
		}
		if len(prop.Enum) > 0 {
			if len(spec.Enum) == 0 {
				return fmt.Errorf("registry: %q requires a reviewed enum allowlist", name)
			}
			for _, v := range spec.Enum {
				if !slices.Contains(prop.Enum, any(v)) {
					return fmt.Errorf("registry: undeclared enum value for %q", name)
				}
			}
		}
	case "bool":
		if prop.Type != "boolean" {
			return fmt.Errorf("registry: bool passthrough %q requires boolean schema type", name)
		}
		if spec.Min != nil || spec.Max != nil || spec.MaxLen != nil || len(spec.Enum) > 0 {
			return fmt.Errorf("registry: bool passthrough %q must not set bounds", name)
		}
	default:
		return fmt.Errorf("registry: unsupported passthrough type %q for %q", spec.Type, name)
	}
	return nil
}

func formatPassthroughBounds(spec profile.ArgSpec) string {
	switch spec.Type {
	case "int":
		if spec.Min != nil && spec.Max != nil {
			return fmt.Sprintf("int %d..%d", *spec.Min, *spec.Max)
		}
		return "int"
	case "string":
		parts := []string{"string"}
		if spec.MaxLen != nil {
			parts = append(parts, fmt.Sprintf("max_len=%d", *spec.MaxLen))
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

func writeBindingSummary(w io.Writer, p *profile.Profile) {
	if p == nil {
		return
	}
	var constrained, passthrough, forbidden []string
	for name, spec := range p.Arguments {
		switch spec.Bind {
		case "constrained":
			constrained = append(constrained, name)
		case "passthrough":
			passthrough = append(passthrough, name)
		case "forbidden":
			forbidden = append(forbidden, name)
		}
	}
	for name := range p.Composites {
		constrained = append(constrained, name)
	}
	slices.Sort(constrained)
	slices.Sort(passthrough)
	slices.Sort(forbidden)
	fmt.Fprintf(w, "Reviewed bindings for %s/%s:\n", p.Tool.Upstream, p.Tool.Name)
	for _, name := range constrained {
		if spec, ok := p.Arguments[name]; ok {
			fmt.Fprintf(w, "  %s: constrained (%s)\n", name, spec.Primitive)
		} else if cspec, ok := p.Composites[name]; ok {
			fmt.Fprintf(w, "  %s: constrained (%s)\n", name, cspec.Primitive)
		}
	}
	for _, name := range passthrough {
		fmt.Fprintf(w, "  %s: not restricted by ScopeLock (bounded: %s)\n", name, formatPassthroughBounds(p.Arguments[name]))
	}
	for _, name := range forbidden {
		fmt.Fprintf(w, "  %s: never sent\n", name)
	}
}
