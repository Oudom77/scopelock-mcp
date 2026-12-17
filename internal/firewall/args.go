package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/strictjson"
)

// Typed tool arguments. Decoding is strict: duplicate/case-variant keys,
// unknown fields, excessive nesting, invalid UTF-8, wrong JSON types, and
// trailing data are all errors.

// Split off only the MCP credential envelope. Preserve argument bytes
// (including number spellings) for strict profile extraction.
func splitCredentials(raw json.RawMessage) (json.RawMessage, string, string, error) {
	if _, err := strictjson.Value(raw); err != nil {
		return nil, "", "", err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, "", "", err
	}
	var capability, grant string
	for key, dst := range map[string]*string{"capability": &capability, "grant_id": &grant} {
		if v, ok := fields[key]; ok {
			if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, dst) != nil {
				return nil, "", "", errors.New("invalid credential")
			}
			delete(fields, key)
		}
	}
	args, err := json.Marshal(fields)
	return args, capability, grant, err
}

type delegateArgs struct {
	Grants      []policy.Grant `json:"grants,omitempty"`
	Capability  string         `json:"capability,omitempty"`
	GrantID     string         `json:"grant_id,omitempty"`
	Targets     []string       `json:"targets"`
	Ports       []int64        `json:"ports"`
	ArtifactIDs []string       `json:"artifact_ids"`
	TTLSeconds  int64          `json:"ttl_seconds"`
}

type inspectArgs struct {
	Capability string `json:"capability"`
}

type requestApprovalArgs struct {
	Grants               []policy.Grant `json:"grants,omitempty"`
	TaskSummary          string         `json:"task_summary"`
	Targets              []string       `json:"targets,omitempty"`
	Ports                []int64        `json:"ports,omitempty"`
	ArtifactIDs          []string       `json:"artifact_ids,omitempty"`
	TTLSeconds           int64          `json:"ttl_seconds,omitempty"`
	AllowDelegation      *bool          `json:"allow_delegation,omitempty"`
	MaxDelegationDepth   *int           `json:"max_delegation_depth,omitempty"`
	ExplicitRequirements []string       `json:"explicit_requirements,omitempty"`
	InferredPermissions  []string       `json:"inferred_permissions,omitempty"`
	AmbiguousOrMissing   []string       `json:"ambiguous_or_missing,omitempty"`
}

// MCP management calls can specify independent v2 grants or use one
// lab selection. Combining both representations would be ambiguous.
func requestedGrants(pm *policy.ProfileMap, grants []policy.Grant, targets []string, ports []int, ids []string) ([]policy.Grant, error) {
	if grants == nil {
		return labpolicy.BindSelection(pm, labpolicy.Grants(targets, ports, ids)), nil
	}
	if len(grants) == 0 || len(grants) > policy.MaxGrantsV2 || targets != nil || ports != nil || ids != nil {
		return nil, errors.New("provide only a nonempty grants array or a lab selection")
	}
	return grants, nil
}

type noArgs struct{}

// decodeStrict unmarshals raw into dst, rejecting anything that is not
// exactly one unambiguous JSON object with only known fields of the right types.
func decodeStrict(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	if err := strictjson.Decode(trimmed, dst); err != nil {
		return fmt.Errorf("invalid arguments: %s", sanitizeDecodeError(err))
	}
	return nil
}

// sanitizeDecodeError keeps decode errors short and free of raw untrusted keys
// or inputs (preventing accidental bearer-material leakage into audit logs).
func sanitizeDecodeError(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return "a field has the wrong JSON type"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "duplicate JSON key"), strings.Contains(msg, "case-variant"):
		return "duplicate or ambiguous JSON object key"
	case strings.Contains(msg, "unknown field"):
		return "unknown JSON field in tool arguments"
	case strings.Contains(msg, "nesting depth"):
		return "JSON nesting depth limit exceeded"
	case strings.Contains(msg, "trailing"):
		return "unexpected trailing data after JSON object"
	case strings.Contains(msg, "UTF-8"):
		return "invalid UTF-8 in JSON input"
	default:
		return "malformed JSON tool arguments"
	}
}
