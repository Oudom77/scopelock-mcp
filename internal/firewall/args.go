package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"scopelock-mcp/internal/strictjson"
)

// Typed tool arguments. Decoding is strict: duplicate/case-variant keys,
// unknown fields, excessive nesting, invalid UTF-8, wrong JSON types, and
// trailing data are all errors.

type scanInput struct {
	Target string  `json:"target"`
	Ports  []int64 `json:"ports"`
}

type scanArgs struct {
	scanInput
	Capability string `json:"capability,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
}

type artifactInput struct {
	ArtifactID string `json:"artifact_id"`
}

type artifactArgs struct {
	artifactInput
	Capability string `json:"capability,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
}

type delegateArgs struct {
	Capability  string   `json:"capability,omitempty"`
	GrantID     string   `json:"grant_id,omitempty"`
	Targets     []string `json:"targets"`
	Ports       []int64  `json:"ports"`
	ArtifactIDs []string `json:"artifact_ids"`
	TTLSeconds  int64    `json:"ttl_seconds"`
}

type inspectArgs struct {
	Capability string `json:"capability"`
}

type requestApprovalArgs struct {
	TaskSummary          string   `json:"task_summary"`
	Targets              []string `json:"targets,omitempty"`
	Ports                []int64  `json:"ports,omitempty"`
	ArtifactIDs          []string `json:"artifact_ids,omitempty"`
	TTLSeconds           int64    `json:"ttl_seconds,omitempty"`
	AllowDelegation      *bool    `json:"allow_delegation,omitempty"`
	MaxDelegationDepth   *int     `json:"max_delegation_depth,omitempty"`
	ExplicitRequirements []string `json:"explicit_requirements,omitempty"`
	InferredPermissions  []string `json:"inferred_permissions,omitempty"`
	AmbiguousOrMissing   []string `json:"ambiguous_or_missing,omitempty"`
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
