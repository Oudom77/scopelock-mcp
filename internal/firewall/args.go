package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"scopelock-mcp/internal/strictjson"
)

// Typed tool arguments. Decoding is strict: duplicate/case-variant keys,
// unknown fields, excessive nesting, invalid UTF-8, wrong JSON types, and
// trailing data are all errors.

type scanArgs struct {
	Target     string  `json:"target"`
	Ports      []int64 `json:"ports"`
	Capability string  `json:"capability,omitempty"`
	GrantID    string  `json:"grant_id,omitempty"`
}

type artifactArgs struct {
	ArtifactID string `json:"artifact_id"`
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

// sanitizeDecodeError keeps decode errors short and free of raw input.
func sanitizeDecodeError(err error) string {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Sprintf("field %q has the wrong type (got JSON %s)", typeErr.Field, typeErr.Value)
	}
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return msg
}
