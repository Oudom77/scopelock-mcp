package onboard

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/strictjson"
	"scopelock-mcp/internal/toolcontract"
)

// ApproveFileVersion is the only accepted version for --approve-file JSON documents.
const ApproveFileVersion = 1

// ApproveFile is the review record consumed by `scopelock-admin add --approve-file`
// (written by a previous interactive run or by hand). Every entry is re-validated
// against live discovered tool definitions and contract hashes; it is never
// trusted blindly.
type ApproveFile struct {
	Version        int                     `json:"version"`
	Upstream       string                  `json:"upstream"`
	AllowAnonymous bool                    `json:"allow_anonymous,omitempty"`
	Audience       string                  `json:"audience,omitempty"`
	TTL            string                  `json:"ttl,omitempty"`
	Tools          map[string]ApprovedTool `json:"tools"`
}

// ApprovedTool specifies the operator-reviewed contract pin, bindings, and
// allowed values for one tool on an upstream.
type ApprovedTool struct {
	Contract       string                           `json:"contract"`
	Effect         string                           `json:"effect"`
	OutputMaxBytes int                              `json:"output_max_bytes,omitempty"`
	CardVerb       string                           `json:"card_verb,omitempty"`
	Arguments      map[string]profile.ArgSpec       `json:"arguments,omitempty"`
	Composites     map[string]profile.CompositeSpec `json:"composites,omitempty"`
	AllowedValues  map[string][]string              `json:"allowed_values,omitempty"`
}

// LoadApproveFile strictly parses an approve-file from disk.
func LoadApproveFile(path string) (*ApproveFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("onboard: read approve file %s: %w", path, err)
	}
	return ParseApproveFile(raw)
}

// ParseApproveFile strictly decodes and performs structural checks on an
// approve-file JSON document.
func ParseApproveFile(raw []byte) (*ApproveFile, error) {
	var af ApproveFile
	if err := strictjson.Decode(raw, &af); err != nil {
		return nil, fmt.Errorf("onboard: invalid approve file: %w", err)
	}
	if af.Version != ApproveFileVersion {
		return nil, fmt.Errorf("onboard: unsupported approve file version %d (want %d)", af.Version, ApproveFileVersion)
	}
	if err := profile.ValidateOpPart(af.Upstream); err != nil {
		return nil, fmt.Errorf("onboard: invalid upstream %q in approve file: %w", af.Upstream, err)
	}
	if len(af.Tools) == 0 {
		return nil, errors.New("onboard: approve file must contain at least one tool")
	}
	return &af, nil
}

// SaveApproveFile writes af as indented JSON with owner-only permissions.
func SaveApproveFile(path string, af *ApproveFile) error {
	if af == nil {
		return errors.New("onboard: nil approve file")
	}
	raw, err := json.MarshalIndent(af, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// ValidateApprovedTool re-validates one approve-file entry against the live
// discovered tool definition, contract fingerprint, profile schema rules,
// registry binding rules, and primitive value canonicalization.
func ValidateApprovedTool(upstream, toolName string, at ApprovedTool, live *mcp.Tool) (*profile.Profile, map[string]policy.Constraint, error) {
	if live == nil {
		return nil, nil, fmt.Errorf("onboard: approved tool %s/%s not advertised by upstream", upstream, toolName)
	}
	if live.Name != toolName {
		return nil, nil, fmt.Errorf("onboard: tool name mismatch (%q vs %q)", toolName, live.Name)
	}
	liveFP, err := toolcontract.Fingerprint(live)
	if err != nil {
		return nil, nil, fmt.Errorf("onboard: fingerprint %s/%s: %w", upstream, toolName, err)
	}
	if !profile.ValidSHA256Digest(at.Contract) {
		return nil, nil, fmt.Errorf("onboard: invalid contract digest %q for %s/%s", at.Contract, upstream, toolName)
	}
	if subtle.ConstantTimeCompare([]byte(at.Contract), []byte(liveFP)) != 1 {
		return nil, nil, fmt.Errorf("onboard: contract hash mismatch for %s/%s (approve-file=%s, live=%s): refusing approval", upstream, toolName, at.Contract, liveFP)
	}

	maxBytes := at.OutputMaxBytes
	if maxBytes == 0 {
		maxBytes = 65536
	}
	verb := strings.TrimSpace(at.CardVerb)
	if verb == "" {
		verb = "Call " + toolName
	}

	args := map[string]profile.ArgSpec{}
	for k, v := range at.Arguments {
		args[k] = v
	}
	comps := map[string]profile.CompositeSpec{}
	for k, v := range at.Composites {
		comps[k] = v
	}

	prof := profile.Profile{
		ProfileVersion: profile.ProfileVersion,
		Tool:           profile.ToolRef{Upstream: upstream, Name: toolName},
		Contract:       at.Contract,
		Effect:         at.Effect,
		Arguments:      args,
		Composites:     comps,
		Output:         profile.OutputSpec{MaxBytes: maxBytes},
		Card:           profile.CardSpec{Verb: verb},
	}
	for _, cf := range ConstrainedFieldsOf(&prof) {
		prof.Card.Fields = append(prof.Card.Fields, cf.Name)
	}

	rawProf, err := json.Marshal(prof)
	if err != nil {
		return nil, nil, err
	}
	verified, err := profile.LoadForTool(upstream, rawProf, live)
	if err != nil {
		return nil, nil, fmt.Errorf("onboard: invalid bindings for %s/%s: %w", upstream, toolName, err)
	}
	if err := registry.CheckBindings(verified, live); err != nil {
		return nil, nil, fmt.Errorf("onboard: binding check failed for %s/%s: %w", upstream, toolName, err)
	}

	constraints, err := ValidateAllowedValues(verified, at.AllowedValues)
	if err != nil {
		return nil, nil, fmt.Errorf("onboard: %s/%s: %w", upstream, toolName, err)
	}
	return verified, constraints, nil
}

// ValidateAllowedValues checks that allowed provides valid, canonical values
// for every constrained field (and no extra fields) of prof.
func ValidateAllowedValues(prof *profile.Profile, allowed map[string][]string) (map[string]policy.Constraint, error) {
	cfields := ConstrainedFieldsOf(prof)
	expected := make(map[string]ConstrainedField, len(cfields))
	for _, cf := range cfields {
		expected[cf.Name] = cf
	}
	for k := range allowed {
		if _, ok := expected[k]; !ok {
			return nil, fmt.Errorf("allowed_values contains non-constrained field %q", k)
		}
	}
	out := make(map[string]policy.Constraint, len(cfields))
	for _, cf := range cfields {
		vals := allowed[cf.Name]
		canon, err := CanonicalizeValues(cf, vals)
		if err != nil {
			return nil, fmt.Errorf("field %q (%s): %w", cf.Name, cf.Primitive, err)
		}
		out[cf.Name] = policy.Constraint{
			Primitive: cf.Primitive,
			Values:    canon,
		}
	}
	return out, nil
}

// CanonicalizeValues validates, canonicalizes, deduplicates, and sorts a
// non-empty list of allowed values for constrained field cf.
func CanonicalizeValues(cf ConstrainedField, vals []string) ([]string, error) {
	if len(vals) == 0 {
		return nil, errors.New("at least one allowed value is required")
	}
	prim, ok := primitive.Lookup(cf.Primitive)
	if !ok {
		return nil, fmt.Errorf("unknown primitive %q", cf.Primitive)
	}
	if ports, ok := prim.(primitive.PortList); ok {
		return ports.CanonicalValues(vals)
	}
	seen := make(map[string]struct{}, len(vals))
	out := make([]string, 0, len(vals))
	for _, raw := range vals {
		v := raw
		if cf.Primitive != "url_prefix" {
			v = strings.TrimSpace(v)
		}
		canon, err := prim.Canonical(v)
		if err != nil {
			return nil, fmt.Errorf("invalid value %q: %w", raw, err)
		}
		if cf.Primitive == "enum" && len(cf.Enum) > 0 && !slices.Contains(cf.Enum, canon) {
			return nil, fmt.Errorf("value %q is not in reviewed enum %v", canon, cf.Enum)
		}
		if _, dup := seen[canon]; !dup {
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
	}
	slices.Sort(out)
	return out, nil
}

// ApprovedToolFromProfile constructs an ApprovedTool record from a verified
// profile and its canonical constraints (for --write-approve-file).
func ApprovedToolFromProfile(prof *profile.Profile, constraints map[string]policy.Constraint) ApprovedTool {
	cp := prof.Clone()
	allowed := make(map[string][]string, len(constraints))
	for k, c := range constraints {
		allowed[k] = slices.Clone(c.Values)
	}
	return ApprovedTool{
		Contract:       cp.Contract,
		Effect:         cp.Effect,
		OutputMaxBytes: cp.Output.MaxBytes,
		CardVerb:       cp.Card.Verb,
		Arguments:      cp.Arguments,
		Composites:     cp.Composites,
		AllowedValues:  allowed,
	}
}
