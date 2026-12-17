// Package compile deterministically compiles normalized policy.ScopeV2 values
// into parameterized Biscuit v2 Datalog blocks (authority and attenuation) and
// constructs v2 gateway ambient facts.
//
// Security invariants:
//   - No untrusted string is ever interpolated into Datalog source; every value
//     and field name is passed exclusively via parser.ParametersMap.
//   - Grants are compiled into independent check alternatives; constraints from
//     different grants can never combine.
//   - Output Datalog and parameter maps are deterministic (sorted, canonical).
package compile

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/primitive"
	"scopelock-mcp/internal/profile"
)

const (
	// SemanticsV2 identifies the v2 authorization vocabulary asserted by the
	// gateway and checked by every compiled v2 block.
	SemanticsV2 = "scopelock-v2"

	// AllowPolicySource is the sole allow policy evaluated by the authorizer.
	AllowPolicySource = "allow if operation($op), right($op)"

	// MaxAlternatives bounds total disjunction branches per block to prevent
	// combinatorial explosion from multiple composite wildcards.
	MaxAlternatives = 128
)

var paramRefPattern = regexp.MustCompile(`\{([a-zA-Z0-9_:]+)\}`)

// CompiledBlock holds deterministic Datalog source and its bound parameters.
type CompiledBlock struct {
	Datalog string
	Params  parser.ParametersMap
}

// ToBiscuit parses b into a biscuit.ParsedBlock after verifying that every
// parameter referenced in Datalog is present and non-nil in Params.
func (b CompiledBlock) ToBiscuit() (biscuit.ParsedBlock, error) {
	if b.Datalog == "" {
		return biscuit.ParsedBlock{}, errors.New("compile: empty datalog block")
	}
	for _, m := range paramRefPattern.FindAllStringSubmatch(b.Datalog, -1) {
		name := m[1]
		term, ok := b.Params[name]
		if !ok || term == nil {
			return biscuit.ParsedBlock{}, fmt.Errorf("compile: unbound or nil parameter %q", name)
		}
	}
	return parser.FromStringBlockWithParams(b.Datalog, b.Params)
}

// RenderGolden returns a canonical, human-readable representation of both the
// Datalog source and every sorted parameter binding for golden-file testing.
func (b CompiledBlock) RenderGolden() string {
	var sb strings.Builder
	sb.WriteString("# datalog\n")
	sb.WriteString(b.Datalog)
	if !strings.HasSuffix(b.Datalog, "\n") {
		sb.WriteByte('\n')
	}
	sb.WriteString("# params\n")
	keys := make([]string, 0, len(b.Params))
	for k := range b.Params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		sb.WriteString(k)
		sb.WriteString(" = ")
		sb.WriteString(formatTerm(b.Params[k]))
		sb.WriteByte('\n')
	}
	return sb.String()
}

func formatTerm(t biscuit.Term) string {
	switch v := t.(type) {
	case biscuit.String:
		return strconv.Quote(string(v))
	case biscuit.Integer:
		return strconv.FormatInt(int64(v), 10)
	case biscuit.Date:
		return time.Time(v).UTC().Format(time.RFC3339)
	case biscuit.Bool:
		return strconv.FormatBool(bool(v))
	case biscuit.Set:
		parts := make([]string, len(v))
		for i, elem := range v {
			parts[i] = formatTerm(elem)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return fmt.Sprintf("%v", v)
	}
}

// Authority compiles a normalized ScopeV2 into an authority block containing
// right(...) facts, an audience check, expiry/semantics checks, the grant
// disjunction check, and optional context/role/depth checks.
// It fails closed unless audience is non-empty and matches scope.Audience
// (ensuring the signed audience is identical to what ScopeV2.Digest covers).
func Authority(scope policy.ScopeV2, audience string, profiles policy.ProfileLookup) (CompiledBlock, error) {
	if audience == "" {
		return CompiledBlock{}, errors.New("compile: audience is required")
	}
	norm, err := scope.Normalize(profiles)
	if err != nil {
		return CompiledBlock{}, err
	}
	if norm.Audience != audience {
		return CompiledBlock{}, errors.New("compile: scope audience does not match signing audience")
	}
	return authority(norm)
}

func authority(norm policy.ScopeV2) (CompiledBlock, error) {
	ops, err := norm.Operations()
	if err != nil {
		return CompiledBlock{}, err
	}

	checksSrc, params, err := compileScopeChecks(norm)
	if err != nil {
		return CompiledBlock{}, err
	}

	var header strings.Builder
	for i, op := range ops {
		key := fmt.Sprintf("right_%d", i)
		params[key] = biscuit.String(op)
		fmt.Fprintf(&header, "right({%s});\n", key)
	}
	params["aud"] = biscuit.String(norm.Audience)
	header.WriteString("check if audience({aud});\n")

	return CompiledBlock{
		Datalog: header.String() + checksSrc,
		Params:  params,
	}, nil
}

// Attenuation compiles a normalized ScopeV2 into an attenuation block (checks
// only, no right facts and no audience check). It fails closed unless
// parentAudience is non-empty and matches scope.Audience, and every referenced
// profile is verified.
func Attenuation(scope policy.ScopeV2, parentAudience string, profiles policy.ProfileLookup) (CompiledBlock, error) {
	if parentAudience == "" {
		return CompiledBlock{}, errors.New("compile: parent audience is required")
	}
	norm, err := scope.Normalize(profiles)
	if err != nil {
		return CompiledBlock{}, err
	}
	if subtle.ConstantTimeCompare([]byte(norm.Audience), []byte(parentAudience)) != 1 {
		return CompiledBlock{}, errors.New("compile: child scope audience does not match parent audience")
	}
	return attenuation(norm)
}

// Reconstruct never issues authority. Rebuild even obsolete alternatives
// for exact comparison with the signed protobuf block.
func Reconstruct(scope policy.ScopeV2, audience string, profiles policy.ProfileLookup, root bool) (CompiledBlock, error) {
	norm, err := scope.NormalizeSignedBlock(profiles)
	if err != nil || norm.Audience != audience {
		return CompiledBlock{}, errors.New("invalid signed scope")
	}
	if root {
		return authority(norm)
	}
	return attenuation(norm)
}

func attenuation(norm policy.ScopeV2) (CompiledBlock, error) {
	checksSrc, params, err := compileScopeChecks(norm)
	if err != nil {
		return CompiledBlock{}, err
	}
	return CompiledBlock{
		Datalog: checksSrc,
		Params:  params,
	}, nil
}

func compileScopeChecks(norm policy.ScopeV2) (string, parser.ParametersMap, error) {
	params := parser.ParametersMap{
		"exp": biscuit.Date(norm.NotAfter),
	}

	var allAlts []string
	for i, g := range norm.Grants {
		grantAlts, err := compileGrant(i, g, params)
		if err != nil {
			return "", nil, fmt.Errorf("compile: grant[%d]: %w", i, err)
		}
		allAlts = append(allAlts, grantAlts...)
		if len(allAlts) > MaxAlternatives {
			return "", nil, fmt.Errorf("compile: total alternatives %d exceeds limit %d", len(allAlts), MaxAlternatives)
		}
	}
	if len(allAlts) == 0 {
		return "", nil, errors.New("compile: scope produced zero grant alternatives")
	}

	var sb strings.Builder
	sb.WriteString("check if time($t), $t <= {exp};\n")
	fmt.Fprintf(&sb, "check if semantics(%q);\n", SemanticsV2)
	sb.WriteString("check if ")
	sb.WriteString(strings.Join(allAlts, "\n      or "))
	sb.WriteString(";\n")

	if norm.ContextID != "" {
		params["ctx"] = biscuit.String(norm.ContextID)
		sb.WriteString("check if context({ctx});\n")
	}
	if norm.AllowedRole != "" {
		params["role"] = biscuit.String(norm.AllowedRole)
		sb.WriteString("check if caller_role({role});\n")
	}
	if norm.MaxDelegationDepth != nil {
		params["max_depth"] = biscuit.Integer(*norm.MaxDelegationDepth)
		sb.WriteString("check if delegation_depth($d), $d <= {max_depth};\n")
	}
	return sb.String(), params, nil
}

func compileGrant(idx int, g policy.Grant, params parser.ParametersMap) ([]string, error) {
	op, err := g.Tool.OperationID()
	if err != nil {
		return nil, err
	}
	opKey := fmt.Sprintf("g%d_op", idx)
	contractKey := fmt.Sprintf("g%d_contract", idx)
	profileKey := fmt.Sprintf("g%d_profile", idx)

	params[opKey] = biscuit.String(op)
	params[contractKey] = biscuit.String(g.Contract)
	params[profileKey] = biscuit.String(g.Profile)

	base := fmt.Sprintf("operation({%s}), tool_contract({%s}, {%s}), tool_profile({%s}, {%s})",
		opKey, opKey, contractKey, opKey, profileKey)

	alts := []string{base}

	fields := make([]string, 0, len(g.Constraints))
	for f := range g.Constraints {
		fields = append(fields, f)
	}
	slices.Sort(fields)

	for fieldIdx, field := range fields {
		c := g.Constraints[field]
		prim, ok := primitive.Lookup(c.Primitive)
		if !ok {
			return nil, fmt.Errorf("unknown primitive %q", c.Primitive)
		}
		// Derive parameter and variable names strictly from grant index + sorted
		// field index (never from the field name) so arbitrary field names like
		// "op", "contract", "profile", "r", "r_owner" can never collide.
		paramBase := fmt.Sprintf("g%d_f%d", idx, fieldIdx)
		branches, err := prim.CompileConstraint(field, paramBase, c.Values)
		if err != nil {
			return nil, fmt.Errorf("field %q: %w", field, err)
		}
		if len(branches) == 0 {
			return nil, fmt.Errorf("field %q produced zero check branches", field)
		}
		for _, br := range branches {
			for k, v := range br.Params {
				if existing, exists := params[k]; exists && formatTerm(existing) != formatTerm(v) {
					return nil, fmt.Errorf("parameter name collision on %q", k)
				}
				params[k] = v
			}
		}
		next := make([]string, 0, len(alts)*len(branches))
		for _, a := range alts {
			for _, br := range branches {
				next = append(next, a+", "+br.Datalog)
				if len(next) > MaxAlternatives {
					return nil, fmt.Errorf("grant alternatives exceed limit %d", MaxAlternatives)
				}
			}
		}
		alts = next
	}
	return alts, nil
}

// AmbientRequest carries the gateway-verified runtime metadata and extracted
// canonical arguments for one v2 tool call.
type AmbientRequest struct {
	Profile    *profile.Profile
	Extracted  *profile.ExtractedArgs
	Contract   string // live verified contract fingerprint ("sha256:<hex>")
	Now        time.Time
	Audience   string
	Depth      int
	ContextID  string
	CallerRole string
}

// AmbientFacts constructs the complete set of gateway ambient facts for req
// and verifies the profile is verified and total count stays within
// profile.MaxFactBudget (200).
func AmbientFacts(req AmbientRequest) ([]biscuit.Fact, error) {
	if req.Profile == nil || req.Extracted == nil {
		return nil, errors.New("compile: profile and extracted args are required")
	}
	if !req.Profile.Verified() {
		return nil, errors.New("compile: profile must be verified via LoadForTool")
	}
	if err := req.Profile.Validate(); err != nil {
		return nil, err
	}
	if req.Now.IsZero() || req.Now.Unix() <= 0 {
		return nil, errors.New("compile: valid timestamp is required")
	}
	if req.Audience == "" {
		return nil, errors.New("compile: audience is required")
	}
	if req.Depth < 0 {
		return nil, errors.New("compile: delegation depth must be >= 0")
	}
	if !profile.ValidSHA256Digest(req.Contract) {
		return nil, errors.New("compile: valid live contract digest is required")
	}

	op, err := req.Profile.Tool.OperationID()
	if err != nil {
		return nil, err
	}
	profDigest, err := req.Profile.Digest()
	if err != nil {
		return nil, err
	}
	if !profile.ValidSHA256Digest(req.Extracted.ProfileDigest) ||
		subtle.ConstantTimeCompare([]byte(req.Extracted.ProfileDigest), []byte(profDigest)) != 1 {
		return nil, errors.New("compile: extracted arguments profile digest does not match profile")
	}
	fieldFacts, err := req.Extracted.Facts(req.Profile)
	if err != nil {
		return nil, err
	}

	fact := func(name string, terms ...biscuit.Term) biscuit.Fact {
		return biscuit.Fact{Predicate: biscuit.Predicate{Name: name, IDs: terms}}
	}

	facts := make([]biscuit.Fact, 0, profile.FixedAmbientFacts+len(fieldFacts))
	facts = append(facts,
		fact("operation", biscuit.String(op)),
		fact("semantics", biscuit.String(SemanticsV2)),
		fact("tool_contract", biscuit.String(op), biscuit.String(req.Contract)),
		fact("tool_profile", biscuit.String(op), biscuit.String(profDigest)),
		fact("time", biscuit.Date(req.Now.UTC())),
		fact("audience", biscuit.String(req.Audience)),
		fact("delegation_depth", biscuit.Integer(req.Depth)),
	)
	if req.ContextID != "" {
		facts = append(facts, fact("context", biscuit.String(req.ContextID)))
	}
	if req.CallerRole != "" {
		facts = append(facts, fact("caller_role", biscuit.String(req.CallerRole)))
	}
	for _, ff := range fieldFacts {
		facts = append(facts, ff.ToBiscuit())
	}
	if len(facts) > profile.MaxFactBudget {
		return nil, fmt.Errorf("compile: ambient fact count %d exceeds budget %d", len(facts), profile.MaxFactBudget)
	}
	return facts, nil
}
