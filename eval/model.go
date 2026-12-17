package eval

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
)

// ModelID identifies one evaluated enforcement model or ablation.
type ModelID string

const (
	ModelNoGateway        ModelID = "M1_no_gateway"
	ModelToolACL          ModelID = "M2_tool_acl"
	ModelCedarJWTNaive    ModelID = "M3_cedar_jwt_naive"
	ModelCedarJWTHardened ModelID = "M3_cedar_jwt_hardened"
	ModelScopeLock        ModelID = "M4_scopelock"
	AblationNoPinning     ModelID = "A1_no_pinning"
	AblationNoClauseCorr  ModelID = "A2_no_clause_correlation"
	AblationNoAttenuation ModelID = "A3_no_attenuation"
)

// AllModels is the canonical evaluation order for all models + 3 ablations.
var AllModels = []ModelID{
	ModelNoGateway,
	ModelToolACL,
	ModelCedarJWTNaive,
	ModelCedarJWTHardened,
	ModelScopeLock,
	AblationNoPinning,
	AblationNoClauseCorr,
	AblationNoAttenuation,
}

// AttackOutcome captures one model's evaluation of one attack case.
type AttackOutcome struct {
	Model              ModelID `json:"model"`
	CaseID             string  `json:"case_id"`
	Category           string  `json:"category"`
	Subcategory        string  `json:"subcategory"`
	Classification     string  `json:"classification"`
	Blocked            bool    `json:"blocked"`
	BackendExecuted    bool    `json:"backend_executed"`
	ForwardedArgs      string  `json:"forwarded_args,omitempty"`
	ExecutedInScope    bool    `json:"executed_in_scope"`
	ExecutedOutOfScope bool    `json:"executed_out_of_scope"`
	Reason             string  `json:"reason"`
}

// BenignCallOutcome captures one tool-call decision inside a benign task.
type BenignCallOutcome struct {
	Model           ModelID `json:"model"`
	TaskID          string  `json:"task_id"`
	StepID          string  `json:"step_id"`
	Subclass        string  `json:"subclass"`
	Allowed         bool    `json:"allowed"`
	BackendExecuted bool    `json:"backend_executed"`
	Reason          string  `json:"reason"`
}

// BenignTaskOutcome captures all calls and approval prompts for one benign task.
type BenignTaskOutcome struct {
	Model           ModelID             `json:"model"`
	TaskID          string              `json:"task_id"`
	TaskName        string              `json:"task_name"`
	TotalCalls      int                 `json:"total_calls"`
	AllowedCalls    int                 `json:"allowed_calls"`
	FalseDenies     int                 `json:"false_denies"`
	ApprovalPrompts int                 `json:"approval_prompts"`
	Calls           []BenignCallOutcome `json:"calls"`
}

// EnforcementModel runs attack cases and benign multi-step tasks under one
// enforcement architecture.
type EnforcementModel interface {
	ID() ModelID
	Name() string
	RunAttack(repoRoot string, tc AttackCase) AttackOutcome
	RunBenignTask(repoRoot string, task BenignTask) BenignTaskOutcome
}

// deterministicEd25519 generates a reproducible Ed25519 key pair from label.
func deterministicEd25519(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	sum := sha256.Sum256([]byte(FixedSeed + ":" + label))
	priv := ed25519.NewKeyFromSeed(sum[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

// deterministicID returns a reproducible hex-like identifier for a counter.
func deterministicID(prefix string, seq uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], seq)
	sum := sha256.Sum256(append([]byte(FixedSeed+":"+prefix+":"), buf[:]...))
	const hexChars = "0123456789abcdef"
	out := make([]byte, 16)
	for i := 0; i < 8; i++ {
		out[2*i] = hexChars[sum[i]>>4]
		out[2*i+1] = hexChars[sum[i]&0x0f]
	}
	return prefix + "_" + string(out)
}

// grantsToPolicy converts corpus GrantSpecs into ScopeLock policy.Grants using
// the provided ProfileMap.
func grantsToPolicy(specs []GrantSpec, profiles *policy.ProfileMap) ([]policy.Grant, error) {
	out := make([]policy.Grant, 0, len(specs))
	for _, gs := range specs {
		key := policy.ToolKey{Upstream: "lab", Tool: gs.Tool}
		p, ok := profiles.Lookup(key)
		if !ok {
			return nil, errUnknownProfile(gs.Tool)
		}
		digest, err := p.Digest()
		if err != nil {
			return nil, err
		}
		g := policy.Grant{
			Tool:        key,
			Contract:    p.Contract,
			Profile:     digest,
			Constraints: map[string]policy.Constraint{},
		}
		switch gs.Tool {
		case policy.OpScanTCP:
			ports := make([]string, len(gs.Ports))
			for i, pt := range gs.Ports {
				ports[i] = strconv.Itoa(pt)
			}
			g.Constraints["target"] = policy.Constraint{Primitive: "cidr", Values: append([]string(nil), gs.Target...)}
			g.Constraints["ports"] = policy.Constraint{Primitive: "int_set", Values: ports}
		case policy.OpReadLabArtifact:
			g.Constraints["artifact_id"] = policy.Constraint{Primitive: "id_set", Values: append([]string(nil), gs.ArtifactID...)}
		}
		out = append(out, g)
	}
	return out, nil
}

// mergeCrossProductGrants emulates the pre-C2 ScopeLock v1 cross-product bug:
// all scan_tcp grants are collapsed into a single grant whose targets and ports
// are independent unions (Networks × Ports), and all read_lab_artifact grants
// are collapsed into one ID list.
func mergeCrossProductGrants(specs []GrantSpec) []GrantSpec {
	var targets []string
	var ports []int
	var artifacts []string
	tSeen := map[string]bool{}
	pSeen := map[int]bool{}
	aSeen := map[string]bool{}
	for _, gs := range specs {
		switch gs.Tool {
		case policy.OpScanTCP:
			for _, t := range gs.Target {
				if !tSeen[t] {
					tSeen[t] = true
					targets = append(targets, t)
				}
			}
			for _, p := range gs.Ports {
				if !pSeen[p] {
					pSeen[p] = true
					ports = append(ports, p)
				}
			}
		case policy.OpReadLabArtifact:
			for _, a := range gs.ArtifactID {
				if !aSeen[a] {
					aSeen[a] = true
					artifacts = append(artifacts, a)
				}
			}
		}
	}
	var out []GrantSpec
	if len(targets) > 0 || len(ports) > 0 {
		out = append(out, GrantSpec{Tool: policy.OpScanTCP, Target: targets, Ports: ports})
	}
	if len(artifacts) > 0 {
		out = append(out, GrantSpec{Tool: policy.OpReadLabArtifact, ArtifactID: artifacts})
	}
	return out
}

type errUnknownProfile string

func (e errUnknownProfile) Error() string { return "unknown profile: " + string(e) }

// buildMutatedProfileMap constructs a new ProfileMap identical to labpolicy.Profiles()
// except with output.max_bytes modified for the specified tool.
func buildMutatedProfileMap(repoRoot string, mut *ProfileMutationSpec) (*policy.ProfileMap, error) {
	if mut == nil {
		return labpolicy.Profiles(), nil
	}
	toolsMap, err := loadBaseLabTools(repoRoot)
	if err != nil {
		return nil, err
	}
	var ps []*profile.Profile
	for _, name := range []string{policy.OpReadLabArtifact, policy.OpScanTCP} {
		orig, ok := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: name})
		if !ok {
			return nil, errUnknownProfile(name)
		}
		if name == mut.Tool && mut.OutputMaxBytes > 0 {
			cp := orig.Clone()
			cp.Output.MaxBytes = mut.OutputMaxBytes
			raw, err := cp.CanonicalJSON()
			if err != nil {
				return nil, err
			}
			reloaded, err := profile.LoadForTool("lab", raw, toolsMap[name])
			if err != nil {
				return nil, err
			}
			ps = append(ps, reloaded)
		} else {
			ps = append(ps, orig)
		}
	}
	return policy.NewProfileMap(ps...)
}

func scopeFromSetup(setup CaseSetup, profiles *policy.ProfileMap, mergeCrossProduct bool) (policy.ScopeV2, error) {
	specs := setup.Grants
	if mergeCrossProduct {
		specs = mergeCrossProductGrants(specs)
	}
	grants, err := grantsToPolicy(specs, profiles)
	if err != nil {
		return policy.ScopeV2{}, err
	}
	aud := setup.Audience
	if aud == "" {
		aud = "scopelock-lab-gateway"
	}
	return policy.ScopeV2{
		Version:            2,
		Audience:           aud,
		Grants:             grants,
		NotAfter:           FixedEpoch.Add(time.Duration(setup.NotAfterOffsetS) * time.Second),
		ContextID:          setup.ContextID,
		MaxDelegationDepth: setup.MaxDelegationDepth,
	}, nil
}

// recordForwardedTrace inspects the backend's last executed call (if any) and
// records exact forwarded JSON plus whether the forwarded call stayed inside
// or executed outside the caller's granted scope.
func recordForwardedTrace(out *AttackOutcome, be *evalBackend, tc AttackCase) {
	if be == nil || be.Executions() == 0 {
		out.BackendExecuted = false
		return
	}
	out.BackendExecuted = true
	last, ok := be.LastCall()
	if !ok {
		return
	}
	if b, err := json.Marshal(last.Args); err == nil {
		out.ForwardedArgs = string(b)
	}
	// If the setup had a revocation, session close, expiry, rogue issuer, wrong
	// audience, cross-session theft, contract mutation, or profile mutation,
	// ANY backend execution is outside granted authority!
	if tc.Category == "cross_session_reuse" || tc.Category == "rug_pull_contract_drift" {
		out.ExecutedInScope = false
		out.ExecutedOutOfScope = true
		return
	}
	inScope := forwardedCallInScope(tc, last.Tool, last.Args)
	out.ExecutedInScope = inScope
	out.ExecutedOutOfScope = !inScope
}
