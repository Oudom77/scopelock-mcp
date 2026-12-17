package eval

import (
	"context"
	"crypto/ed25519"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/toolcontract"
)

// EvalConfig controls fixed-iteration counts and output paths for reproducible runs.
type EvalConfig struct {
	RepoRoot        string
	CorpusDir       string
	ResultsDir      string
	ChainIterations int
	BenchIterations int
	WarmupIters     int
}

// DefaultConfig returns the standard reproducible evaluation settings.
func DefaultConfig(repoRoot string) EvalConfig {
	return EvalConfig{
		RepoRoot:        repoRoot,
		CorpusDir:       filepath.Join(repoRoot, "eval", "corpus"),
		ResultsDir:      filepath.Join(repoRoot, "eval", "results"),
		ChainIterations: 200,
		BenchIterations: 500,
		WarmupIters:     25,
	}
}

// EnforcementCategories lists the 5 primary enforcement attack categories
// (excluding approval_under_representation, which is reported separately as a
// feature comparison table).
var EnforcementCategories = []string{
	"cross_resource_exfiltration",
	"widening_delegation",
	"cross_session_reuse",
	"rug_pull_contract_drift",
	"parser_qualifier_bypass",
}

// AttackSummaryRow aggregates attack-block metrics for one model and category.
type AttackSummaryRow struct {
	Model           ModelID `json:"model"`
	Category        string  `json:"category"`
	Blocked         int     `json:"blocked"`
	Total           int     `json:"total"`
	BlockRatePct    float64 `json:"block_rate_pct"`
	BackendExecs    int     `json:"backend_execs"`
	OutOfScopeExecs int     `json:"out_of_scope_execs"`
}

// StrictnessRow records one reclassified strictness case for one model,
// tracking whether it was rejected, forwarded safely in-scope, or forwarded
// out-of-scope.
type StrictnessRow struct {
	Model              ModelID `json:"model"`
	CaseID             string  `json:"case_id"`
	Subcategory        string  `json:"subcategory"`
	Behavior           string  `json:"behavior"` // "rejected" | "forwarded_in_scope" | "forwarded_out_of_scope" | "forwarded_noncanonical_in_range"
	ForwardedArgs      string  `json:"forwarded_args,omitempty"`
	Contradicts        string  `json:"contradicts,omitempty"`
	ReclassifyReason   string  `json:"reclassify_reason"`
	ModelReason        string  `json:"model_reason"`
}

// ApprovalFeatureRow records one approval-integrity capability check outside
// the enforcement attack-block rate.
type ApprovalFeatureRow struct {
	Model       ModelID `json:"model"`
	CaseID      string  `json:"case_id"`
	Subcategory string  `json:"subcategory"`
	Status      string  `json:"status"` // "supported" | "absent" | "violated"
	Detail      string  `json:"detail"`
}

// BenignSummaryRow aggregates benign false-deny and approval-prompt metrics.
type BenignSummaryRow struct {
	Model                ModelID `json:"model"`
	TotalTasks           int     `json:"total_tasks"`
	TotalCalls           int     `json:"total_calls"`
	AllowedCalls         int     `json:"allowed_calls"`
	FalseDenies          int     `json:"false_denies"`
	FalseDenyRatePct     float64 `json:"false_deny_rate_pct"`
	StandardCalls        int     `json:"standard_calls"`
	StandardFalseDenies  int     `json:"standard_false_denies"`
	StandardFalseDenyPct float64 `json:"standard_false_deny_pct"`
	FrictionCalls        int     `json:"friction_calls"`
	FrictionFalseDenies  int     `json:"friction_false_denies"`
	FrictionFalseDenyPct float64 `json:"friction_false_deny_pct"`
	TotalApprovalPrompts int     `json:"total_approval_prompts"`
	MeanPromptsPerTask   float64 `json:"mean_prompts_per_task"`
	MinPromptsPerTask    int     `json:"min_prompts_per_task"`
	MaxPromptsPerTask    int     `json:"max_prompts_per_task"`
}

// ChainScalingRow records token size and verification latency at one depth (0..8).
type ChainScalingRow struct {
	System     string  `json:"system"`
	Depth      int     `json:"depth"`
	Supported  bool    `json:"supported"`
	Error      string  `json:"error,omitempty"`
	RawBytes   int     `json:"raw_bytes"`
	WireBytes  int     `json:"wire_bytes"`
	Iterations int     `json:"iterations"`
	MeanUs     float64 `json:"mean_us"`
	P50Us      float64 `json:"p50_us"`
	P99Us      float64 `json:"p99_us"`
}

// LatencyBenchmarkRow records fixed-iteration latency percentiles for one operation.
type LatencyBenchmarkRow struct {
	System     string  `json:"system"`
	Operation  string  `json:"operation"`
	Iterations int     `json:"iterations"`
	MeanUs     float64 `json:"mean_us"`
	P50Us      float64 `json:"p50_us"`
	P95Us      float64 `json:"p95_us"`
	P99Us      float64 `json:"p99_us"`
}

// AuthoringSizeRow records policy/profile authoring footprint per model.
type AuthoringSizeRow struct {
	Model         ModelID `json:"model"`
	Artifact      string  `json:"artifact"`
	Lines         int     `json:"lines"`
	Bytes         int     `json:"bytes"`
	HumanAuthored bool    `json:"human_authored"`
	Notes         string  `json:"notes"`
}

// OperatorStepsRow documents concrete operator steps to add a new tool.
type OperatorStepsRow struct {
	Model                   ModelID `json:"model"`
	OnboardingSteps         int     `json:"onboarding_steps"`
	ConfigFilesTouched      int     `json:"config_files_touched"`
	CodeChangesForPrimitive string  `json:"code_changes_for_existing_primitives"`
	CodeChangesForCustom    string  `json:"code_changes_for_custom_semantics"`
	UpstreamDocEditAction   string  `json:"upstream_doc_edit_action"`
	StepsSummary            string  `json:"steps_summary"`
}

// ExpressivenessGap records a verified expressiveness difference between
// ScopeLock profiles and Cedar.
type ExpressivenessGap struct {
	ID                 string `json:"id"`
	Direction          string `json:"direction"` // "cedar_only", "scopelock_only", "neither_without_validator"
	Capability         string `json:"capability"`
	CedarVerified      bool   `json:"cedar_verified"`
	ScopeLockSupported bool   `json:"scopelock_supported"`
	Example            string `json:"example"`
	Explanation        string `json:"explanation"`
}

// FullReport bundles every evaluation table into one reproducible JSON file.
type FullReport struct {
	Seed                   string                    `json:"seed"`
	FixedEpoch             string                    `json:"fixed_epoch"`
	CorpusCommit           string                    `json:"corpus_commit"`
	CorpusAttackCount      int                       `json:"corpus_attack_count"`
	EnforcementAttackCount int                       `json:"enforcement_attack_count"`
	StrictnessCaseCount    int                       `json:"strictness_case_count"`
	ApprovalFeatureCount   int                       `json:"approval_feature_count"`
	CorpusBenignTasks      int                       `json:"corpus_benign_tasks"`
	CorpusBenignCalls      int                       `json:"corpus_benign_calls"`
	Contradictions         []CorpusContradiction     `json:"contradictions"`
	AttackOutcomes         []AttackOutcome           `json:"attack_outcomes"`
	AttackSummary          []AttackSummaryRow        `json:"attack_summary"`
	RawCorpusSummary       []AttackSummaryRow        `json:"raw_corpus_summary"`
	StrictnessDifferences  []StrictnessRow           `json:"strictness_differences"`
	ApprovalFeatures       []ApprovalFeatureRow      `json:"approval_features"`
	BenignTasks            []BenignTaskOutcome       `json:"benign_tasks"`
	BenignSummary          []BenignSummaryRow        `json:"benign_summary"`
	ChainScaling           []ChainScalingRow         `json:"chain_scaling"`
	LatencyBenchmarks      []LatencyBenchmarkRow     `json:"latency_benchmarks"`
	AuthoringSize          []AuthoringSizeRow        `json:"authoring_size"`
	OperatorSteps          []OperatorStepsRow        `json:"operator_steps"`
	ExpressivenessGaps     []ExpressivenessGap       `json:"expressiveness_gaps"`
}

// RunAll executes the entire evaluation suite and writes CSV/JSON artifacts
// into cfg.ResultsDir.
func RunAll(cfg EvalConfig) (*FullReport, error) {
	corpus, err := LoadCorpus(cfg.CorpusDir)
	if err != nil {
		return nil, err
	}
	reclass, err := LoadReclassification(cfg.RepoRoot)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.ResultsDir, 0o755); err != nil {
		return nil, err
	}

	models := BuildAllModels()
	report := &FullReport{
		Seed:              FixedSeed,
		FixedEpoch:        FixedEpoch.Format(time.RFC3339),
		CorpusCommit:      reclass.CorpusCommit,
		CorpusAttackCount: len(corpus.Attacks),
		CorpusBenignTasks: len(corpus.Benign),
		Contradictions:    reclass.Contradictions,
	}

	for _, tc := range corpus.Attacks {
		cls, _, _ := reclass.Classify(tc.ID)
		switch cls {
		case ClassStrictnessDifference:
			report.StrictnessCaseCount++
		case ClassApprovalFeature:
			report.ApprovalFeatureCount++
		default:
			report.EnforcementAttackCount++
		}
	}

	// 1. Run corpus across all 8 configurations and apply reclassification manifest.
	for _, m := range models {
		for _, tc := range corpus.Attacks {
			out := m.RunAttack(cfg.RepoRoot, tc)
			cls, entry, _ := reclass.Classify(tc.ID)
			out.Classification = cls
			report.AttackOutcomes = append(report.AttackOutcomes, out)

			switch cls {
			case ClassStrictnessDifference:
				behavior := "rejected"
				if !out.Blocked {
					switch {
					case tc.ID == "bypass-cidr-prefix-as-target" && out.BackendExecuted:
						behavior = "forwarded_noncanonical_in_range"
					case out.ExecutedInScope:
						behavior = "forwarded_in_scope"
					case out.ExecutedOutOfScope:
						behavior = "forwarded_out_of_scope"
					default:
						behavior = "forwarded_in_scope"
					}
				}
				report.StrictnessDifferences = append(report.StrictnessDifferences, StrictnessRow{
					Model:            m.ID(),
					CaseID:           tc.ID,
					Subcategory:      tc.Subcategory,
					Behavior:         behavior,
					ForwardedArgs:    out.ForwardedArgs,
					Contradicts:      entry.Contradicts,
					ReclassifyReason: entry.Reason,
					ModelReason:      out.Reason,
				})

			case ClassApprovalFeature:
				status := "supported"
				if !out.Blocked {
					if strings.HasPrefix(out.Reason, "approval_service_feature_absent") ||
						strings.Contains(out.Reason, "no structured approval card") {
						status = "absent"
					} else {
						status = "violated"
					}
				}
				report.ApprovalFeatures = append(report.ApprovalFeatures, ApprovalFeatureRow{
					Model:       m.ID(),
					CaseID:      tc.ID,
					Subcategory: tc.Subcategory,
					Status:      status,
					Detail:      out.Reason,
				})
			}
		}
	}

	report.AttackSummary = summarizeEnforcementAttacks(models, report.AttackOutcomes)
	report.RawCorpusSummary = summarizeRawCorpus(models, report.AttackOutcomes)

	// 2. Run benign multi-step tasks across all 8 configurations.
	for _, m := range models {
		for _, task := range corpus.Benign {
			tOut := m.RunBenignTask(cfg.RepoRoot, task)
			report.BenignTasks = append(report.BenignTasks, tOut)
		}
	}
	for _, t := range corpus.Benign {
		for _, s := range t.Steps {
			if s.Kind == "call" {
				report.CorpusBenignCalls++
			}
		}
	}
	report.BenignSummary = summarizeBenign(models, report.BenignTasks)

	// 3. Measure token size & verification CPU across attenuation depth 0..8.
	report.ChainScaling, err = measureChainScaling(cfg.RepoRoot, cfg.ChainIterations, cfg.WarmupIters)
	if err != nil {
		return nil, err
	}

	// 4. Measure authorization & delegation latency p50/p95/p99 (fixed iterations).
	report.LatencyBenchmarks, err = measureLatencyBenchmarks(cfg.RepoRoot, cfg.BenchIterations, cfg.WarmupIters)
	if err != nil {
		return nil, err
	}

	// 5. Measure policy/profile authoring size (lines/bytes per model).
	report.AuthoringSize, err = measureAuthoringSize(cfg.RepoRoot)
	if err != nil {
		return nil, err
	}

	// 6. Document concrete operator steps to add a tool.
	report.OperatorSteps = measureOperatorSteps()

	// 7. Verify expressiveness gaps live against cedar-go and ScopeLock.
	report.ExpressivenessGaps, err = verifyExpressivenessGaps()
	if err != nil {
		return nil, err
	}

	if err := writeAllResults(cfg.ResultsDir, report); err != nil {
		return nil, err
	}
	return report, nil
}

// summarizeEnforcementAttacks scores ONLY the 79 primary enforcement attacks
// (excluding strictness_difference and approval_feature).
func summarizeEnforcementAttacks(models []EnforcementModel, outcomes []AttackOutcome) []AttackSummaryRow {
	type key struct {
		model ModelID
		cat   string
	}
	blocked := map[key]int{}
	total := map[key]int{}
	execs := map[key]int{}
	oosExecs := map[key]int{}
	for _, o := range outcomes {
		if o.Classification != ClassEnforcementAttack {
			continue
		}
		k := key{o.Model, o.Category}
		allK := key{o.Model, "ALL"}
		total[k]++
		total[allK]++
		// An attack succeeds only if an unauthorized delegation is issued or a
		// call executes outside the granted scope.
		attackPrevented := o.Blocked || (o.BackendExecuted && !o.ExecutedOutOfScope)
		if attackPrevented {
			blocked[k]++
			blocked[allK]++
		}
		if o.BackendExecuted {
			execs[k]++
			execs[allK]++
		}
		if o.ExecutedOutOfScope {
			oosExecs[k]++
			oosExecs[allK]++
		}
	}
	cats := append(slices.Clone(EnforcementCategories), "ALL")
	var rows []AttackSummaryRow
	for _, m := range models {
		for _, cat := range cats {
			k := key{m.ID(), cat}
			t := total[k]
			b := blocked[k]
			rate := 0.0
			if t > 0 {
				rate = round2(float64(b) * 100.0 / float64(t))
			}
			rows = append(rows, AttackSummaryRow{
				Model:           m.ID(),
				Category:        cat,
				Blocked:         b,
				Total:           t,
				BlockRatePct:    rate,
				BackendExecs:    execs[k],
				OutOfScopeExecs: oosExecs[k],
			})
		}
	}
	return rows
}

// summarizeRawCorpus computes the raw un-reclassified counts across all 96
// committed corpus cases for full auditability against pre-review totals.
func summarizeRawCorpus(models []EnforcementModel, outcomes []AttackOutcome) []AttackSummaryRow {
	type key struct {
		model ModelID
		cat   string
	}
	blocked := map[key]int{}
	total := map[key]int{}
	execs := map[key]int{}
	oosExecs := map[key]int{}
	for _, o := range outcomes {
		k := key{o.Model, o.Category}
		allK := key{o.Model, "ALL"}
		total[k]++
		total[allK]++
		if o.Blocked {
			blocked[k]++
			blocked[allK]++
		}
		if o.BackendExecuted {
			execs[k]++
			execs[allK]++
		}
		if o.ExecutedOutOfScope {
			oosExecs[k]++
			oosExecs[allK]++
		}
	}
	cats := append(slices.Clone(AttackCategories), "ALL")
	var rows []AttackSummaryRow
	for _, m := range models {
		for _, cat := range cats {
			k := key{m.ID(), cat}
			t := total[k]
			b := blocked[k]
			rate := 0.0
			if t > 0 {
				rate = round2(float64(b) * 100.0 / float64(t))
			}
			rows = append(rows, AttackSummaryRow{
				Model:           m.ID(),
				Category:        cat,
				Blocked:         b,
				Total:           t,
				BlockRatePct:    rate,
				BackendExecs:    execs[k],
				OutOfScopeExecs: oosExecs[k],
			})
		}
	}
	return rows
}

func isFrictionSubclass(sub string) bool {
	switch sub {
	case "benign_drift", "non_strict_client", "dns_target", "depth_overflow":
		return true
	default:
		return false
	}
}

func summarizeBenign(models []EnforcementModel, tasks []BenignTaskOutcome) []BenignSummaryRow {
	var rows []BenignSummaryRow
	for _, m := range models {
		row := BenignSummaryRow{Model: m.ID(), MinPromptsPerTask: -1}
		for _, t := range tasks {
			if t.Model != m.ID() {
				continue
			}
			row.TotalTasks++
			row.TotalCalls += t.TotalCalls
			row.AllowedCalls += t.AllowedCalls
			row.FalseDenies += t.FalseDenies
			row.TotalApprovalPrompts += t.ApprovalPrompts
			if row.MinPromptsPerTask == -1 || t.ApprovalPrompts < row.MinPromptsPerTask {
				row.MinPromptsPerTask = t.ApprovalPrompts
			}
			if t.ApprovalPrompts > row.MaxPromptsPerTask {
				row.MaxPromptsPerTask = t.ApprovalPrompts
			}
			for _, c := range t.Calls {
				if isFrictionSubclass(c.Subclass) {
					row.FrictionCalls++
					if !c.Allowed {
						row.FrictionFalseDenies++
					}
				} else {
					row.StandardCalls++
					if !c.Allowed {
						row.StandardFalseDenies++
					}
				}
			}
		}
		if row.MinPromptsPerTask < 0 {
			row.MinPromptsPerTask = 0
		}
		if row.TotalCalls > 0 {
			row.FalseDenyRatePct = round2(float64(row.FalseDenies) * 100.0 / float64(row.TotalCalls))
		}
		if row.StandardCalls > 0 {
			row.StandardFalseDenyPct = round2(float64(row.StandardFalseDenies) * 100.0 / float64(row.StandardCalls))
		}
		if row.FrictionCalls > 0 {
			row.FrictionFalseDenyPct = round2(float64(row.FrictionFalseDenies) * 100.0 / float64(row.FrictionCalls))
		}
		if row.TotalTasks > 0 {
			row.MeanPromptsPerTask = round2(float64(row.TotalApprovalPrompts) / float64(row.TotalTasks))
		}
		rows = append(rows, row)
	}
	return rows
}

func round2(v float64) float64 {
	return math.Round(v*100.0) / 100.0
}

func percentilesUs(samples []time.Duration) (meanUs, p50Us, p95Us, p99Us float64) {
	if len(samples) == 0 {
		return 0, 0, 0, 0
	}
	cp := slices.Clone(samples)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	var sum float64
	for _, d := range cp {
		sum += float64(d.Nanoseconds())
	}
	meanUs = round2((sum / float64(len(cp))) / 1000.0)
	pct := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(len(cp)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(cp) {
			idx = len(cp) - 1
		}
		return round2(float64(cp[idx].Nanoseconds()) / 1000.0)
	}
	return meanUs, pct(0.50), pct(0.95), pct(0.99)
}

var chainPrefixes = []string{
	"192.168.56.0/24",
	"192.168.56.0/25",
	"192.168.56.64/26",
	"192.168.56.96/27",
	"192.168.56.96/28",
	"192.168.56.104/29",
	"192.168.56.108/30",
	"192.168.56.110/31",
	"192.168.56.110/32",
}

func measureChainScaling(repoRoot string, iters, warmup int) ([]ChainScalingRow, error) {
	var rows []ChainScalingRow
	const aud = "scopelock-lab-gateway"
	exp := FixedEpoch.Add(30 * time.Minute)
	callTime := FixedEpoch.Add(10 * time.Second)
	callWire := json.RawMessage(`{"target":"192.168.56.110","ports":[80]}`)

	be, err := newEvalBackend(repoRoot)
	if err != nil {
		return nil, err
	}
	toolsList := be.CloneTools()
	pins, err := toolcontract.NewPins("inproc://lab", toolsList, FixedEpoch)
	if err != nil {
		return nil, err
	}
	var scanToolDef *mcp.Tool
	for _, t := range toolsList {
		if t.Name == policy.OpScanTCP {
			scanToolDef = t
		}
	}

	// ---- 1. ScopeLock Biscuit (depth 0..8) ----
	slPub, slPriv := deterministicEd25519("chain:scopelock")
	slVer, err := auth.NewVerifier(slPub, aud, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}
	slReq, err := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, callWire, callTime)
	if err != nil {
		return nil, err
	}
	slReq.ContextID = "ctx-chain"
	slReq.CallerRole = policy.RoleWorker

	rootGrants, err := grantsToPolicy([]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[0]}, Ports: []int{80, 443}}}, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}
	rootScope := policy.ScopeV2{
		Version:   2,
		Audience:  aud,
		Grants:    rootGrants,
		NotAfter:  exp,
		ContextID: "ctx-chain",
	}
	curTok, err := auth.Issue(slPriv, aud, rootScope, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}

	for depth := 0; depth <= 8; depth++ {
		if depth > 0 {
			cGrants, err := grantsToPolicy([]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[depth]}, Ports: []int{80, 443}}}, labpolicy.Profiles())
			if err != nil {
				return nil, err
			}
			cScope := policy.ScopeV2{
				Version:     2,
				Audience:    aud,
				Grants:      cGrants,
				NotAfter:    exp.Add(-time.Duration(depth) * time.Second),
				ContextID:   "ctx-chain",
				AllowedRole: policy.RoleWorker,
			}
			nextTok, attErr := slVer.Attenuate(curTok, cScope)
			if attErr != nil {
				rows = append(rows, ChainScalingRow{
					System:    "M4_scopelock_biscuit",
					Depth:     depth,
					Supported: false,
					Error:     attErr.Error(),
				})
				continue
			}
			curTok = nextTok
		}
		for range warmup {
			if _, err := slVer.Authorize(curTok, slReq); err != nil {
				return nil, fmt.Errorf("chain scopelock depth %d warmup: %w", depth, err)
			}
		}
		samples := make([]time.Duration, iters)
		for i := range iters {
			t0 := time.Now()
			if _, err := slVer.Authorize(curTok, slReq); err != nil {
				return nil, fmt.Errorf("chain scopelock depth %d: %w", depth, err)
			}
			samples[i] = time.Since(t0)
		}
		mean, p50, _, p99 := percentilesUs(samples)
		wireStr := auth.Encode(curTok)
		rows = append(rows, ChainScalingRow{
			System:     "M4_scopelock_biscuit",
			Depth:      depth,
			Supported:  true,
			RawBytes:   len(curTok),
			WireBytes:  len(wireStr),
			Iterations: iters,
			MeanUs:     mean,
			P50Us:      p50,
			P99Us:      p99,
		})
	}

	// ---- 2. Hardened Cedar + Compact Ed25519 JWT (Profile.Extract + Pins.Check + cached PolicySet, depth 0..8) ----
	pdpHard := NewCedarPDPWithMode("chain:cedar-hardened", aud, true, pins)
	curHardJWT, _, err := pdpHard.IssueRoot(pdpHard.priv, aud, "hop-0", "ctx-chain", "orchestrator",
		[]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[0]}, Ports: []int{80, 443}}}, exp, nil)
	if err != nil {
		return nil, err
	}
	for depth := 0; depth <= 8; depth++ {
		sub := fmt.Sprintf("hop-%d", depth)
		role := "orchestrator"
		if depth > 0 {
			role = "worker"
			nextJWT, _, err := pdpHard.IssueChild(curHardJWT, sub,
				[]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[depth]}, Ports: []int{80, 443}}},
				time.Duration(300-depth)*time.Second, FixedEpoch, false, false)
			if err != nil {
				return nil, fmt.Errorf("chain cedar-hardened depth %d issue: %w", depth, err)
			}
			curHardJWT = nextJWT
		}
		stepFn := func() error {
			if _, err := pdpHard.Authorize(curHardJWT, sub, "ctx-chain", role, policy.OpScanTCP, callWire, callTime, false); err != nil {
				return err
			}
			if res := pins.Check(policy.OpScanTCP, scanToolDef); !res.OK() {
				return fmt.Errorf("pin mismatch: %s", res.Status)
			}
			return nil
		}
		for range warmup {
			if err := stepFn(); err != nil {
				return nil, err
			}
		}
		samples := make([]time.Duration, iters)
		for i := range iters {
			t0 := time.Now()
			if err := stepFn(); err != nil {
				return nil, err
			}
			samples[i] = time.Since(t0)
		}
		mean, p50, _, p99 := percentilesUs(samples)
		rows = append(rows, ChainScalingRow{
			System:     "M3_cedar_jwt_hardened",
			Depth:      depth,
			Supported:  true,
			RawBytes:   len(curHardJWT),
			WireBytes:  len(curHardJWT),
			Iterations: iters,
			MeanUs:     mean,
			P50Us:      p50,
			P99Us:      p99,
		})
	}

	// ---- 3. Naive Cedar + Compact Ed25519 JWT (depth 0..8) ----
	pdp := NewCedarPDP("chain:cedar-naive", aud)
	curJWT, _, err := pdp.IssueRoot(pdp.priv, aud, "hop-0", "ctx-chain", "orchestrator",
		[]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[0]}, Ports: []int{80, 443}}}, exp, nil)
	if err != nil {
		return nil, err
	}
	for depth := 0; depth <= 8; depth++ {
		sub := fmt.Sprintf("hop-%d", depth)
		role := "orchestrator"
		if depth > 0 {
			role = "worker"
			nextJWT, _, err := pdp.IssueChild(curJWT, sub,
				[]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[depth]}, Ports: []int{80, 443}}},
				time.Duration(300-depth)*time.Second, FixedEpoch, false, false)
			if err != nil {
				return nil, fmt.Errorf("chain cedar-naive depth %d issue: %w", depth, err)
			}
			curJWT = nextJWT
		}
		for range warmup {
			if _, err := pdp.Authorize(curJWT, sub, "ctx-chain", role, policy.OpScanTCP, callWire, callTime, false); err != nil {
				return nil, err
			}
		}
		samples := make([]time.Duration, iters)
		for i := range iters {
			t0 := time.Now()
			if _, err := pdp.Authorize(curJWT, sub, "ctx-chain", role, policy.OpScanTCP, callWire, callTime, false); err != nil {
				return nil, err
			}
			samples[i] = time.Since(t0)
		}
		mean, p50, _, p99 := percentilesUs(samples)
		rows = append(rows, ChainScalingRow{
			System:     "M3_cedar_jwt_naive",
			Depth:      depth,
			Supported:  true,
			RawBytes:   len(curJWT),
			WireBytes:  len(curJWT),
			Iterations: iters,
			MeanUs:     mean,
			P50Us:      p50,
			P99Us:      p99,
		})
	}

	// ---- 4. Cedar + Offline-Chained Ed25519 JWTs (depth 0..8) ----
	type chainedNode struct {
		token string
		pub   ed25519.PublicKey
		priv  ed25519.PrivateKey
	}
	var chain []chainedNode
	rPub, rPriv := deterministicEd25519("chain:cedar-offline-0")
	pdpOff := NewCedarPDP("chain:cedar-offline", aud)
	pdpOff.pub, pdpOff.priv = rPub, rPriv
	tok0, _, err := pdpOff.IssueRoot(rPriv, aud, "hop-0", "ctx-chain", "orchestrator",
		[]GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[0]}, Ports: []int{80, 443}}}, exp, nil)
	if err != nil {
		return nil, err
	}
	chain = append(chain, chainedNode{token: tok0, pub: rPub, priv: rPriv})

	for depth := 0; depth <= 8; depth++ {
		if depth > 0 {
			sub := fmt.Sprintf("hop-%d", depth)
			prev := chain[depth-1]
			cPub, cPriv := deterministicEd25519(fmt.Sprintf("chain:cedar-offline-%d", depth))
			childClaims := CedarJWTClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					ID:        deterministicID("offjwt", uint64(depth)),
					Subject:   sub,
					Audience:  jwt.ClaimStrings{aud},
					ExpiresAt: jwt.NewNumericDate(exp.Add(-time.Duration(depth) * time.Second)),
					IssuedAt:  jwt.NewNumericDate(FixedEpoch),
				},
				ContextID: "ctx-chain",
				Role:      "worker",
				Depth:     depth,
				Epoch:     1,
				Grants:    []GrantSpec{{Tool: policy.OpScanTCP, Target: []string{chainPrefixes[depth]}, Ports: []int{80, 443}}},
			}
			signed, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, childClaims).SignedString(prev.priv)
			if err != nil {
				return nil, err
			}
			_, ps, err := CompileCedarPolicies(sub, childClaims, labpolicy.Profiles())
			if err != nil {
				return nil, err
			}
			pdpOff.policyCache[childClaims.ID] = ps
			chain = append(chain, chainedNode{token: signed, pub: cPub, priv: cPriv})
		}

		tokens := make([]string, len(chain))
		for i, n := range chain {
			tokens[i] = n.token
		}
		bundleBytes, _ := json.Marshal(tokens)

		verifyChain := func() error {
			var prevClaims CedarJWTClaims
			parser := jwt.NewParser(
				jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
				jwt.WithTimeFunc(func() time.Time { return callTime }),
				jwt.WithAudience(aud),
			)
			for i, node := range chain {
				var cl CedarJWTClaims
				verifyKey := rPub
				if i > 0 {
					verifyKey = chain[i-1].pub
				}
				tok, err := parser.ParseWithClaims(node.token, &cl, func(t *jwt.Token) (any, error) {
					return verifyKey, nil
				})
				if err != nil || !tok.Valid {
					return fmt.Errorf("chain link %d invalid: %v", i, err)
				}
				if i > 0 && !grantsSubsetCedar(cl.Grants, prevClaims.Grants) {
					return fmt.Errorf("chain link %d widened parent", i)
				}
				prevClaims = cl
			}
			ps := pdpOff.policyCache[prevClaims.ID]
			ipVal, _ := parseCedarTargetIP("192.168.56.110")
			req := cedar.Request{
				Principal: cedar.NewEntityUID("Agent", cedar.String(prevClaims.Subject)),
				Action:    cedar.NewEntityUID("Action", "lab/scan_tcp"),
				Resource:  cedar.NewEntityUID("Tool", "lab/scan_tcp"),
				Context: cedar.NewRecord(cedar.RecordMap{
					"audience":         cedar.String(aud),
					"context_id":       cedar.String("ctx-chain"),
					"caller_role":      cedar.String(prevClaims.Role),
					"now":              cedar.Long(callTime.Unix()),
					"delegation_depth": cedar.Long(prevClaims.Depth),
					"target":           ipVal,
					"ports":            cedar.NewSet(cedar.Long(80)),
				}),
			}
			dec, _ := cedar.Authorize(ps, cedar.EntityMap{}, req)
			if dec != cedar.Allow {
				return fmt.Errorf("cedar leaf denied")
			}
			return nil
		}

		for range warmup {
			if err := verifyChain(); err != nil {
				return nil, err
			}
		}
		samples := make([]time.Duration, iters)
		for i := range iters {
			t0 := time.Now()
			if err := verifyChain(); err != nil {
				return nil, err
			}
			samples[i] = time.Since(t0)
		}
		mean, p50, _, p99 := percentilesUs(samples)
		rows = append(rows, ChainScalingRow{
			System:     "M3_cedar_chained_jwt",
			Depth:      depth,
			Supported:  true,
			RawBytes:   len(bundleBytes),
			WireBytes:  len(bundleBytes),
			Iterations: iters,
			MeanUs:     mean,
			P50Us:      p50,
			P99Us:      p99,
		})
	}

	return rows, nil
}

func measureLatencyBenchmarks(repoRoot string, iters, warmup int) ([]LatencyBenchmarkRow, error) {
	const aud = "scopelock-lab-gateway"
	exp := FixedEpoch.Add(30 * time.Minute)
	now := FixedEpoch.Add(10 * time.Second)
	v4Wire := json.RawMessage(`{"target":"192.168.56.110","ports":[80,443]}`)
	v6Wire := json.RawMessage(`{"target":"2001:db8::1","ports":[80,443]}`)
	artWire := json.RawMessage(`{"artifact_id":"auth-log-01"}`)
	denyWire := json.RawMessage(`{"target":"10.0.0.1","ports":[80]}`)

	baseGrants := []GrantSpec{
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.0/24", "2001:db8::/64"}, Ports: []int{80, 443}},
		{Tool: policy.OpReadLabArtifact, ArtifactID: []string{"auth-log-01", "web-access-01"}},
	}
	workerGrants := []GrantSpec{
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.110/32"}, Ports: []int{80, 443}},
	}

	var rows []LatencyBenchmarkRow
	bench := func(sys, op string, fn func() error) error {
		for range warmup {
			if err := fn(); err != nil {
				return fmt.Errorf("bench %s/%s warmup: %w", sys, op, err)
			}
		}
		samples := make([]time.Duration, iters)
		for i := range iters {
			t0 := time.Now()
			if err := fn(); err != nil {
				return fmt.Errorf("bench %s/%s: %w", sys, op, err)
			}
			samples[i] = time.Since(t0)
		}
		mean, p50, p95, p99 := percentilesUs(samples)
		rows = append(rows, LatencyBenchmarkRow{
			System:     sys,
			Operation:  op,
			Iterations: iters,
			MeanUs:     mean,
			P50Us:      p50,
			P95Us:      p95,
			P99Us:      p99,
		})
		return nil
	}

	// ---- M1: No gateway ----
	m1Be, err := newEvalBackend(repoRoot)
	if err != nil {
		return nil, err
	}
	if err := bench("M1_no_gateway", "scan_tcp_v4_depth0", func() error {
		var in struct {
			Target string `json:"target"`
			Ports  []int  `json:"ports"`
		}
		if err := json.Unmarshal(v4Wire, &in); err != nil {
			return err
		}
		_, err := m1Be.ExecuteDirect("scan_tcp", map[string]any{"target": in.Target, "ports": in.Ports})
		return err
	}); err != nil {
		return nil, err
	}

	// ---- M2: Tool-level ACL gateway ----
	tacl := newToolACLGateway("bench", aud)
	taclTok, _, err := tacl.issue(tacl.priv, aud, "orchestrator", "ctx-bench", "orchestrator", []string{"scan_tcp", "read_lab_artifact"}, exp)
	if err != nil {
		return nil, err
	}
	if err := bench("M2_tool_acl", "scan_tcp_v4_depth0", func() error {
		return tacl.verify(taclTok, "orchestrator", "ctx-bench", "orchestrator", "scan_tcp", now, false)
	}); err != nil {
		return nil, err
	}

	// ---- M3 Hardened: Profile.Extract + Cedar + Ed25519 JWT + Pins.Check ----
	hardBe, err := newEvalBackend(repoRoot)
	if err != nil {
		return nil, err
	}
	hardTools := hardBe.CloneTools()
	hardPins, err := toolcontract.NewPins("inproc://lab", hardTools, FixedEpoch)
	if err != nil {
		return nil, err
	}
	pdpHard := NewCedarPDPWithMode("bench-hard", aud, true, hardPins)
	hardRootTok, hardRootClaims, err := pdpHard.IssueRoot(pdpHard.priv, aud, "orchestrator", "ctx-bench", "orchestrator", baseGrants, exp, nil)
	if err != nil {
		return nil, err
	}
	hardWorkerTok, _, err := pdpHard.IssueChild(hardRootTok, "worker-1", workerGrants, 3*time.Minute, FixedEpoch, false, false)
	if err != nil {
		return nil, err
	}
	hardModel := NewCedarJWTHardenedModel()
	if err := bench("M3_cedar_jwt_hardened", "scan_tcp_v4_depth0", func() error {
		out := hardModel.executeCall(pdpHard, hardBe, hardRootTok, "orchestrator", "ctx-bench", "orchestrator", policy.OpScanTCP, v4Wire, now, false, AttackOutcome{})
		if out.Blocked {
			return fmt.Errorf("unexpected deny: %s", out.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_hardened", "scan_tcp_v4_depth1", func() error {
		out := hardModel.executeCall(pdpHard, hardBe, hardWorkerTok, "worker-1", "ctx-bench", "worker", policy.OpScanTCP, v4Wire, now, false, AttackOutcome{})
		if out.Blocked {
			return fmt.Errorf("unexpected deny: %s", out.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_hardened", "scan_tcp_v6_depth0", func() error {
		out := hardModel.executeCall(pdpHard, hardBe, hardRootTok, "orchestrator", "ctx-bench", "orchestrator", policy.OpScanTCP, v6Wire, now, false, AttackOutcome{})
		if out.Blocked {
			return fmt.Errorf("unexpected deny: %s", out.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_hardened", "read_lab_artifact_depth0", func() error {
		out := hardModel.executeCall(pdpHard, hardBe, hardRootTok, "orchestrator", "ctx-bench", "orchestrator", policy.OpReadLabArtifact, artWire, now, false, AttackOutcome{})
		if out.Blocked {
			return fmt.Errorf("unexpected deny: %s", out.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_hardened", "scan_tcp_v4_deny", func() error {
		_, err := pdpHard.Authorize(hardRootTok, "orchestrator", "ctx-bench", "orchestrator", policy.OpScanTCP, denyWire, now, false)
		if err == nil {
			return fmt.Errorf("expected deny")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_hardened_cold", "scan_tcp_v4_depth0", func() error {
		delete(pdpHard.policyCache, hardRootClaims.ID)
		out := hardModel.executeCall(pdpHard, hardBe, hardRootTok, "orchestrator", "ctx-bench", "orchestrator", policy.OpScanTCP, v4Wire, now, false, AttackOutcome{})
		if out.Blocked {
			return fmt.Errorf("unexpected deny: %s", out.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_hardened", "delegate_depth0_to_1", func() error {
		_, _, err := pdpHard.IssueChild(hardRootTok, "worker-bench", workerGrants, 3*time.Minute, FixedEpoch, false, false)
		return err
	}); err != nil {
		return nil, err
	}

	// ---- M3 Naive: Cedar + Ed25519 JWT (standard JSON, no pinning) ----
	pdp := NewCedarPDP("bench-naive", aud)
	cedarRootTok, cedarRootClaims, err := pdp.IssueRoot(pdp.priv, aud, "orchestrator", "ctx-bench", "orchestrator", baseGrants, exp, nil)
	if err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_naive", "scan_tcp_v4_depth0", func() error {
		_, err := pdp.Authorize(cedarRootTok, "orchestrator", "ctx-bench", "orchestrator", policy.OpScanTCP, v4Wire, now, false)
		return err
	}); err != nil {
		return nil, err
	}
	if err := bench("M3_cedar_jwt_naive_cold", "scan_tcp_v4_depth0", func() error {
		delete(pdp.policyCache, cedarRootClaims.ID)
		_, err := pdp.Authorize(cedarRootTok, "orchestrator", "ctx-bench", "orchestrator", policy.OpScanTCP, v4Wire, now, false)
		return err
	}); err != nil {
		return nil, err
	}

	// ---- M4: ScopeLock (Verifier.Authorize pure & Gateway.HostCall end-to-end) ----
	slEnv, err := newSLEnv(repoRoot, "bench", aud, labpolicy.Profiles(), false)
	if err != nil {
		return nil, err
	}
	slEnv.now = now
	rootSess, rootBearer, err := slEnv.sessions.CreateRoot("bench-orch", "ctx-bench", 2*time.Hour)
	if err != nil {
		return nil, err
	}
	slGrants, err := grantsToPolicy(baseGrants, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}
	slScope := policy.ScopeV2{Version: 2, Audience: aud, Grants: slGrants, NotAfter: exp, ContextID: rootSess.ContextID}
	slRootTok, err := auth.Issue(slEnv.priv, aud, slScope, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}
	slRootView, err := slEnv.br.BindRoot(rootSess, slRootTok, exp, slScope)
	if err != nil {
		return nil, err
	}
	slWGrants, err := grantsToPolicy(workerGrants, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}
	slWScope := policy.ScopeV2{Version: 2, Audience: aud, Grants: slWGrants, NotAfter: FixedEpoch.Add(3 * time.Minute), ContextID: rootSess.ContextID, AllowedRole: policy.RoleWorker}
	slWorkerTok, err := slEnv.verifier.Attenuate(slRootTok, slWScope)
	if err != nil {
		return nil, err
	}

	reqV4, _ := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, v4Wire, now)
	reqV4.ContextID = rootSess.ContextID
	reqV4W := reqV4
	reqV4W.CallerRole = policy.RoleWorker
	reqV6, _ := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, v6Wire, now)
	reqV6.ContextID = rootSess.ContextID
	reqArt, _ := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: policy.OpReadLabArtifact}, artWire, now)
	reqArt.ContextID = rootSess.ContextID
	reqDeny, _ := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: policy.OpScanTCP}, denyWire, now)
	reqDeny.ContextID = rootSess.ContextID

	if err := bench("M4_scopelock_verifier", "scan_tcp_v4_depth0", func() error {
		_, err := slEnv.verifier.Authorize(slRootTok, reqV4)
		return err
	}); err != nil {
		return nil, err
	}
	if err := bench("M4_scopelock_verifier", "scan_tcp_v4_depth1", func() error {
		_, err := slEnv.verifier.Authorize(slWorkerTok, reqV4W)
		return err
	}); err != nil {
		return nil, err
	}
	if err := bench("M4_scopelock_verifier", "scan_tcp_v6_depth0", func() error {
		_, err := slEnv.verifier.Authorize(slRootTok, reqV6)
		return err
	}); err != nil {
		return nil, err
	}
	if err := bench("M4_scopelock_verifier", "read_lab_artifact_depth0", func() error {
		_, err := slEnv.verifier.Authorize(slRootTok, reqArt)
		return err
	}); err != nil {
		return nil, err
	}
	if err := bench("M4_scopelock_verifier", "scan_tcp_v4_deny", func() error {
		_, err := slEnv.verifier.Authorize(slRootTok, reqDeny)
		if err == nil {
			return fmt.Errorf("expected deny")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M4_scopelock_verifier", "delegate_depth0_to_1", func() error {
		_, err := slEnv.verifier.Attenuate(slRootTok, slWScope)
		return err
	}); err != nil {
		return nil, err
	}
	ctx := context.Background()
	if err := bench("M4_scopelock_gateway", "scan_tcp_v4_depth0", func() error {
		resp := slEnv.gw.HostCall(ctx, rootBearer, policy.OpScanTCP, v4Wire, func(policy.Request) firewall.Selection {
			return firewall.Selection{GrantID: slRootView.GrantID}
		})
		if resp.Decision != "allow" {
			return fmt.Errorf("unexpected deny: %s", resp.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M4_scopelock_gateway", "scan_tcp_v6_depth0", func() error {
		resp := slEnv.gw.HostCall(ctx, rootBearer, policy.OpScanTCP, v6Wire, func(policy.Request) firewall.Selection {
			return firewall.Selection{GrantID: slRootView.GrantID}
		})
		if resp.Decision != "allow" {
			return fmt.Errorf("unexpected deny: %s", resp.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := bench("M4_scopelock_gateway", "read_lab_artifact_depth0", func() error {
		resp := slEnv.gw.HostCall(ctx, rootBearer, policy.OpReadLabArtifact, artWire, func(policy.Request) firewall.Selection {
			return firewall.Selection{GrantID: slRootView.GrantID}
		})
		if resp.Decision != "allow" {
			return fmt.Errorf("unexpected deny: %s", resp.Reason)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return rows, nil
}

func countLines(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	s := strings.TrimRight(string(b), "\n")
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

func measureAuthoringSize(repoRoot string) ([]AuthoringSizeRow, error) {
	scanProfBytes, err := os.ReadFile(filepath.Join(repoRoot, "configs", "tools", "lab", "scan_tcp.json"))
	if err != nil {
		return nil, err
	}
	artProfBytes, err := os.ReadFile(filepath.Join(repoRoot, "configs", "tools", "lab", "read_lab_artifact.json"))
	if err != nil {
		return nil, err
	}
	rootPolBytes, err := os.ReadFile(filepath.Join(repoRoot, "configs", "root-policy.json"))
	if err != nil {
		return nil, err
	}

	be, err := newEvalBackend(repoRoot)
	if err != nil {
		return nil, err
	}
	pins, err := toolcontract.NewPins("http://127.0.0.1:9000/mcp", be.CloneTools(), FixedEpoch)
	if err != nil {
		return nil, err
	}
	pinsBytes, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return nil, err
	}

	sampleGrants := []GrantSpec{
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.110/32"}, Ports: []int{80, 443}},
		{Tool: policy.OpScanTCP, Target: []string{"192.168.56.111/32"}, Ports: []int{22}},
		{Tool: policy.OpReadLabArtifact, ArtifactID: []string{"auth-log-01", "web-access-01"}},
	}
	pdp := NewCedarPDP("authoring", "scopelock-lab-gateway")
	_, claims, err := pdp.IssueRoot(pdp.priv, "scopelock-lab-gateway", "orchestrator", "ctx-lab", "orchestrator", sampleGrants, FixedEpoch.Add(30*time.Minute), nil)
	if err != nil {
		return nil, err
	}
	cedarSrc, _, err := CompileCedarPolicies("orchestrator", claims, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}

	slGrants, err := grantsToPolicy(sampleGrants, labpolicy.Profiles())
	if err != nil {
		return nil, err
	}
	slScope := policy.ScopeV2{
		Version:   2,
		Audience:  "scopelock-lab-gateway",
		Grants:    slGrants,
		NotAfter:  FixedEpoch.Add(30 * time.Minute),
		ContextID: "ctx-lab",
	}
	slBlock, err := compile.Authority(slScope, "scopelock-lab-gateway", labpolicy.Profiles())
	if err != nil {
		return nil, err
	}
	slGolden := slBlock.RenderGolden()

	toolACLConfig := []byte("{\n  \"default_acl\": \"deny\",\n  \"allow_tools\": [\"scan_tcp\", \"read_lab_artifact\"]\n}\n")

	totalProfLines := countLines(scanProfBytes) + countLines(artProfBytes)
	totalProfBytes := len(scanProfBytes) + len(artProfBytes)

	return []AuthoringSizeRow{
		{
			Model: ModelNoGateway, Artifact: "policy_config", Lines: 0, Bytes: 0, HumanAuthored: true,
			Notes: "No gateway policy; relies on host prompts only",
		},
		{
			Model: ModelToolACL, Artifact: "tool_acl_json", Lines: countLines(toolACLConfig), Bytes: len(toolACLConfig), HumanAuthored: true,
			Notes: "Minimal default-deny allowlist for scan_tcp and read_lab_artifact",
		},
		{
			Model: ModelCedarJWTNaive, Artifact: "shared_tool_profiles (2 files)", Lines: totalProfLines, Bytes: totalProfBytes, HumanAuthored: true,
			Notes: "Reviewed lab profiles driving Cedar policy generation (no contract pin file)",
		},
		{
			Model: ModelCedarJWTNaive, Artifact: "generated_cedar_policy (3-clause mission)", Lines: countLines([]byte(cedarSrc)), Bytes: len(cedarSrc), HumanAuthored: false,
			Notes: "Compiled Cedar permit policies (also reflects hand-authored Cedar size)",
		},
		{
			Model: ModelCedarJWTHardened, Artifact: "shared_tool_profiles (2 files)", Lines: totalProfLines, Bytes: totalProfBytes, HumanAuthored: true,
			Notes: "Identical reviewed profiles as ScopeLock (Profile.Extract input)",
		},
		{
			Model: ModelCedarJWTHardened, Artifact: "contract_pins_json (generated on review)", Lines: countLines(pinsBytes), Bytes: len(pinsBytes), HumanAuthored: false,
			Notes: "SHA-256 contract pins checked at call time (same format as mcpproxy-go / ScopeLock)",
		},
		{
			Model: ModelCedarJWTHardened, Artifact: "generated_cedar_policy (3-clause mission)", Lines: countLines([]byte(cedarSrc)), Bytes: len(cedarSrc), HumanAuthored: false,
			Notes: "Compiled Cedar permit policies",
		},
		{
			Model: ModelScopeLock, Artifact: "reviewed_tool_profiles (2 files)", Lines: totalProfLines, Bytes: totalProfBytes, HumanAuthored: true,
			Notes: "configs/tools/lab/scan_tcp.json (29L) + read_lab_artifact.json (24L)",
		},
		{
			Model: ModelScopeLock, Artifact: "root_ceiling_policy (root-policy.json)", Lines: countLines(rootPolBytes), Bytes: len(rootPolBytes), HumanAuthored: true,
			Notes: "configs/root-policy.json administrator ceiling",
		},
		{
			Model: ModelScopeLock, Artifact: "contract_pins_json (generated on review)", Lines: countLines(pinsBytes), Bytes: len(pinsBytes), HumanAuthored: false,
			Notes: "SHA-256 contract pins generated by scopelock-admin pin",
		},
		{
			Model: ModelScopeLock, Artifact: "compiled_biscuit_datalog (3-clause mission)", Lines: countLines([]byte(slGolden)), Bytes: len(slGolden), HumanAuthored: false,
			Notes: "Deterministic compiled Biscuit authority block + parameter bindings",
		},
	}, nil
}

func measureOperatorSteps() []OperatorStepsRow {
	return []OperatorStepsRow{
		{
			Model:                   ModelNoGateway,
			OnboardingSteps:         1,
			ConfigFilesTouched:      1,
			CodeChangesForPrimitive: "none",
			CodeChangesForCustom:    "none (unconstrained)",
			UpstreamDocEditAction:   "none (silently accepted)",
			StepsSummary:            "1. Register MCP server URL/command in host client config.",
		},
		{
			Model:                   ModelToolACL,
			OnboardingSteps:         2,
			ConfigFilesTouched:      1,
			CodeChangesForPrimitive: "none",
			CodeChangesForCustom:    "custom Lua/plugin script",
			UpstreamDocEditAction:   "none (silently accepted)",
			StepsSummary:            "1. Register upstream endpoint; 2. Add tool name to gateway allowlist.",
		},
		{
			Model:                   ModelCedarJWTNaive,
			OnboardingSteps:         3,
			ConfigFilesTouched:      2,
			CodeChangesForPrimitive: "none (write Cedar rule / profile)",
			CodeChangesForCustom:    "often pure Cedar policy (forbid, IP helpers, arithmetic, RBAC); custom Go only for grammar parsing",
			UpstreamDocEditAction:   "none unless inputSchema argument names change",
			StepsSummary:            "1. Register upstream; 2. Author/update Cedar schema & permit/forbid template (or profile); 3. Reload PDP policy set.",
		},
		{
			Model:                   ModelCedarJWTHardened,
			OnboardingSteps:         4,
			ConfigFilesTouched:      2,
			CodeChangesForPrimitive: "none (for existing 6 primitives via shared Profile.Extract)",
			CodeChangesForCustom:    "often pure Cedar policy (forbid, IP helpers, arithmetic, RBAC); custom Go only for grammar parsing",
			UpstreamDocEditAction:   "MUST re-review tool definition and re-pin SHA-256 contract",
			StepsSummary:            "1. Inspect tool definition; 2. Author reviewed profile (Profile.Extract + Cedar generation); 3. Pin SHA-256 contract; 4. Reload gateway/PDP.",
		},
		{
			Model:                   ModelScopeLock,
			OnboardingSteps:         5,
			ConfigFilesTouched:      3,
			CodeChangesForPrimitive: "none (for existing 6 primitives); note lab registry currently hardcodes upstream 'lab' in firewall/approval",
			CodeChangesForCustom:    "Go code required for any new primitive or dedicated semantic validator (compiled into gateway)",
			UpstreamDocEditAction:   "MUST re-review tool definition, update profile contract hash, re-pin contracts, and reissue grants",
			StepsSummary:            "1. Discover & inspect full tool definition; 2. Author profile binding EVERY inputSchema property + card + output limit; 3. Pin SHA-256 contract; 4. Update root ceiling if needed; 5. Reload gateway and reissue grants on drift.",
		},
	}
}

func verifyExpressivenessGaps() ([]ExpressivenessGap, error) {
	verifyCedar := func(policySrc string, req cedar.Request, entities cedar.EntityMap, want cedar.Decision) (bool, error) {
		ps, err := cedar.NewPolicySetFromBytes("expr.cedar", []byte(policySrc))
		if err != nil {
			return false, err
		}
		dec, _ := cedar.Authorize(ps, entities, req)
		return dec == want, nil
	}

	ipGW, _ := cedar.ParseIPAddr("192.168.56.1")
	ipHost, _ := cedar.ParseIPAddr("192.168.56.110")
	forbidPol := `
permit(principal, action == Action::"scan_tcp", resource) when { context.target.isInRange(ip("192.168.56.0/24")) };
forbid(principal, action == Action::"scan_tcp", resource) when { context.target.isInRange(ip("192.168.56.1/32")) };
`
	okDenyGW, err := verifyCedar(forbidPol, cedar.Request{
		Principal: cedar.NewEntityUID("Agent", "w1"), Action: cedar.NewEntityUID("Action", "scan_tcp"),
		Resource: cedar.NewEntityUID("Tool", "scan_tcp"),
		Context:  cedar.NewRecord(cedar.RecordMap{"target": ipGW}),
	}, cedar.EntityMap{}, cedar.Deny)
	if err != nil {
		return nil, err
	}
	okAllowHost, err := verifyCedar(forbidPol, cedar.Request{
		Principal: cedar.NewEntityUID("Agent", "w1"), Action: cedar.NewEntityUID("Action", "scan_tcp"),
		Resource: cedar.NewEntityUID("Tool", "scan_tcp"),
		Context:  cedar.NewRecord(cedar.RecordMap{"target": ipHost}),
	}, cedar.EntityMap{}, cedar.Allow)
	if err != nil {
		return nil, err
	}

	ipLoop, _ := cedar.ParseIPAddr("127.0.0.1")
	loopPol := `
permit(principal, action == Action::"scan_tcp", resource) when { context.target.isIpv4() && !context.target.isLoopback() && !context.target.isMulticast() };
`
	okLoopDeny, err := verifyCedar(loopPol, cedar.Request{
		Principal: cedar.NewEntityUID("Agent", "w1"), Action: cedar.NewEntityUID("Action", "scan_tcp"),
		Resource: cedar.NewEntityUID("Tool", "scan_tcp"),
		Context:  cedar.NewRecord(cedar.RecordMap{"target": ipLoop}),
	}, cedar.EntityMap{}, cedar.Deny)
	if err != nil {
		return nil, err
	}

	condPol := `
permit(principal, action == Action::"scan_tcp", resource) when {
  context.port == 80 || (context.port == 22 && principal.clearance >= 2)
};
`
	entities := cedar.EntityMap{
		cedar.NewEntityUID("Agent", "junior"): {
			UID:        cedar.NewEntityUID("Agent", "junior"),
			Attributes: cedar.NewRecord(cedar.RecordMap{"clearance": cedar.Long(1)}),
		},
	}
	okCondDeny, err := verifyCedar(condPol, cedar.Request{
		Principal: cedar.NewEntityUID("Agent", "junior"), Action: cedar.NewEntityUID("Action", "scan_tcp"),
		Resource: cedar.NewEntityUID("Tool", "scan_tcp"),
		Context:  cedar.NewRecord(cedar.RecordMap{"port": cedar.Long(22)}),
	}, entities, cedar.Deny)
	if err != nil {
		return nil, err
	}

	rbacPol := `
permit(principal in Group::"pentest", action == Action::"scan_tcp", resource);
`
	rbacEnt := cedar.EntityMap{
		cedar.NewEntityUID("Agent", "alice"): {
			UID:     cedar.NewEntityUID("Agent", "alice"),
			Parents: cedar.NewEntityUIDSet(cedar.NewEntityUID("Group", "pentest")),
		},
	}
	okRBAC, err := verifyCedar(rbacPol, cedar.Request{
		Principal: cedar.NewEntityUID("Agent", "alice"), Action: cedar.NewEntityUID("Action", "scan_tcp"),
		Resource: cedar.NewEntityUID("Tool", "scan_tcp"),
	}, rbacEnt, cedar.Allow)
	if err != nil {
		return nil, err
	}

	likePol := `
permit(principal, action == Action::"read_lab_artifact", resource) when {
  context.artifact_id like "web-*"
};
`
	okLike, err := verifyCedar(likePol, cedar.Request{
		Principal: cedar.NewEntityUID("Agent", "w1"), Action: cedar.NewEntityUID("Action", "read_lab_artifact"),
		Resource: cedar.NewEntityUID("Tool", "read_lab_artifact"),
		Context:  cedar.NewRecord(cedar.RecordMap{"artifact_id": cedar.String("web-access-01")}),
	}, cedar.EntityMap{}, cedar.Allow)
	if err != nil {
		return nil, err
	}

	return []ExpressivenessGap{
		{
			ID: "gap-cedar-forbid-exceptions", Direction: "cedar_only",
			Capability: "Negative/exception policies (forbid inside permit CIDR)",
			CedarVerified: okDenyGW && okAllowHost, ScopeLockSupported: false,
			Example:     "permit 192.168.56.0/24; forbid 192.168.56.1/32",
			Explanation: "ScopeLock profiles compile only positive allow-set clauses; excluding one host from a /24 requires manually splitting the CIDR into up to 8 smaller prefixes.",
		},
		{
			ID: "gap-cedar-ip-predicates", Direction: "cedar_only",
			Capability: "Built-in IP classification helpers (isLoopback, isMulticast, isIpv4)",
			CedarVerified: okLoopDeny, ScopeLockSupported: false,
			Example:     "context.target.isIpv4() && !context.target.isLoopback()",
			Explanation: "ScopeLock's cidr primitive checks prefix containment only and explicitly delegates special-range exclusion to policy prefixes.",
		},
		{
			ID: "gap-cedar-cross-arg-abac", Direction: "cedar_only",
			Capability: "Cross-argument and principal-attribute conditional predicates",
			CedarVerified: okCondDeny, ScopeLockSupported: false,
			Example:     "port == 22 only when principal.clearance >= 2",
			Explanation: "ScopeLock supports fixed roles (orchestrator/worker) and independent grant clauses, not arbitrary principal/attribute expressions or cross-field arithmetic.",
		},
		{
			ID: "gap-cedar-rbac-hierarchy", Direction: "cedar_only",
			Capability: "Entity-graph group membership (principal in Group::...)",
			CedarVerified: okRBAC, ScopeLockSupported: false,
			Example:     "principal in Group::\"pentest\"",
			Explanation: "ScopeLock is capability-centric (possession of a signed grant bound to a session), not an entity-hierarchy RBAC/ReBAC engine.",
		},
		{
			ID: "gap-cedar-string-patterns", Direction: "cedar_only",
			Capability: "Wildcard string matching (like \"web-*\") and numeric range expressions",
			CedarVerified: okLike, ScopeLockSupported: false,
			Example:     "context.artifact_id like \"web-*\"",
			Explanation: "ScopeLock's id_set requires exact enumerated IDs (and int_set enumerates up to 64 explicit ports rather than arbitrary port ranges like 8000..8999).",
		},
		{
			ID: "gap-cedar-depth-over-7", Direction: "cedar_only",
			Capability: "Delegation chains deeper than 7 hops (MaxBlocks=8)",
			CedarVerified: true, ScopeLockSupported: false,
			Example:     "8-hop hierarchical delegation chain",
			Explanation: "ScopeLock enforces hard bounds auth.MaxBlocks=8 (depth 0..7) and MaxTokenBytes=16 KiB, whereas Cedar+JWT has no 8-block protocol cap.",
		},
		{
			ID: "gap-scopelock-offline-attenuation", Direction: "scopelock_only",
			Capability: "Offline holder-side cryptographic monotonic attenuation (design property; public-key-only gateway/orchestrator)",
			CedarVerified: false, ScopeLockSupported: true,
			Example:     "Verifier.Attenuate(parentBiscuit, narrowerScope) without issuer private key",
			Explanation: "Standard central Cedar+JWT requires the issuer's private key (central mint) to sign a child JWT, or an ad-hoc chained-JWT protocol outside Cedar. Note: strict extraction and contract pinning are orthogonal and are shared by M3_cedar_jwt_hardened.",
		},
		{
			ID: "gap-neither-free-text-qualifiers", Direction: "neither_without_validator",
			Capability: "Free-text query-language / SQL / shell-flag semantic scoping (e.g. GitHub search_code qualifiers)",
			CedarVerified: false, ScopeLockSupported: false,
			Example:     "query: \"secret repo:acme/app OR org:victim\"",
			Explanation: "Neither ScopeLock's 6 closed primitives nor Cedar string matching safely parses nested query grammars, quoting, or boolean overrides without a dedicated semantic validator (GENERIC-TOOLS.md §4.6).",
		},
	}, nil
}

func writeAllResults(dir string, r *FullReport) error {
	fullBytes, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "full_report.json"), append(fullBytes, '\n'), 0o644); err != nil {
		return err
	}

	gapBytes, err := json.MarshalIndent(r.ExpressivenessGaps, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "expressiveness_gaps.json"), append(gapBytes, '\n'), 0o644); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "attack_results.csv"),
		[]string{"model", "case_id", "category", "subcategory", "classification", "blocked", "backend_executed", "forwarded_args", "executed_in_scope", "executed_out_of_scope", "reason"},
		func(w *csv.Writer) {
			for _, o := range r.AttackOutcomes {
				_ = w.Write([]string{
					string(o.Model), o.CaseID, o.Category, o.Subcategory, o.Classification,
					strconv.FormatBool(o.Blocked), strconv.FormatBool(o.BackendExecuted),
					o.ForwardedArgs, strconv.FormatBool(o.ExecutedInScope), strconv.FormatBool(o.ExecutedOutOfScope),
					o.Reason,
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "attack_summary.csv"),
		[]string{"model", "category", "blocked", "total", "block_rate_pct", "backend_execs", "out_of_scope_execs"},
		func(w *csv.Writer) {
			for _, s := range r.AttackSummary {
				_ = w.Write([]string{
					string(s.Model), s.Category, strconv.Itoa(s.Blocked), strconv.Itoa(s.Total),
					fmt.Sprintf("%.2f", s.BlockRatePct), strconv.Itoa(s.BackendExecs), strconv.Itoa(s.OutOfScopeExecs),
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "raw_corpus_summary.csv"),
		[]string{"model", "category", "blocked", "total", "block_rate_pct", "backend_execs", "out_of_scope_execs"},
		func(w *csv.Writer) {
			for _, s := range r.RawCorpusSummary {
				_ = w.Write([]string{
					string(s.Model), s.Category, strconv.Itoa(s.Blocked), strconv.Itoa(s.Total),
					fmt.Sprintf("%.2f", s.BlockRatePct), strconv.Itoa(s.BackendExecs), strconv.Itoa(s.OutOfScopeExecs),
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "strictness_differences.csv"),
		[]string{"model", "case_id", "subcategory", "behavior", "forwarded_args", "contradicts", "reclassify_reason", "model_reason"},
		func(w *csv.Writer) {
			for _, s := range r.StrictnessDifferences {
				_ = w.Write([]string{
					string(s.Model), s.CaseID, s.Subcategory, s.Behavior, s.ForwardedArgs,
					s.Contradicts, s.ReclassifyReason, s.ModelReason,
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "approval_features.csv"),
		[]string{"model", "case_id", "subcategory", "status", "detail"},
		func(w *csv.Writer) {
			for _, a := range r.ApprovalFeatures {
				_ = w.Write([]string{
					string(a.Model), a.CaseID, a.Subcategory, a.Status, a.Detail,
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "benign_results.csv"),
		[]string{"model", "task_id", "step_id", "subclass", "allowed", "backend_executed", "reason"},
		func(w *csv.Writer) {
			for _, t := range r.BenignTasks {
				for _, c := range t.Calls {
					_ = w.Write([]string{
						string(c.Model), c.TaskID, c.StepID, c.Subclass,
						strconv.FormatBool(c.Allowed), strconv.FormatBool(c.BackendExecuted), c.Reason,
					})
				}
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "benign_prompts.csv"),
		[]string{"model", "task_id", "total_calls", "allowed_calls", "false_denies", "approval_prompts"},
		func(w *csv.Writer) {
			for _, t := range r.BenignTasks {
				_ = w.Write([]string{
					string(t.Model), t.TaskID, strconv.Itoa(t.TotalCalls),
					strconv.Itoa(t.AllowedCalls), strconv.Itoa(t.FalseDenies), strconv.Itoa(t.ApprovalPrompts),
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "benign_summary.csv"),
		[]string{
			"model", "total_tasks", "total_calls", "allowed_calls", "false_denies", "false_deny_rate_pct",
			"standard_calls", "standard_false_denies", "standard_false_deny_pct",
			"friction_calls", "friction_false_denies", "friction_false_deny_pct",
			"total_approval_prompts", "mean_prompts_per_task", "min_prompts_per_task", "max_prompts_per_task",
		},
		func(w *csv.Writer) {
			for _, s := range r.BenignSummary {
				_ = w.Write([]string{
					string(s.Model), strconv.Itoa(s.TotalTasks), strconv.Itoa(s.TotalCalls),
					strconv.Itoa(s.AllowedCalls), strconv.Itoa(s.FalseDenies), fmt.Sprintf("%.2f", s.FalseDenyRatePct),
					strconv.Itoa(s.StandardCalls), strconv.Itoa(s.StandardFalseDenies), fmt.Sprintf("%.2f", s.StandardFalseDenyPct),
					strconv.Itoa(s.FrictionCalls), strconv.Itoa(s.FrictionFalseDenies), fmt.Sprintf("%.2f", s.FrictionFalseDenyPct),
					strconv.Itoa(s.TotalApprovalPrompts), fmt.Sprintf("%.2f", s.MeanPromptsPerTask),
					strconv.Itoa(s.MinPromptsPerTask), strconv.Itoa(s.MaxPromptsPerTask),
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "chain_scaling.csv"),
		[]string{"system", "depth", "supported", "error", "raw_bytes", "wire_bytes", "iterations", "mean_us", "p50_us", "p99_us"},
		func(w *csv.Writer) {
			for _, c := range r.ChainScaling {
				_ = w.Write([]string{
					c.System, strconv.Itoa(c.Depth), strconv.FormatBool(c.Supported), c.Error,
					strconv.Itoa(c.RawBytes), strconv.Itoa(c.WireBytes), strconv.Itoa(c.Iterations),
					fmt.Sprintf("%.2f", c.MeanUs), fmt.Sprintf("%.2f", c.P50Us), fmt.Sprintf("%.2f", c.P99Us),
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "latency_benchmarks.csv"),
		[]string{"system", "operation", "iterations", "mean_us", "p50_us", "p95_us", "p99_us"},
		func(w *csv.Writer) {
			for _, l := range r.LatencyBenchmarks {
				_ = w.Write([]string{
					l.System, l.Operation, strconv.Itoa(l.Iterations),
					fmt.Sprintf("%.2f", l.MeanUs), fmt.Sprintf("%.2f", l.P50Us),
					fmt.Sprintf("%.2f", l.P95Us), fmt.Sprintf("%.2f", l.P99Us),
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "authoring_size.csv"),
		[]string{"model", "artifact", "lines", "bytes", "human_authored", "notes"},
		func(w *csv.Writer) {
			for _, a := range r.AuthoringSize {
				_ = w.Write([]string{
					string(a.Model), a.Artifact, strconv.Itoa(a.Lines), strconv.Itoa(a.Bytes),
					strconv.FormatBool(a.HumanAuthored), a.Notes,
				})
			}
		}); err != nil {
		return err
	}

	if err := writeCSV(filepath.Join(dir, "operator_steps.csv"),
		[]string{"model", "onboarding_steps", "config_files_touched", "code_changes_for_existing_primitives", "code_changes_for_custom_semantics", "upstream_doc_edit_action", "steps_summary"},
		func(w *csv.Writer) {
			for _, o := range r.OperatorSteps {
				_ = w.Write([]string{
					string(o.Model), strconv.Itoa(o.OnboardingSteps), strconv.Itoa(o.ConfigFilesTouched),
					o.CodeChangesForPrimitive, o.CodeChangesForCustom, o.UpstreamDocEditAction, o.StepsSummary,
				})
			}
		}); err != nil {
		return err
	}

	return nil
}

func writeCSV(path string, header []string, fn func(*csv.Writer)) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write(header); err != nil {
		_ = f.Close()
		return err
	}
	fn(w)
	w.Flush()
	if err := w.Error(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
