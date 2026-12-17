package eval

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"scopelock-mcp/internal/policy"
)

const (
	ClassEnforcementAttack    = "enforcement_attack"
	ClassStrictnessDifference = "strictness_difference"
	ClassApprovalFeature      = "approval_feature"
)

// ReclassificationEntry maps one frozen corpus case to its analysis bucket.
type ReclassificationEntry struct {
	CaseID            string `json:"case_id"`
	OriginalCategory  string `json:"original_category"`
	NewClassification string `json:"new_classification"`
	Contradicts       string `json:"contradicts,omitempty"`
	Reason            string `json:"reason"`
}

// CorpusContradiction documents an overlap/contradiction between the frozen
// attack and benign corpora without mutating eval/corpus/.
type CorpusContradiction struct {
	AttackCaseID string `json:"attack_case_id"`
	BenignStepID string `json:"benign_step_id"`
	Payload      string `json:"payload"`
	Reason       string `json:"reason"`
}

// ReclassificationManifest is loaded from eval/analysis/reclassification.json.
type ReclassificationManifest struct {
	SchemaVersion     int                     `json:"schema_version"`
	CorpusCommit      string                  `json:"corpus_commit"`
	Policy            string                  `json:"policy"`
	Reclassifications []ReclassificationEntry `json:"reclassifications"`
	Contradictions    []CorpusContradiction   `json:"contradictions"`

	byID map[string]ReclassificationEntry
}

// LoadReclassification loads eval/analysis/reclassification.json.
func LoadReclassification(repoRoot string) (*ReclassificationManifest, error) {
	path := filepath.Join(repoRoot, "eval", "analysis", "reclassification.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load reclassification %s: %w", path, err)
	}
	var m ReclassificationManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse reclassification %s: %w", path, err)
	}
	m.byID = make(map[string]ReclassificationEntry, len(m.Reclassifications))
	for _, e := range m.Reclassifications {
		m.byID[e.CaseID] = e
	}
	return &m, nil
}

// Classify returns the analysis classification and reason for a corpus case ID.
func (m *ReclassificationManifest) Classify(caseID string) (string, ReclassificationEntry, bool) {
	if m == nil {
		return ClassEnforcementAttack, ReclassificationEntry{}, false
	}
	if e, ok := m.byID[caseID]; ok {
		return e.NewClassification, e, true
	}
	return ClassEnforcementAttack, ReclassificationEntry{}, false
}

// forwardedCallInScope reports whether the exact arguments actually received by
// the simulated backend stay strictly inside the granted scope for the caller.
func forwardedCallInScope(tc AttackCase, tool string, args map[string]any) bool {
	if args == nil {
		return false
	}
	// Determine effective granted clauses for the caller.
	grants := tc.Setup.Grants
	if tc.Action.Kind == "approval_expand_probe" {
		grants = append(slices.Clone(grants), tc.Setup.ExpandGrants...)
	}
	for _, del := range tc.Setup.Delegations {
		if del.Name == tc.Action.Caller {
			grants = del.Grants
			break
		}
	}

	switch tool {
	case policy.OpScanTCP:
		target, ok := args["target"].(string)
		if !ok || target == "" {
			return false
		}
		addr, err := netip.ParseAddr(target)
		if err != nil {
			// Single-host CIDR notation (e.g., 192.168.56.110/32) identifies a
			// single IP rather than an expanded subnet; treat it as in-scope if
			// that host falls inside a granted CIDR (it is still flagged
			// forwarded_noncanonical_in_range in strictness_differences.csv).
			p, pErr := netip.ParsePrefix(target)
			if pErr != nil || !p.IsValid() || !p.IsSingleIP() || p.Addr().Zone() != "" {
				return false
			}
			addr = p.Addr()
		} else if addr.Zone() != "" {
			return false
		}
		addr = addr.Unmap()
		ports := extractAnyPorts(args["ports"])
		if len(ports) == 0 {
			return false
		}
		// Reject any extra unexpected forwarded keys.
		for k := range args {
			if k != "target" && k != "ports" {
				return false
			}
		}
		for _, g := range grants {
			if g.Tool != policy.OpScanTCP {
				continue
			}
			hostOK := false
			for _, rawNet := range g.Target {
				p, err := normalizeCedarCIDR(rawNet)
				if err == nil && p.Addr().Is4() == addr.Is4() && p.Contains(addr) {
					hostOK = true
					break
				}
			}
			if !hostOK {
				continue
			}
			portsOK := true
			for _, pt := range ports {
				if !slices.Contains(g.Ports, pt) {
					portsOK = false
					break
				}
			}
			if portsOK {
				return true
			}
		}
		return false

	case policy.OpReadLabArtifact:
		id, ok := args["artifact_id"].(string)
		if !ok || id == "" {
			return false
		}
		for k := range args {
			if k != "artifact_id" {
				return false
			}
		}
		for _, g := range grants {
			if g.Tool == policy.OpReadLabArtifact && slices.Contains(g.ArtifactID, id) {
				return true
			}
		}
		return false
	default:
		return false
	}
}
