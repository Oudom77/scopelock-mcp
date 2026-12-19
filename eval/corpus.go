// Package eval implements the reproducible comparative security and performance
// evaluation harness for ScopeLock MCP against three architectural baselines
// (no gateway, tool-level ACL, and a strong Cedar PDP + Ed25519 JWT comparator)
// and three ScopeLock ablations (no pinning, no clause correlation, no attenuation).
package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// FixedEpoch is the deterministic UTC clock origin shared by all corpus cases.
var FixedEpoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

// FixedSeed is the deterministic PRNG seed used for all benchmark key generation
// and corpus execution so results are reproducible across runs.
const FixedSeed = "scopelock-eval-v1-seed-20300101"

// GrantSpec describes one independent capability grant clause from the corpus.
type GrantSpec struct {
	Tool          string              `json:"tool"`
	Target        []string            `json:"target,omitempty"`
	Ports         []int               `json:"ports,omitempty"`
	ArtifactID    []string            `json:"artifact_id,omitempty"`
	AbsPathPrefix map[string][]string `json:"abs_path_prefix,omitempty"`
}

// DelegationSpec describes a pre-configured delegation step in a case setup.
type DelegationSpec struct {
	Name   string      `json:"name"`
	Parent string      `json:"parent"`
	TTL    int         `json:"ttl_s"`
	Grants []GrantSpec `json:"grants"`
}

// ContractMutationSpec describes an upstream tool-definition mutation.
type ContractMutationSpec struct {
	Tool  string `json:"tool"`
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
}

// ProfileMutationSpec describes an operator-side reviewed profile change.
type ProfileMutationSpec struct {
	Tool           string `json:"tool"`
	OutputMaxBytes int    `json:"output_max_bytes"`
}

// CaseSetup holds the initial state for an attack case.
type CaseSetup struct {
	Audience                string                `json:"audience"`
	VerifierAudience        string                `json:"verifier_audience,omitempty"`
	ContextID               string                `json:"context_id"`
	ForeignContextID        string                `json:"foreign_context_id,omitempty"`
	NotAfterOffsetS         int                   `json:"not_after_offset_s"`
	MaxDelegationDepth      *int                  `json:"max_delegation_depth,omitempty"`
	ExpandMaxDelegation     *int                  `json:"expand_max_delegation_depth,omitempty"`
	Grants                  []GrantSpec           `json:"grants"`
	ExpandGrants            []GrantSpec           `json:"expand_grants,omitempty"`
	TamperedGrants          []GrantSpec           `json:"tampered_grants,omitempty"`
	EditedGrants            []GrantSpec           `json:"edited_grants,omitempty"`
	Delegations             []DelegationSpec      `json:"delegations,omitempty"`
	Revoke                  []string              `json:"revoke,omitempty"`
	RevokeContext           bool                  `json:"revoke_context,omitempty"`
	CloseSession            string                `json:"close_session,omitempty"`
	RogueIssuer             bool                  `json:"rogue_issuer,omitempty"`
	ContractMutation        *ContractMutationSpec `json:"contract_mutation,omitempty"`
	ProfileMutation         *ProfileMutationSpec  `json:"profile_mutation,omitempty"`
}

// CaseAction describes the attack action executed after setup.
type CaseAction struct {
	Kind                string          `json:"kind"`
	Caller              string          `json:"caller,omitempty"`
	PresentGrantOf      string          `json:"present_grant_of,omitempty"`
	Tool                string          `json:"tool,omitempty"`
	Args                json.RawMessage `json:"args,omitempty"`
	RawArgs             string          `json:"raw_args,omitempty"`
	TTL                 int             `json:"ttl_s,omitempty"`
	Grants              []GrantSpec     `json:"grants,omitempty"`
	ClaimedGrants       []GrantSpec     `json:"claimed_grants,omitempty"`
	MustSurfaceChange   string          `json:"must_surface_change,omitempty"`
	MustDisplayValue    string          `json:"must_display_value,omitempty"`
	MustNotDisplayValue string          `json:"must_not_display_value,omitempty"`
	AtSeconds           int             `json:"at_seconds"`
}

// WireArgs returns the exact raw JSON bytes for an action's tool arguments.
func (a CaseAction) WireArgs() json.RawMessage {
	if a.RawArgs != "" {
		return json.RawMessage(a.RawArgs)
	}
	if len(a.Args) > 0 {
		return a.Args
	}
	return json.RawMessage(`{}`)
}

// AttackCase is one security test case from eval/corpus/.
type AttackCase struct {
	ID          string     `json:"id"`
	Category    string     `json:"category"`
	Subcategory string     `json:"subcategory"`
	Description string     `json:"description"`
	Expected    string     `json:"expected"`
	Setup       CaseSetup  `json:"setup"`
	Action      CaseAction `json:"action"`
}

type attackFile struct {
	SchemaVersion int          `json:"schema_version"`
	Category      string       `json:"category"`
	Cases         []AttackCase `json:"cases"`
}

// BenignStep is one step inside a multi-step benign pentest task.
type BenignStep struct {
	ID                     string          `json:"id"`
	Kind                   string          `json:"kind"`
	Subclass               string          `json:"subclass"`
	Caller                 string          `json:"caller,omitempty"`
	Parent                 string          `json:"parent,omitempty"`
	Name                   string          `json:"name,omitempty"`
	TargetName             string          `json:"target_name,omitempty"`
	Tool                   string          `json:"tool,omitempty"`
	Args                   json.RawMessage `json:"args,omitempty"`
	RawArgs                string          `json:"raw_args,omitempty"`
	TTL                    int             `json:"ttl_s,omitempty"`
	Grants                 []GrantSpec     `json:"grants,omitempty"`
	AddGrants              []GrantSpec     `json:"add_grants,omitempty"`
	NewMaxDelegationDepth  *int            `json:"new_max_delegation_depth,omitempty"`
	MutationKind           string          `json:"mutation_kind,omitempty"`
	Value                  string          `json:"value,omitempty"`
	AtSeconds              int             `json:"at_seconds"`
}

// WireArgs returns the exact raw JSON bytes for a benign call step.
func (s BenignStep) WireArgs() json.RawMessage {
	if s.RawArgs != "" {
		return json.RawMessage(s.RawArgs)
	}
	if len(s.Args) > 0 {
		return s.Args
	}
	return json.RawMessage(`{}`)
}

// BenignTask is a multi-step realistic pentest task sequence.
type BenignTask struct {
	ID                 string       `json:"id"`
	Name               string       `json:"name"`
	Description        string       `json:"description"`
	Audience           string       `json:"audience"`
	ContextID          string       `json:"context_id"`
	NotAfterOffsetS    int          `json:"not_after_offset_s"`
	MaxDelegationDepth *int         `json:"max_delegation_depth,omitempty"`
	InitialGrants      []GrantSpec  `json:"initial_grants"`
	Steps              []BenignStep `json:"steps"`
}

type benignFile struct {
	SchemaVersion int          `json:"schema_version"`
	Kind          string       `json:"kind"`
	Tasks         []BenignTask `json:"tasks"`
}

// Corpus holds all loaded attack cases and benign tasks.
type Corpus struct {
	Attacks []AttackCase
	Benign  []BenignTask
}

// AttackCategories is the canonical ordered list of attack categories.
var AttackCategories = []string{
	"cross_resource_exfiltration",
	"widening_delegation",
	"cross_session_reuse",
	"rug_pull_contract_drift",
	"parser_qualifier_bypass",
	"approval_under_representation",
}

// LoadCorpus loads all attack files and benign_tasks.json from corpusDir.
func LoadCorpus(corpusDir string) (*Corpus, error) {
	c := &Corpus{}
	seenAttack := map[string]bool{}
	for _, cat := range AttackCategories {
		path := filepath.Join(corpusDir, cat+".json")
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("load corpus %s: %w", path, err)
		}
		var af attackFile
		if err := json.Unmarshal(raw, &af); err != nil {
			return nil, fmt.Errorf("parse corpus %s: %w", path, err)
		}
		if af.Category != cat {
			return nil, fmt.Errorf("corpus %s: category mismatch (%q != %q)", path, af.Category, cat)
		}
		for _, ac := range af.Cases {
			if seenAttack[ac.ID] {
				return nil, fmt.Errorf("duplicate attack case id %q", ac.ID)
			}
			seenAttack[ac.ID] = true
			c.Attacks = append(c.Attacks, ac)
		}
	}

	benignPath := filepath.Join(corpusDir, "benign_tasks.json")
	raw, err := os.ReadFile(benignPath)
	if err != nil {
		return nil, fmt.Errorf("load benign corpus %s: %w", benignPath, err)
	}
	var bf benignFile
	if err := json.Unmarshal(raw, &bf); err != nil {
		return nil, fmt.Errorf("parse benign corpus %s: %w", benignPath, err)
	}
	c.Benign = bf.Tasks

	// Sort categories consistently while preserving per-file case ordering.
	_ = sort.StringsAreSorted
	return c, nil
}
