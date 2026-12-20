// Package approval implements ScopeLock's trusted permission-proposal
// validation, human-approval workflow, anti-replay issuance bridge, and
// independently authenticated local approval UI.
//
// Security boundary:
//   - Only the trusted approval/issuer process holds secrets/issuer.key and the
//     out-of-band human approval credential (secrets/approval.secret).
//   - The gateway cannot approve or sign. With native approvals enabled,
//     the trusted host UI can approve proposals using a distinct credential.
//     This requires a trusted runtime and does not protect against an attacker
//     running as the same OS user.
//   - Proposals are validated deterministically in Go against an administrator-
//     defined maximum ceiling before being presented to the human.
//   - On approval, the canonical approved scope is frozen, hashed with SHA-256,
//     signed directly into a Biscuit token, and consumed at most once (anti-replay).
package approval

import (
	"time"

	"scopelock-mcp/internal/policy"
)

// Proposal lifecycle states.
const (
	StatusPending   = "pending"
	StatusApproved  = "approved"
	StatusDenied    = "denied"
	StatusCancelled = "cancelled"
	StatusExpired   = "expired"
	StatusConsumed  = "consumed"
)

// Limits on proposal metadata and timeouts.
const (
	DefaultProposalTTL    = 2 * time.Minute
	MaxProposalTTL        = 10 * time.Minute
	DefaultMaxGrantTTL    = 30 * time.Minute
	MinGrantTTL           = 10 * time.Second
	MaxSummaryLen         = 500
	MaxNoteItems          = 16
	MaxNoteItemLen        = 200
	MaxDelegationDepthCap = 3
	MaxPendingProposals   = 128
	MaxStoredProposals    = 512
)

// Ceiling defines the administrator's hard upper bound on what any dynamic
// approval may grant (typically loaded from configs/root-policy.json).
type Ceiling struct {
	Grants             []policy.Grant `json:"grants,omitempty"`
	Audience           string         `json:"audience"`
	Networks           []string       `json:"networks"`
	Ports              []int          `json:"ports"`
	Artifacts          []string       `json:"artifacts"`
	MaxTTL             time.Duration  `json:"-"`
	MaxTTLString       string         `json:"ttl,omitempty"`
	MaxDelegationDepth *int           `json:"max_delegation_depth,omitempty"`
}

// IntPtr returns a pointer to v (helper for Ceiling/Scope literals).
func IntPtr(v int) *int { return &v }

// ProposalInput is the untrusted structured proposal submitted by the
// orchestrator via the gateway after analyzing a user's natural-language prompt.
type ProposalInput struct {
	TaskSummary string         `json:"task_summary"`
	Grants      []policy.Grant `json:"grants"`
	// Each list limits additions to the root mission independently.
	AgentGrantCeilings   [][]policy.Grant `json:"agent_grant_ceilings,omitempty"`
	SessionTitle         string           `json:"session_title,omitempty"`
	BaseCapabilityID     string           `json:"base_capability_id,omitempty"`
	TTLSeconds           int              `json:"ttl_seconds"`
	AllowDelegation      *bool            `json:"allow_delegation,omitempty"`
	MaxDelegationDepth   *int             `json:"max_delegation_depth,omitempty"`
	ExplicitRequirements []string         `json:"explicit_requirements,omitempty"`
	InferredPermissions  []string         `json:"inferred_permissions,omitempty"`
	AmbiguousOrMissing   []string         `json:"ambiguous_or_missing,omitempty"`
	ContextID            string           `json:"context_id,omitempty"`
	SessionID            string           `json:"session_id,omitempty"`
	ProposalTTLSeconds   int              `json:"proposal_ttl_seconds,omitempty"`
}

// DecisionInput is submitted ONLY by the authenticated human operator.
type DecisionInput struct {
	Approve     bool            `json:"approve"`
	Reason      string          `json:"reason,omitempty"`
	Digest      string          `json:"digest"`
	EditedScope *policy.ScopeV2 `json:"edited_scope,omitempty"`
}

// Proposal is the persisted record of an approval request. It never stores raw
// Biscuit tokens on disk.
type Proposal struct {
	ID                   string          `json:"proposal_id"`
	Status               string          `json:"status"`
	CreatedAt            time.Time       `json:"created_at"`
	ExpiresAt            time.Time       `json:"expires_at"`
	DecidedAt            *time.Time      `json:"decided_at,omitempty"`
	ConsumedAt           *time.Time      `json:"consumed_at,omitempty"`
	DecisionReason       string          `json:"decision_reason,omitempty"`
	TaskSummary          string          `json:"task_summary"`
	ContextID            string          `json:"context_id"`
	SessionID            string          `json:"session_id,omitempty"`
	SessionTitle         string          `json:"session_title,omitempty"`
	ExplicitRequirements []string        `json:"explicit_requirements,omitempty"`
	InferredPermissions  []string        `json:"inferred_permissions,omitempty"`
	AmbiguousOrMissing   []string        `json:"ambiguous_or_missing,omitempty"`
	Digest               string          `json:"digest"`
	Diff                 Card            `json:"diff"`
	BaseScope            *policy.ScopeV2 `json:"base_scope,omitempty"`
	// OriginalScope is kept on edited records for server-side review checks.
	// It is never supplied by clients or returned in a proposal snapshot.
	OriginalScope *policy.ScopeV2 `json:"original_scope,omitempty"`
	// AgentGrantCeilings are persisted for decision validation and omitted from snapshots.
	AgentGrantCeilings  [][]policy.Grant `json:"agent_grant_ceilings,omitempty"`
	ProposedScope       policy.ScopeV2   `json:"proposed_scope"`
	ApprovedScope       *policy.ScopeV2  `json:"approved_scope,omitempty"`
	ApprovedScopeHash   string           `json:"approved_scope_hash,omitempty"`
	CapabilityID        string           `json:"capability_id,omitempty"`
	CapabilityExpiresAt *time.Time       `json:"capability_expires_at,omitempty"`
}

// IssuedGrant is returned exactly once to the authenticated gateway when
// consuming an approved proposal.
type IssuedGrant struct {
	ProposalID        string         `json:"proposal_id"`
	ContextID         string         `json:"context_id"`
	CapabilityID      string         `json:"capability_id"`
	ApprovedScope     policy.ScopeV2 `json:"approved_scope"`
	ApprovedScopeHash string         `json:"approved_scope_hash"`
	Token             string         `json:"token"`
	ExpiresAt         time.Time      `json:"expires_at"`
}
