package approval

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/statefile"
)

// Lifecycle errors.
var (
	ErrNotFound        = errors.New("approval: proposal not found")
	ErrNotPending      = errors.New("approval: proposal is no longer pending")
	ErrExpired         = errors.New("approval: proposal has expired")
	ErrDenied          = errors.New("approval: proposal was denied by the human operator")
	ErrCancelled       = errors.New("approval: proposal was cancelled")
	ErrAlreadyConsumed = errors.New("approval: approved grant has already been consumed (replay rejected)")
	ErrScopeTampered   = errors.New("approval: stored approved scope hash mismatch")
	ErrQueueFull       = errors.New("approval: too many pending proposals")
)

// ServiceConfig configures the trusted approval & issuer service.
type ServiceConfig struct {
	Profiles   *policy.ProfileMap
	IssuerKey  ed25519.PrivateKey
	Audience   string
	Ceiling    *Ceiling
	StatePath  string
	Revocation *revocation.Store
	Now        func() time.Time
	// OnProposal is called outside the lock whenever a new valid proposal enters
	// the pending queue (used to log a terminal banner or auto-open the UI).
	OnProposal func(Proposal)
}

type persistedState struct {
	Proposals map[string]Proposal `json:"proposals"`
}

// Service manages pending permission proposals, human approvals/denials,
// immutable scope freezing, Ed25519 Biscuit issuance, and single-use grant
// consumption.
type Service struct {
	profiles      *policy.ProfileMap
	mu            sync.Mutex
	issuerKey     ed25519.PrivateKey
	audience      string
	ceiling       *Ceiling
	statePath     string
	revocation    *revocation.Store
	now           func() time.Time
	onProposal    func(Proposal)
	proposals     map[string]Proposal
	waiters       map[string]chan struct{}
	readyGrants   map[string]IssuedGrant
	activeMission *IssuedGrant
}

// NewService constructs a trusted approval Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if len(cfg.IssuerKey) != ed25519.PrivateKeySize {
		return nil, errors.New("approval: valid Ed25519 issuer private key is required")
	}
	if strings.TrimSpace(cfg.Audience) == "" {
		return nil, errors.New("approval: audience is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Profiles == nil {
		cfg.Profiles = labpolicy.Profiles()
	}
	if cfg.Ceiling != nil {
		if _, _, _, err := cfg.Ceiling.parsed(cfg.Profiles); err != nil {
			return nil, err
		}
	}

	s := &Service{
		profiles:    cfg.Profiles,
		issuerKey:   append(ed25519.PrivateKey(nil), cfg.IssuerKey...),
		audience:    cfg.Audience,
		ceiling:     cfg.Ceiling,
		statePath:   cfg.StatePath,
		revocation:  cfg.Revocation,
		now:         cfg.Now,
		onProposal:  cfg.OnProposal,
		proposals:   map[string]Proposal{},
		waiters:     map[string]chan struct{}{},
		readyGrants: map[string]IssuedGrant{},
	}

	if cfg.StatePath != "" {
		if _, err := os.Stat(cfg.StatePath); err == nil {
			var st persistedState
			if err := statefile.ReadVerified(cfg.StatePath, &st); err != nil {
				return nil, fmt.Errorf("approval: load state %s: %w", cfg.StatePath, err)
			}
			if st.Proposals != nil {
				s.proposals = st.Proposals
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("approval: stat state %s: %w", cfg.StatePath, err)
		} else {
			if err := s.saveLocked(); err != nil {
				return nil, fmt.Errorf("approval: initialize state %s: %w", cfg.StatePath, err)
			}
		}
	}
	return s, nil
}

// Ceiling returns the configured administrator ceiling, if any.
func (s *Service) Ceiling() *Ceiling {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ceiling
}

// Submit validates an untrusted proposal deterministically in Go and queues it
// for human review.
func (s *Service) Submit(in ProposalInput) (Proposal, error) {
	summary, err := sanitizeSummary(in.TaskSummary)
	if err != nil {
		return Proposal{}, err
	}
	explicit, err := sanitizeNotes(in.ExplicitRequirements, "explicit_requirements")
	if err != nil {
		return Proposal{}, err
	}
	inferred, err := sanitizeNotes(in.InferredPermissions, "inferred_permissions")
	if err != nil {
		return Proposal{}, err
	}
	ambiguous, err := sanitizeNotes(in.AmbiguousOrMissing, "ambiguous_or_missing")
	if err != nil {
		return Proposal{}, err
	}

	allowDel := true
	if in.AllowDelegation != nil {
		allowDel = *in.AllowDelegation
	}
	maxDepth := 1
	if in.MaxDelegationDepth != nil {
		maxDepth = *in.MaxDelegationDepth
	}
	if !allowDel {
		maxDepth = 0
	}

	ctxID := strings.TrimSpace(in.ContextID)
	if ctxID == "" {
		ctxID, err = randomID("ctx_")
		if err != nil {
			return Proposal{}, err
		}
	} else if !policy.ValidIdentifier(ctxID) {
		return Proposal{}, fmt.Errorf("%w: invalid context_id", ErrInvalidProposal)
	}

	sessID := strings.TrimSpace(in.SessionID)
	if sessID != "" && !policy.ValidIdentifier(sessID) {
		return Proposal{}, fmt.Errorf("%w: invalid session_id", ErrInvalidProposal)
	}

	propTTL := DefaultProposalTTL
	if in.ProposalTTLSeconds > 0 {
		propTTL = time.Duration(in.ProposalTTLSeconds) * time.Second
		if propTTL < 10*time.Second {
			propTTL = 10 * time.Second
		}
		if propTTL > MaxProposalTTL {
			propTTL = MaxProposalTTL
		}
	}

	propID, err := randomID("prop_")
	if err != nil {
		return Proposal{}, err
	}

	s.mu.Lock()
	now := s.now().UTC()
	s.expirePendingLocked(now)

	pendingCount := 0
	for _, p := range s.proposals {
		if p.Status == StatusPending {
			pendingCount++
		}
	}
	if pendingCount >= MaxPendingProposals {
		s.mu.Unlock()
		return Proposal{}, ErrQueueFull
	}

	// Resolve the base from trusted approval history. Never let a
	// submitter supply the authority that the card may omit.
	var old policy.ScopeV2
	var base *policy.ScopeV2
	if in.BaseCapabilityID != "" {
		for _, prior := range s.proposals {
			if prior.CapabilityID == in.BaseCapabilityID && prior.Status == StatusConsumed && prior.SessionID != "" && prior.ContextID == ctxID && sessID != "" && prior.ApprovedScope != nil {
				old = prior.ApprovedScope.Clone()
				base = &old
				break
			}
		}
		if base == nil || !now.Before(old.NotAfter) || s.IsRevoked(in.BaseCapabilityID, ctxID) {
			s.mu.Unlock()
			return Proposal{}, ErrInvalidProposal
		}
	}
	bind := ""
	if sessID != "" {
		bind = ctxID
	}
	grants := append(slices.Clone(old.Grants), in.Grants...)
	scope, err := proposed(s.audience, bind, grants, in.TTLSeconds, maxDepth, now, s.ceiling, s.profiles)
	if err != nil {
		s.mu.Unlock()
		return Proposal{}, err
	}
	var agentCeilings [][]policy.Grant
	for _, grants := range in.AgentGrantCeilings {
		bound := scope
		bound.Grants = grants
		bound, err = bound.Normalize(s.profiles)
		if err != nil {
			s.mu.Unlock()
			return Proposal{}, fmt.Errorf("%w: invalid agent grant ceiling: %v", ErrInvalidProposal, err)
		}
		agentCeilings = append(agentCeilings, bound.Grants)
	}
	if err := ValidateGrantCeilings(scope.Grants, old.Grants, agentCeilings); err != nil {
		s.mu.Unlock()
		return Proposal{}, err
	}
	digest, err := scope.Digest()
	if err != nil {
		s.mu.Unlock()
		return Proposal{}, err
	}
	prop := Proposal{
		Digest: digest, BaseScope: base, Diff: RenderCard(old, scope, s.profiles),
		ID:                   propID,
		Status:               StatusPending,
		CreatedAt:            now,
		ExpiresAt:            now.Add(propTTL),
		TaskSummary:          summary,
		ContextID:            ctxID,
		SessionID:            sessID,
		SessionTitle:         cleanSessionTitle(in.SessionTitle),
		AgentGrantCeilings:   agentCeilings,
		ExplicitRequirements: explicit,
		InferredPermissions:  inferred,
		AmbiguousOrMissing:   ambiguous,
		ProposedScope:        scope,
	}
	s.proposals[propID] = prop
	s.waiters[propID] = make(chan struct{})
	s.pruneHistoryLocked()
	err = s.saveLocked()
	if err != nil {
		delete(s.proposals, propID)
		delete(s.waiters, propID)
		s.mu.Unlock()
		return Proposal{}, err
	}
	cb := s.onProposal
	s.mu.Unlock()
	if cb != nil {
		cb(prop.snapshot())
	}
	return prop.snapshot(), nil
}

// Decide requires the digest shown to the authenticated operator. Edits
// return a new pending review. Approval freezes ApprovedScope,
// computes its SHA-256 hash, signs the Biscuit using issuerKey directly from
// ApprovedScope, and wakes any waiting gateway request.
func (s *Service) Decide(proposalID string, dec DecisionInput) (Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.expirePendingLocked(now)

	prop, ok := s.proposals[proposalID]
	if !ok {
		return Proposal{}, ErrNotFound
	}
	if prop.Status == StatusExpired {
		return prop.snapshot(), ErrExpired
	}
	if prop.Status != StatusPending {
		return prop.snapshot(), ErrNotPending
	}

	if dec.Digest == "" || dec.Digest != prop.Digest {
		return Proposal{}, ErrScopeTampered
	}
	if dec.Approve || dec.EditedScope != nil {
		digest, err := prop.ProposedScope.Digest()
		card := prop.reviewCard(s.profiles)
		if err != nil || digest != dec.Digest || card.Mode == "invalid" || !reflect.DeepEqual(card, prop.Diff) {
			return Proposal{}, ErrScopeTampered
		}
	}
	reason := strings.TrimSpace(dec.Reason)
	if len(reason) > MaxNoteItemLen {
		reason = reason[:MaxNoteItemLen]
	}
	var baseGrants []policy.Grant
	if prop.BaseScope != nil {
		baseGrants = prop.BaseScope.Grants
	}

	if dec.EditedScope != nil {
		if dec.Approve || prop.Diff.Mode == "full" {
			return Proposal{}, ErrInvalidProposal
		}
		edited, err := validateScope(*dec.EditedScope, prop.CreatedAt, s.ceiling, s.profiles)
		if err != nil {
			return Proposal{}, err
		}
		if edited.ContextID != prop.ProposedScope.ContextID || edited.Audience != s.audience {
			return Proposal{}, ErrInvalidProposal
		}
		for _, g := range baseGrants {
			if !slices.ContainsFunc(edited.Grants, func(candidate policy.Grant) bool { return reflect.DeepEqual(g, candidate) }) {
				return Proposal{}, ErrInvalidProposal
			}
		}
		if err := ValidateGrantCeilings(edited.Grants, baseGrants, prop.AgentGrantCeilings); err != nil {
			return Proposal{}, err
		}
		digest, err := edited.Digest()
		if err != nil {
			return Proposal{}, err
		}
		if digest == prop.Digest {
			return prop.snapshot(), nil
		}
		if prop.OriginalScope == nil {
			original := prop.ProposedScope.Clone()
			prop.OriginalScope = &original
		}
		prop.ProposedScope = edited
		prop.Digest = digest
		prop.Diff = prop.reviewCard(s.profiles)
		if prop.Diff.Mode == "invalid" {
			return Proposal{}, ErrInvalidProposal
		}
		previous := s.proposals[proposalID]
		s.proposals[proposalID] = prop
		if err := s.saveLocked(); err != nil {
			s.proposals[proposalID] = previous
			return Proposal{}, err
		}
		return prop.snapshot(), nil
	}

	if !dec.Approve {
		prop.Status = StatusDenied
		prop.DecidedAt = &now
		if reason == "" {
			reason = "denied by human operator"
		}
		prop.DecisionReason = reason
		s.proposals[proposalID] = prop
		_ = s.saveLocked()
		s.wakeLocked(proposalID)
		return prop.snapshot(), nil
	}

	approvedScope, err := validateScope(prop.ProposedScope, prop.CreatedAt, s.ceiling, s.profiles)
	if err != nil {
		return Proposal{}, err
	}
	if err := ValidateGrantCeilings(approvedScope.Grants, baseGrants, prop.AgentGrantCeilings); err != nil {
		return Proposal{}, err
	}
	if !now.Before(approvedScope.NotAfter) {
		return Proposal{}, ErrExpired
	}
	scopeHash, err := approvedScope.Digest()
	if err != nil || scopeHash != dec.Digest {
		return Proposal{}, ErrScopeTampered
	}
	grantExp := approvedScope.NotAfter
	tokenBytes, err := auth.Issue(s.issuerKey, s.audience, approvedScope, s.profiles)
	if err != nil {
		return Proposal{}, fmt.Errorf("approval: issue biscuit: %w", err)
	}

	pub := s.issuerKey.Public().(ed25519.PublicKey)
	verifier, err := auth.NewVerifier(pub, s.audience, s.profiles)
	if err != nil {
		return Proposal{}, err
	}
	info, err := verifier.Inspect(tokenBytes)
	if err != nil {
		return Proposal{}, fmt.Errorf("approval: inspect issued biscuit: %w", err)
	}

	prop.Status = StatusApproved
	prop.DecidedAt = &now
	prop.DecisionReason = reason
	scopeCopy := approvedScope
	prop.ApprovedScope = &scopeCopy
	prop.ApprovedScopeHash = scopeHash
	prop.CapabilityID = info.ID
	prop.CapabilityExpiresAt = &grantExp

	prevProp := s.proposals[proposalID]
	var prevActive *IssuedGrant
	if s.activeMission != nil {
		cp := *s.activeMission
		prevActive = &cp
	}

	grantObj := IssuedGrant{
		ProposalID:        proposalID,
		ContextID:         prop.ContextID,
		CapabilityID:      info.ID,
		ApprovedScope:     approvedScope,
		ApprovedScopeHash: scopeHash,
		Token:             auth.Encode(tokenBytes),
		ExpiresAt:         grantExp,
	}
	// Promote legacy (non-session-bound) approved grants to activeMission so
	// follow-up tasks inside the approved envelope run without popups. Never
	// leak broker-session grants (prop.SessionID != "") into the global slot.
	promoteActive := prop.SessionID == ""
	if promoteActive && prevActive != nil && prevActive.CapabilityID != info.ID && s.revocation != nil {
		if err := s.revocation.RevokeCapability(prevActive.CapabilityID, "superseded by new approved scope"); err != nil {
			return Proposal{}, fmt.Errorf("approval: revoke superseded mission: %w", err)
		}
	}

	s.proposals[proposalID] = prop
	s.readyGrants[proposalID] = grantObj
	if promoteActive {
		activeCopy := grantObj
		s.activeMission = &activeCopy
	}
	if err := s.saveLocked(); err != nil {
		s.proposals[proposalID] = prevProp
		delete(s.readyGrants, proposalID)
		s.activeMission = prevActive
		return Proposal{}, err
	}
	s.wakeLocked(proposalID)
	return prop.snapshot(), nil
}

// IssueDirectMission lets the authenticated human operator activate a scoped
// mission Biscuit directly (e.g., via a 1-click Mission Preset in the console)
// without waiting for an agent proposal first.
func (s *Service) IssueDirectMission(label string, targets []string, ports []int, artifacts []string, ttlSeconds int) (Proposal, IssuedGrant, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = "Human-activated mission scope"
	}
	_, _, ceilMaxDepth, err := s.ceiling.parsed(s.profiles)
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}

	depth := min(2, ceilMaxDepth)
	now := s.now().UTC()
	scope, err := proposed(s.audience, "", labpolicy.BindSelection(s.profiles, labpolicy.Grants(targets, ports, artifacts)), ttlSeconds, depth, now, s.ceiling, s.profiles)
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}
	scopeHash, err := scope.Digest()
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}
	propID, err := randomID("mission_")
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}
	ctxID, err := randomID("ctx_")
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	grantExp := scope.NotAfter
	tokenBytes, err := auth.Issue(s.issuerKey, s.audience, scope, s.profiles)
	if err != nil {
		return Proposal{}, IssuedGrant{}, fmt.Errorf("approval: issue mission biscuit: %w", err)
	}
	pub := s.issuerKey.Public().(ed25519.PublicKey)
	verifier, err := auth.NewVerifier(pub, s.audience, s.profiles)
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}
	info, err := verifier.Inspect(tokenBytes)
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}

	// Security: if replacing an existing active mission (for example narrowing
	// from Full Lab down to Single Host), immediately revoke the superseded
	// mission's Biscuit BEFORE promoting the new one, failing closed on error.
	var prevActive *IssuedGrant
	if s.activeMission != nil {
		cp := *s.activeMission
		prevActive = &cp
		if prevActive.CapabilityID != info.ID && s.revocation != nil {
			if err := s.revocation.RevokeCapability(prevActive.CapabilityID, "superseded by new active mission"); err != nil {
				return Proposal{}, IssuedGrant{}, fmt.Errorf("approval: revoke superseded mission: %w", err)
			}
		}
	}

	scopeCopy := scope
	prop := Proposal{
		ID:             propID,
		Status:         StatusConsumed,
		CreatedAt:      now,
		ExpiresAt:      grantExp,
		DecidedAt:      &now,
		ConsumedAt:     &now,
		DecisionReason: "activated directly via mission preset",
		TaskSummary:    label,
		ContextID:      ctxID,
		ProposedScope:  scope, Digest: scopeHash, Diff: RenderCard(policy.ScopeV2{}, scope, s.profiles),
		ApprovedScope:       &scopeCopy,
		ApprovedScopeHash:   scopeHash,
		CapabilityID:        info.ID,
		CapabilityExpiresAt: &grantExp,
	}
	grant := IssuedGrant{
		ProposalID:        propID,
		ContextID:         ctxID,
		CapabilityID:      info.ID,
		ApprovedScope:     scope,
		ApprovedScopeHash: scopeHash,
		Token:             auth.Encode(tokenBytes),
		ExpiresAt:         grantExp,
	}
	s.proposals[propID] = prop
	grantCopy := grant
	s.activeMission = &grantCopy
	s.pruneHistoryLocked()
	if err := s.saveLocked(); err != nil {
		delete(s.proposals, propID)
		s.activeMission = prevActive
		return Proposal{}, IssuedGrant{}, err
	}
	grant.ApprovedScope = grant.ApprovedScope.Clone()
	return prop.snapshot(), grant, nil
}

// ActiveMission returns the currently active human-approved mission grant, if
// one exists and is neither expired nor revoked. Fails closed if the
// revocation store is unavailable or corrupted.
func (s *Service) ActiveMission() (IssuedGrant, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeMission == nil {
		return IssuedGrant{}, false
	}
	if !s.now().UTC().Before(s.activeMission.ExpiresAt) {
		s.activeMission = nil
		return IssuedGrant{}, false
	}
	revoked, err := s.CheckRevoked(s.activeMission.CapabilityID, s.activeMission.ContextID)
	if err != nil {
		return IssuedGrant{}, false // fail closed on revocation store error
	}
	if revoked {
		s.activeMission = nil
		return IssuedGrant{}, false
	}
	g := *s.activeMission
	g.ApprovedScope = g.ApprovedScope.Clone()
	return g, true
}

// Withdraw cancels a pending proposal or revokes any capability already issued
// for it (covering the approve-then-cancel race). It clears readyGrants and
// activeMission if they refer to this proposal.
func (s *Service) Withdraw(proposalID, reason string) (Proposal, error) {
	prop, _, err := s.withdraw(proposalID, reason)
	return prop, err
}

func (s *Service) withdraw(proposalID, reason string) (Proposal, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.expirePendingLocked(now)

	prop, ok := s.proposals[proposalID]
	if !ok {
		return Proposal{}, false, ErrNotFound
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "cancelled by requesting session"
	}
	if len(reason) > MaxNoteItemLen {
		reason = reason[:MaxNoteItemLen]
	}

	clearActive := func() {
		delete(s.readyGrants, proposalID)
		if s.activeMission != nil &&
			(s.activeMission.ProposalID == proposalID ||
				(prop.CapabilityID != "" && s.activeMission.CapabilityID == prop.CapabilityID)) {
			s.activeMission = nil
		}
	}

	switch prop.Status {
	case StatusPending:
		prev := prop
		prop.Status = StatusCancelled
		prop.DecidedAt = &now
		prop.DecisionReason = reason
		s.proposals[proposalID] = prop
		clearActive()
		if err := s.saveLocked(); err != nil {
			s.proposals[proposalID] = prev
			return Proposal{}, false, err
		}
		s.wakeLocked(proposalID)
		return prop.snapshot(), true, nil

	case StatusApproved, StatusConsumed:
		if prop.CapabilityID != "" && s.revocation != nil {
			if err := s.revocation.RevokeCapability(prop.CapabilityID, reason); err != nil {
				return Proposal{}, false, fmt.Errorf("approval: revoke withdrawn capability: %w", err)
			}
		}
		clearActive()
		prev := prop
		prop.Status = StatusCancelled
		prop.DecisionReason = reason
		s.proposals[proposalID] = prop
		if err := s.saveLocked(); err != nil {
			s.proposals[proposalID] = prev
			return Proposal{}, false, err
		}
		s.wakeLocked(proposalID)
		return prop.snapshot(), true, nil

	default:
		clearActive()
		return prop.snapshot(), false, nil
	}
}

// Consume retrieves the minted Biscuit grant for an approved proposal exactly
// once and immediately transitions the proposal to StatusConsumed (anti-replay).
func (s *Service) Consume(proposalID string) (IssuedGrant, Proposal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.expirePendingLocked(now)

	prop, ok := s.proposals[proposalID]
	if !ok {
		return IssuedGrant{}, Proposal{}, ErrNotFound
	}
	switch prop.Status {
	case StatusConsumed:
		return IssuedGrant{}, prop.snapshot(), ErrAlreadyConsumed
	case StatusDenied:
		return IssuedGrant{}, prop.snapshot(), ErrDenied
	case StatusCancelled:
		return IssuedGrant{}, prop.snapshot(), ErrCancelled
	case StatusExpired:
		return IssuedGrant{}, prop.snapshot(), ErrExpired
	case StatusPending:
		return IssuedGrant{}, prop.snapshot(), errors.New("approval: proposal is still pending human review")
	case StatusApproved:
	default:
		return IssuedGrant{}, prop.snapshot(), fmt.Errorf("approval: unexpected proposal status %q", prop.Status)
	}

	if prop.ApprovedScope == nil {
		return IssuedGrant{}, prop.snapshot(), ErrScopeTampered
	}
	recomputed, err := prop.ApprovedScope.Digest()
	if err != nil || recomputed != prop.ApprovedScopeHash || recomputed != prop.Digest {
		return IssuedGrant{}, prop.snapshot(), ErrScopeTampered
	}

	grant, ok := s.readyGrants[proposalID]
	if !ok {
		return IssuedGrant{}, prop.snapshot(), ErrAlreadyConsumed
	}
	if d, e := grant.ApprovedScope.Digest(); e != nil || d != recomputed || grant.ApprovedScopeHash != d {
		return IssuedGrant{}, Proposal{}, ErrScopeTampered
	}
	if !now.Before(grant.ExpiresAt) {
		delete(s.readyGrants, proposalID)
		prop.Status = StatusExpired
		s.proposals[proposalID] = prop
		_ = s.saveLocked()
		return IssuedGrant{}, prop.snapshot(), ErrExpired
	}

	delete(s.readyGrants, proposalID)
	prop.Status = StatusConsumed
	prop.ConsumedAt = &now
	s.proposals[proposalID] = prop
	if err := s.saveLocked(); err != nil {
		return IssuedGrant{}, prop.snapshot(), err
	}
	grant.ApprovedScope = grant.ApprovedScope.Clone()
	return grant, prop.snapshot(), nil
}

// WaitAndConsume blocks until the human decides on proposalID, the proposal
// expires, or ctx is cancelled. If approved, it consumes the single-use grant.
func (s *Service) WaitAndConsume(ctx context.Context, proposalID string) (IssuedGrant, Proposal, error) {
	for {
		s.mu.Lock()
		now := s.now().UTC()
		s.expirePendingLocked(now)
		prop, ok := s.proposals[proposalID]
		if !ok {
			s.mu.Unlock()
			return IssuedGrant{}, Proposal{}, ErrNotFound
		}
		if prop.Status != StatusPending {
			s.mu.Unlock()
			return s.Consume(proposalID)
		}
		ch := s.waiters[proposalID]
		if ch == nil {
			ch = make(chan struct{})
			s.waiters[proposalID] = ch
		}
		remaining := prop.ExpiresAt.Sub(now)
		s.mu.Unlock()

		if remaining <= 0 {
			continue
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ch:
			timer.Stop()
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return IssuedGrant{}, prop.snapshot(), ctx.Err()
		}
	}
}

// Get returns a single proposal snapshot.
func (s *Service) Get(proposalID string) (Proposal, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expirePendingLocked(s.now().UTC())
	p, ok := s.proposals[proposalID]
	return p.snapshot(), ok
}

// List returns all stored proposals newest-first.
func (s *Service) List() []Proposal {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expirePendingLocked(s.now().UTC())
	out := make([]Proposal, 0, len(s.proposals))
	for _, p := range s.proposals {
		out = append(out, p.snapshot())
	}
	slices.SortFunc(out, func(a, b Proposal) int {
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return 1
		}
		return strings.Compare(b.ID, a.ID)
	})
	return out
}

// RevokeCapability revokes a capability ID (and optional context ID) in the
// shared fail-closed revocation store, if wired.
func (s *Service) RevokeCapability(capID, contextID, reason string) error {
	if s.revocation == nil {
		return errors.New("approval: revocation store not configured")
	}
	if capID != "" {
		if err := s.revocation.RevokeCapability(capID, reason); err != nil {
			return err
		}
	}
	if contextID != "" {
		if err := s.revocation.RevokeContext(contextID, reason); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if s.activeMission != nil &&
		((capID != "" && s.activeMission.CapabilityID == capID) ||
			(contextID != "" && s.activeMission.ContextID == contextID)) {
		s.activeMission = nil
	}
	s.mu.Unlock()
	return nil
}

// CheckRevoked reports whether a capability or context ID is revoked,
// propagating revocation store errors so callers can fail closed.
func (s *Service) CheckRevoked(capID, contextID string) (bool, error) {
	if s.revocation == nil {
		return false, nil
	}
	var ids []string
	if capID != "" {
		ids = []string{capID}
	}
	revoked, _, err := s.revocation.Check(ids, "", contextID)
	return revoked, err
}

// IsRevoked reports whether a capability or context ID is revoked, failing
// closed (returning true) if the revocation store is unavailable or corrupted.
func (s *Service) IsRevoked(capID, contextID string) bool {
	revoked, err := s.CheckRevoked(capID, contextID)
	return err != nil || revoked
}

func (s *Service) expirePendingLocked(now time.Time) {
	changed := false
	for id, p := range s.proposals {
		if p.Status == StatusPending && !now.Before(p.ExpiresAt) {
			p.Status = StatusExpired
			p.DecisionReason = "approval request timed out"
			s.proposals[id] = p
			s.wakeLocked(id)
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
}

func (s *Service) wakeLocked(id string) {
	if ch, ok := s.waiters[id]; ok {
		close(ch)
		delete(s.waiters, id)
	}
}

func (s *Service) pruneHistoryLocked() {
	if len(s.proposals) <= MaxStoredProposals {
		return
	}
	type pair struct {
		id string
		at time.Time
	}
	var done []pair
	for id, p := range s.proposals {
		if p.Status != StatusPending {
			done = append(done, pair{id: id, at: p.CreatedAt})
		}
	}
	slices.SortFunc(done, func(a, b pair) int {
		if a.at.Before(b.at) {
			return -1
		}
		if a.at.After(b.at) {
			return 1
		}
		return strings.Compare(a.id, b.id)
	})
	for _, d := range done {
		if len(s.proposals) <= MaxStoredProposals {
			break
		}
		delete(s.proposals, d.id)
		delete(s.readyGrants, d.id)
	}
}

func (s *Service) saveLocked() error {
	if s.statePath == "" {
		return nil
	}
	return statefile.WriteAtomic(s.statePath, persistedState{Proposals: s.proposals})
}

func randomID(prefix string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func cleanSessionTitle(title string) string {
	title = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, title)
	runes := []rune(strings.Join(strings.Fields(title), " "))
	return string(runes[:min(len(runes), MaxSummaryLen)])
}
