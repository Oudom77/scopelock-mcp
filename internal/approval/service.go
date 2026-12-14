package approval

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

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
	if cfg.Ceiling != nil {
		if _, _, _, err := cfg.Ceiling.parsed(); err != nil {
			return nil, err
		}
	}

	s := &Service{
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

	scope, err := NormalizeAndValidate(in.Targets, in.Ports, in.ArtifactIDs, in.TTLSeconds, allowDel, maxDepth, s.ceiling)
	if err != nil {
		return Proposal{}, err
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

	prop := Proposal{
		ID:                   propID,
		Status:               StatusPending,
		CreatedAt:            now,
		ExpiresAt:            now.Add(propTTL),
		TaskSummary:          summary,
		ContextID:            ctxID,
		SessionID:            sessID,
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
		cb(prop)
	}
	return prop, nil
}

// Decide records the authenticated human operator's decision (Approve with
// optional scope edits, or Deny). On approval, it freezes ApprovedScope,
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
		return prop, ErrExpired
	}
	if prop.Status != StatusPending {
		return prop, ErrNotPending
	}

	reason := strings.TrimSpace(dec.Reason)
	if len(reason) > MaxNoteItemLen {
		reason = reason[:MaxNoteItemLen]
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
		return prop, nil
	}

	approvedScope := prop.ProposedScope
	if dec.UseEditedScope {
		allowDel := prop.ProposedScope.AllowDelegation
		if dec.AllowDelegation != nil {
			allowDel = *dec.AllowDelegation
		}
		maxDepth := prop.ProposedScope.MaxDelegationDepth
		if dec.MaxDelegationDepth != nil {
			maxDepth = *dec.MaxDelegationDepth
		}
		ttlSec := dec.TTLSeconds
		if ttlSec == 0 {
			ttlSec = prop.ProposedScope.TTLSeconds
		}
		norm, err := NormalizeAndValidate(dec.Targets, dec.Ports, dec.ArtifactIDs, ttlSec, allowDel, maxDepth, s.ceiling)
		if err != nil {
			return Proposal{}, err
		}
		approvedScope = norm
	} else {
		// Re-validate stored proposed scope against ceiling defensively.
		norm, err := NormalizeAndValidate(
			approvedScope.Targets,
			approvedScope.Ports,
			approvedScope.ArtifactIDs,
			approvedScope.TTLSeconds,
			approvedScope.AllowDelegation,
			approvedScope.MaxDelegationDepth,
			s.ceiling,
		)
		if err != nil {
			return Proposal{}, err
		}
		approvedScope = norm
	}

	scopeHash, err := HashCanonicalScope(approvedScope)
	if err != nil {
		return Proposal{}, err
	}

	grantExp := now.Add(time.Duration(approvedScope.TTLSeconds) * time.Second)
	// Cryptographically bind ContextID into Biscuit Block 0 whenever the
	// proposal originated from an authenticated broker session. In legacy
	// handle mode (no session token), leave Biscuit ContextID empty so worker
	// handle verification succeeds while CapabilityID revocation still cascades.
	bindContext := ""
	if prop.SessionID != "" {
		bindContext = prop.ContextID
	}
	polScope, err := approvedScope.ToPolicyScope(bindContext, "", grantExp)
	if err != nil {
		return Proposal{}, err
	}

	tokenBytes, err := auth.Issue(s.issuerKey, s.audience, polScope)
	if err != nil {
		return Proposal{}, fmt.Errorf("approval: issue biscuit: %w", err)
	}

	pub := s.issuerKey.Public().(ed25519.PublicKey)
	verifier, err := auth.NewVerifier(pub, s.audience)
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
	return prop, nil
}

// IssueDirectMission lets the authenticated human operator activate a scoped
// mission Biscuit directly (e.g., via a 1-click Mission Preset in the console)
// without waiting for an agent proposal first.
func (s *Service) IssueDirectMission(label string, targets []string, ports []int, artifacts []string, ttlSeconds int) (Proposal, IssuedGrant, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		label = "Human-activated mission scope"
	}
	_, _, ceilMaxDepth, err := s.ceiling.parsed()
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}
	allowDel := ceilMaxDepth > 0
	depth := min(2, ceilMaxDepth)
	scope, err := NormalizeAndValidate(targets, ports, artifacts, ttlSeconds, allowDel, depth, s.ceiling)
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}
	scopeHash, err := HashCanonicalScope(scope)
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

	now := s.now().UTC()
	grantExp := now.Add(time.Duration(scope.TTLSeconds) * time.Second)
	polScope, err := scope.ToPolicyScope("", "", grantExp)
	if err != nil {
		return Proposal{}, IssuedGrant{}, err
	}
	tokenBytes, err := auth.Issue(s.issuerKey, s.audience, polScope)
	if err != nil {
		return Proposal{}, IssuedGrant{}, fmt.Errorf("approval: issue mission biscuit: %w", err)
	}
	pub := s.issuerKey.Public().(ed25519.PublicKey)
	verifier, err := auth.NewVerifier(pub, s.audience)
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
		ID:                  propID,
		Status:              StatusConsumed,
		CreatedAt:           now,
		ExpiresAt:           grantExp,
		DecidedAt:           &now,
		ConsumedAt:          &now,
		DecisionReason:      "activated directly via mission preset",
		TaskSummary:         label,
		ContextID:           ctxID,
		ProposedScope:       scope,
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
	return prop, grant, nil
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
	return *s.activeMission, true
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
		return prop, true, nil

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
		return prop, true, nil

	default:
		clearActive()
		return prop, false, nil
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
		return IssuedGrant{}, prop, ErrAlreadyConsumed
	case StatusDenied:
		return IssuedGrant{}, prop, ErrDenied
	case StatusCancelled:
		return IssuedGrant{}, prop, ErrCancelled
	case StatusExpired:
		return IssuedGrant{}, prop, ErrExpired
	case StatusPending:
		return IssuedGrant{}, prop, errors.New("approval: proposal is still pending human review")
	case StatusApproved:
	default:
		return IssuedGrant{}, prop, fmt.Errorf("approval: unexpected proposal status %q", prop.Status)
	}

	if prop.ApprovedScope == nil {
		return IssuedGrant{}, prop, ErrScopeTampered
	}
	recomputed, err := HashCanonicalScope(*prop.ApprovedScope)
	if err != nil || recomputed != prop.ApprovedScopeHash {
		return IssuedGrant{}, prop, ErrScopeTampered
	}

	grant, ok := s.readyGrants[proposalID]
	if !ok {
		return IssuedGrant{}, prop, ErrAlreadyConsumed
	}
	if !now.Before(grant.ExpiresAt) {
		delete(s.readyGrants, proposalID)
		prop.Status = StatusExpired
		s.proposals[proposalID] = prop
		_ = s.saveLocked()
		return IssuedGrant{}, prop, ErrExpired
	}

	delete(s.readyGrants, proposalID)
	prop.Status = StatusConsumed
	prop.ConsumedAt = &now
	s.proposals[proposalID] = prop
	if err := s.saveLocked(); err != nil {
		return IssuedGrant{}, prop, err
	}
	return grant, prop, nil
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
			return IssuedGrant{}, prop, ctx.Err()
		}
	}
}

// Get returns a single proposal snapshot.
func (s *Service) Get(proposalID string) (Proposal, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expirePendingLocked(s.now().UTC())
	p, ok := s.proposals[proposalID]
	return p, ok
}

// List returns all stored proposals newest-first.
func (s *Service) List() []Proposal {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expirePendingLocked(s.now().UTC())
	out := make([]Proposal, 0, len(s.proposals))
	for _, p := range s.proposals {
		out = append(out, p)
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
