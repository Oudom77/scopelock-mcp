// Package broker implements ScopeLock's trusted session-bound credential
// broker. It stores serialized Biscuit tokens strictly server-side, keeping
// both raw Biscuit tokens and reusable bearer handles out of LLM prompts, tool
// outputs, and conversation history.
//
// Security properties:
//   - Every grant is bound to an authenticated OwnerSessionID, OwnerRole, and
//     stable root ContextID.
//   - Workers cannot resolve orchestrator root grants or sibling worker grants.
//   - Unrelated sessions and unrelated contexts cannot resolve another
//     session's grants.
//   - Revocation checks cover every Biscuit block RevocationID in the token's
//     chain plus session and context revocation, failing closed if the
//     revocation store is unavailable or corrupted.
package broker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
)

var (
	ErrNoGrant           = errors.New("broker: no active capability grant bound to this session")
	ErrUnauthorizedGrant = errors.New("broker: caller session is not authorized to use this grant")
	ErrGrantRevoked      = errors.New("broker: capability grant or parent authorization has been revoked")
	ErrGrantExpired      = errors.New("broker: capability grant has expired")
	ErrAmbiguousGrant    = errors.New("broker: multiple active grants exist for this session; specify grant_id")
)

// GrantView is non-secret metadata safe to return to callers and audit logs.
// It NEVER contains raw Biscuit bytes or reusable bearer credentials.
type GrantView struct {
	GrantID          string         `json:"grant_id"`
	ContextID        string         `json:"context_id"`
	OwnerSessionID   string         `json:"owner_session_id"`
	OwnerRole        string         `json:"owner_role"`
	ParentGrantID    string         `json:"parent_grant_id,omitempty"`
	CapabilityID     string         `json:"capability_id"`
	RootCapabilityID string         `json:"root_capability_id"`
	DelegationDepth  int            `json:"delegation_depth"`
	ExpiresAt        time.Time      `json:"expires_at,omitempty"`
	Scope            policy.ScopeV2 `json:"scope,omitempty"`
	// Keep the full ID for revocation checks after PurgeExpired removes the
	// credential. Only the short capability IDs belong in API responses.
	RootRevocationID string `json:"-"`
}

type storedGrant struct {
	view          GrantView
	token         []byte // serialized Biscuit bytes — never leaves the broker
	revocationIDs []string
}

// Broker coordinates authenticated sessions, revocations, and Biscuit grants.
// It holds the issuer PUBLIC key only (via Verifier) and never touches the
// issuer private key. Safe for concurrent use.
type Broker struct {
	Verifier   *auth.Verifier
	Sessions   *session.Registry
	Revocation *revocation.Store
	MaxTTL     time.Duration
	Now        func() time.Time

	mu        sync.RWMutex
	grants    map[string]storedGrant // grantID -> storedGrant
	bySession map[string][]string    // ownerSessionID -> []grantID
}

// New creates a Broker. Verifier, Sessions, and Revocation are all required.
func New(v *auth.Verifier, sessions *session.Registry, rev *revocation.Store, maxTTL time.Duration, now func() time.Time) (*Broker, error) {
	if v == nil || sessions == nil || rev == nil {
		return nil, errors.New("broker: verifier, session registry, and revocation store are required")
	}
	if maxTTL <= 0 {
		maxTTL = 5 * time.Minute
	}
	if now == nil {
		now = time.Now
	}
	return &Broker{
		Verifier:   v,
		Sessions:   sessions,
		Revocation: rev,
		MaxTTL:     maxTTL,
		Now:        now,
		grants:     map[string]storedGrant{},
		bySession:  map[string][]string{},
	}, nil
}

func newGrantID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "grant_" + hex.EncodeToString(b[:]), nil
}

// BindRoot verifies a root Biscuit capability and binds it to an authenticated
// orchestrator session inside the broker. Raw token bytes remain server-side.
func (b *Broker) BindRoot(orchSession session.Session, rootToken []byte, expiresAt time.Time, approved ...policy.ScopeV2) (GrantView, error) {
	if orchSession.Role != policy.RoleOrchestrator || len(approved) > 1 {
		return GrantView{}, fmt.Errorf("%w: root grants may only bind to orchestrator sessions", ErrUnauthorizedGrant)
	}
	registered, err := b.Sessions.Get(orchSession.ID)
	if err != nil {
		return GrantView{}, err
	}
	if registered.ContextID != orchSession.ContextID || registered.Role != orchSession.Role {
		return GrantView{}, ErrUnauthorizedGrant
	}
	inf, err := b.Verifier.Inspect(rootToken)
	if err != nil {
		return GrantView{}, err
	}
	if inf.Depth != 0 || inf.Scope.Audience != b.Verifier.Audience() {
		return GrantView{}, ErrUnauthorizedGrant
	}
	if expiresAt.IsZero() || expiresAt.After(inf.Scope.NotAfter) {
		expiresAt = inf.Scope.NotAfter
	}
	chain, err := b.Sessions.SessionChain(orchSession.ID)
	if err != nil {
		return GrantView{}, ErrUnauthorizedGrant
	}
	revoked, _, err := b.Revocation.CheckChain(inf.RevocationIDs, chain, orchSession.ContextID)
	if err != nil {
		return GrantView{}, err
	}
	if revoked {
		return GrantView{}, ErrGrantRevoked
	}
	gid, err := newGrantID()
	if err != nil {
		return GrantView{}, err
	}
	view := GrantView{Scope: inf.Scope,
		GrantID:          gid,
		ContextID:        orchSession.ContextID,
		OwnerSessionID:   orchSession.ID,
		OwnerRole:        policy.RoleOrchestrator,
		CapabilityID:     inf.ID,
		RootCapabilityID: inf.RootID,
		DelegationDepth:  inf.Depth,
		ExpiresAt:        expiresAt,
	}
	if len(inf.RevocationIDs) > 0 {
		view.RootRevocationID = inf.RevocationIDs[0]
	}
	// Optional trusted approval metadata is for display and scope planning.
	// Only the signed Biscuit authorizes execution.
	if len(approved) == 1 {
		norm, err := approved[0].Normalize(b.Verifier.Profiles())
		if err != nil {
			return GrantView{}, err
		}
		digest, _ := norm.Digest()
		signed, _ := inf.Scope.Digest()
		if signed != digest {
			return GrantView{}, ErrUnauthorizedGrant
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.grants[gid] = storedGrant{
		view:          view,
		token:         append([]byte(nil), rootToken...),
		revocationIDs: append([]string(nil), inf.RevocationIDs...),
	}
	b.bySession[orchSession.ID] = append(b.bySession[orchSession.ID], gid)
	view.Scope = view.Scope.Clone()
	return view, nil
}

// DelegationOutput describes a newly delegated child grant bound to a dedicated
// child worker session. WorkerAuthToken is for a trusted host adapter/channel
// only and must NOT be emitted into LLM text.
type DelegationOutput struct {
	Grant           GrantView
	WorkerSession   session.Session
	WorkerAuthToken string
}

// Delegate attenuates a session-owned grant offline into a narrower
// worker-bound child Biscuit, uses a registered direct child or creates a worker session
// inheriting the parent's ContextID, and stores the child Biscuit strictly
// inside the broker.
// Only trusted host code can specify a registered child. The ordinary
// delegation API remains orchestrator-only.
func (b *Broker) Delegate(parent session.Session, parentGrantID string, scope policy.ScopeV2, ttl time.Duration, childID ...string) (DelegationOutput, error) {
	if len(childID) == 0 && parent.Role != policy.RoleOrchestrator {
		return DelegationOutput{}, fmt.Errorf("%w: only orchestrator sessions may delegate", ErrUnauthorizedGrant)
	}
	registered, err := b.Sessions.Get(parent.ID)
	if err != nil {
		return DelegationOutput{}, err
	}
	if registered.ContextID != parent.ContextID || registered.Role != parent.Role || len(childID) > 1 {
		return DelegationOutput{}, ErrUnauthorizedGrant
	}
	var workerSess session.Session
	var workerAuthTok string
	if len(childID) == 1 {
		workerSess, err = b.Sessions.Get(childID[0])
		if err != nil {
			return DelegationOutput{}, err
		}
		if workerSess.ParentSessionID != parent.ID || workerSess.ContextID != parent.ContextID || workerSess.Role != policy.RoleWorker {
			return DelegationOutput{}, ErrUnauthorizedGrant
		}
	}
	now := b.Now().UTC()
	if ttl <= 0 {
		ttl = b.MaxTTL
	}
	if ttl > b.MaxTTL {
		return DelegationOutput{}, &auth.Error{
			Kind:   auth.KindScope,
			Detail: fmt.Sprintf("requested lifetime exceeds the %s limit for delegated capabilities", b.MaxTTL),
		}
	}

	parentToken, parentView, err := b.ResolveForCaller(parent, parentGrantID)
	if err != nil {
		return DelegationOutput{}, err
	}

	// Inherit the stable root ContextID and restrict the child block to worker role.
	if scope.Version == 0 {
		scope.Version = 2
	}
	if scope.Audience == "" {
		scope.Audience = b.Verifier.Audience()
	}
	if scope.MaxDelegationDepth == nil {
		scope.MaxDelegationDepth = parentView.Scope.MaxDelegationDepth
	}
	scope.ContextID = parent.ContextID
	scope.AllowedRole = policy.RoleWorker
	scope.NotAfter = now.Add(ttl)
	if len(childID) == 1 {
		for _, limit := range []time.Time{parentView.ExpiresAt, workerSess.ExpiresAt} {
			if !limit.IsZero() && limit.Before(scope.NotAfter) {
				scope.NotAfter = limit
			}
		}
	}
	scope, err = scope.Normalize(b.Verifier.Profiles())
	if err != nil {
		return DelegationOutput{}, err
	}

	if _, err := b.Verifier.ValidateSubset(parentToken, scope, now); err != nil {
		return DelegationOutput{}, err
	}
	childToken, err := b.Verifier.Attenuate(parentToken, scope)
	if err != nil {
		return DelegationOutput{}, err
	}
	childInfo, err := b.Verifier.Inspect(childToken)
	if err != nil {
		return DelegationOutput{}, err
	}

	if len(childID) == 0 {
		workerSess, workerAuthTok, err = b.Sessions.CreateChild(parent.ID, "", ttl)
		if err != nil {
			return DelegationOutput{}, err
		}
	}
	gid, err := newGrantID()
	if err != nil {
		return DelegationOutput{}, err
	}
	childView := GrantView{
		GrantID:          gid,
		ContextID:        workerSess.ContextID,
		OwnerSessionID:   workerSess.ID,
		OwnerRole:        policy.RoleWorker,
		ParentGrantID:    parentView.GrantID,
		CapabilityID:     childInfo.ID,
		RootCapabilityID: childInfo.RootID,
		RootRevocationID: parentView.RootRevocationID,
		DelegationDepth:  childInfo.Depth,
		ExpiresAt:        scope.NotAfter,
		Scope:            scope,
	}
	b.mu.Lock()
	b.grants[gid] = storedGrant{
		view:          childView,
		token:         childToken,
		revocationIDs: append([]string(nil), childInfo.RevocationIDs...),
	}
	b.bySession[workerSess.ID] = append(b.bySession[workerSess.ID], gid)
	b.mu.Unlock()

	childView.Scope = childView.Scope.Clone()
	return DelegationOutput{
		Grant:           childView,
		WorkerSession:   workerSess,
		WorkerAuthToken: workerAuthTok,
	}, nil
}

// ResolveForCaller returns the serialized Biscuit token bound to callerSession.
// If grantID is empty and callerSession has exactly one active grant, it is
// resolved automatically so callers never need to pass credentials in tool args.
//
// Enforces:
//   - caller session and ancestors are active and unexpired;
//   - owner session, role, and context match callerSession exactly;
//   - no Biscuit block RevocationID, session ID, or context ID is revoked
//     (failing closed if the revocation store is unavailable or corrupted).
func (b *Broker) ResolveForCaller(callerSession session.Session, grantID string) ([]byte, GrantView, error) {
	if _, err := b.Sessions.Get(callerSession.ID); err != nil {
		if errors.Is(err, session.ErrSessionRevoked) {
			return nil, GrantView{}, ErrGrantRevoked
		}
		if errors.Is(err, session.ErrSessionExpired) {
			return nil, GrantView{}, ErrGrantExpired
		}
		return nil, GrantView{}, ErrUnauthorizedGrant
	}

	b.mu.RLock()
	var g storedGrant
	var ok bool
	if grantID != "" {
		g, ok = b.grants[grantID]
	} else {
		ids := b.bySession[callerSession.ID]
		var active []storedGrant
		now := b.Now().UTC()
		for _, id := range ids {
			cand, exists := b.grants[id]
			if !exists {
				continue
			}
			if !cand.view.ExpiresAt.IsZero() && !now.Before(cand.view.ExpiresAt) {
				continue
			}
			active = append(active, cand)
		}
		switch len(active) {
		case 0:
			b.mu.RUnlock()
			return nil, GrantView{}, ErrNoGrant
		case 1:
			g, ok = active[0], true
		default:
			b.mu.RUnlock()
			return nil, GrantView{}, ErrAmbiguousGrant
		}
	}
	b.mu.RUnlock()

	if !ok {
		return nil, GrantView{}, ErrNoGrant
	}
	// Strict entitlement checks: session, role, and root context must ALL match.
	if g.view.OwnerSessionID != callerSession.ID ||
		g.view.OwnerRole != callerSession.Role ||
		g.view.ContextID != callerSession.ContextID {
		return nil, GrantView{}, ErrUnauthorizedGrant
	}
	if err := b.checkGrant(g); err != nil {
		if errors.Is(err, ErrGrantRevoked) {
			return nil, g.view, err
		}
		return nil, GrantView{}, err
	}
	g.view.Scope = g.view.Scope.Clone()
	return append([]byte(nil), g.token...), g.view, nil
}

// CheckGrant checks the lifecycle of an explicit grant for the trusted
// control plane. It never resolves or returns a credential.
func (b *Broker) CheckGrant(grantID string) error {
	b.mu.RLock()
	g, ok := b.grants[grantID]
	b.mu.RUnlock()
	if !ok {
		return ErrNoGrant
	}
	if _, err := b.Sessions.Get(g.view.OwnerSessionID); err != nil {
		return err
	}
	return b.checkGrant(g)
}

func (b *Broker) checkGrant(g storedGrant) error {
	if !g.view.ExpiresAt.IsZero() && !b.Now().Before(g.view.ExpiresAt) {
		return ErrGrantExpired
	}
	chain, err := b.Sessions.SessionChain(g.view.OwnerSessionID)
	if err != nil {
		return ErrUnauthorizedGrant
	}
	revoked, _, err := b.Revocation.CheckChain(g.revocationIDs, chain, g.view.ContextID)
	if err != nil {
		return err
	}
	if revoked {
		return ErrGrantRevoked
	}
	return nil
}

// RevokeGrant revokes the grant's Biscuit revocation ID (cascading to all
// descendants if it is a root or intermediate grant) and its owner session if
// the grant belongs to a child worker session.
func (b *Broker) RevokeGrant(grantID, reason string) error {
	b.mu.RLock()
	g, ok := b.grants[grantID]
	b.mu.RUnlock()
	if !ok {
		return ErrNoGrant
	}
	leafID := g.view.CapabilityID
	if len(g.revocationIDs) > 0 {
		leafID = g.revocationIDs[len(g.revocationIDs)-1]
	}
	if err := b.Revocation.RevokeCapability(leafID, reason); err != nil {
		return err
	}
	if g.view.OwnerRole == policy.RoleWorker && g.view.OwnerSessionID != "" {
		_, _ = b.Sessions.Revoke(g.view.OwnerSessionID, reason)
		return b.Revocation.RevokeSession(g.view.OwnerSessionID, reason)
	}
	return nil
}

// PurgeExpired cleans up expired grant entries from broker memory.
func (b *Broker) PurgeExpired(grace time.Duration) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	cutoff := b.Now().UTC().Add(-grace)
	removed := 0
	for id, g := range b.grants {
		if !g.view.ExpiresAt.IsZero() && g.view.ExpiresAt.Before(cutoff) {
			delete(b.grants, id)
			removed++
		}
	}
	for sid, ids := range b.bySession {
		kept := ids[:0]
		for _, id := range ids {
			if _, exists := b.grants[id]; exists {
				kept = append(kept, id)
			}
		}
		if len(kept) == 0 {
			delete(b.bySession, sid)
		} else {
			b.bySession[sid] = kept
		}
	}
	return removed
}
