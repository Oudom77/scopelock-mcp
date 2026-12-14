// Package session implements a trusted authorization-context and agent-session
// registry with crash-safe persistence, lifecycle expiration, explicit closure,
// and cascading parent-to-child revocation.
//
// Security model:
//   - A root authorization context (ContextID) is stable across a task tree.
//   - Each agent instance (orchestrator, worker-1, worker-2) receives its own
//     distinct authenticated Session with a cryptographically random channel
//     token whose SHA-256 digest is stored here.
//   - Session IDs supplied in untrusted tool arguments are NEVER treated as
//     authentication; callers are authenticated strictly via the session token.
//   - New sessions start with zero capabilities until explicitly bound by the
//     trusted broker.
package session

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/statefile"
)

// HostRefPrefix reserves sessions for the host API, including its pause checks.
const HostRefPrefix = "opencode:"

// MaxChainLength includes the root and the leaf.
const MaxChainLength = 16

// Lifecycle states for a session.
const (
	StatusActive  = "active"
	StatusClosed  = "closed"
	StatusRevoked = "revoked"
)

var (
	ErrUnknownSession = errors.New("session: unknown or unauthenticated session")
	ErrSessionClosed  = errors.New("session: session is closed")
	ErrSessionRevoked = errors.New("session: session has been revoked")
	ErrSessionExpired = errors.New("session: session has expired")
	ErrStoreCorrupt   = errors.New("session: persisted session store is unavailable or corrupted")
)

// Session is one authenticated agent execution context inside a root task
// authorization context.
type Session struct {
	ID              string    `json:"id"`
	ContextID       string    `json:"context_id"`
	Role            string    `json:"role"` // "orchestrator" or "worker"
	ParentSessionID string    `json:"parent_session_id,omitempty"`
	ExternalRef     string    `json:"external_ref,omitempty"` // optional OpenCode session ID for correlation
	AuthTokenHash   string    `json:"auth_token_hash"`        // SHA-256 hex of opaque channel token (never raw token)
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	ClosedAt        time.Time `json:"closed_at,omitempty"`
	RevokedAt       time.Time `json:"revoked_at,omitempty"`
	RevokedReason   string    `json:"revoked_reason,omitempty"`
}

// Active reports whether the session is usable at time now.
func (s Session) Active(now time.Time) error {
	switch s.Status {
	case StatusRevoked:
		return ErrSessionRevoked
	case StatusClosed:
		return ErrSessionClosed
	case StatusActive:
		if !now.Before(s.ExpiresAt) {
			return ErrSessionExpired
		}
		return nil
	default:
		return ErrUnknownSession
	}
}

type diskState struct {
	Sessions map[string]Session `json:"sessions"`
}

// Registry tracks active, closed, and revoked sessions. Safe for concurrent use.
type Registry struct {
	mu       sync.RWMutex
	path     string
	now      func() time.Time
	sessions map[string]Session
	byHash   map[string]string // auth_token_hash -> session ID
}

// NewRegistry creates a session registry. If path is non-empty, existing state
// is loaded and integrity-verified (failing closed on corruption).
func NewRegistry(path string, now func() time.Time) (*Registry, error) {
	if now == nil {
		now = time.Now
	}
	r := &Registry{
		path:     path,
		now:      now,
		sessions: map[string]Session{},
		byHash:   map[string]string{},
	}
	if path != "" {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			if err := r.persistLocked(); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrStoreCorrupt, err)
			}
		} else if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrStoreCorrupt, err)
		} else {
			var loaded diskState
			if err := statefile.ReadVerified(path, &loaded); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrStoreCorrupt, err)
			}
			for id, s := range loaded.Sessions {
				r.sessions[id] = s
				if s.AuthTokenHash != "" {
					r.byHash[s.AuthTokenHash] = id
				}
			}
		}
	}
	return r, nil
}

func randomID(prefix string, nbytes int) (string, error) {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func (r *Registry) persistLocked() error {
	if r.path == "" {
		return nil
	}
	return statefile.WriteAtomic(r.path, diskState{Sessions: r.sessions})
}

// CreateRoot creates a new root orchestrator session with a fresh ContextID
// (or the supplied valid contextID) and returns the Session plus its one-time
// opaque channel authentication token (stored hashed).
func (r *Registry) CreateRoot(contextID, externalRef string, ttl time.Duration) (Session, string, error) {
	if ttl <= 0 {
		return Session{}, "", errors.New("session: positive TTL is required")
	}
	if contextID == "" {
		var err error
		contextID, err = randomID("ctx_", 12)
		if err != nil {
			return Session{}, "", err
		}
	} else if !policy.ValidIdentifier(contextID) {
		return Session{}, "", errors.New("session: invalid context id")
	}
	id, err := randomID("sess_orch_", 12)
	if err != nil {
		return Session{}, "", err
	}
	authTok, err := randomID("slsess_", 24)
	if err != nil {
		return Session{}, "", err
	}
	now := r.now().UTC()
	s := Session{
		ID:            id,
		ContextID:     contextID,
		Role:          policy.RoleOrchestrator,
		ExternalRef:   externalRef,
		AuthTokenHash: hashToken(authTok),
		Status:        StatusActive,
		CreatedAt:     now,
		ExpiresAt:     now.Add(ttl),
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[id] = s
	r.byHash[s.AuthTokenHash] = id
	if err := r.persistLocked(); err != nil {
		delete(r.sessions, id)
		delete(r.byHash, s.AuthTokenHash)
		return Session{}, "", err
	}
	return s, authTok, nil
}

// CreateChild creates an authenticated worker session inheriting the parent's
// stable ContextID and bounded by the parent's expiration.
func (r *Registry) CreateChild(parentID, externalRef string, ttl time.Duration) (Session, string, error) {
	if ttl <= 0 {
		return Session{}, "", errors.New("session: positive TTL is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	parent, ok := r.sessions[parentID]
	if !ok {
		return Session{}, "", ErrUnknownSession
	}
	if err := parent.Active(now); err != nil {
		return Session{}, "", fmt.Errorf("parent %w", err)
	}
	exp := now.Add(ttl)
	if exp.After(parent.ExpiresAt) {
		exp = parent.ExpiresAt
	}
	id, err := randomID("sess_wrk_", 12)
	if err != nil {
		return Session{}, "", err
	}
	authTok, err := randomID("slsess_", 24)
	if err != nil {
		return Session{}, "", err
	}
	s := Session{
		ID:              id,
		ContextID:       parent.ContextID,
		Role:            policy.RoleWorker,
		ParentSessionID: parent.ID,
		ExternalRef:     externalRef,
		AuthTokenHash:   hashToken(authTok),
		Status:          StatusActive,
		CreatedAt:       now,
		ExpiresAt:       exp,
	}
	r.sessions[id] = s
	r.byHash[s.AuthTokenHash] = id
	if err := r.persistLocked(); err != nil {
		delete(r.sessions, id)
		delete(r.byHash, s.AuthTokenHash)
		return Session{}, "", err
	}
	return s, authTok, nil
}

// RotateToken replaces a live session's channel credential without changing
// its identity, ancestry, or lifetime. Publish the new index only after saving.
func (r *Registry) RotateToken(id string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.sessions[id]
	if !ok {
		return "", ErrUnknownSession
	}
	if err := r.activeChainLocked(old, r.now().UTC()); err != nil {
		return "", err
	}
	token, err := randomID("slsess_", 24)
	if err != nil {
		return "", err
	}
	next := old
	next.AuthTokenHash = hashToken(token)
	r.sessions[id] = next
	if err := r.persistLocked(); err != nil {
		r.sessions[id] = old
		return "", err
	}
	delete(r.byHash, old.AuthTokenHash)
	r.byHash[next.AuthTokenHash] = id
	return token, nil
}

// Authenticate validates an opaque session channel token and verifies the
// session (and all ancestors) are active and unexpired.
func (r *Registry) Authenticate(authToken string) (Session, error) {
	if authToken == "" {
		return Session{}, ErrUnknownSession
	}
	h := hashToken(authToken)
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.byHash[h]
	if !ok {
		return Session{}, ErrUnknownSession
	}
	s, ok := r.sessions[id]
	if !ok || subtle.ConstantTimeCompare([]byte(s.AuthTokenHash), []byte(h)) != 1 {
		return Session{}, ErrUnknownSession
	}
	now := r.now().UTC()
	if err := r.activeChainLocked(s, now); err != nil {
		return s, err
	}
	return s, nil
}

// Get returns a session by ID and checks whether it and its ancestors are active.
func (r *Registry) Get(sessionID string) (Session, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.sessions[sessionID]
	if !ok {
		return Session{}, ErrUnknownSession
	}
	return s, r.activeChainLocked(s, r.now().UTC())
}

// SessionChain returns [sessionID, parentID, ..., rootID] for sessionID so
// external revocation checks cascade from revoked parent sessions to children.
func (r *Registry) SessionChain(sessionID string) ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.sessions[sessionID]
	if !ok {
		return nil, ErrUnknownSession
	}
	chain := make([]string, 0, 4)
	cur := s
	for depth := 0; depth < MaxChainLength; depth++ {
		chain = append(chain, cur.ID)
		if cur.ParentSessionID == "" {
			return chain, nil
		}
		p, ok := r.sessions[cur.ParentSessionID]
		if !ok {
			return nil, ErrUnknownSession
		}
		cur = p
	}
	return nil, ErrUnknownSession
}

func (r *Registry) activeChainLocked(s Session, now time.Time) error {
	cur := s
	for depth := 0; depth < MaxChainLength; depth++ {
		if err := cur.Active(now); err != nil {
			return err
		}
		if cur.ParentSessionID == "" {
			return nil
		}
		p, ok := r.sessions[cur.ParentSessionID]
		if !ok {
			return ErrUnknownSession
		}
		cur = p
	}
	return ErrUnknownSession
}

// Close explicitly closes a session (and cascades closure to active children).
func (r *Registry) Close(sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sessions[sessionID]; !ok {
		return ErrUnknownSession
	}
	now := r.now().UTC()
	for _, id := range r.subtreeLocked(sessionID) {
		s := r.sessions[id]
		if s.Status == StatusActive {
			s.Status = StatusClosed
			s.ClosedAt = now
			r.sessions[id] = s
		}
	}
	return r.persistLocked()
}

// Revoke revokes sessionID and cascades revocation to all descendant sessions,
// returning the list of every revoked session ID.
func (r *Registry) Revoke(sessionID, reason string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.sessions[sessionID]; !ok {
		return nil, ErrUnknownSession
	}
	now := r.now().UTC()
	affected := r.subtreeLocked(sessionID)
	for _, id := range affected {
		s := r.sessions[id]
		s.Status = StatusRevoked
		s.RevokedAt = now
		s.RevokedReason = reason
		r.sessions[id] = s
	}
	if err := r.persistLocked(); err != nil {
		return nil, err
	}
	return affected, nil
}

// RevokeContext revokes every session belonging to contextID.
func (r *Registry) RevokeContext(contextID, reason string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC()
	var affected []string
	for id, s := range r.sessions {
		if s.ContextID == contextID {
			s.Status = StatusRevoked
			s.RevokedAt = now
			s.RevokedReason = reason
			r.sessions[id] = s
			affected = append(affected, id)
		}
	}
	if err := r.persistLocked(); err != nil {
		return nil, err
	}
	return affected, nil
}

// PurgeExpired removes sessions whose expiration passed more than grace ago.
func (r *Registry) PurgeExpired(grace time.Duration) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cutoff := r.now().UTC().Add(-grace)
	removed := 0
	for id, s := range r.sessions {
		if s.Status != StatusRevoked && s.ExpiresAt.Before(cutoff) {
			delete(r.byHash, s.AuthTokenHash)
			delete(r.sessions, id)
			removed++
		}
	}
	if removed > 0 {
		if err := r.persistLocked(); err != nil {
			return removed, err
		}
	}
	return removed, nil
}

func (r *Registry) subtreeLocked(rootID string) []string {
	visited := map[string]bool{rootID: true}
	queue := []string{rootID}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		out = append(out, cur)
		for id, s := range r.sessions {
			if s.ParentSessionID == cur && !visited[id] {
				visited[id] = true
				queue = append(queue, id)
			}
		}
	}
	return out
}
