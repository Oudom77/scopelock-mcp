// Package revocation implements a trusted, fail-closed revocation store for
// Biscuit capability identifiers (enabling cascading root-to-child revocation),
// sessions, and authorization contexts.
//
// Revocation checks are synchronous before backend dispatch. Revoking a
// capability or session immediately blocks all subsequent and not-yet-dispatched
// operations; it cannot undo an operation that has already been dispatched to
// the backend.
package revocation

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"scopelock-mcp/internal/statefile"
)

// ErrUnavailable means the trusted revocation store could not be read or failed
// integrity verification. Callers MUST fail closed.
var ErrUnavailable = errors.New("revocation store unavailable or corrupted")

// Entry records one revocation event.
type Entry struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // "capability", "session", or "context"
	Reason    string    `json:"reason,omitempty"`
	RevokedAt time.Time `json:"revoked_at"`
}

type diskState struct {
	Capabilities map[string]Entry `json:"capabilities"`
	Sessions     map[string]Entry `json:"sessions"`
	Contexts     map[string]Entry `json:"contexts"`
}

// Store holds revocations in memory and optionally persists/reloads them from
// a crash-safe integrity-checked file. Safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	path    string
	now     func() time.Time
	modTime time.Time
	size    int64
	state   diskState
}

// New creates a revocation store. If path is non-empty and already exists, it
// is loaded and integrity-verified immediately (returning an error on
// corruption). If path does not yet exist, an empty verified file is created.
func New(path string, now func() time.Time) (*Store, error) {
	if now == nil {
		now = time.Now
	}
	s := &Store{
		path: path,
		now:  now,
		state: diskState{
			Capabilities: map[string]Entry{},
			Sessions:     map[string]Entry{},
			Contexts:     map[string]Entry{},
		},
	}
	if path != "" {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			if err := s.persistLocked(); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
			}
		} else if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		} else {
			if err := s.reloadLocked(); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func (s *Store) reloadLocked() error {
	if s.path == "" {
		return nil
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	var loaded diskState
	if err := statefile.ReadVerified(s.path, &loaded); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if loaded.Capabilities == nil {
		loaded.Capabilities = map[string]Entry{}
	}
	if loaded.Sessions == nil {
		loaded.Sessions = map[string]Entry{}
	}
	if loaded.Contexts == nil {
		loaded.Contexts = map[string]Entry{}
	}
	s.state = loaded
	s.modTime = fi.ModTime()
	s.size = fi.Size()
	return nil
}

func (s *Store) persistLocked() error {
	if s.path == "" {
		return nil
	}
	if err := statefile.WriteAtomic(s.path, s.state); err != nil {
		return err
	}
	if fi, err := os.Stat(s.path); err == nil {
		s.modTime = fi.ModTime()
		s.size = fi.Size()
	}
	return nil
}

// RevokeCapability revokes a Biscuit capability block by its full hex
// revocation ID or its 16-hex-character short ID prefix. Revoking Block 0's
// root ID automatically invalidates every attenuated child derived from it.
func (s *Store) RevokeCapability(id, reason string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if len(id) < 16 {
		return errors.New("revocation: capability id must be at least 16 hex characters")
	}
	return s.revoke("capability", id, reason)
}

// RevokeSession marks a session ID as revoked.
func (s *Store) RevokeSession(sessionID, reason string) error {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return errors.New("revocation: session id is required")
	}
	return s.revoke("session", sessionID, reason)
}

// RevokeContext revokes an entire root authorization context (task tree).
func (s *Store) RevokeContext(contextID, reason string) error {
	contextID = strings.TrimSpace(contextID)
	if contextID == "" {
		return errors.New("revocation: context id is required")
	}
	return s.revoke("context", contextID, reason)
}

// The gateway can supersede a mission while the approval service or CLI
// revokes another one. Serialize the entire read-modify-rename across stores.
func (s *Store) revoke(kind, id, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		unlock, err := lockUpdates(s.path)
		if err != nil {
			return fmt.Errorf("%w: lock updates: %v", ErrUnavailable, err)
		}
		defer unlock()
		if err := s.reloadLocked(); err != nil {
			return err
		}
	}
	entry := Entry{ID: id, Kind: kind, Reason: reason, RevokedAt: s.now().UTC()}
	switch kind {
	case "capability":
		s.state.Capabilities[id] = entry
	case "session":
		s.state.Sessions[id] = entry
	case "context":
		s.state.Contexts[id] = entry
	default:
		return errors.New("revocation: invalid entry kind")
	}
	return s.persistLocked()
}

// Check verifies that none of the token's Biscuit revocation IDs (root through
// leaf), nor the sessionID, nor the contextID have been revoked. If the backing
// revocation file is missing or corrupted, Check fails closed by returning
// ErrUnavailable.
func (s *Store) Check(revocationIDs []string, sessionID, contextID string) (revoked bool, entry Entry, err error) {
	var sids []string
	if sessionID != "" {
		sids = []string{sessionID}
	}
	return s.CheckChain(revocationIDs, sids, contextID)
}

// CheckChain verifies that none of the Biscuit revocation IDs, none of the
// session IDs in the caller's ancestor chain (leaf -> parent -> root), nor the
// contextID have been revoked. Fails closed with ErrUnavailable on store error.
func (s *Store) CheckChain(revocationIDs, sessionIDs []string, contextID string) (revoked bool, entry Entry, err error) {
	if s == nil {
		return false, Entry{}, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return false, Entry{}, err
	}
	if contextID != "" {
		if e, ok := s.state.Contexts[contextID]; ok {
			return true, e, nil
		}
	}
	for _, sid := range sessionIDs {
		if sid == "" {
			continue
		}
		if e, ok := s.state.Sessions[sid]; ok {
			return true, e, nil
		}
	}
	for _, full := range revocationIDs {
		full = strings.ToLower(full)
		if e, ok := s.state.Capabilities[full]; ok {
			return true, e, nil
		}
		if len(full) >= 16 {
			if e, ok := s.state.Capabilities[full[:16]]; ok {
				return true, e, nil
			}
		}
	}
	return false, Entry{}, nil
}

// List returns a snapshot of all revocation entries.
func (s *Store) List() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range s.state.Capabilities {
		out = append(out, e)
	}
	for _, e := range s.state.Sessions {
		out = append(out, e)
	}
	for _, e := range s.state.Contexts {
		out = append(out, e)
	}
	return out, nil
}
