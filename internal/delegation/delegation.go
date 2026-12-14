// Package delegation implements the orchestrator-to-worker capability
// handoff: an in-memory store of capability handles and the service that
// attenuates a parent capability into a narrower child.
//
// # Handles
//
// A Biscuit token is several hundred base64 characters, which language
// models copy unreliably. The gateway therefore hands agents a short handle
// ("cap_" + 128 random bits) that refers to a token held in gateway memory.
// A handle is exactly as powerful as the token it names — it is a bearer
// reference, valid only at this gateway — and carries no identity. Whoever
// presents it gets the scope of the underlying token, nothing more.
package delegation

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
)

// HandlePrefix marks a capability reference as a gateway handle.
const HandlePrefix = "cap_"

// handleGrace is how long a handle keeps resolving after its token expired.
const handleGrace = 10 * time.Minute

// Store maps handles to serialized capabilities. Safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	entries map[string]entry
	max     int
	now     func() time.Time
}

type entry struct {
	token   []byte
	expires time.Time
	// scope is the scope the GATEWAY itself granted (a validated delegation
	// request or a human-approved mission). It is a trusted server-side record
	// kept separately from the token bytes: nothing parsed out of a token can
	// populate it. hasScope is false for entries the gateway never granted a
	// scope for (for example an administrator-provided root file).
	scope    policy.Scope
	hasScope bool
}

// NewStore returns a store holding at most max live handles.
func NewStore(max int, now func() time.Time) *Store {
	if max <= 0 {
		max = 1024
	}
	if now == nil {
		now = time.Now
	}
	return &Store{entries: map[string]entry{}, max: max, now: now}
}

// Put stores a token and returns a fresh handle that stops resolving at
// expires. The token's own expiry check remains authoritative; the store
// expiry only bounds memory.
func (s *Store) Put(token []byte, expires time.Time) (string, error) {
	return s.put(token, expires, policy.Scope{}, false)
}

// PutWithScope is Put plus the trusted scope the gateway granted for this
// token. The scope is used only for operator-facing diagnostics (see
// ScopeOf); it never influences authorization, which is decided solely by
// verifying the token.
func (s *Store) PutWithScope(token []byte, expires time.Time, scope policy.Scope) (string, error) {
	return s.put(token, expires, cloneScope(scope), true)
}

func (s *Store) put(token []byte, expires time.Time, scope policy.Scope, hasScope bool) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	handle := HandlePrefix + hex.EncodeToString(raw[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for h, e := range s.entries {
		if !e.expires.After(now) {
			delete(s.entries, h)
		}
	}
	if len(s.entries) >= s.max {
		return "", errors.New("capability store is full")
	}
	s.entries[handle] = entry{token: append([]byte(nil), token...), expires: expires, scope: scope, hasScope: hasScope}
	return handle, nil
}

// ScopeOf returns the trusted scope recorded when the handle was stored. It
// reports false for raw tokens (which carry no gateway-recorded scope), for
// unknown or expired handles, and for handles stored without a scope.
func (s *Store) ScopeOf(ref string) (policy.Scope, bool) {
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, HandlePrefix) {
		return policy.Scope{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[ref]
	if !ok || !e.hasScope || !e.expires.After(s.now()) {
		return policy.Scope{}, false
	}
	return cloneScope(e.scope), true
}

func cloneScope(sc policy.Scope) policy.Scope {
	out := sc
	out.Networks = append([]netip.Prefix(nil), sc.Networks...)
	out.Ports = append([]uint16(nil), sc.Ports...)
	out.Artifacts = append([]string(nil), sc.Artifacts...)
	if sc.MaxDelegationDepth != nil {
		d := *sc.MaxDelegationDepth
		out.MaxDelegationDepth = &d
	}
	return out
}

// Resolve turns a capability reference into token bytes. A reference is
// either a handle from this store or a base64url-encoded Biscuit token.
// Resolving proves nothing: the caller must still verify the token.
func (s *Store) Resolve(ref string) (token []byte, kind string, err error) {
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, HandlePrefix) {
		token, err = auth.Decode(ref)
		return token, "token", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[ref]
	if !ok || !e.expires.After(s.now()) {
		delete(s.entries, ref)
		return nil, "handle", &auth.Error{Kind: auth.KindInvalid, Detail: "unknown or expired capability handle"}
	}
	return append([]byte(nil), e.token...), "handle", nil
}

// ExpiresOf returns the stored expiration time for a handle, if known.
func (s *Store) ExpiresOf(ref string) (time.Time, bool) {
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, HandlePrefix) {
		return time.Time{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[ref]
	if !ok || !e.expires.After(s.now()) {
		return time.Time{}, false
	}
	return e.expires, true
}

// Request is what the orchestrator asks for: a narrower scope.
type Request struct {
	Parent    string   // capability reference (handle or token)
	Targets   []string // IP addresses or CIDR prefixes
	Ports     []int64
	Artifacts []string
	TTL       time.Duration
}

// Result is a freshly delegated capability.
type Result struct {
	Handle    string
	ExpiresAt time.Time
	Scope     policy.Scope
	Parent    auth.Info
	Child     auth.Info
}

// ErrBadRequest marks a delegation request that is malformed (as opposed to
// one that is well-formed but exceeds the parent's scope).
var ErrBadRequest = errors.New("malformed delegation request")

// Service performs delegation. It holds the issuer's PUBLIC key only (via
// the verifier): children are produced by Biscuit offline attenuation.
type Service struct {
	Verifier *auth.Verifier
	Store    *Store
	// MaxTTL caps the lifetime of delegated capabilities.
	MaxTTL time.Duration
	// TaskCapabilityFile is where the administrator placed the root
	// capability for the current task (may be empty).
	TaskCapabilityFile string
	Now                func() time.Time

	mu         sync.Mutex
	taskID     string
	taskHandle string
	// delegated lists the handles produced by Delegate (children, delegation
	// depth >= 1) in creation order, oldest first. Root/mission handles are
	// never added. Bounded by maxDelegatedTracked.
	delegated []string
}

// maxDelegatedTracked bounds the creation-order list of delegated handles.
const maxDelegatedTracked = 256

// NewestDelegated returns the handle of the most recently delegated child
// capability, provided its handle is still held by the store (handles outlive
// their token's expiry by handleGrace so that a late call is audited as
// expired rather than as unknown).
//
// It deliberately considers ONLY the newest child. If that child's handle is
// gone it reports false instead of falling back to an older child: an older
// grant may be wider than the one the orchestrator most recently intended.
// Revocation and token expiry are not checked here; the caller must run the
// normal authorization pipeline on the returned handle. Root, mission and
// administrator handles are never returned.
func (s *Service) NewestDelegated() (string, bool) {
	s.mu.Lock()
	if len(s.delegated) == 0 {
		s.mu.Unlock()
		return "", false
	}
	h := s.delegated[len(s.delegated)-1]
	s.mu.Unlock()
	if _, ok := s.Store.ExpiresOf(h); !ok {
		return "", false
	}
	return h, true
}

func (s *Service) trackDelegated(handle string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delegated = append(s.delegated, handle)
	if n := len(s.delegated); n > maxDelegatedTracked {
		s.delegated = append([]string(nil), s.delegated[n-maxDelegatedTracked:]...)
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Delegate validates that the requested scope is a subset of the parent's,
// appends a Biscuit attenuation block, and returns a handle to the child.
func (s *Service) Delegate(req Request) (Result, error) {
	now := s.now()
	maxTTL := s.MaxTTL
	if maxTTL <= 0 {
		maxTTL = 5 * time.Minute
	}
	if req.TTL <= 0 {
		req.TTL = maxTTL
		if parentExp, ok := s.Store.ExpiresOf(req.Parent); ok {
			if rem := parentExp.Sub(now) - time.Second; rem > 0 && rem < req.TTL {
				req.TTL = rem
			}
		}
	}
	if req.TTL > maxTTL {
		return Result{}, &auth.Error{Kind: auth.KindScope,
			Detail: fmt.Sprintf("requested lifetime exceeds the %s limit for delegated capabilities", maxTTL)}
	}
	scope := policy.Scope{Artifacts: req.Artifacts, NotAfter: now.Add(req.TTL)}
	for _, t := range req.Targets {
		p, err := policy.ParseNetwork(t)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrBadRequest, err)
		}
		scope.Networks = append(scope.Networks, p)
	}
	if len(req.Ports) > 0 {
		ports, err := policy.ValidatePorts(req.Ports)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrBadRequest, err)
		}
		scope.Ports = ports
	}
	scope, err := scope.Normalize()
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}

	parent, _, err := s.Store.Resolve(req.Parent)
	if err != nil {
		return Result{}, err
	}
	parentInfo, err := s.Verifier.ValidateSubset(parent, scope, now)
	if err != nil {
		return Result{Parent: parentInfo}, err
	}
	child, err := auth.Attenuate(parent, scope)
	if err != nil {
		return Result{Parent: parentInfo}, err
	}
	childInfo, err := s.Verifier.Inspect(child)
	if err != nil {
		return Result{Parent: parentInfo}, err
	}
	// The handle outlives the token slightly so that a late call is refused
	// by the token's own expiry check (and audited as expired) rather than
	// by the handle silently disappearing.
	handle, err := s.Store.PutWithScope(child, scope.NotAfter.Add(handleGrace), scope)
	if err != nil {
		return Result{Parent: parentInfo}, err
	}
	s.trackDelegated(handle)
	return Result{Handle: handle, ExpiresAt: scope.NotAfter, Scope: scope, Parent: parentInfo, Child: childInfo}, nil
}

// TaskCapability loads the administrator-issued root capability for the
// current task, verifies its signature, and returns a handle to it. The file
// is re-read on every call so the administrator can re-issue without
// restarting the gateway; an unchanged capability keeps its handle.
func (s *Service) TaskCapability() (string, auth.Info, error) {
	if s.TaskCapabilityFile == "" {
		return "", auth.Info{}, errors.New("no task capability has been provisioned for this gateway")
	}
	raw, err := os.ReadFile(s.TaskCapabilityFile)
	if err != nil {
		return "", auth.Info{}, errors.New("no task capability has been provisioned for this gateway")
	}
	token, err := auth.Decode(string(raw))
	if err != nil {
		return "", auth.Info{}, err
	}
	info, err := s.Verifier.Inspect(token)
	if err != nil {
		return "", auth.Info{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taskID == info.ID {
		if _, _, err := s.Store.Resolve(s.taskHandle); err == nil {
			return s.taskHandle, info, nil
		}
	}
	handle, err := s.Store.Put(token, s.now().Add(time.Hour))
	if err != nil {
		return "", info, err
	}
	s.taskID, s.taskHandle = info.ID, handle
	return handle, info, nil
}
