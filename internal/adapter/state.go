package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/session"
)

type grantState struct {
	broker.GrantView
	Display scope  `json:"display"`
	Status  string `json:"status"`
}

func (s *server) grantStatus(g broker.GrantView) string {
	if !s.broker.Now().Before(g.ExpiresAt) {
		return "expired"
	}
	err := s.broker.CheckGrant(g.GrantID)
	switch {
	case err == nil:
		return "active"
	case errors.Is(err, session.ErrSessionClosed):
		return "closed"
	case errors.Is(err, session.ErrSessionExpired), errors.Is(err, broker.ErrGrantExpired):
		return "expired"
	case errors.Is(err, broker.ErrGrantRevoked), errors.Is(err, session.ErrSessionRevoked):
		return "revoked"
	default:
		return "unavailable"
	}
}

// Only a mission deadline can reopen approval. In particular, an expired
// session is not a reason to discard the current root. Check revocation even
// after the broker has purged the expired credential.
func (s *server) missionStatusLocked(tree *mission) string {
	g := tree.current
	if g.GrantID == "" {
		return ""
	}
	status := s.grantStatus(g)
	if status == "expired" && !s.broker.Now().Before(g.ExpiresAt) {
		revoked, _, err := s.broker.Revocation.Check([]string{g.RootRevocationID}, tree.root, tree.id)
		if err != nil {
			return "revocation_unavailable"
		}
		if revoked {
			status = "revoked"
		} else {
			s.retireProposalsLocked(tree)
			tree.current = broker.GrantView{}
			tree.ttlSeconds = 0
		}
	}
	if !tree.ended && (status == "expired" || status == "revoked") {
		tree.ended = true
		s.events.add(tree.id, tree.root, status, "Mission "+status+".", object{"grant_id": g.GrantID})
	}
	if tree.current.GrantID == "" {
		return ""
	}
	return status
}

func (s *server) state(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	contexts := make([]object, 0, len(s.contexts))
	for _, tree := range s.contexts {
		currentStatus := s.missionStatusLocked(tree)
		sessions := []object{}
		grants := []grantState{}
		pending := []proposalView{}
		for _, m := range tree.sessions {
			sess, err := s.broker.Sessions.Get(m.id)
			status := sess.Status
			if errors.Is(err, session.ErrSessionExpired) || errors.Is(err, session.ErrUnknownSession) {
				status = "expired"
			}
			sessions = append(sessions, object{"session_id": m.id, "host_session_id": m.hostID, "parent_session_id": m.parentID, "title": m.title, "role": m.role, "status": status})
		}
		for _, g := range tree.grants {
			status := currentStatus
			if g.GrantID != tree.current.GrantID {
				status = s.grantStatus(g)
			}
			grants = append(grants, grantState{g, s.display(g.Scope), status})
		}
		for _, p := range s.open {
			if p.view.ContextID == tree.id && p.view.ID != "" && p.view.Status == "pending" {
				pending = append(pending, p.view)
			}
		}
		contexts = append(contexts, object{"context_id": tree.id, "paused": tree.paused, "root_session": tree.root, "sessions": sessions, "grants": grants, "pending": pending})
	}
	s.mu.Unlock()
	respond(w, 200, object{"contexts": contexts})
}

type event struct {
	Time      time.Time `json:"t"`
	Kind      string    `json:"kind"`
	ContextID string    `json:"context_id"`
	SessionID string    `json:"session_id,omitempty"`
	Summary   string    `json:"summary"`
	Detail    object    `json:"detail"`
}

type timeline struct {
	mu        sync.Mutex
	history   []event
	listeners map[chan event]bool
}

func (t *timeline) add(contextID, sessionID, kind, summary string, detail object) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ev := event{time.Now().UTC(), kind, contextID, sessionID, summary, detail}
	t.history = append(t.history, ev)
	if len(t.history) > 1000 {
		t.history = t.history[1:]
	}
	for ch := range t.listeners {
		select {
		case ch <- ev:
		default:
			// Disconnect slow subscribers. They can recover via history.
			delete(t.listeners, ch)
			close(ch)
		}
	}
}

// Revocations may originate in a separate approval process. Observe them
// on timeline reads and while streaming, without ever resolving a token.
func (s *server) observeMissions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, tree := range s.contexts {
		if tree.current.GrantID == "" || tree.ended {
			continue
		}
		s.missionStatusLocked(tree)
	}
}

func (s *server) serveEvents(w http.ResponseWriter, r *http.Request) {
	t := &s.events
	s.observeMissions()
	if q := r.URL.Query(); q.Has("history") {
		n, err := strconv.Atoi(q.Get("history"))
		if err != nil || n < 0 {
			fail(w, 400, "invalid_history", "History must be a nonnegative count.")
			return
		}
		t.mu.Lock()
		events := append([]event{}, t.history[max(0, len(t.history)-n):]...)
		t.mu.Unlock()
		respond(w, 200, object{"events": events})
		return
	}
	ch := make(chan event, 32)
	t.mu.Lock()
	if t.listeners == nil {
		t.listeners = map[chan event]bool{}
	}
	t.listeners[ch] = true
	t.mu.Unlock()
	defer func() { t.mu.Lock(); delete(t.listeners, ch); t.mu.Unlock() }()
	w.Header().Set("Content-Type", "text/event-stream")
	rc := http.NewResponseController(w)
	observe := time.NewTicker(time.Second)
	defer observe.Stop()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if rc.Flush() != nil {
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-observe.C:
			s.observeMissions()
		case <-r.Context().Done():
			return
		case <-tick.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
		case ev, ok := <-ch:
			if !ok {
				return
			}
			data, _ := json.Marshal(ev)
			if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
				return
			}
		}
	}
}
