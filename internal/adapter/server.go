// Package adapter connects trusted host sessions to the gateway. It never
// receives operator credentials or chooses credentials supplied in tool args.
package adapter

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/strictjson"
)

const sessionTTL = 24 * time.Hour

type server struct {
	ctx           context.Context
	gateway       *firewall.Gateway
	broker        *broker.Broker
	client        *approval.Client
	events        timeline
	agentCeilings *approval.AgentCeilings

	// mu guards registration, mission transitions and proposal indexes.
	// Never hold it over a network call or while waiting for a decision.
	mu        sync.Mutex
	hosts     map[string]*member
	members   map[string]*member
	contexts  map[string]*mission
	proposals map[string]*proposal
	open      map[proposalKey]*proposal
}

type member struct {
	id, hostID, parentID, title, role, agent string
	mission                                  *mission
}

type mission struct {
	id, root   string
	paused     bool
	ended      bool
	sessions   []*member
	ttlSeconds int
	current    broker.GrantView
	grants     []broker.GrantView
}

type object = map[string]any

func respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	respond(w, status, object{"error": object{"code": code, "message": msg}})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, strictjson.MaxBytes+1))
	if err != nil || strictjson.Decode(raw, dst) != nil {
		fail(w, 400, "invalid_request", "Expected a valid JSON object with only the documented fields.")
		return false
	}
	return true
}

// New creates an authenticated handler. ctx bounds service-side waits, which
// must survive individual HTTP long-polls but stop at gateway shutdown.
func New(ctx context.Context, g *firewall.Gateway, secret string) (http.Handler, error) {
	return NewWithAgentCeilings(ctx, g, secret, nil)
}

// NewWithAgentCeilings applies administrator grant limits to child sessions.
func NewWithAgentCeilings(ctx context.Context, g *firewall.Gateway, secret string, ceilings *approval.AgentCeilings) (http.Handler, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" || g == nil || ctx == nil {
		return nil, errors.New("adapter requires a gateway, lifecycle context and bearer secret")
	}
	b, client := g.HostServices()
	if b == nil {
		return nil, errors.New("adapter requires a session broker")
	}
	s := &server{ctx: ctx, gateway: g, broker: b, client: client, agentCeilings: ceilings,
		hosts: map[string]*member{}, members: map[string]*member{}, contexts: map[string]*mission{},
		proposals: map[string]*proposal{}, open: map[proposalKey]*proposal{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /adapter/v1/sessions", s.register)
	mux.HandleFunc("POST /adapter/v1/sessions/close", s.authenticated(s.close))
	mux.HandleFunc("POST /adapter/v1/call", s.authenticated(s.call))
	mux.HandleFunc("GET /adapter/v1/tools", s.tools)
	mux.HandleFunc("GET /adapter/v1/proposals/{id}", s.proposal)
	mux.HandleFunc("POST /adapter/v1/proposals/{id}/cancel", s.authenticated(s.cancelProposal))
	mux.HandleFunc("POST /adapter/v1/pause", s.pause)
	mux.HandleFunc("POST /adapter/v1/resume", s.pause)
	mux.HandleFunc("GET /adapter/v1/state", s.state)
	mux.HandleFunc("GET /adapter/v1/events", s.serveEvents)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fail(w, 404, "not_found", "Unknown adapter endpoint.") })
	want := []byte("Bearer " + secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, 401, "unauthorized", "Adapter authentication required.")
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func (s *server) authenticated(next func(http.ResponseWriter, *http.Request, session.Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		caller, err := s.broker.Sessions.Authenticate(r.Header.Get(firewall.HeaderSessionToken))
		s.mu.Lock()
		_, known := s.members[caller.ID]
		s.mu.Unlock()
		if err != nil || !known || len(r.Header.Values(firewall.HeaderSessionToken)) != 1 {
			fail(w, 401, "invalid_session", "A current host session token is required.")
			return
		}
		next(w, r, caller)
	}
}

type registration struct {
	Host   string `json:"host"`
	ID     string `json:"host_session_id"`
	Parent string `json:"parent_host_session_id,omitempty"`
	Title  string `json:"title,omitempty"`
	Agent  string `json:"agent,omitempty"`
}

var errAgentChanged = errors.New("child session agent changed")

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	var in registration
	if !decode(w, r, &in) {
		return
	}
	if in.Host != "opencode" || strings.TrimSpace(in.ID) == "" || in.ID == in.Parent {
		fail(w, 400, "invalid_session", "A distinct OpenCode session identifier is required.")
		return
	}
	s.mu.Lock()
	m, token, err := s.registerLocked(in)
	if err != nil {
		s.mu.Unlock()
		if errors.Is(err, errAgentChanged) {
			fail(w, 409, "unknown_agent", "The agent identity does not match this child session.")
		} else {
			fail(w, 409, "registration_failed", "The session or its parent is unavailable or the parent changed.")
		}
		return
	}
	out := object{"session_id": m.id, "session_token": token, "context_id": m.mission.id, "role": m.role}
	s.mu.Unlock()
	respond(w, 200, out)
}

func (s *server) registerLocked(in registration) (*member, string, error) {
	reg := s.broker.Sessions
	parentID := ""
	var tree *mission
	if in.Parent != "" {
		parent := s.hosts[in.Parent]
		if parent == nil {
			return nil, "", session.ErrUnknownSession
		}
		if _, err := reg.Get(parent.id); err != nil {
			return nil, "", err
		}
		if ids, err := reg.SessionChain(parent.id); err != nil || len(ids) >= session.MaxChainLength {
			return nil, "", session.ErrUnknownSession
		}
		parentID, tree = parent.id, parent.mission
	}
	if current := s.hosts[in.ID]; current != nil {
		if current.parentID != parentID {
			return nil, "", session.ErrUnknownSession
		}
		if s.agentCeilings != nil && parentID != "" && current.agent != "" && in.Agent != current.agent {
			return nil, "", errAgentChanged
		}
		token, err := reg.RotateToken(current.id)
		if err == nil {
			current.agent = in.Agent
			if in.Title != "" {
				current.title = in.Title
			}
		}
		return current, token, err
	}
	var sess session.Session
	var token string
	var err error
	ref := session.HostRefPrefix + in.ID
	if tree == nil {
		sess, token, err = reg.CreateRoot("", ref, sessionTTL)
		if err == nil {
			tree = &mission{id: sess.ContextID, root: sess.ID}
			s.contexts[tree.id] = tree
		}
	} else {
		sess, token, err = reg.CreateChild(parentID, ref, sessionTTL)
	}
	if err != nil {
		return nil, "", err
	}
	m := &member{id: sess.ID, hostID: in.ID, parentID: parentID, role: sess.Role, title: in.Title, agent: in.Agent, mission: tree}
	tree.sessions = append(tree.sessions, m)
	s.hosts[in.ID], s.members[m.id] = m, m
	s.events.add(tree.id, m.id, "session", "Session registered.", object{"role": m.role})
	return m, token, nil
}

func (s *server) close(w http.ResponseWriter, r *http.Request, caller session.Session) {
	if r.ContentLength != 0 && !decode(w, r, &struct{}{}) {
		return
	}
	s.mu.Lock()
	current, err := s.broker.Sessions.Authenticate(r.Header.Get(firewall.HeaderSessionToken))
	if err == nil {
		err = s.broker.Sessions.Close(current.ID)
	}
	s.mu.Unlock()
	if err != nil {
		fail(w, 409, "close_failed", "Could not close this session.")
		return
	}
	s.events.add(caller.ContextID, caller.ID, "closed", "Session and its helpers closed.", object{})
	respond(w, 200, object{"ok": true})
}

func (s *server) tools(w http.ResponseWriter, r *http.Request) {
	tools, err := s.gateway.ProtectedTools(r.Context())
	if err != nil {
		fail(w, 502, "contract_unavailable", "Could not verify the protected tool catalog.")
		return
	}
	respond(w, 200, object{"tools": tools})
}

func (s *server) pause(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ContextID string `json:"context_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	s.mu.Lock()
	tree := s.contexts[in.ContextID]
	if tree == nil {
		s.mu.Unlock()
		fail(w, 404, "unknown_context", "Unknown context.")
		return
	}
	tree.paused = r.URL.Path == "/adapter/v1/pause"
	if tree.paused {
		s.events.add(tree.id, "", "paused", "Mission paused.", object{})
	} else {
		s.events.add(tree.id, "", "resumed", "Mission resumed.", object{})
	}
	s.mu.Unlock()
	respond(w, 200, object{"ok": true})
}
