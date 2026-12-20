package approval

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/strictjson"
)

const (
	operatorCookieName  = "scopelock_op_session"
	maxAPIBodyBytes     = 64 * 1024
	maxLoginBodyBytes   = 4 * 1024
	maxOperatorSessions = 32
	maxPINFailures      = 5
	magicTokenTTL       = 2 * time.Minute
)

// ServerConfig configures the independently authenticated local approval HTTP
// server and interactive operator UI.
type ServerConfig struct {
	Service *Service
	// PublicBaseURL is the loopback URL displayed in notifications and
	// gateway responses, e.g. "http://127.0.0.1:8095".
	PublicBaseURL string
	// GatewaySecret authenticates scopelock-gateway on /api/v1/proposals*.
	// It CANNOT approve proposals or access /operator/*.
	GatewaySecret string
	// OperatorSecret authenticates the human operator on /login and /operator/*.
	// It MUST NEVER be shared with OpenCode or scopelock-gateway.
	OperatorSecret string
	// HostUISecret optionally authenticates the trusted native approval UI.
	HostUISecret string
	// OperatorPIN is an optional shorter out-of-band passcode printed only in
	// the approval terminal so a human can sign in conveniently.
	OperatorPIN string
	// AuditLogPath and ExecLogPath optionally point to the gateway audit log
	// and independent backend execution log so the Mission Control dashboard
	// renders a live plain-English correlated activity timeline.
	AuditLogPath string
	ExecLogPath  string
	// Registry is the signed registry manifest already trusted at startup.
	// When set, GET /operator/tools serves a read-only view of its tools
	// without reading unsigned files or adding a second trust path.
	Registry *registry.Manifest
	// DisabledDir optionally points to the gateway's runtime drift marker
	// directory (state/disabled) so runtime-drifted tools are shown as drifted.
	DisabledDir string
}

// HTTPServer exposes the gateway proposal API and the human operator approval UI.
type HTTPServer struct {
	svc            *Service
	baseURL        string
	gatewaySecret  string
	operatorSecret string
	hostUISecret   string
	operatorPIN    string
	auditLogPath   string
	execLogPath    string
	registry       *registry.Manifest
	disabledDir    string

	mu             sync.Mutex
	sessions       map[string]time.Time
	magicToken     string
	magicExpiresAt time.Time
	pinFailCount   int
}

// NewHTTPServer validates cfg and constructs the approval HTTP server.
func NewHTTPServer(cfg ServerConfig) (*HTTPServer, error) {
	cfg.GatewaySecret = strings.TrimSpace(cfg.GatewaySecret)
	cfg.OperatorSecret = strings.TrimSpace(cfg.OperatorSecret)
	cfg.HostUISecret = strings.TrimSpace(cfg.HostUISecret)
	switch {
	case cfg.HostUISecret != "" && (cfg.HostUISecret == cfg.GatewaySecret || cfg.HostUISecret == cfg.OperatorSecret || cfg.HostUISecret == strings.TrimSpace(cfg.OperatorPIN)):
		return nil, errors.New("approval server: host UI secret must be distinct")
	case cfg.Service == nil:
		return nil, errors.New("approval server: service is required")
	case cfg.GatewaySecret == "":
		return nil, errors.New("approval server: gateway secret is required")
	case cfg.OperatorSecret == "":
		return nil, errors.New("approval server: operator secret is required")
	case subtle.ConstantTimeCompare([]byte(cfg.GatewaySecret), []byte(cfg.OperatorSecret)) == 1:
		return nil, errors.New("approval server: gateway secret and operator secret must be distinct")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8095"
	}
	var mb [32]byte
	if _, err := rand.Read(mb[:]); err != nil {
		return nil, err
	}
	return &HTTPServer{
		svc:            cfg.Service,
		baseURL:        baseURL,
		gatewaySecret:  cfg.GatewaySecret,
		operatorSecret: cfg.OperatorSecret,
		hostUISecret:   cfg.HostUISecret,
		operatorPIN:    strings.TrimSpace(cfg.OperatorPIN),
		auditLogPath:   strings.TrimSpace(cfg.AuditLogPath),
		execLogPath:    strings.TrimSpace(cfg.ExecLogPath),
		registry:       cfg.Registry,
		disabledDir:    strings.TrimSpace(cfg.DisabledDir),
		sessions:       map[string]time.Time{},
		magicToken:     hex.EncodeToString(mb[:]),
		magicExpiresAt: time.Now().Add(magicTokenTTL),
	}, nil
}

// MagicLoginURL returns a single-use out-of-band auto-login URL that opens
// the unlocked Mission Control dashboard without requiring manual PIN entry.
// The token is consumed immediately on first use and stripped via redirect.
func (s *HTTPServer) MagicLoginURL() string {
	s.mu.Lock()
	tok := s.magicToken
	s.mu.Unlock()
	if tok == "" {
		return s.baseURL + "/"
	}
	return s.baseURL + "/auth?token=" + tok
}

// Handler returns the http.Handler with strict CSRF/origin protection,
// security headers, and separated gateway vs. operator auth planes.
func (s *HTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()

	// Health check (no sensitive data).
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	// Gateway-only API (submit, wait/consume, withdraw, active mission). Cannot approve.
	mux.Handle("POST /api/v1/proposals", s.requireGateway(http.HandlerFunc(s.handleSubmit)))
	mux.Handle("POST /api/v1/proposals/{id}/wait", s.requireGateway(http.HandlerFunc(s.handleWait)))
	mux.Handle("POST /api/v1/proposals/{id}/withdraw", s.requireGateway(http.HandlerFunc(s.handleWithdraw)))
	mux.Handle("GET /api/v1/active-mission", s.requireGateway(http.HandlerFunc(s.handleActiveMission)))

	// Human operator login, one-time magic auto-login, & Mission Control UI.
	mux.HandleFunc("GET /auth", s.handleMagicAuth)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /", s.handleDashboard)

	// Human operator JSON endpoints (authenticated via session cookie OR Bearer OperatorSecret).
	mux.Handle("GET /operator/proposals", s.operatorOrHostUI(http.HandlerFunc(s.handleOperatorList)))
	mux.Handle("GET /operator/activity", s.operatorOrHostUI(http.HandlerFunc(s.handleOperatorActivity)))
	mux.Handle("GET /operator/tools", s.operatorOrHostUI(http.HandlerFunc(s.handleOperatorTools)))
	mux.Handle("POST /operator/mission", s.requireOperator(http.HandlerFunc(s.handleOperatorMission)))
	mux.Handle("POST /operator/decide", s.operatorOrHostUI(http.HandlerFunc(s.handleOperatorDecide)))
	mux.Handle("POST /operator/revoke", s.operatorOrHostUI(http.HandlerFunc(s.handleOperatorRevoke)))
	mux.Handle("POST /operator/magic-link", s.requireOperator(http.HandlerFunc(s.handleOperatorMagicLink)))

	cop := http.NewCrossOriginProtection()
	return withLoopbackHostCheck(withSecurityHeaders(cop.Handler(mux)))
}

// withLoopbackHostCheck rejects non-loopback HTTP Host headers to mitigate
// browser DNS-rebinding attacks against loopback-bound services.
func withLoopbackHostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if h, _, ok := strings.Cut(host, ":"); ok && !strings.HasPrefix(host, "[") {
			host = h
		} else if strings.HasPrefix(host, "[") {
			if end := strings.Index(host, "]"); end > 0 {
				host = host[1:end]
			}
		}
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *HTTPServer) requireGateway(next http.Handler) http.Handler {
	want := []byte("Bearer " + s.gatewaySecret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSONError(w, http.StatusUnauthorized, "UNAUTHORIZED", "gateway bearer authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *HTTPServer) isOperatorAuthenticated(r *http.Request) bool {
	authHdr := r.Header.Get("Authorization")
	if authHdr != "" {
		want := []byte("Bearer " + s.operatorSecret)
		if subtle.ConstantTimeCompare([]byte(authHdr), want) == 1 {
			return true
		}
	}
	c, err := r.Cookie(operatorCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, c.Value)
		return false
	}
	return true
}

func (s *HTTPServer) requireOperator(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isOperatorAuthenticated(r) {
			writeJSONError(w, http.StatusUnauthorized, "OPERATOR_AUTH_REQUIRED", "operator authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Only the explicitly registered routes accept the native UI bearer.
// It is never accepted for a browser login, magic link or direct mission.
func (s *HTTPServer) operatorOrHostUI(next http.Handler) http.Handler {
	operator := s.requireOperator(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isHostUI(r) {
			operator.ServeHTTP(w, r)
			return
		}
		// Writes are audited after decoding, before changing authority.
		if r.Method == http.MethodGet && !s.auditHostUI(w, r, nil) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *HTTPServer) isHostUI(r *http.Request) bool {
	return s.hostUISecret != "" && (r.Method == http.MethodPost || r.Method == http.MethodGet) &&
		len(r.Header.Values("Authorization")) == 1 &&
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.hostUISecret)) == 1
}

func (s *HTTPServer) writeAuditEvent(ev audit.Event) error {
	if s.auditLogPath == "" {
		line, _ := json.Marshal(ev)
		log.Print(string(line))
		return nil
	}
	f, err := os.OpenFile(s.auditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = audit.NewJSONSink(f).Record(ev)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// Record the authenticated action, never the credential, raw body or user text.
func (s *HTTPServer) auditHostUI(w http.ResponseWriter, r *http.Request, params map[string]any) bool {
	id, err := randomID("ui_")
	if err != nil {
		writeJSONError(w, 500, "AUDIT_UNAVAILABLE", "could not create audit record")
		return false
	}
	ev := audit.Event{Principal: "host-ui", RequestID: id, Time: s.svc.now().UTC(), Endpoint: r.URL.Path,
		Tool: strings.TrimPrefix(r.URL.Path, "/operator/"), Params: params, Category: "HOST_UI_ACCESS", Outcome: audit.Allow}
	if err := s.writeAuditEvent(ev); err != nil {
		writeJSONError(w, 500, "AUDIT_UNAVAILABLE", "could not record native UI access")
		return false
	}
	return true
}

func (s *HTTPServer) verifyOperatorCredential(cred string) (ok bool, lockedOut bool) {
	cred = strings.TrimSpace(cred)
	if cred == "" {
		return false, false
	}
	if subtle.ConstantTimeCompare([]byte(cred), []byte(s.operatorSecret)) == 1 {
		return true, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.operatorPIN != "" && subtle.ConstantTimeCompare([]byte(cred), []byte(s.operatorPIN)) == 1 {
		s.pinFailCount = 0
		return true, false
	}
	if s.operatorPIN != "" {
		s.pinFailCount++
		if s.pinFailCount >= maxPINFailures {
			// Permanently disable the short PIN after repeated failures; the
			// 256-bit OperatorSecret remains usable as fallback.
			s.operatorPIN = ""
			return false, true
		}
	}
	return false, false
}

func (s *HTTPServer) handleSubmit(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "failed to read request body")
		return
	}
	if len(body) > maxAPIBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "proposal body exceeds size limit")
		return
	}
	var in ProposalInput
	if err := strictjson.Decode(body, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_PROPOSAL", err.Error())
		return
	}

	prop, err := s.svc.Submit(in)
	if err != nil {
		switch {
		case errors.Is(err, ErrExceedsCeiling):
			writeJSONError(w, http.StatusForbidden, "APPROVAL_CEILING_EXCEEDED", err.Error())
		case errors.Is(err, ErrQueueFull):
			writeJSONError(w, http.StatusTooManyRequests, "APPROVAL_QUEUE_FULL", err.Error())
		default:
			writeJSONError(w, http.StatusBadRequest, "INVALID_PROPOSAL", err.Error())
		}
		return
	}

	writeJSON(w, http.StatusCreated, SubmitResponse{
		Proposal:    prop,
		ApprovalURL: s.baseURL + "/#" + prop.ID,
	})
}

func (s *HTTPServer) handleWait(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "proposal id is required")
		return
	}
	grant, prop, err := s.svc.WaitAndConsume(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "PROPOSAL_NOT_FOUND", err.Error())
		case errors.Is(err, ErrAlreadyConsumed):
			writeJSONError(w, http.StatusConflict, "APPROVAL_REPLAY_REJECTED", err.Error())
		case errors.Is(err, ErrScopeTampered):
			writeJSONError(w, http.StatusInternalServerError, "APPROVAL_INTEGRITY_ERROR", err.Error())
		case errors.Is(err, ErrDenied):
			writeJSON(w, http.StatusOK, WaitResponse{
				Status:   StatusDenied,
				Reason:   prop.DecisionReason,
				Proposal: prop,
			})
		case errors.Is(err, ErrCancelled):
			writeJSON(w, http.StatusOK, WaitResponse{
				Status:   StatusCancelled,
				Reason:   prop.DecisionReason,
				Proposal: prop,
			})
		case errors.Is(err, ErrExpired):
			writeJSON(w, http.StatusOK, WaitResponse{
				Status:   StatusExpired,
				Reason:   prop.DecisionReason,
				Proposal: prop,
			})
		default:
			writeJSONError(w, http.StatusGatewayTimeout, "APPROVAL_WAIT_CANCELLED", err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, WaitResponse{
		Status:   StatusApproved,
		Proposal: prop,
		Grant:    &grant,
	})
}

type withdrawRequest struct {
	Reason string `json:"reason,omitempty"`
}

func (s *HTTPServer) handleWithdraw(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "proposal id is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "failed to read request body")
		return
	}
	if len(body) > maxAPIBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "withdraw body exceeds size limit")
		return
	}
	var req withdrawRequest
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := strictjson.Decode(body, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
			return
		}
	}
	prop, changed, err := s.svc.withdraw(id, req.Reason)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "PROPOSAL_NOT_FOUND", err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "WITHDRAW_FAILED", err.Error())
		return
	}
	if changed {
		reqID, rerr := randomID("wd_")
		if rerr != nil {
			writeJSONError(w, http.StatusInternalServerError, "AUDIT_UNAVAILABLE", "could not create audit record")
			return
		}
		ev := audit.Event{
			Principal:    "gateway",
			RequestID:    reqID,
			Time:         s.svc.now().UTC(),
			Endpoint:     "/api/v1/proposals/withdraw",
			Tool:         "withdraw_proposal",
			Category:     audit.ApprovalCancelled,
			Outcome:      audit.Deny,
			Reason:       prop.DecisionReason,
			ContextID:    prop.ContextID,
			SessionID:    prop.SessionID,
			CapabilityID: prop.CapabilityID,
			Params:       map[string]any{"proposal_id": prop.ID},
			Contract:     audit.Contract{Status: "not_checked"},
		}
		if err := s.writeAuditEvent(ev); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "AUDIT_UNAVAILABLE", "could not record proposal withdrawal")
			return
		}
	}
	writeJSON(w, http.StatusOK, WithdrawResponse{Proposal: prop})
}

func (s *HTTPServer) handleActiveMission(w http.ResponseWriter, r *http.Request) {
	grant, ok := s.svc.ActiveMission()
	if !ok {
		writeJSON(w, http.StatusOK, ActiveMissionResponse{Active: false})
		return
	}
	writeJSON(w, http.StatusOK, ActiveMissionResponse{Active: true, Grant: &grant})
}

// MagicLinkResponse is returned by POST /operator/magic-link.
type MagicLinkResponse struct {
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RenewMagicLogin mints a fresh single-use auto-login token, invalidating any
// previous unused one, and returns its URL and expiry.
func (s *HTTPServer) RenewMagicLogin() (MagicLinkResponse, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return MagicLinkResponse{}, err
	}
	tok := hex.EncodeToString(b[:])
	exp := time.Now().Add(magicTokenTTL)
	s.mu.Lock()
	s.magicToken = tok
	s.magicExpiresAt = exp
	s.mu.Unlock()
	return MagicLinkResponse{URL: s.baseURL + "/auth?token=" + tok, ExpiresAt: exp}, nil
}

// handleOperatorMagicLink lets an already-authenticated operator (e.g. the
// CLI holding secrets/approval.secret) mint a new single-use browser login
// link. It grants nothing the caller does not already have, and fixes the
// lockout where the startup link was used/expired and the PIN was never shown.
func (s *HTTPServer) handleOperatorMagicLink(w http.ResponseWriter, r *http.Request) {
	resp, err := s.RenewMagicLogin()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not mint login link")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *HTTPServer) handleMagicAuth(w http.ResponseWriter, r *http.Request) {
	// If the browser already has a valid operator session cookie, redirect
	// straight to / without consuming the single-use magic token.
	if s.isOperatorAuthenticated(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	if tok == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.mu.Lock()
	valid := s.magicToken != "" &&
		time.Now().Before(s.magicExpiresAt) &&
		subtle.ConstantTimeCompare([]byte(tok), []byte(s.magicToken)) == 1
	if valid {
		// Single-use: consume immediately so browser history / replay cannot reuse it.
		s.magicToken = ""
	}
	s.mu.Unlock()
	if !valid {
		http.Redirect(w, r, "/login?err=magic_used", http.StatusSeeOther)
		return
	}
	if err := s.setOperatorSessionCookie(w); err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *HTTPServer) setOperatorSessionCookie(w http.ResponseWriter) error {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	sid := hex.EncodeToString(b[:])
	now := time.Now()
	s.mu.Lock()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= maxOperatorSessions {
		// Evict earliest-expiring session to keep map bounded.
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range s.sessions {
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey, oldestExp = k, exp
			}
		}
		delete(s.sessions, oldestKey)
	}
	s.sessions[sid] = now.Add(8 * time.Hour)
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     operatorCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   8 * 3600,
	})
	return nil
}

type OperatorMissionView struct {
	Card             Card           `json:"card"`
	Active           bool           `json:"active"`
	CapabilityID     string         `json:"capability_id,omitempty"`
	ContextID        string         `json:"context_id,omitempty"`
	Scope            policy.ScopeV2 `json:"scope,omitempty"`
	RemainingSeconds int            `json:"remaining_seconds,omitempty"`
}

// OperatorListResponse is the JSON body of GET /operator/proposals.
type OperatorListResponse struct {
	CeilingCard   Card                   `json:"ceiling_card"`
	Ceiling       *Ceiling               `json:"ceiling,omitempty"`
	Presets       []MissionPreset        `json:"presets"`
	ActiveMission OperatorMissionView    `json:"active_mission"`
	Proposals     []OperatorProposalView `json:"proposals"`
}

type OperatorProposalView struct {
	Proposal
	Revoked                    bool `json:"revoked"`
	RemainingSeconds           int  `json:"remaining_seconds"`
	CapabilityExpired          bool `json:"capability_expired"`
	CapabilityRemainingSeconds int  `json:"capability_remaining_seconds"`
	IsActiveMission            bool `json:"is_active_mission"`
}

func (s *HTTPServer) handleOperatorList(w http.ResponseWriter, r *http.Request) {
	now := s.svc.now().UTC()
	var mv OperatorMissionView
	var activeCapID string
	if am, ok := s.svc.ActiveMission(); ok {
		rem := int(am.ExpiresAt.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		activeCapID = am.CapabilityID
		mv = OperatorMissionView{
			Card:             RenderCard(policy.ScopeV2{}, am.ApprovedScope, s.svc.profiles),
			Active:           true,
			CapabilityID:     am.CapabilityID,
			ContextID:        am.ContextID,
			Scope:            am.ApprovedScope,
			RemainingSeconds: rem,
		}
	}
	list := s.svc.List()
	views := make([]OperatorProposalView, 0, len(list))
	for _, p := range list {
		rem := 0
		if p.Status == StatusPending {
			if d := int(p.ExpiresAt.Sub(now).Seconds()); d > 0 {
				rem = d
			}
		}
		capRem := 0
		capExp := false
		if p.CapabilityExpiresAt != nil {
			if d := int(p.CapabilityExpiresAt.Sub(now).Seconds()); d > 0 {
				capRem = d
			} else {
				capExp = true
			}
		}
		views = append(views, OperatorProposalView{
			Proposal:                   p,
			Revoked:                    s.svc.IsRevoked(p.CapabilityID, p.ContextID),
			RemainingSeconds:           rem,
			CapabilityExpired:          capExp,
			CapabilityRemainingSeconds: capRem,
			IsActiveMission:            activeCapID != "" && p.CapabilityID == activeCapID,
		})
	}
	ceil := s.svc.Ceiling()
	maximum, _, _, _ := ceil.parsed(s.svc.profiles)
	presets := MissionPresets(ceil)
	if ceil == nil && s.svc.profiles != labpolicy.Profiles() {
		presets = nil
	}
	writeJSON(w, http.StatusOK, OperatorListResponse{
		Ceiling: ceil,
		Presets: presets, CeilingCard: RenderCard(policy.ScopeV2{}, maximum, s.svc.profiles),
		ActiveMission: mv,
		Proposals:     views,
	})
}

func (s *HTTPServer) handleOperatorActivity(w http.ResponseWriter, r *http.Request) {
	items := loadActivity(s.auditLogPath, s.execLogPath, 25, s.svc.profiles)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type missionRequest struct {
	Grants      []policy.Grant `json:"grants,omitempty"`
	Label       string         `json:"label,omitempty"`
	Targets     []string       `json:"targets,omitempty"`
	Ports       []int          `json:"ports,omitempty"`
	ArtifactIDs []string       `json:"artifact_ids,omitempty"`
	TTLSeconds  int            `json:"ttl_seconds,omitempty"`
}

func (s *HTTPServer) handleOperatorMission(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "failed to read body")
		return
	}
	var req missionRequest
	if err := strictjson.Decode(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if req.Grants != nil {
		if req.Targets != nil || req.Ports != nil || req.ArtifactIDs != nil {
			writeJSONError(w, 400, "INVALID_MISSION", "ambiguous grants")
			return
		}
		prop, err := s.svc.Submit(ProposalInput{TaskSummary: req.Label, TTLSeconds: req.TTLSeconds, Grants: req.Grants})
		if err != nil {
			writeJSONError(w, 400, "INVALID_MISSION", err.Error())
			return
		}
		writeJSON(w, 200, prop)
		return
	}
	prop, _, err := s.svc.IssueDirectMission(req.Label, req.Targets, req.Ports, req.ArtifactIDs, req.TTLSeconds)
	if err != nil {
		if errors.Is(err, ErrExceedsCeiling) {
			writeJSONError(w, http.StatusForbidden, "APPROVAL_CEILING_EXCEEDED", err.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, "INVALID_MISSION", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, prop)
}

type decideRequest struct {
	ProposalID string `json:"proposal_id"`
	DecisionInput
}

func (s *HTTPServer) handleOperatorDecide(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIBodyBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "failed to read body")
		return
	}
	var req decideRequest
	if err := strictjson.Decode(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if strings.TrimSpace(req.ProposalID) == "" {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "proposal_id is required")
		return
	}

	if s.isHostUI(r) {
		params := map[string]any{"approve": req.Approve, "use_edited_scope": req.EditedScope != nil}
		if p, ok := s.svc.Get(req.ProposalID); ok {
			params["proposal_id"] = p.ID
		}
		if !s.auditHostUI(w, r, params) {
			return
		}
	}
	prop, err := s.svc.Decide(req.ProposalID, req.DecisionInput)
	if err != nil {
		switch {
		case errors.Is(err, ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "NOT_FOUND", DecisionDenialReason(err))
		case errors.Is(err, ErrExceedsCeiling):
			writeJSONError(w, http.StatusForbidden, "APPROVAL_CEILING_EXCEEDED", DecisionDenialReason(err))
		case errors.Is(err, ErrExpired), errors.Is(err, ErrNotPending):
			writeJSONError(w, http.StatusConflict, "PROPOSAL_NOT_PENDING", DecisionDenialReason(err))
		default:
			writeJSONError(w, http.StatusBadRequest, "INVALID_DECISION", DecisionDenialReason(err))
		}
		return
	}
	reqID, rerr := randomID("dec_")
	if rerr != nil {
		writeJSONError(w, http.StatusInternalServerError, "AUDIT_UNAVAILABLE", "could not create audit record")
		return
	}
	via := "operator"
	if s.isHostUI(r) {
		via = "host-ui"
	}
	category := audit.ApprovalPending
	outcome := audit.Allow
	switch prop.Status {
	case StatusApproved:
		category = audit.ApprovalGranted
		outcome = audit.Allow
	case StatusDenied:
		category = audit.ApprovalDenied
		outcome = audit.Deny
	}
	ev := audit.Event{
		Principal:    "operator",
		RequestID:    reqID,
		Time:         s.svc.now().UTC(),
		Endpoint:     "/operator/decide",
		Tool:         "operator_decide",
		Category:     category,
		Outcome:      outcome,
		ContextID:    prop.ContextID,
		SessionID:    prop.SessionID,
		CapabilityID: prop.CapabilityID,
		Params: map[string]any{
			"proposal_id": prop.ID,
			"status":      prop.Status,
			"approve":     req.Approve,
			"edited":      req.EditedScope != nil,
			"via":         via,
		},
		Contract: audit.Contract{Status: "not_checked"},
	}
	if err := s.writeAuditEvent(ev); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "AUDIT_UNAVAILABLE", "could not record operator decision")
		return
	}
	writeJSON(w, http.StatusOK, prop)
}

type revokeRequest struct {
	CapabilityID string `json:"capability_id,omitempty"`
	ContextID    string `json:"context_id,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

func (s *HTTPServer) handleOperatorRevoke(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024+1))
	if err != nil || len(body) > 16*1024 {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "failed to read body")
		return
	}
	var req revokeRequest
	if err := strictjson.Decode(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}
	if strings.TrimSpace(req.CapabilityID) == "" && strings.TrimSpace(req.ContextID) == "" {
		writeJSONError(w, http.StatusBadRequest, "INVALID_REQUEST", "capability_id or context_id is required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "revoked by human operator via approval UI"
	}
	if s.isHostUI(r) {
		params := map[string]any{}
		if id := strings.TrimSpace(req.ContextID); strings.HasPrefix(id, "ctx_") && policy.ValidIdentifier(id) {
			params["context_id"] = id
		}
		if id := strings.TrimSpace(req.CapabilityID); len(id) >= 16 {
			if _, err := hex.DecodeString(id[:16]); err == nil {
				params["capability_id"] = id[:16]
			}
		}
		if !s.auditHostUI(w, r, params) {
			return
		}
	}
	if err := s.svc.RevokeCapability(strings.TrimSpace(req.CapabilityID), strings.TrimSpace(req.ContextID), reason); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "REVOKE_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "capability_id": req.CapabilityID, "context_id": req.ContextID})
}

var loginErrorMessages = map[string]string{
	"invalid_form": "Invalid login form submission.",
	"invalid_cred": "Invalid operator PIN or approval secret.",
	"pin_locked":   "Session PIN disabled after too many failed attempts. Use secrets/approval.secret.",
	"magic_used":   "Auto-login link was already used or expired. Sign in with your operator PIN or secrets/approval.secret.",
}

func (s *HTTPServer) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.isOperatorAuthenticated(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	errMsg := loginErrorMessages[r.URL.Query().Get("err")]
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loginTmpl.Execute(w, map[string]any{"Error": errMsg})
}

func (s *HTTPServer) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/login?err=invalid_form", http.StatusSeeOther)
		return
	}
	cred := r.FormValue("credential")
	ok, locked := s.verifyOperatorCredential(cred)
	if !ok {
		if locked {
			http.Redirect(w, r, "/login?err=pin_locked", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/login?err=invalid_cred", http.StatusSeeOther)
		return
	}
	if err := s.setOperatorSessionCookie(w); err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *HTTPServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(operatorCookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     operatorCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *HTTPServer) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !s.isOperatorAuthenticated(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = dashboardTmpl.Execute(w, map[string]any{
		"BaseURL": s.baseURL,
		"Ceiling": s.svc.Ceiling(),
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiErrorResponse{Code: code, Error: msg})
}

// ParseCSVInts parses a comma-separated list of ports for form/CLI helpers.
func ParseCSVInts(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}

// ParseCSVStrings splits a comma-separated list into trimmed non-empty strings.
func ParseCSVStrings(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

var loginTmpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ScopeLock MCP — Operator Sign In</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 28px; width: 100%; max-width: 420px; box-shadow: 0 20px 40px rgba(0,0,0,0.4); }
  h1 { margin: 0 0 8px; font-size: 20px; color: #f8fafc; }
  p { margin: 0 0 18px; font-size: 14px; color: #94a3b8; line-height: 1.5; }
  label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; font-weight: 600; }
  input[type=password] { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 15px; margin-bottom: 16px; }
  button { width: 100%; padding: 10px 14px; border-radius: 8px; border: none; background: #2563eb; color: #fff; font-weight: 600; font-size: 15px; cursor: pointer; }
  button:hover { background: #1d4ed8; }
  .err { background: #450a0a; border: 1px solid #dc2626; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>ScopeLock Trusted Approval</h1>
    <p>Enter the Fallback Operator PIN printed by <code>scopelock up</code> (or <code>secrets/approval.secret</code>). OpenCode and the AI agents never receive this credential.</p>
    {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
    <form method="POST" action="/login">
      <label for="credential">Operator PIN / Approval Secret</label>
      <input id="credential" name="credential" type="password" autocomplete="off" autofocus required>
      <button type="submit">Unlock Approval Console</button>
    </form>
  </div>
</body>
</html>`))

var dashboardTmpl = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mission Control — ScopeLock MCP</title>
<style>
  :root { color-scheme: light; --ink: #14243a; --muted: #465972; --line: #cbd6e3; --surface: #fff; --soft: #f0f5fa; --blue: #204f97; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #f4f7fb; color: var(--ink); font: 17px/1.5 system-ui, sans-serif; }
  .wrap { max-width: 1220px; margin: auto; padding: 28px clamp(16px, 4vw, 48px) 50px; }
  header, .heading, .actions { display: flex; align-items: center; flex-wrap: wrap; gap: 10px 16px; }
  header { justify-content: space-between; gap: 16px; margin-bottom: 18px; }
  h1 { margin: 0; font-size: clamp(30px, 4vw, 42px); line-height: 1.1; letter-spacing: -0.035em; }
  h2, .section-title { font-size: 23px; font-weight: 700; margin: 22px 0 10px; }
  h3 { font-size: 18px; margin: 0; }
  .card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 16px 20px; margin-bottom: 14px; }
  .card.pending { border-left: 4px solid #86600e; }
  .target { background: #e8f1fc; border-color: #b5cae5; border-left: 4px solid var(--blue); }
  .target h2 { color: #234e84; margin: 0 0 4px; font-size: 17px; }
  .target ul { list-style: none; margin: 0; padding: 0; font-size: clamp(22px, 4vw, 34px); font-weight: 700; line-height: 1.25; }
  .target p, .summary, .detail-note { margin: 6px 0 0; }
  .target p, .detail-note, .countdown, .muted { color: var(--muted); }
  .summary { margin: 0 0 8px; font-size: 21px; font-weight: 650; }
  .scope-digest { margin: 0 0 12px; font-size: 15px; }
  .countdown { font-size: 14px; }
  .status { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 14px; font-weight: 700; line-height: 1.4; }
  .st-approved, .st-consumed, .st-enabled { background: #d6f5e3; color: #105636; }
  .st-pending, .st-quarantined { background: #ffecb5; color: #694700; }
  .st-reviewed, .st-restricted { background: #e0edff; color: #204c87; }
  .st-denied, .st-revoked, .st-drifted { background: #fae0df; color: #872420; }
  .st-expired, .st-disabled { background: #e7ecf3; color: #3c4c62; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 210px), 1fr)); gap: 12px; margin: 10px 0 14px; }
  label { display: block; font-size: 15px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }
  input[type=text], input[type=number], textarea { width: 100%; padding: 8px 10px; border-radius: 7px; border: 1px solid #8497af; background: #fff; color: var(--ink); font: inherit; }
  textarea { font: 14px/1.45 ui-monospace, monospace; }
  .reason { margin-bottom: 12px; }
  button { padding: 8px 15px; border-radius: 8px; border: 1px solid transparent; font: 650 15px/1.4 system-ui, sans-serif; cursor: pointer; }
  button:disabled { opacity: 0.55; cursor: default; }
  .btn-approve { background: #14623f; color: #fff; }
  .btn-deny { background: #a42b28; color: #fff; }
  .btn-revoke { background: #fff; color: #872420; border-color: #c48b89; }
  .btn-logout, .tab-btn { background: #fff; color: var(--ink); border-color: #b1c0d2; }
  button:hover:not(:disabled) { filter: brightness(0.94); }
  :focus-visible { outline: 3px solid #1e60b5; outline-offset: 3px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 16px; }
  .tab-btn.active { background: var(--blue); color: #fff; border-color: var(--blue); }
  .mission-row + .mission-row, .list-row + .list-row { border-top: 1px solid var(--line); margin-top: 12px; padding-top: 12px; }
  #missionStatus:not(:empty) { border-top: 1px solid var(--line); margin-top: 12px; padding-top: 12px; }
  .list-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 6px 16px; align-items: start; }
  .list-row p { margin: 0; }
  .list-row > details { grid-column: 1 / -1; }
  .row-status { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; justify-content: end; }
  .permission-group + .permission-group { margin-top: 16px; }
  .permission-group h3 { margin-bottom: 6px; }
  .permission-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: start; gap: 2px 12px; padding: 8px 0; }
  .permission-row + .permission-row { border-top: 1px solid var(--line); }
  .permission-row details { grid-column: 1 / -1; }
  .quarantine { border-top: 1px solid var(--line); margin-top: 8px; padding-top: 8px; }
  .quarantine summary { color: #872420; }
  .quarantine .technical { max-height: 20rem; overflow: auto; }
  details { margin-top: 8px; }
  summary { cursor: pointer; color: var(--blue); font-size: 15px; font-weight: 650; }
  .technical { background: var(--soft); border-radius: 8px; margin: 8px 0 0; padding: 10px 12px; font: 14px/1.45 ui-monospace, monospace; white-space: pre-wrap; }
  .card, .technical, .target li, code, pre { overflow-wrap: anywhere; }
  .empty { color: var(--muted); padding: 12px 0; margin: 0; }
  .ceiling { margin-top: 16px; }
  .msg { display: none; padding: 10px 14px; border-radius: 8px; margin-bottom: 14px; }
  .msg.ok { display: block; background: #d6f5e3; color: #105636; }
  .msg.err { display: block; background: #fae0df; color: #872420; }
  table { width: 100%; border-collapse: collapse; font-size: 15px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { color: var(--muted); }
  .table-scroll { overflow-x: auto; }
  .tool-row { cursor: pointer; }
  .tool-row:hover { background: var(--soft); }
  .tool-row.selected, .notice-cli { background: #e8f1fc; }
  .notice-cli, .warn-box, .blocked-box { padding: 12px 16px; border-radius: 8px; }
  .warn-box, .blocked-box { margin: 12px 0; }
  .warn-box { background: #fff3ce; color: #694700; }
  .warn-box.ok-none { background: var(--soft); color: var(--muted); }
  .blocked-box { background: #fae0df; color: #872420; }
  .warn-box h4, .blocked-box h4 { margin: 0 0 6px; }
  .auth-kv { display: grid; grid-template-columns: minmax(90px, 120px) minmax(0, 1fr); gap: 6px 12px; margin: 10px 0 14px; }
  .auth-k { color: var(--muted); font-weight: 600; }
  .auth-v, .cmd-box { font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
  .auth-list { margin: 6px 0 12px; padding-left: 20px; }
  .auth-sub { font-weight: 700; margin: 12px 0 4px; }
  .cmd-box { background: var(--soft); border-radius: 8px; padding: 10px 12px; margin-top: 8px; }
  @media (max-width: 650px) {
    .list-row { grid-template-columns: minmax(0, 1fr); }
    .row-status { justify-content: start; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="heading">
      <h1>Mission Control</h1>
      <span id="headerMissionStatus" class="status st-expired" role="status">Loading mission…</span>
    </div>
    <form method="POST" action="/logout"><button class="btn-logout" type="submit">Lock Console</button></form>
  </header>

  <div id="offlineBanner" class="msg err" style="display:none" role="status">Disconnected from the approval server. Retrying…</div>
  <div id="flash" class="msg" role="status"></div>

  <nav class="tabs" role="tablist" aria-label="Mission Control views">
    <button type="button" class="tab-btn active" id="tabBtnMission" data-tab="mission" role="tab" aria-controls="tabMission" aria-selected="true">Mission Control</button>
    <button type="button" class="tab-btn" id="tabBtnTools" data-tab="tools" role="tab" aria-controls="tabTools" aria-selected="false">Tools (<span id="toolsCount">0</span>)</button>
  </nav>

  <main id="tabMission" role="tabpanel" aria-labelledby="tabBtnMission">
    <section class="card target" aria-labelledby="targetHeading">
      <h2 id="targetHeading">Target</h2>
      <ul id="targetList"></ul>
      <p id="targetNote">Loading mission…</p>
    </section>

    <h2>Pending approvals (<span id="pendingCount">0</span>)</h2>
    <div id="pendingList"><p class="empty">No pending approvals.</p></div>

    <h2>Permissions</h2>
    <div class="card">
      <div id="permissionList"><p class="empty">Loading permissions…</p></div>
      <div id="missionStatus"></div>
    </div>

    <h2>Recent activity</h2>
    <div id="activityBody" class="card"><p class="empty">No gateway activity recorded yet.</p></div>

    <h2>Recent decisions</h2>
    <div id="historyBody" class="card"><p class="empty">No decisions recorded yet.</p></div>

    <div class="card" id="missionCard">
      <div class="actions" id="presetButtons"></div>
      <details id="customMission">
        <summary>Custom Mission Scope (replaces the previous mission)</summary>
        <div class="grid">
          <div><label for="cmGrants">Reviewed grants (JSON array)</label><textarea id="cmGrants" rows="6">[]</textarea></div>
          <div><label for="cmTTL">TTL (seconds)</label><input type="number" id="cmTTL" min="10" max="1800" value="900"></div>
        </div>
        <button class="btn-approve" id="btnCustomMission">Review Custom Mission</button>
      </details>
    </div>
  </main>

  <details class="card ceiling">
    <summary>Administrator policy ceiling</summary>
    <pre class="technical" id="ceilingBox">Loading administrator policy ceiling…</pre>
  </details>

  <div id="tabTools" role="tabpanel" aria-labelledby="tabBtnTools" style="display:none">
    <div class="notice-cli">
      <strong>Read-only tool catalog</strong> from the signed registry trusted at startup (as of service start; restart to refresh). Approvals, profile bindings, and enabling happen in the operator terminal with <code>scopelock-admin add</code> (never from the browser).
    </div>

    <div class="section-title">Signed Registry Tools</div>
    <div class="card table-scroll">
      <table>
        <thead>
          <tr>
            <th>Operation</th>
            <th>Public Name</th>
            <th>Status</th>
            <th>Effect</th>
            <th>Arguments</th>
            <th>Contract / Profile</th>
          </tr>
        </thead>
        <tbody id="toolsBody">
          <tr><td colspan="6" class="empty">Loading signed registry tools...</td></tr>
        </tbody>
      </table>
    </div>

    <div class="section-title" id="toolDetailHeading">Effective Authority (Selected Tool)</div>
    <div class="card" id="toolDetailCard">
      <div class="empty">Select a tool above to inspect its effective authority or proposed bindings, unrestricted arguments, and exact <code>scopelock-admin add</code> command.</div>
    </div>
  </div>
</div>

<script>
const renderedPending = new Set();
let lastActivityJSON = '';
let lastHistoryJSON = '';
let lastMissionJSON = '';
let lastPermissionsJSON = '';
let lastPresetsJSON = '';
let lastToolsJSON = '';
let toolsState = { registry_loaded: false, tools: [] };
let selectedToolOp = '';
let activeTab = 'mission';
let presetsByKey = Object.create(null);
let busy = false;

function flash(text, isErr) {
  const el = document.getElementById('flash');
  el.textContent = text;
  el.className = 'msg ' + (isErr ? 'err' : 'ok');
}

async function activatePreset(payload, btn) {
  if (busy) return;
  busy = true;
  if (btn) btn.disabled = true;
  try {
    const res = await fetch('/operator/mission', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      flash('Mission activation failed: ' + (data.error || res.statusText), true);
      return;
    }
    flash(data.status === 'pending' ? 'Review and approve the new card.' : 'Mission activated.', false);
    await refresh();
  } finally {
    busy = false;
    if (btn) btn.disabled = false;
  }
}

async function decide(id, approve, btn) {
  if (busy) return;
  const card = document.getElementById('card-' + id);
  if (!card) return;
  const payload = { proposal_id: id, approve, digest: card.dataset.digest, reason:card.querySelector('[name=reason]').value.trim() };
  if (approve && card.editor && card.editor.value !== card.editor.defaultValue) {
    try {
      payload.edited_scope = JSON.parse(card.editor.value);
      if (!payload.edited_scope) throw new Error('Missing edited scope');
      payload.approve = false;
    } catch (err) { flash(err.message,true);return; }
  }
  busy = true;
  if (btn) btn.disabled = true;
  try {
    const res = await fetch('/operator/decide', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      flash('Decision failed: ' + (data.error || res.statusText), true);
      return;
    }
    flash(data.status === 'pending' ? 'Review the updated scope and digest before approving.' : approve ? 'Approved and signed.' : 'Request denied.', false);
    card.remove();
    renderedPending.delete(id);
    await refresh();
  } finally {
    busy = false;
    if (btn) btn.disabled = false;
  }
}

async function revokeGrant(capId, ctxId, btn) {
  if (busy) return;
  busy = true;
  if (btn) btn.disabled = true;
  try {
    const res = await fetch('/operator/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ capability_id: capId, context_id: ctxId, reason: 'revoked in approval UI' })
    });
    const data = await res.json();
    if (!res.ok) {
      flash('Revocation failed: ' + (data.error || res.statusText), true);
      return;
    }
    flash('Revoked the grant and all delegated grants.', false);
    await refresh();
  } finally {
    busy = false;
    if (btn) btn.disabled = false;
  }
}

function describeGrant(g) {
  return g.verb + ' (' + g.op + ') ' + g.fields.map(f => f.field + ' (' + f.primitive + ') ' + JSON.stringify(f.display)).join(' · ');
}

function reviewLines(card) {
  if (card?.mode === 'full') return ['Complete scope', card.full];
  if (card?.mode !== 'diff') return ['Unrenderable proposal'];
  return [
    ...(card.current || []).map(g => 'Current · ' + describeGrant(g)),
    ...(card.add || []).map(g => '+ ' + describeGrant(g)),
    ...(card.changes || []).map(c => c.field + ' ' + (c.before ? c.before + ' → ' : '') + c.after)
  ];
}

function detailsWithText(label, text) {
  const details = el('details');
  details.append(el('summary', '', label), el('pre', 'technical', text));
  return details;
}

function exactDetails(label, card, data) {
  return detailsWithText(label, reviewLines(card).join('\n') + '\n\n' + JSON.stringify(data, null, 2));
}

function actionButton(action, label) {
  const button = el('button', 'btn-' + action, label);
  button.type = 'button';
  button.dataset.action = action;
  return button;
}

function revokeButton(capId, contextId, label) {
  const button = actionButton('revoke', label);
  button.dataset.cap = capId;
  button.dataset.ctx = contextId || '';
  return button;
}

function proposalSentence(p) {
  const added = p.diff?.add || [];
  const subject = p.session_title || (p.session_id ? 'Agent' : 'The requester');
  if (added.length === 1) {
    const grant = added[0];
    const verb = grant.verb.split(' [')[0];
    const url = grant.fields.find(field => field.primitive === 'url_prefix');
    const resource = url?.display?.length === 1 ? ' ' + url.display[0] : '';
    const action = resource && verb === 'Fetch lab URL' ? 'fetch' : verb.charAt(0).toLowerCase() + verb.slice(1);
    return subject + ' asks to ' + action + resource + '.';
  }
  return subject + ' requests approval for the proposed mission scope.';
}

function buildPendingCard(p) {
  const s = p.proposed_scope || {};
  const div = el('article', 'card pending');
  div.id = 'card-' + p.proposal_id;
  div.dataset.digest = p.digest;

  const digest = el('p', 'scope-digest', 'Scope digest ');
  digest.append(el('code', '', p.digest));

  const reason = el('div', 'reason');
  const input = el('input');
  input.type = 'text';
  input.name = 'reason';
  input.id = 'reason-' + p.proposal_id;
  const reasonLabel = el('label', '', 'Operator note or denial reason (optional)');
  reasonLabel.htmlFor = input.id;
  reason.append(reasonLabel, input);

  const approve = actionButton('approve', 'Approve & Sign Biscuit');
  const deny = actionButton('deny', 'Deny Request');
  approve.dataset.id = deny.dataset.id = p.proposal_id;

  const known = new Set(['cidr','int_set','port_list','id_set','repo','path_prefix','abs_path_prefix','url_prefix','git_ref','enum','hostname','exact']);
  const valid = ['full','diff'].includes(p.diff.mode) &&
    [...(p.diff.current||[]),...(p.diff.add||[])].every(g=>g.fields.every(f=>known.has(f.primitive))) &&
    s.grants?.every(g=>Object.values(g.constraints).every(c=>known.has(c.primitive) && (c.primitive!=='exact'||p.diff.mode==='full')));
  approve.disabled = !valid;

  const actions = el('div', 'actions');
  actions.append(approve, deny, el('span', 'countdown', 'Expires in ' + p.remaining_seconds + 's'));
  div.append(el('p', 'summary', proposalSentence(p)), digest, reason, actions,
    exactDetails('Full proposal and scope', p.diff, p));

  if (p.diff.mode !== 'full') {
    const edit = el('details');
    const editor = el('textarea');
    editor.rows = 12;
    editor.setAttribute('aria-label', 'Edited scope JSON');
    editor.defaultValue = JSON.stringify(s, null, 2);
    editor.oninput = () => {
      approve.textContent = editor.value === editor.defaultValue ? 'Approve & Sign Biscuit' : 'Review updated scope';
    };
    div.editor = editor;
    edit.append(el('summary', '', 'Edit scope and request a new review'), editor);
    div.append(edit);
  }
  return div;
}

document.addEventListener('click', (e) => {
  const row = e.target.closest('tr[data-tool-op]');
  if (row) {
    selectedToolOp = row.dataset.toolOp || '';
    renderToolsTab();
    return;
  }
  const btn = e.target.closest('button');
  if (!btn) return;
  if (btn.dataset.tab) {
    setActiveTab(btn.dataset.tab);
    return;
  }
  if (btn.dataset.preset) {
    const p = presetsByKey[btn.dataset.preset];
    if (p) activatePreset({label:p.label,targets:p.targets,ports:p.ports,artifact_ids:p.artifact_ids,ttl_seconds:p.ttl_seconds},btn);
    return;
  }
  if (btn.id === 'btnCustomMission') {
    try {
      const grants=JSON.parse(document.getElementById('cmGrants').value);
      if(!Array.isArray(grants)||!grants.length) throw new Error('Enter at least one grant');
      activatePreset({label:'Custom Mission',grants,ttl_seconds:Number(document.getElementById('cmTTL').value)},btn);
    } catch (err) {
      flash(err.message, true);
    }
    return;
  }
  if (btn.dataset.action === 'approve') {
    decide(btn.dataset.id, true, btn);
    return;
  }
  if (btn.dataset.action === 'deny') {
    decide(btn.dataset.id, false, btn);
    return;
  }
  if (btn.dataset.action === 'revoke') {
    revokeGrant(btn.dataset.cap, btn.dataset.ctx || '', btn);
  }
});

function setActiveTab(tab) {
  activeTab = (tab === 'tools') ? 'tools' : 'mission';
  document.getElementById('tabMission').style.display = activeTab === 'mission' ? '' : 'none';
  document.getElementById('tabTools').style.display = activeTab === 'tools' ? '' : 'none';
  const mBtn = document.getElementById('tabBtnMission');
  const tBtn = document.getElementById('tabBtnTools');
  mBtn.classList.toggle('active', activeTab === 'mission');
  tBtn.classList.toggle('active', activeTab === 'tools');
  mBtn.setAttribute('aria-selected', String(activeTab === 'mission'));
  tBtn.setAttribute('aria-selected', String(activeTab === 'tools'));
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function toolStatusClass(st) {
  switch (st) {
    case 'enabled': return 'st-enabled';
    case 'quarantined': return 'st-quarantined';
    case 'disabled': return 'st-disabled';
    case 'drifted': return 'st-drifted';
    case 'reviewed': return 'st-reviewed';
    default: return 'st-expired';
  }
}

function summarizeToolArgs(t) {
  const args = Array.isArray(t.arguments) ? t.arguments : [];
  let r = 0, u = 0, f = 0;
  for (const a of args) {
    if (a.binding_kind === 'restricted') r++;
    if (a.not_restricted || a.binding_kind === 'not_restricted') u++;
    if (a.forbidden || a.binding_kind === 'forbidden') f++;
  }
  const parts = [];
  if (r > 0) parts.push(r + ' restricted');
  if (u > 0) parts.push(u + ' unrestricted');
  if (f > 0) parts.push(f + ' forbidden');
  if (t.blocked || t.unsupported) parts.push('BLOCKED');
  return parts.length ? parts.join(', ') : 'no arguments';
}

function shortDigest(d) {
  if (!d) return '—';
  return d.length > 19 ? d.slice(0, 19) + '…' : d;
}

// Render the Tools tab strictly with DOM APIs and textContent (never innerHTML
// with upstream-derived strings).
function renderToolsTab() {
  const tools = Array.isArray(toolsState.tools) ? toolsState.tools : [];
  document.getElementById('toolsCount').textContent = String(tools.length);

  const tbody = document.getElementById('toolsBody');
  tbody.replaceChildren();

  if (tools.length === 0) {
    const tr = document.createElement('tr');
    const td = el('td', 'empty', toolsState.registry_loaded
      ? 'No upstream tools in the signed registry yet. Run scopelock-admin add in the operator terminal.'
      : 'Signed registry not attached to this approval server instance.');
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    renderToolDetail(null);
    return;
  }

  let selected = tools.find(t => t.operation === selectedToolOp);
  if (!selected) {
    selected = tools[0];
    selectedToolOp = selected.operation;
  }

  for (const t of tools) {
    const tr = el('tr', 'tool-row' + (t.operation === selected.operation ? ' selected' : ''));
    tr.dataset.toolOp = t.operation;

    const tdOp = document.createElement('td');
    tdOp.appendChild(el('code', '', t.operation));
    tr.appendChild(tdOp);

    const tdPub = document.createElement('td');
    tdPub.appendChild(el('code', '', t.public_name));
    tr.appendChild(tdPub);

    const tdSt = document.createElement('td');
    tdSt.appendChild(el('span', 'status ' + toolStatusClass(t.status), t.status));
    if (t.blocked || t.unsupported) {
      tdSt.appendChild(document.createTextNode(' '));
      tdSt.appendChild(el('span', 'status st-denied', 'blocked'));
    }
    if (t.allow_anonymous) {
      tdSt.appendChild(document.createTextNode(' '));
      tdSt.appendChild(el('span', 'status st-denied', 'anonymous'));
    }
    tr.appendChild(tdSt);

    tr.appendChild(el('td', '', t.effect || '—'));
    tr.appendChild(el('td', '', summarizeToolArgs(t)));

    const tdDig = document.createElement('td');
    tdDig.appendChild(el('div', '', 'contract: ' + shortDigest(t.contract_hash)));
    tdDig.appendChild(el('div', '', 'profile: ' + shortDigest(t.profile_digest)));
    tr.appendChild(tdDig);

    tbody.appendChild(tr);
  }

  renderToolDetail(selected);
}

function renderToolDetail(t) {
  const card = document.getElementById('toolDetailCard');
  const heading = document.getElementById('toolDetailHeading');
  card.replaceChildren();
  if (!t) {
    if (heading) heading.textContent = 'Effective Authority (Selected Tool)';
    card.appendChild(el('div', 'empty', 'Select a tool above to inspect its effective authority or proposed bindings.'));
    return;
  }

  const isQuarantined = t.status === 'quarantined';
  if (heading) {
    heading.textContent = isQuarantined
      ? 'Proposed bindings (not active) (Selected Tool)'
      : 'Effective Authority (Selected Tool)';
  }
  const title = el('h3', '', (isQuarantined ? 'Proposed bindings (not active) for ' : 'Effective authority for ') + t.operation);
  title.style.margin = '0 0 10px';
  title.style.fontSize = '16px';
  card.appendChild(title);

  const kv = el('div', 'auth-kv');
  const addKV = (k, v) => {
    kv.appendChild(el('div', 'auth-k', k));
    kv.appendChild(el('div', 'auth-v', v));
  };
  addKV('Tool', t.operation + ' (public name: ' + t.public_name + ')');
  addKV('Status', t.status);
  if (t.allow_anonymous) {
    addKV('Upstream Auth', 'ANONYMOUS HTTP (allow_anonymous: true — no backend credential)');
  }
  addKV('Effect', t.effect_summary || t.effect || '—');
  addKV('Contract', t.contract_hash || '—');
  addKV('Profile', t.profile_digest || '(not bound — quarantined)');
  if (t.description) {
    addKV('Description', t.description);
  }
  card.appendChild(kv);

  const notRestricted = Array.isArray(t.not_restricted) ? t.not_restricted : [];
  const warnBox = el('div', notRestricted.length > 0 ? 'warn-box' : 'warn-box ok-none');
  warnBox.appendChild(el('h4', '', notRestricted.length > 0
    ? 'Not restricted by ScopeLock'
    : 'Not restricted by ScopeLock: none'));
  if (notRestricted.length > 0) {
    const ul = el('ul', 'auth-list');
    for (const item of notRestricted) {
      ul.appendChild(el('li', '', item));
    }
    warnBox.appendChild(ul);
  }
  card.appendChild(warnBox);

  const blockedReasons = Array.isArray(t.blocked_reasons) ? t.blocked_reasons : [];
  if (t.blocked || t.unsupported || blockedReasons.length > 0) {
    const bBox = el('div', 'blocked-box');
    bBox.appendChild(el('h4', '', 'Unsupported / Blocked'));
    const ul = el('ul', 'auth-list');
    if (blockedReasons.length > 0) {
      for (const reason of blockedReasons) {
        ul.appendChild(el('li', '', reason));
      }
    } else {
      ul.appendChild(el('li', '', 'Tool has unsupported schema or arguments and remains quarantined.'));
    }
    bBox.appendChild(ul);
    card.appendChild(bBox);
  }

  const args = Array.isArray(t.arguments) ? t.arguments : [];
  const restricted = args.filter(a => a.binding_kind === 'restricted');
  card.appendChild(el('div', 'auth-sub', 'Restricted arguments:'));
  const rList = el('ul', 'auth-list');
  if (restricted.length === 0) {
    rList.appendChild(el('li', '', '(none)'));
  } else {
    const srcLabel = t.allowed_source === 'active_mission'
      ? ' [active mission]'
      : (t.allowed_source === 'root_policy' ? ' [root policy]' : '');
    for (const a of restricted) {
      const vals = Array.isArray(a.allowed_values) && a.allowed_values.length > 0
        ? '[' + a.allowed_values.join(', ') + ']' + srcLabel
        : '(none)';
      const comp = a.composite && Array.isArray(a.composite_of) && a.composite_of.length > 0
        ? ', composite of ' + a.composite_of.join(' + ')
        : '';
      rList.appendChild(el('li', '', a.name + ' (' + a.primitive + comp + '): allowed values = ' + vals));
    }
  }
  card.appendChild(rList);

  const forbidden = Array.isArray(t.forbidden_args) ? t.forbidden_args : [];
  card.appendChild(el('div', 'auth-sub', 'Forbidden arguments (never sent):'));
  const fList = el('ul', 'auth-list');
  fList.appendChild(el('li', '', forbidden.length > 0 ? forbidden.join(', ') : '(none)'));
  card.appendChild(fList);

  const cliNote = el('div', 'auth-sub', 'Approvals and enabling happen in the operator terminal with scopelock-admin add (read-only in browser):');
  card.appendChild(cliNote);
  if (t.status === 'drifted') {
    card.appendChild(el('div', 'cmd-box', 'scopelock-admin tools disable ' + t.operation));
  }
  card.appendChild(el('div', 'cmd-box', t.admin_command || ('scopelock-admin add ' + t.upstream + ' --tools ' + t.name)));
}

function formatMMSS(sec) {
  const m = Math.floor((sec || 0) / 60);
  const s = (sec || 0) % 60;
  return m + 'm ' + s + 's';
}

function liveMissions(globalMission, history) {
  const missions = globalMission?.active ? [globalMission] : [];
  const sessions = new Map();
  // Session grants are reported in the same proposals feed, outside the global slot.
  for (const p of history) {
    if (!p.session_id || p.status !== 'consumed' || !p.approved_scope ||
        !p.capability_id || p.revoked || p.capability_expired) continue;
    const prior = sessions.get(p.context_id);
    if (!prior || p.consumed_at > prior.consumed_at) sessions.set(p.context_id, p);
  }
  for (const p of sessions.values()) {
    missions.push({
      card: p.diff, scope: p.approved_scope, context_id: p.context_id,
      capability_id: p.capability_id, remaining_seconds: p.capability_remaining_seconds,
      session: true
    });
  }
  return missions;
}

function valuesFor(constraints, matches) {
  return Object.entries(constraints || {}).flatMap(([field, c]) => matches(c, field) ? c.values : []);
}

function missionTargets(missions) {
  const targets = new Set();
  for (const m of missions) {
    for (const grant of m.scope?.grants || []) {
      const constraints = grant.constraints;
      for (const value of valuesFor(constraints, (c, field) => c.primitive === 'url_prefix' || field === 'origins')) {
        try {
          const url = new URL(value);
          targets.add(url.host || value);
        } catch {
          targets.add(value);
        }
      }
      const hosts = valuesFor(constraints, c => c.primitive === 'cidr' || c.primitive === 'hostname');
      const ports = valuesFor(constraints, (c, field) => c.primitive === 'port_list' || (c.primitive === 'int_set' && /^ports?$/.test(field)));
      for (const host of hosts) {
        const address = host.replace(host.includes(':') ? /\/128$/ : /\/32$/, '');
        if (ports.length === 1 && /^\d+$/.test(ports[0]) && !address.includes('/')) {
          const literal = address.includes(':') ? '[' + address + ']' : address;
          targets.add(literal + ':' + ports[0]);
        } else {
          targets.add(ports.length ? address + ' · ports ' + ports.join(', ') : address);
        }
      }
    }
  }
  return [...targets];
}

function renderMissions(missions, pending) {
  const badge = document.getElementById('headerMissionStatus');
  const label = missions.length ? 'Mission active' : pending ? 'Pending approval' : 'No active mission';
  if (badge.textContent !== label) {
    badge.textContent = label;
    badge.className = 'status ' + (missions.length ? 'st-approved' : pending ? 'st-pending' : 'st-expired');
  }

  const snapshot = JSON.stringify(missions.map(({remaining_seconds, ...m}) => m));
  if (snapshot !== lastMissionJSON) {
    lastMissionJSON = snapshot;
    const targets = missionTargets(missions);
    document.getElementById('targetList').replaceChildren(...targets.map(target => el('li', '', target)));
    document.getElementById('targetNote').textContent = targets.length ? 'Network targets in the active mission scope.' :
      missions.length ? 'The active scope lists no network target.' : 'A target appears when a mission is active.';

    const panel = document.getElementById('missionStatus');
    panel.replaceChildren();
    for (const m of missions) {
      const row = el('div', 'mission-row');
      const actions = el('div', 'actions');
      const title = m.session ? 'Session mission' : 'Global mission';
      actions.append(el('strong', '', title), el('span', 'countdown'),
        revokeButton(m.capability_id, m.context_id, 'Revoke Mission'));
      const {remaining_seconds, ...scopeData} = m;
      row.append(actions, exactDetails('Exact mission scope', m.card, scopeData));
      panel.append(row);
    }
  }
  document.getElementById('missionStatus').querySelectorAll('.countdown').forEach((countdown, i) => {
    countdown.textContent = 'Expires in ' + formatMMSS(missions[i].remaining_seconds);
  });
}

function toolOperation(g) {
  return g.tool.upstream + '/' + g.tool.tool;
}

function readableName(name) {
  const words = (name || '').replace(/[_-]+/g, ' ');
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : 'Unknown tool';
}

function toolLabel(operation) {
  const [upstream, name] = operation.split('/');
  if (upstream === 'git') return 'Git · ' + readableName(name.replace(/^git_/, ''));
  if (upstream === 'fs') return 'Filesystem · ' + readableName(name);
  if (upstream === 'kali' && name === 'nmap_scan') return 'Nmap';
  if (upstream === 'kali' && name === 'gobuster_scan') return 'Gobuster';
  return readableName(name || upstream);
}

function resourceSummary(g, tool) {
  const constraints = g.constraints || {};
  const entries = Object.entries(constraints);
  const has = (primitives, field) => entries.some(([name, c]) => primitives.includes(c.primitive) && (!field || field === name));
  const path = ['abs_path_prefix', 'path_prefix'];
  if (has(['cidr', 'hostname']) && (has(['port_list']) || has(['int_set'], 'ports') || has(['int_set'], 'port'))) return 'Approved hosts and ports';
  if (has(['url_prefix']) && has(path, 'wordlist')) return 'Approved website and wordlist';
  if (has(['url_prefix']) || constraints.origins) return 'Approved web addresses';
  if (has(['repo']) || has(path, 'repo_path')) return tool?.effect === 'read' ? 'Read-only access to the approved repository' : 'Approved repository';
  if (has(path, 'path')) {
    const reportOnly = entries.every(([field, c]) => field === 'path' && c.values.every(value => /(?:^|\/)reports\/?$/.test(value)));
    return reportOnly ? 'Report directory only' : 'Approved paths only';
  }
  if (entries.length === 0) return 'Approved operation';
  return 'Approved resources and argument values';
}

function addedGrants(scope, base) {
  const existing = new Set((base?.grants || []).map(grant => JSON.stringify(grant)));
  return (scope?.grants || []).filter(grant => !existing.has(JSON.stringify(grant)));
}

function renderPermissions(missions, history, tools) {
  const approvals = history.filter(p => p.session_title && p.approved_scope);
  const snapshot = JSON.stringify([missions.map(m => m.scope), approvals.map(p =>
    [p.context_id, p.session_title, p.approved_scope, p.base_scope]), tools]);
  if (snapshot === lastPermissionsJSON) return;
  lastPermissionsJSON = snapshot;

  const requesters = new Map();
  for (const p of approvals) {
    for (const g of addedGrants(p.approved_scope, p.base_scope)) {
      const key = JSON.stringify([p.context_id, g]);
      if (!requesters.has(key)) requesters.set(key, p.session_title);
    }
  }

  const groups = new Map();
  function addRow(group, operation, note, exact) {
    if (!groups.has(group)) groups.set(group, new Map());
    const entries = groups.get(group);
    if (!entries.has(operation)) entries.set(operation, {notes: new Set(), details: new Set()});
    const entry = entries.get(operation);
    entry.notes.add(note);
    entry.details.add(JSON.stringify(exact, null, 2));
  }

  const registered = new Map(tools.map(t => [t.operation, t]));
  for (const m of missions) {
    for (const g of m.scope?.grants || []) {
      const group = requesters.get(JSON.stringify([m.context_id, g])) || 'Agent not recorded';
      const operation = toolOperation(g);
      const tool = registered.get(operation);
      const review = [...(m.card?.current || []), ...(m.card?.add || [])]
        .find(view => view.op === operation && view.fields.every(f =>
          JSON.stringify(f.display) === JSON.stringify(g.constraints?.[f.field]?.values)));
      if (tool?.status === 'quarantined') continue;
      addRow(group, operation, resourceSummary(g, tool), {grant: g, review, registry_arguments: tool?.arguments});
    }
  }

  const panel = document.getElementById('permissionList');
  // Keep inspection open when the live grants or registry entries change.
  const open = new Set([...panel.querySelectorAll('details[open]')].map(d => d.dataset.key));
  panel.replaceChildren();
  if (!missions.length) panel.append(el('p', 'empty', 'No approved mission scope is active.'));
  else panel.append(el('p', 'detail-note', 'Permissions shown by requesting agent where recorded.'));

  for (const [group, entries] of groups) {
    const section = el('section', 'permission-group');
    section.append(el('h3', '', group));
    for (const [operation, entry] of entries) {
      const row = el('div', 'permission-row');
      const description = el('div');
      description.append(el('strong', '', toolLabel(operation)), el('div', 'muted', [...entry.notes].join(' · ')));
      const details = detailsWithText('Exact tool and arguments', operation + '\n\n' + [...entry.details].join('\n\n'));
      details.dataset.key = JSON.stringify([group, operation]);
      details.open = open.has(details.dataset.key);
      row.append(description, el('span', 'status st-restricted', 'Restricted'), details);
      section.append(row);
    }
    panel.append(section);
  }

  const quarantined = tools.filter(t => t.status === 'quarantined');
  if (quarantined.some(t => t.operation === 'kali/execute_command')) {
    const row = el('div', 'permission-row quarantine');
    row.append(el('strong', '', 'Arbitrary command execution'), el('span', 'status st-denied', 'Forbidden'));
    panel.append(row);
  }
  if (quarantined.length) {
    const details = el('details', 'quarantine');
    details.dataset.key = 'quarantined-tools';
    details.open = open.has(details.dataset.key);
    const list = el('ul', 'auth-list');
    for (const t of quarantined) {
      const item = el('li');
      item.append(el('code', '', t.operation));
      list.append(item);
    }
    const noun = quarantined.length === 1 ? ' quarantined tool' : ' quarantined tools';
    details.append(el('summary', '', quarantined.length + noun + ' - forbidden'), list,
      el('pre', 'technical', JSON.stringify(quarantined, null, 2)));
    panel.append(details);
  }
}

const ACTIVITY_ACTIONS = {
  request_approval: 'Request approval',
  delegate_capability: 'Delegate a narrower grant',
  get_task_capability: 'Retrieve the mission grant',
  withdraw_proposal: 'Withdraw a proposal',
  operator_decide: 'Review a proposal'
};

const ACTIVITY_REASONS = {
  APPROVAL_CEILING_DENIED: 'Outside the administrator’s approved limits.',
  APPROVAL_DENIED: 'The operator declined the request.',
  APPROVAL_EXPIRED: 'The approval request timed out.',
  CAPABILITY_EXPIRED: 'The approved grant expired.',
  CAPABILITY_REVOKED: 'The operator revoked the grant.',
  CAPABILITY_SCOPE_DENIED: 'Outside the approved mission scope.',
  TOOL_CONTRACT_MISMATCH: 'The upstream tool definition changed.'
};

function activityDecision(it) {
  if (it.category === 'APPROVAL_PENDING') return ['Pending approval', 'st-pending'];
  if (it.category === 'CAPABILITY_EXPIRED' || it.category === 'APPROVAL_EXPIRED') return ['Expired', 'st-expired'];
  return it.decision === 'ALLOW' ? ['Allowed', 'st-approved'] : ['Blocked', 'st-denied'];
}

function activityRow(it) {
  const row = el('article', 'list-row');
  const main = el('div');
  const name = Object.hasOwn(ACTIVITY_ACTIONS, it.tool) ? ACTIVITY_ACTIONS[it.tool] : toolLabel(it.tool.replace('__', '/'));
  main.append(el('strong', '', name), el('p', 'muted', it.time));
  if (Object.hasOwn(ACTIVITY_REASONS, it.category)) main.append(el('p', '', ACTIVITY_REASONS[it.category]));

  const status = el('div', 'row-status');
  const [label, style] = activityDecision(it);
  status.append(el('span', 'status ' + style, label));
  if (it.backend_status && it.backend_status !== 'N/A') {
    const evidence = it.backend_status === 'EXECUTED' ? ['Executed', 'st-approved'] :
      it.backend_status === 'BLOCKED (0 ran)' ? ['Blocked (0 ran)', 'st-denied'] : [readableName(it.backend_status.toLowerCase()), 'st-expired'];
    status.append(el('span', 'status ' + evidence[1], 'Backend evidence · ' + evidence[0]));
  }
  row.append(main, status, detailsWithText('Action, reason and evidence',
    [it.summary, it.plain_reason || it.category, JSON.stringify(it, null, 2)].join('\n\n')));
  return row;
}

function historyRow(p) {
  const row = el('article', 'list-row');
  const title = el('strong', '', proposalSentence(p));
  let style = 'st-expired', label = readableName(p.status);
  if (p.revoked) { style = 'st-revoked'; label = 'Revoked'; }
  else if (p.status === 'denied') { style = 'st-denied'; label = 'Denied'; }
  else if (p.status === 'expired' || p.capability_expired) { label = 'Expired'; }
  else if (p.is_active_mission) { style = 'st-approved'; label = 'Active mission'; }
  else if (p.status === 'approved' || p.status === 'consumed') { style = 'st-approved'; label = 'Live grant'; }

  const status = el('div', 'row-status');
  const badge = el('span', 'status ' + style, label);
  status.append(badge);
  const canRevoke = p.capability_id && !p.revoked && !p.capability_expired && (p.status === 'approved' || p.status === 'consumed');
  if (canRevoke) {
    const countdown = el('span', '', formatMMSS(p.capability_remaining_seconds));
    countdown.dataset.grantCountdown = '';
    badge.append(' · ', countdown);
    status.append(revokeButton(p.capability_id, p.context_id, 'Revoke Now'));
  }
  row.append(title, status, exactDetails('Decision and exact scope', p.diff, p));
  return row;
}

function renderRows(panel, items, key, build, empty) {
  const open = new Set([...panel.querySelectorAll('details[open]')].map(d => d.dataset.key));
  panel.replaceChildren(...items.map(item => {
    const row = build(item);
    const details = row.querySelector('details');
    details.dataset.key = item[key];
    details.open = open.has(details.dataset.key);
    return row;
  }));
  if (!items.length) panel.append(el('p', 'empty', empty));
}

async function refresh() {
  try {
    const [res, actRes, toolsRes] = await Promise.all([
      fetch('/operator/proposals'),
      fetch('/operator/activity'),
      fetch('/operator/tools')
    ]);
    if (res.status === 401 || actRes.status === 401 || toolsRes.status === 401) { window.location.href = '/login'; return; }
    document.getElementById('offlineBanner').style.display = 'none';
    const data = await res.json();
    const actData = await actRes.json();
    const toolsData = await toolsRes.json();
    const toolsJSON = JSON.stringify(toolsData || {});
    if (toolsJSON !== lastToolsJSON) {
      lastToolsJSON = toolsJSON;
      toolsState = toolsData || { registry_loaded: false, tools: [] };
      renderToolsTab();
    }

    const c = data.ceiling;
    const ceilingText = c ? [...reviewLines(data.ceiling_card), 'TTL ' + (c.ttl || '30m')].join('\n') +
      '\n\n' + JSON.stringify(c, null, 2) :
      'No static ceiling file configured (operator reviews all valid scopes directly).';
    const ceilingBox = document.getElementById('ceilingBox');
    if (ceilingBox.textContent !== ceilingText) ceilingBox.textContent = ceilingText;

    const presets = Array.isArray(data.presets) ? data.presets : [];
    const presetsJSON = JSON.stringify(presets);
    if (presetsJSON !== lastPresetsJSON) {
      lastPresetsJSON = presetsJSON;
      presetsByKey = Object.create(null);
      const presetBox = document.getElementById('presetButtons');
      presetBox.replaceChildren(...presets.map(p => {
        presetsByKey[p.key] = p;
        const button = el('button', 'tab-btn', '1-Click: ' + p.label);
        button.type = 'button';
        button.dataset.preset = p.key;
        return button;
      }));
    }

    const pending = (data.proposals || []).filter(p => p.status === 'pending');
    const history = (data.proposals || []).filter(p => p.status !== 'pending');
    const missions = liveMissions(data.active_mission, history);
    renderMissions(missions, pending.length);
    renderPermissions(missions, history, toolsState.tools || []);
    document.getElementById('pendingCount').textContent = pending.length;
    document.title = pending.length > 0
      ? '(' + pending.length + ') Approval needed — ScopeLock'
      : 'Mission Control — ScopeLock MCP';

    const pList = document.getElementById('pendingList');
    const activeIds = new Set(pending.map(p => p.proposal_id));

    for (const id of Array.from(renderedPending)) {
      if (!activeIds.has(id)) {
        const old = document.getElementById('card-' + id);
        if (old) old.remove();
        renderedPending.delete(id);
      }
    }
    if (pending.length === 0) {
      if (!pList.querySelector('.empty')) {
        pList.append(el('p', 'empty', 'No pending approvals.'));
      }
    } else {
      const emptyEl = pList.querySelector('.empty');
      if (emptyEl) emptyEl.remove();
      for (const p of pending) {
        const prior = document.getElementById('card-' + p.proposal_id);
        if (prior && prior.dataset.digest !== p.digest) { prior.remove();renderedPending.delete(p.proposal_id); }
        if (!renderedPending.has(p.proposal_id)) {
          const card = buildPendingCard(p);
          pList.prepend(card);
          renderedPending.add(p.proposal_id);
          card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        } else {
          const existing = document.getElementById('card-' + p.proposal_id);
          const cd = existing ? existing.querySelector('.countdown') : null;
          if (cd) cd.textContent = 'Expires in ' + p.remaining_seconds + 's';
        }
      }
    }

    const items = actData.items || [];
    const actJSON = JSON.stringify(items);
    if (actJSON !== lastActivityJSON) {
      lastActivityJSON = actJSON;
      renderRows(document.getElementById('activityBody'), items, 'request_id', activityRow, 'No gateway activity recorded yet.');
    }

    const histJSON = JSON.stringify(history.map(({capability_remaining_seconds, ...p}) => p));
    if (histJSON !== lastHistoryJSON) {
      lastHistoryJSON = histJSON;
      renderRows(document.getElementById('historyBody'), history, 'proposal_id', historyRow, 'No decisions recorded yet.');
    }
    for (const [i, row] of Array.from(document.getElementById('historyBody').children).entries()) {
      const countdown = row.querySelector('[data-grant-countdown]');
      if (countdown) countdown.textContent = formatMMSS(history[i].capability_remaining_seconds);
    }
  } catch (e) {
    document.getElementById('offlineBanner').style.display = 'block';
  }
}

async function pollLoop() {
  await refresh();
  setTimeout(pollLoop, 1200);
}
pollLoop();
</script>
</body>
</html>`))
