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
<title>ScopeLock MCP — Trusted Human Approval Console</title>
<style>
  :root { color-scheme: dark; }
  body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; }
  .wrap { max-width: 1020px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; border-bottom: 1px solid #1e293b; padding-bottom: 14px; }
  h1 { margin: 0; font-size: 22px; color: #f8fafc; }
  .sub { font-size: 13px; color: #94a3b8; margin-top: 4px; }
  .ceiling { background: #111c33; border: 1px solid #1e3a5f; border-radius: 10px; padding: 12px 16px; margin-bottom: 20px; font-size: 13px; color: #cbd5e1; }
  .section-title { font-size: 15px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; margin: 22px 0 12px; }
  .card { background: #162033; border: 1px solid #334155; border-radius: 12px; padding: 18px; margin-bottom: 16px; }
  .card.pending { border-color: #3b82f6; box-shadow: 0 0 0 1px rgba(59,130,246,0.25); }
  .meta { display: flex; flex-wrap: wrap; gap: 10px; font-size: 12px; color: #94a3b8; margin-bottom: 10px; font-family: ui-monospace, monospace; }
  .summary { font-size: 15px; color: #f8fafc; margin: 0 0 14px; line-height: 1.5; }
  .badges { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
  .pill { font-size: 12px; padding: 3px 9px; border-radius: 999px; font-weight: 600; }
  .pill.explicit { background: #064e3b; color: #a7f3d0; border: 1px solid #059669; }
  .pill.inferred { background: #451a03; color: #fde68a; border: 1px solid #d97706; }
  .pill.ambiguous { background: #3f1d2b; color: #fecdd3; border: 1px solid #e11d48; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 14px; }
  label { display: block; font-size: 12px; color: #94a3b8; margin-bottom: 4px; font-weight: 600; }
  input[type=text], input[type=number] { width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 7px; border: 1px solid #475569; background: #0b1120; color: #f8fafc; font-family: ui-monospace, monospace; font-size: 13px; }
  .checkrow { display: flex; align-items: center; gap: 10px; margin-top: 22px; font-size: 13px; }
  .actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  button { padding: 9px 16px; border-radius: 8px; border: none; font-weight: 600; font-size: 13px; cursor: pointer; }
  .btn-approve { background: #16a34a; color: #fff; }
  .btn-approve:hover { background: #15803d; }
  .btn-deny { background: #dc2626; color: #fff; }
  .btn-deny:hover { background: #b91c1c; }
  .btn-revoke { background: #9a3412; color: #ffedd5; padding: 5px 10px; font-size: 12px; }
  .btn-revoke:hover { background: #7c2d12; }
  .btn-logout { background: #334155; color: #e2e8f0; }
  .status { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .st-pending, .st-reviewed { background: #1d4ed8; color: #dbeafe; }
  .st-approved, .st-consumed, .st-enabled { background: #065f46; color: #d1fae5; }
  .st-denied, .st-revoked, .st-drifted { background: #7f1d1d; color: #fecaca; }
  .st-expired, .st-disabled { background: #334155; color: #cbd5e1; }
  .st-quarantined { background: #78350f; color: #fde68a; }
  .tabs { display: flex; gap: 8px; margin-bottom: 18px; border-bottom: 1px solid #1e293b; padding-bottom: 10px; }
  .tab-btn { background: #162033; color: #94a3b8; border: 1px solid #334155; padding: 8px 16px; border-radius: 8px; font-weight: 600; font-size: 13px; cursor: pointer; }
  .tab-btn.active { background: #1d4ed8; color: #f8fafc; border-color: #3b82f6; }
  .tool-row { cursor: pointer; }
  .tool-row:hover { background: #1e293b; }
  .tool-row.selected { background: #172554; }
  .notice-cli { background: #111c33; border: 1px solid #1e3a5f; border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; font-size: 13px; color: #cbd5e1; line-height: 1.5; }
  .warn-box { background: #451a03; border: 1px solid #d97706; color: #fef3c7; border-radius: 10px; padding: 14px 16px; margin: 14px 0; }
  .warn-box h4 { margin: 0 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.04em; color: #fde68a; }
  .warn-box.ok-none { background: #0f172a; border-color: #334155; color: #94a3b8; }
  .warn-box.ok-none h4 { color: #cbd5e1; }
  .blocked-box { background: #450a0a; border: 1px solid #dc2626; color: #fecaca; border-radius: 10px; padding: 14px 16px; margin: 14px 0; }
  .blocked-box h4 { margin: 0 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.04em; color: #fca5a5; }
  .auth-kv { display: grid; grid-template-columns: 120px 1fr; gap: 6px 12px; font-size: 13px; margin: 10px 0 14px; }
  .auth-k { color: #94a3b8; font-weight: 600; }
  .auth-v { color: #f8fafc; font-family: ui-monospace, monospace; overflow-wrap: anywhere; }
  .auth-list { margin: 6px 0 12px; padding-left: 20px; font-size: 13px; line-height: 1.6; }
  .auth-sub { font-size: 13px; font-weight: 700; color: #cbd5e1; margin: 12px 0 4px; }
  .cmd-box { background: #0b1120; border: 1px solid #334155; border-radius: 8px; padding: 10px 12px; font-family: ui-monospace, monospace; font-size: 12px; color: #93c5fd; overflow-wrap: anywhere; margin-top: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #1e293b; vertical-align: top; }
  th { color: #94a3b8; font-size: 12px; text-transform: uppercase; }
  .empty { color: #64748b; font-size: 14px; padding: 18px; text-align: center; border: 1px dashed #334155; border-radius: 10px; }
  .msg { padding: 10px 14px; border-radius: 8px; margin-bottom: 14px; font-size: 13px; display: none; }
  .msg.ok { display: block; background: #064e3b; color: #a7f3d0; border: 1px solid #059669; }
  .msg.err { display: block; background: #450a0a; color: #fecaca; border: 1px solid #dc2626; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>ScopeLock MCP — Trusted Human Approval Console</h1>
      <div class="sub">Out-of-process Ed25519 Biscuit signer &bull; OpenCode cannot access <code>issuer.key</code> or forge approvals</div>
    </div>
    <form method="POST" action="/logout"><button class="btn-logout" type="submit">Lock Console</button></form>
  </header>

  <div id="offlineBanner" class="msg err" style="display:none">Disconnected from ScopeLock Approval Server — retrying automatically...</div>
  <div id="ceilingBox" class="ceiling">Loading administrator policy ceiling...</div>
  <div id="flash" class="msg"></div>

  <nav class="tabs" role="tablist" aria-label="Mission Control views">
    <button type="button" class="tab-btn active" id="tabBtnMission" data-tab="mission" role="tab" aria-selected="true">Mission Control</button>
    <button type="button" class="tab-btn" id="tabBtnTools" data-tab="tools" role="tab" aria-selected="false">Tools (<span id="toolsCount">0</span>)</button>
  </nav>

  <div id="tabMission">
  <div class="section-title">Active Mission Scope (Zero Popups While In Bounds)</div>
  <div class="card" id="missionCard">
    <div id="missionStatus" style="margin-bottom:12px;font-size:14px;color:#cbd5e1">No active mission yet — click a 1-click preset below or submit a prompt in OpenCode.</div>
    <div class="actions" id="presetButtons" style="margin-bottom:12px"></div>
    <details style="margin-top:8px">
      <summary style="cursor:pointer;font-size:13px;color:#93c5fd;font-weight:600">+ Custom Mission Scope (auto-revokes any previous mission)</summary>
      <div class="grid" style="margin-top:10px">
        <div><label>Reviewed grants (JSON array)</label><textarea id="cmGrants" rows="6">[]</textarea></div>
        <div><label>TTL (seconds)</label><input type="number" id="cmTTL" min="10" max="1800" value="900"></div>
      </div>
      <button class="btn-approve" id="btnCustomMission">Review Custom Mission</button>
    </details>
  </div>

  <div class="section-title">Pending Step-Up Permission Proposals (<span id="pendingCount">0</span>)</div>
  <div id="pendingList"><div class="empty">No pending step-up proposals. While your active mission covers a task, OpenCode runs with zero interruptions.</div></div>

  <div class="section-title">Live Activity Timeline (Plain English + Backend Proof)</div>
  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Time</th>
          <th>Decision</th>
          <th>Action</th>
          <th>Authority</th>
          <th>Plain-English Reason</th>
          <th>Backend Proof</th>
        </tr>
      </thead>
      <tbody id="activityBody">
        <tr><td colspan="6" class="empty">No gateway activity recorded yet.</td></tr>
      </tbody>
    </table>
  </div>

  <div class="section-title">Recent Decisions &amp; Live Revocation</div>
  <div class="card">
    <table>
      <thead>
        <tr>
          <th>Proposal / Context</th>
          <th>Status</th>
          <th>Approved Scope</th>
          <th>Capability ID</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody id="historyBody">
        <tr><td colspan="5" class="empty">No decisions recorded yet.</td></tr>
      </tbody>
    </table>
  </div>
  </div>

  <div id="tabTools" style="display:none">
    <div class="notice-cli">
      <strong>Read-only tool catalog</strong> from the signed registry trusted at startup (as of service start; restart to refresh). Approvals, profile bindings, and enabling happen in the operator terminal with <code>scopelock-admin add</code> (never from the browser).
    </div>

    <div class="section-title">Signed Registry Tools</div>
    <div class="card">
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
let lastPresetsJSON = '';
let lastToolsJSON = '';
let toolsState = { registry_loaded: false, tools: [] };
let selectedToolOp = '';
let activeTab = 'mission';
let presetsByKey = Object.create(null);
let busy = false;
let maxTTLSec = 1800;

const PRESET_STYLES = {
  full: 'background:#0284c7',
  host: 'background:#4f46e5'
};

function flash(text, isErr) {
  const el = document.getElementById('flash');
  el.textContent = text;
  el.className = 'msg ' + (isErr ? 'err' : 'ok');
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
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
    flash(data.status === 'pending' ? 'Review and approve the new card.' : 'Active Mission armed: ' + payload.label + ' (Biscuit ' + (data.capability_id || '') + '). Previous missions auto-revoked.', false);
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
    flash(data.status === 'pending' ? 'Review the updated scope and digest before approving.' : approve ? ('Approved & signed Biscuit ' + (data.capability_id || '') + ' (now your active mission)') : ('Denied proposal ' + id), false);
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
    flash('Revoked capability ' + capId + ' (and all delegated children immediately).', false);
    await refresh();
  } finally {
    busy = false;
    if (btn) btn.disabled = false;
  }
}

function describeGrant(g) {
  return g.verb+' ('+g.op+') '+g.fields.map(f=>f.field+' ('+f.primitive+') '+JSON.stringify(f.display)).join(' · ');
}
function reviewLines(d) {
  if (d.mode==='full') return ['Complete scope',d.full];
  if (d.mode!=='diff') return ['Unrenderable proposal'];
  return [...d.current.map(g=>'Current · '+describeGrant(g)),...d.add.map(g=>'+ '+describeGrant(g)),...d.changes.map(c=>c.field+' '+(c.before?c.before+' → ':'')+c.after)];
}
function buildPendingCard(p) {
  const s = p.proposed_scope || {};
  const div = document.createElement('div');
  div.className = 'card pending';
  div.id = 'card-' + p.proposal_id;

  let badges = '';
  for (const x of (p.explicit_requirements || [])) badges += '<span class="pill explicit">Explicit: ' + esc(x) + '</span>';
  for (const x of (p.inferred_permissions || [])) badges += '<span class="pill inferred">AI-Inferred: ' + esc(x) + '</span>';
  for (const x of (p.ambiguous_or_missing || [])) badges += '<span class="pill ambiguous">Ambiguous: ' + esc(x) + '</span>';

  div.innerHTML =
    '<div class="meta">' +
      '<span><strong>' + esc(p.proposal_id) + '</strong></span>' +
      '<span>context: ' + esc(p.context_id) + '</span>' +
      (p.session_id ? '<span>session: ' + esc(p.session_id) + '</span>' : '') +
      (p.session_title ? '<span>Requested by ' + esc(p.session_title) + '</span>' : '') +
      '<span class="countdown">expires in ' + esc(p.remaining_seconds) + 's</span>' +
    '</div>' +
    '<p class="summary">' + esc(p.task_summary) + '</p>' +
    (badges ? '<div class="badges">' + badges + '</div>' : '') +
    '<strong>Scope digest ' + esc(p.digest.slice(0,19)) + '</strong>' +
    reviewLines(p.diff).map(line=>'<p style="white-space:pre-wrap;overflow-wrap:anywhere">'+esc(line)+'</p>').join('') +
    (p.diff.mode==='full' ? '' : '<details><summary>Edit scope and request a new review</summary><textarea rows="12" style="width:100%">'+esc(JSON.stringify(s,null,2))+'</textarea></details>') +
    '<div style="margin-bottom:12px"><label>Operator note / reason (optional)</label><input type="text" name="reason" placeholder="Optional note or denial reason"></div>' +
    '<div class="actions">' +
      '<button class="btn-approve" data-action="approve" data-id="' + esc(p.proposal_id) + '">Approve &amp; Sign Biscuit</button>' +
      '<button class="btn-deny" data-action="deny" data-id="' + esc(p.proposal_id) + '">Deny Request</button>' +
    '</div>';

  const known = new Set(['cidr','int_set','port_list','id_set','repo','path_prefix','abs_path_prefix','url_prefix','git_ref','enum','hostname','exact']);
  const valid = ['full','diff'].includes(p.diff.mode) &&
    [...(p.diff.current||[]),...(p.diff.add||[])].every(g=>g.fields.every(f=>known.has(f.primitive))) &&
    s.grants?.every(g=>Object.values(g.constraints).every(c=>known.has(c.primitive) && (c.primitive!=='exact'||p.diff.mode==='full')));
  if (!valid) div.querySelector('[data-action=approve]').disabled=true;
  div.dataset.digest=p.digest;
  div.editor=div.querySelector('textarea');
  if (div.editor) div.editor.oninput=()=>{
    div.querySelector('[data-action=approve]').textContent=div.editor.value===div.editor.defaultValue?'Approve & Sign Biscuit':'Review updated scope';
  };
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
    if (c) {
      document.getElementById('ceilingBox').textContent = 'Administrator ceiling · ' +
        reviewLines(data.ceiling_card).join(' · ') + ' · TTL ' + (c.ttl || '30m');
    } else {
      document.getElementById('ceilingBox').textContent = 'No static ceiling file configured (operator reviews all valid scopes directly).';
    }

    const presets = Array.isArray(data.presets) ? data.presets : [];
    const presetsJSON = JSON.stringify(presets);
    if (presetsJSON !== lastPresetsJSON) {
      lastPresetsJSON = presetsJSON;
      presetsByKey = Object.create(null);
      const presetBox = document.getElementById('presetButtons');
      if (presets.length === 0) {
        presetBox.innerHTML = '<span style="font-size:13px;color:#94a3b8">No 1-click presets available for this policy ceiling — use Custom Mission Scope below.</span>';
      } else {
        presetBox.innerHTML = presets.map(p => {
          presetsByKey[p.key] = p;
          const styleAttr = Object.prototype.hasOwnProperty.call(PRESET_STYLES, p.key)
            ? ' style="' + esc(PRESET_STYLES[p.key]) + '"'
            : '';
          return '<button class="btn-approve"' + styleAttr + ' data-preset="' + esc(p.key) + '">1-Click: ' + esc(p.label) + '</button>';
        }).join('');
      }
    }

    const am = data.active_mission;
    const amJSON = JSON.stringify(am || {});
    if (amJSON !== lastMissionJSON) {
      lastMissionJSON = amJSON;
      const ms = document.getElementById('missionStatus');
      if (am && am.active) {
        const sc = am.scope || {};
        ms.innerHTML =
          '<span class="status st-approved" style="margin-right:8px">ACTIVE MISSION</span>' +
          '<code>'+esc(reviewLines(am.card).join(" · "))+
          '</code> &bull; Biscuit <code>' + esc(am.capability_id) + '</code> &bull; expires in <strong>' + esc(formatMMSS(am.remaining_seconds)) + '</strong> ' +
          '<button class="btn-revoke" style="margin-left:10px" data-action="revoke" data-cap="' + esc(am.capability_id) + '" data-ctx="' + esc(am.context_id) + '">Revoke Mission</button>';
      } else {
        ms.innerHTML = '<span class="status st-expired" style="margin-right:8px">NO ACTIVE MISSION</span> Click a 1-click preset below (zero popups for 30m) or submit a prompt in OpenCode to trigger a step-up request.';
      }
    }

    const pending = (data.proposals || []).filter(p => p.status === 'pending');
    const history = (data.proposals || []).filter(p => p.status !== 'pending');
    document.getElementById('pendingCount').textContent = pending.length;
    document.title = pending.length > 0
      ? ('(' + pending.length + ') APPROVAL NEEDED — ScopeLock')
      : 'ScopeLock MCP — Trusted Human Approval Console';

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
        pList.innerHTML = '<div class="empty">No pending step-up proposals. While your active mission covers a task, OpenCode runs with zero interruptions.</div>';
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
          if (cd) cd.textContent = 'expires in ' + p.remaining_seconds + 's';
        }
      }
    }

    const items = actData.items || [];
    const actJSON = JSON.stringify(items);
    if (actJSON !== lastActivityJSON) {
      lastActivityJSON = actJSON;
      const actBody = document.getElementById('activityBody');
      if (items.length === 0) {
        actBody.innerHTML = '<tr><td colspan="6" class="empty">No gateway activity recorded yet.</td></tr>';
      } else {
        actBody.innerHTML = items.map(it => {
          const decClass = it.decision === 'ALLOW' ? 'st-approved' : 'st-denied';
          const bBadge = it.backend_status === 'EXECUTED'
            ? '<span class="status st-approved">EXECUTED</span>'
            : (it.backend_status === 'BLOCKED (0 ran)' ? '<span class="status st-denied">BLOCKED (0 ran)</span>' : '<span style="color:#64748b">—</span>');
          let authCol = '<span style="color:#64748b">—</span>';
          if (it.capability_id) {
            const dLabel = (it.delegation_depth === 0) ? 'Root (d=0)' : (it.delegation_depth > 0 ? 'Child (d=' + it.delegation_depth + ')' : 'Biscuit');
            authCol = '<code style="font-size:11px">' + esc(dLabel) + '<br>' + esc(it.capability_id.slice(0, 8)) + '</code>';
          }
          return '<tr>' +
            '<td><code>' + esc(it.time) + '</code></td>' +
            '<td><span class="status ' + decClass + '">' + esc(it.decision) + '</span></td>' +
            '<td><code>' + esc(it.summary) + '</code></td>' +
            '<td>' + authCol + '</td>' +
            '<td>' + esc(it.plain_reason || it.category) + '</td>' +
            '<td>' + bBadge + '</td>' +
          '</tr>';
        }).join('');
      }
    }

    const histJSON = JSON.stringify(history);
    if (histJSON !== lastHistoryJSON) {
      lastHistoryJSON = histJSON;
      const tbody = document.getElementById('historyBody');
      if (history.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty">No decisions recorded yet.</td></tr>';
      } else {
        tbody.innerHTML = history.map(p => {
          const sc = p.approved_scope || p.proposed_scope || {};
          const scopeText = reviewLines(p.diff).join(" · ");
          let stClass = 'st-expired', stLabel = p.status;
          if (p.revoked) { stClass = 'st-revoked'; stLabel = 'revoked'; }
          else if (p.status === 'denied') { stClass = 'st-denied'; stLabel = 'denied'; }
          else if (p.status === 'expired' || p.capability_expired) { stClass = 'st-expired'; stLabel = 'expired'; }
          else if (p.is_active_mission) { stClass = 'st-approved'; stLabel = 'active mission (' + formatMMSS(p.capability_remaining_seconds) + ')'; }
          else if (p.status === 'approved' || p.status === 'consumed') { stClass = 'st-pending'; stLabel = 'live (' + formatMMSS(p.capability_remaining_seconds) + ')'; }
          const canRevoke = p.capability_id && !p.revoked && !p.capability_expired && (p.status === 'approved' || p.status === 'consumed');
          return '<tr>' +
            '<td><code>' + esc(p.proposal_id) + '</code><br><span style="color:#94a3b8;font-size:12px">' + esc(p.task_summary) + '</span></td>' +
            '<td><span class="status ' + stClass + '">' + esc(stLabel) + '</span>' + (p.decision_reason ? '<div style="font-size:11px;color:#94a3b8;margin-top:4px">' + esc(p.decision_reason) + '</div>' : '') + '</td>' +
            '<td><code>' + esc(scopeText) + '</code></td>' +
            '<td><code>' + esc(p.capability_id || '—') + '</code></td>' +
            '<td>' + (canRevoke ? '<button class="btn-revoke" data-action="revoke" data-cap="' + esc(p.capability_id) + '" data-ctx="' + esc(p.context_id) + '">Revoke Now</button>' : '—') + '</td>' +
          '</tr>';
        }).join('');
      }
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
