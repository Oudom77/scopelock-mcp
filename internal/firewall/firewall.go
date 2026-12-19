// Package firewall is the ScopeLock enforcement point. For every protected
// tool call it runs, in order:
//
//  1. bounded invalid-request rate limiting;
//  2. strict unambiguous JSON and typed argument validation;
//  3. caller session / capability resolution (brokered zero-credential binding
//     or explicit Biscuit/handle resolution);
//  4. Biscuit signature-chain verification (with wire validation and Datalog
//     bounds) and evaluation of every block's checks plus the deny-by-default
//     policy, against facts the gateway derives from authenticated context and
//     parsed arguments;
//  5. synchronous cascading revocation check (fail-closed on store error);
//  6. upstream tool-contract SHA-256 fingerprint verification;
//  7. forwarding of validated arguments with correlated X-ScopeLock-Request-ID;
//  8. strict typed validation of upstream structured output;
//  9. structured audit logging (with honest AUDIT_UNAVAILABLE on write error).
//
// Any failure stops the pipeline; later steps do not run.
package firewall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/toolcontract"
)

// Gateway-emitted audit categories for internal error recovery and
// fail-closed pre-dispatch logging.
const (
	CategoryInternalError = "INTERNAL_ERROR"
	CategoryPreDispatch   = "AUTH_DISPATCHING"

	postDispatchPanicReason = "internal error after dispatch; execution outcome unknown, do not blindly retry"
)

// Config wires the gateway's dependencies.
type Config struct {
	Registry   *registry.Runtime
	Verifier   *auth.Verifier
	Delegation *delegation.Service
	// ApprovalClient, if configured, enables dynamic human-in-the-loop
	// permission proposals via the out-of-process trusted approval server.
	ApprovalClient *approval.Client
	// Broker is optional for legacy handle/token mode; when set, authenticated
	// session callers resolve capabilities strictly server-side with zero
	// credentials in LLM prompts or tool arguments.
	Broker *broker.Broker
	// Revocation checks Biscuit revocation IDs, sessions, and contexts before
	// dispatch. When set, store errors fail closed.
	Revocation *revocation.Store
	// Limiter bounds repeated invalid/forged credential attempts.
	Limiter  *DenialLimiter
	Upstream *backend.Client
	// Pins are the administrator-approved upstream tool contracts.
	Pins  *toolcontract.Pins
	Audit audit.Sink
	Now   func() time.Time
	// OrchestratorToken is REQUIRED and must be presented as a bearer token
	// on /orchestrator/mcp so unauthorized local clients cannot fetch root
	// task capabilities.
	OrchestratorToken string
	// WorkerToken, if non-empty, is additionally required as a bearer
	// connection credential on /worker/mcp (capabilities remain mandatory).
	WorkerToken string
	// ImplicitWorkerGrant enables "implicit grant" mode: no capability handle
	// is ever placed in model context. Orchestrator results omit cap_...
	// handles, delegate_capability defaults its parent to the active mission,
	// and a legacy (no session header) worker call that presents no
	// capability uses the NEWEST delegated child. Because the worker endpoint
	// is then the only thing standing between a caller and that grant, New
	// refuses this mode without a WorkerToken.
	ImplicitWorkerGrant bool
	// RequireBrokerSession requires every /worker/mcp protected tool call to
	// present an authenticated, context-bound broker session. Non-context-bound
	// cap_... handles, raw Biscuits, and ImplicitWorkerGrant are refused.
	// Enabled by default whenever both Registry and Broker are configured
	// unless AllowLegacyBearer is explicitly set.
	RequireBrokerSession bool
	// AllowLegacyBearer explicitly opts out of the default broker-session
	// requirement on the signed-registry + broker path for legacy demos/tests.
	// Cannot be combined with RequireBrokerSession.
	AllowLegacyBearer bool
	// CallUpstream overrides the upstream dispatch function used by enforce.
	// It exists only so tests can inject panics before or after the
	// pre-dispatch audit commit. Production callers leave it nil, which uses
	// (*backend.Client).CallVerifiedEvidence.
	CallUpstream func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error)
}

// Gateway is the enforcement point.
type Gateway struct {
	cfg                  Config
	requireBrokerSession bool

	missionMu     sync.Mutex
	missionCapID  string
	missionHandle string
	missionExp    time.Time
}

// New validates the configuration and returns a Gateway.
func New(cfg Config) (*Gateway, error) {
	switch {
	case cfg.Verifier == nil:
		return nil, errors.New("firewall: verifier is required")
	case cfg.Delegation == nil || cfg.Delegation.Store == nil:
		return nil, errors.New("firewall: delegation service is required")
	case cfg.Registry != nil && cfg.Registry.Profiles() != cfg.Verifier.Profiles():
		return nil, errors.New("firewall: registry and verifier disagree")
	case cfg.Registry == nil && cfg.Upstream == nil:
		return nil, errors.New("firewall: upstream is required")
	case cfg.Registry == nil && cfg.Pins == nil:
		return nil, errors.New("firewall: pinned tool contracts are required")
	case cfg.Audit == nil:
		return nil, errors.New("firewall: audit sink is required")
	case strings.TrimSpace(cfg.OrchestratorToken) == "":
		return nil, errors.New("firewall: orchestrator bearer token is required")
	case cfg.ImplicitWorkerGrant && strings.TrimSpace(cfg.WorkerToken) == "":
		return nil, errors.New("firewall: implicit worker grant requires a worker bearer token (the worker endpoint must be authenticated)")
	case cfg.RequireBrokerSession && cfg.AllowLegacyBearer:
		return nil, errors.New("firewall: RequireBrokerSession and AllowLegacyBearer cannot both be set")
	}
	requireBroker := cfg.RequireBrokerSession || (cfg.Registry != nil && cfg.Broker != nil && !cfg.AllowLegacyBearer)
	if requireBroker {
		if cfg.ImplicitWorkerGrant {
			return nil, errors.New("firewall: --implicit-worker-grant cannot be used when brokered session mode is enabled")
		}
		if cfg.Broker == nil {
			return nil, errors.New("firewall: RequireBrokerSession requires a session broker")
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Registry == nil {
		var err error
		cfg.Registry, err = registry.NewLabRuntime(cfg.Verifier.Profiles(), cfg.Upstream, cfg.Pins)
		if err != nil {
			return nil, err
		}
	}
	return &Gateway{cfg: cfg, requireBrokerSession: requireBroker}, nil
}

// Response is the JSON document returned to the agent for every tool call.
type Response struct {
	Decision         string `json:"decision"`
	Category         string `json:"category"`
	Reason           string `json:"reason,omitempty"`
	RequestID        string `json:"request_id"`
	BackendExecuted  bool   `json:"backend_executed"`
	ExecutionOutcome string `json:"execution_outcome,omitempty"`
	CapabilityID     string `json:"capability_id,omitempty"`
	Result           any    `json:"result,omitempty"`
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b[:])
}

func (g *Gateway) newEvent(endpoint, tool string) audit.Event {
	id := newRequestID()
	return audit.Event{
		Time:      g.cfg.Now().UTC(),
		RequestID: id,
		CallID:    id,
		Endpoint:  endpoint,
		Tool:      tool,
		Outcome:   audit.Deny,
		Contract:  audit.Contract{Status: "not_checked"},
	}
}

func setCapability(ev *audit.Event, inf auth.Info) {
	if inf.ID == "" {
		return
	}
	ev.CapabilityID = inf.ID
	ev.RootCapabilityID = inf.RootID
	depth := inf.Depth
	ev.DelegationDepth = &depth
}

// finish records the event and renders the tool result. If persisting the audit
// record fails, finish reports AUDIT_UNAVAILABLE honestly while preserving
// whether the decision allowed and whether the backend already executed.
func (g *Gateway) finish(ev audit.Event, result any) *mcp.CallToolResult {
	return g.record(ev, result).toolResult()
}

func (g *Gateway) record(ev audit.Event, result any) Response {
	auditErr := g.cfg.Audit.Record(ev)
	resp := Response{
		Decision:         ev.Outcome,
		Category:         ev.Category,
		Reason:           ev.Reason,
		RequestID:        ev.RequestID,
		BackendExecuted:  ev.BackendAttempted,
		ExecutionOutcome: ev.ExecutionOutcome,
		CapabilityID:     ev.CapabilityID,
		Result:           result,
	}
	if auditErr != nil {
		resp.Category = audit.AuditUnavailable
		resp.Reason = "decision log could not be written; inspect backend_executed before retrying"
		resp.Result = nil
	}
	return resp
}

func (resp Response) toolResult() *mcp.CallToolResult {
	isErr := resp.Decision != audit.Allow || resp.Category == audit.AuditUnavailable
	var body []byte
	var err error
	if resp.Decision == audit.ExecutionUnknown {
		body, err = json.Marshal(struct {
			Decision         string `json:"decision"`
			Category         string `json:"category"`
			Reason           string `json:"reason,omitempty"`
			RequestID        string `json:"request_id"`
			BackendAttempted bool   `json:"backend_attempted"`
			BackendExecuted  bool   `json:"backend_executed"`
			ExecutionOutcome string `json:"execution_outcome"`
			CapabilityID     string `json:"capability_id,omitempty"`
		}{
			Decision:         audit.ExecutionUnknown,
			Category:         resp.Category,
			Reason:           resp.Reason,
			RequestID:        resp.RequestID,
			BackendAttempted: true,
			BackendExecuted:  true,
			ExecutionOutcome: audit.ExecutionUnknown,
			CapabilityID:     resp.CapabilityID,
		})
	} else {
		body, err = json.Marshal(resp)
	}
	if err != nil {
		if resp.Decision == audit.ExecutionUnknown {
			body = []byte(`{"decision":"unknown","category":"INTERNAL_ERROR","reason":"internal error after dispatch; execution outcome unknown, do not blindly retry","backend_attempted":true,"backend_executed":true,"execution_outcome":"unknown"}`)
		} else {
			body = []byte(`{"decision":"deny","category":"INTERNAL_ERROR","backend_executed":false}`)
		}
		isErr = true
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(body)}},
		IsError: isErr,
	}
}

func deny(ev *audit.Event, category, reason string) {
	ev.Outcome = audit.Deny
	ev.Category = category
	ev.Reason = reason
}

// denyAuth maps a capability rejection to an audit category.
func denyAuth(ev *audit.Event, err error, scopeCategory string) {
	switch auth.KindOf(err) {
	case auth.KindExpired:
		deny(ev, audit.CapabilityExpired, err.Error())
	case auth.KindScope:
		deny(ev, scopeCategory, err.Error())
	case auth.KindTimeout:
		deny(ev, audit.InvalidCapability, auth.DenialReason(err))
	default:
		deny(ev, audit.InvalidCapability, err.Error())
	}
}

// refKind describes a capability reference for logs without revealing it.
func refKind(ref string) string {
	switch {
	case strings.TrimSpace(ref) == "":
		return "missing"
	case strings.HasPrefix(strings.TrimSpace(ref), delegation.HandlePrefix):
		return "handle"
	default:
		return "token"
	}
}

func callerRateKey(ctx context.Context, endpoint string) string {
	if authSess, ok := callerSessionFromContext(ctx); ok && authSess.session.ID != "" {
		return endpoint + "|sess:" + authSess.session.ID
	}
	if host := callerHostFromContext(ctx); host != "" {
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			return endpoint + "|host:loopback"
		}
		return endpoint + "|host:" + host
	}
	return endpoint + "|local"
}

// checkRevocation verifies all Biscuit block revocation IDs, the full caller
// session ancestor chain (leaf -> parent -> root), and context ID against the
// trusted revocation store (failing closed on error).
func (g *Gateway) checkRevocation(ev *audit.Event, revIDs []string) bool {
	if g.cfg.Revocation == nil {
		return true
	}
	var sessionChain []string
	if ev.SessionID != "" {
		if g.cfg.Broker != nil && g.cfg.Broker.Sessions != nil {
			if chain, err := g.cfg.Broker.Sessions.SessionChain(ev.SessionID); err == nil {
				sessionChain = chain
			} else {
				sessionChain = []string{ev.SessionID}
			}
		} else {
			sessionChain = []string{ev.SessionID}
		}
	}
	revoked, entry, err := g.cfg.Revocation.CheckChain(revIDs, sessionChain, ev.ContextID)
	if err != nil {
		deny(ev, audit.RevocationUnavailable, "revocation state is unavailable or corrupted; failing closed")
		return false
	}
	if revoked {
		reason := fmt.Sprintf("authorization has been revoked (%s)", entry.Kind)
		if entry.Reason != "" {
			reason += ": " + entry.Reason
		}
		deny(ev, audit.CapabilityRevoked, reason)
		return false
	}
	ev.ChecksPassed = append(ev.ChecksPassed, "revocation_checked")
	return true
}

func missionPolicyScope(pm *policy.ProfileMap, c policy.ScopeV2, contextID string, expiresAt time.Time) (policy.ScopeV2, bool) {
	sc, err := c.Normalize(pm)
	return sc, err == nil && sc.NotAfter.Equal(expiresAt) && (sc.ContextID == "" || sc.ContextID == contextID)
}

func (g *Gateway) cachedMissionHandle(capID string, tokenBytes []byte, expiresAt time.Time, scope policy.ScopeV2, haveScope bool) (string, error) {
	g.missionMu.Lock()
	defer g.missionMu.Unlock()
	now := g.cfg.Now()
	if g.missionCapID == capID && g.missionHandle != "" && now.Before(g.missionExp) {
		if _, _, err := g.cfg.Delegation.Store.Resolve(g.missionHandle); err == nil {
			return g.missionHandle, nil
		}
	}
	var h string
	var err error
	if haveScope {
		h, err = g.cfg.Delegation.Store.PutWithScope(tokenBytes, expiresAt, scope)
	} else {
		h, err = g.cfg.Delegation.Store.Put(tokenBytes, expiresAt)
	}
	if err != nil {
		return "", err
	}
	g.missionCapID = capID
	g.missionHandle = h
	g.missionExp = expiresAt
	return h, nil
}

// ---- protected tools -------------------------------------------------------

// protected shares validation, rate limiting and enforcement across MCP and
// host calls. Only the trusted host callback can supply a grant for the latter.
func (g *Gateway) protected(ctx context.Context, endpoint, tool string, raw json.RawMessage, selectGrant GrantSelector) (resp Response) {
	ev := g.newEvent(endpoint, audit.SanitizeToolName(tool))
	ev.ExecutionOutcome = audit.ExecutionDenied
	host := selectGrant != nil
	if host {
		caller, _ := callerSessionFromContext(ctx)
		ev.SessionID, ev.ContextID = caller.session.ID, caller.session.ContextID
	}
	marker := dispatchMarkerFromContext(ctx)
	if marker == nil {
		marker = &DispatchMarker{}
	}
	defer func() {
		if recover() != nil {
			resp = g.recoverProtectedPanic(ev, marker)
		}
	}()
	route, ok := g.cfg.Registry.Resolve(tool)
	if ok {
		ev.Tool = tool
		if prof, hasProf := g.cfg.Verifier.Profiles().Lookup(route.Key); hasProf {
			ev.Effect = prof.Effect
		}
	}
	if !g.cfg.Limiter.Allow(callerRateKey(ctx, endpoint)) {
		deny(&ev, audit.RateLimited, "too many invalid authorization attempts; try again after cooldown")
		return g.record(ev, nil)
	}
	key := route.Key
	op, _ := key.OperationID()
	if g.cfg.Registry.State(op) == registry.Disabled {
		ev.Contract.Status = "disabled"
		deny(&ev, audit.ToolContractMismatch, auth.ErrPolicyChanged.Error()+" (disabled pending review)")
		return g.record(ev, nil)
	}
	if !ok {
		ev.Tool = "(unknown)"
		deny(&ev, audit.UnknownTool, "tool is not exposed by this endpoint")
		return g.record(ev, nil)
	}
	var capRef, grantID string
	var err error
	if !host {
		raw, capRef, grantID, err = splitCredentials(raw)
		if err != nil {
			deny(&ev, audit.ToolArgumentDenied, "invalid arguments")
			return g.record(ev, nil)
		}
	}
	req, err := policy.Extract(g.cfg.Verifier.Profiles(), key, raw, g.cfg.Now())
	if err != nil {
		deny(&ev, audit.ToolArgumentDenied, "invalid arguments for reviewed profile")
		return g.record(ev, nil)
	}
	args := req.Args.Forward
	ev.Params = map[string]any{"capability": refKind(capRef)}
	for name, ca := range req.Args.Constrained {
		switch ca.Primitive {
		case "exact":
			// Never log untrusted free-text values.
		case "repo":
			ev.Params[name] = ca.Canonical
		default:
			ev.Params[name] = args[name]
		}
	}
	if host {
		selection := selectGrant(req)
		if selection.GrantID == "" {
			deny(&ev, selection.Category, selection.Reason)
			return g.record(ev, nil)
		}
		grantID = selection.GrantID
		// A human decision can take minutes. Evaluate time at dispatch.
		req.Now = g.cfg.Now()
	}
	return g.enforce(ctx, endpoint, &ev, marker, capRef, grantID, req, args, route)
}

// recoverProtectedPanic builds the response for a panic recovered inside
// protected. It guards itself so a panicking audit sink or registry cannot
// escape the recover path and leave the caller with no answer.
func (g *Gateway) recoverProtectedPanic(ev audit.Event, marker *DispatchMarker) (resp Response) {
	dispatched := marker.Dispatched() || ev.BackendAttempted
	defer func() {
		if recover() != nil {
			resp = panicFallbackResponse(ev, dispatched)
		}
	}()
	if dispatched {
		ev.Time = g.cfg.Now().UTC()
		ev.BackendAttempted = true
		ev.ExecutionOutcome = audit.ExecutionUnknown
		deny(&ev, CategoryInternalError, postDispatchPanicReason)
		resp = g.record(ev, nil)
		resp.Decision = audit.ExecutionUnknown
		resp.ExecutionOutcome = audit.ExecutionUnknown
		resp.BackendExecuted = true
		return resp
	}
	deny(&ev, CategoryInternalError, "internal error")
	ev.ExecutionOutcome = audit.ExecutionDenied
	return g.record(ev, nil)
}

func panicFallbackResponse(ev audit.Event, dispatched bool) Response {
	if dispatched {
		return Response{
			Decision:         audit.ExecutionUnknown,
			Category:         CategoryInternalError,
			Reason:           postDispatchPanicReason,
			RequestID:        ev.RequestID,
			BackendExecuted:  true,
			ExecutionOutcome: audit.ExecutionUnknown,
			CapabilityID:     ev.CapabilityID,
		}
	}
	return Response{
		Decision:         audit.Deny,
		Category:         CategoryInternalError,
		Reason:           "internal error",
		RequestID:        ev.RequestID,
		BackendExecuted:  false,
		ExecutionOutcome: audit.ExecutionDenied,
		CapabilityID:     ev.CapabilityID,
	}
}

// enforce runs steps 3-9 of the pipeline for an already-parsed request.
func (g *Gateway) enforce(ctx context.Context, endpoint string, ev *audit.Event, marker *DispatchMarker, capRef, grantID string, req policy.Request, upstreamArgs map[string]any, route registry.Route) Response {
	ev.ChecksPassed = []string{"typed_arguments"}
	rateKey := callerRateKey(ctx, endpoint)

	var token []byte
	// trustedScope is what the gateway ITSELF granted for this capability
	// (delegation request, human-approved mission, or broker grant record). It
	// is used only to explain a denial to the operator, never to authorize.
	// Raw tokens have no trusted record, and nothing is ever parsed out of a
	// presented token for this purpose.
	var trustedScope policy.ScopeV2
	var scopeTrusted bool
	if g.requireBrokerSession && strings.TrimSpace(capRef) != "" {
		g.cfg.Limiter.RecordInvalid(rateKey)
		deny(ev, audit.SessionDenied, "bearer capability handles and raw tokens are disabled; use a brokered session")
		return g.record(*ev, nil)
	}
	if authSess, hasSession := callerSessionFromContext(ctx); hasSession {
		// Authenticated brokered session path: credentials never travel in LLM arguments.
		if authSess.err != nil {
			g.cfg.Limiter.RecordInvalid(rateKey)
			switch {
			case errors.Is(authSess.err, session.ErrSessionRevoked):
				deny(ev, audit.CapabilityRevoked, "caller session has been revoked")
			case errors.Is(authSess.err, session.ErrSessionExpired):
				deny(ev, audit.CapabilityExpired, "caller session has expired")
			default:
				deny(ev, audit.SessionDenied, "caller session authentication failed")
			}
			return g.record(*ev, nil)
		}
		if g.cfg.Broker == nil {
			deny(ev, audit.SessionDenied, "session broker is not configured on this gateway")
			return g.record(*ev, nil)
		}
		if g.requireBrokerSession && strings.TrimSpace(authSess.session.ContextID) == "" {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(ev, audit.SessionDenied, "authenticated session is missing a bound context_id")
			return g.record(*ev, nil)
		}
		ev.SessionID = authSess.session.ID
		ev.ContextID = authSess.session.ContextID
		// Enforce endpoint role matches authenticated session role.
		if endpoint == EndpointWorker && authSess.session.Role != policy.RoleWorker {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(ev, audit.SessionDenied, "orchestrator session may not invoke worker protected tools directly")
			return g.record(*ev, nil)
		}
		tok, view, err := g.cfg.Broker.ResolveForCaller(authSess.session, strings.TrimSpace(grantID))
		if err != nil {
			switch {
			case errors.Is(err, revocation.ErrUnavailable):
				deny(ev, audit.RevocationUnavailable, "revocation state is unavailable or corrupted; failing closed")
			case errors.Is(err, broker.ErrGrantRevoked):
				deny(ev, audit.CapabilityRevoked, "capability grant or parent authorization has been revoked")
			case errors.Is(err, broker.ErrGrantExpired):
				deny(ev, audit.CapabilityExpired, "capability grant has expired")
			case errors.Is(err, broker.ErrUnauthorizedGrant):
				g.cfg.Limiter.RecordInvalid(rateKey)
				deny(ev, audit.SessionDenied, "caller session is not entitled to use this grant")
			default:
				g.cfg.Limiter.RecordInvalid(rateKey)
				deny(ev, audit.InvalidCapability, err.Error())
			}
			return g.record(*ev, nil)
		}
		if g.requireBrokerSession && (view.Scope.ContextID == "" || view.Scope.ContextID != authSess.session.ContextID) {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(ev, audit.SessionDenied, "capability is not bound to the caller's session context")
			return g.record(*ev, nil)
		}
		token = tok
		ev.GrantID = view.GrantID
		if hasScope(view.Scope) {
			trustedScope, scopeTrusted = view.Scope, true
		}
		ev.Params["capability"] = "broker_session"
		req.ContextID = authSess.session.ContextID
		req.CallerRole = authSess.session.Role
		ev.ChecksPassed = append(ev.ChecksPassed, "authenticated_session", "broker_entitlement")
	} else {
		if g.requireBrokerSession {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(ev, audit.SessionDenied, "brokered context-bound session is required on /worker/mcp; legacy bearer handles and raw tokens are disabled")
			return g.record(*ev, nil)
		}
		// Explicit capability path (offline-attenuated Biscuit tokens or legacy handles).
		if strings.TrimSpace(capRef) == "" && g.cfg.ImplicitWorkerGrant && endpoint == EndpointWorker {
			// Implicit grant: use the NEWEST delegated child only. Never a
			// root/mission handle, and never an older child as a fallback;
			// revocation/expiry of the newest child is enforced below by the
			// same checks as an explicit capability.
			handle, ok := g.cfg.Delegation.NewestDelegated()
			if !ok {
				g.cfg.Limiter.RecordInvalid(rateKey)
				deny(ev, audit.InvalidCapability, "no delegated worker grant: the orchestrator must call delegate_capability first")
				return g.record(*ev, nil)
			}
			capRef = handle
			if ev.Params == nil {
				ev.Params = map[string]any{}
			}
			ev.Params["capability"] = "implicit_latest_delegation"
		}
		if strings.TrimSpace(capRef) == "" {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(ev, audit.InvalidCapability, "missing capability: every protected tool call must present one")
			return g.record(*ev, nil)
		}
		var err error
		token, _, err = g.cfg.Delegation.Store.Resolve(capRef)
		if err != nil {
			g.cfg.Limiter.RecordInvalid(rateKey)
			denyAuth(ev, err, audit.CapabilityScopeDenied)
			return g.record(*ev, nil)
		}
		trustedScope, scopeTrusted = g.cfg.Delegation.Store.ScopeOf(capRef)
		scopeTrusted = scopeTrusted && hasScope(trustedScope)
		if endpoint == EndpointWorker {
			req.CallerRole = policy.RoleWorker
		}
	}

	inf, recheck, err := g.cfg.Verifier.AuthorizeForDispatch(token, req)
	setCapability(ev, inf)
	if err != nil {
		switch auth.KindOf(err) {
		case auth.KindInvalid:
			g.cfg.Limiter.RecordInvalid(rateKey)
		case auth.KindTimeout:
			// Timeout may occur before signature verification completes.
		default:
			ev.ChecksPassed = append(ev.ChecksPassed, "biscuit_signature_chain")
		}
		denyAuth(ev, err, audit.CapabilityScopeDenied)
		if ev.Category == audit.CapabilityScopeDenied {
			enrichScopeDenial(ev, req, trustedScope, scopeTrusted, err)
		}
		return g.record(*ev, nil)
	}
	ev.ChecksPassed = append(ev.ChecksPassed,
		"biscuit_signature_chain", "audience", "expiration", "operation_granted", "capability_scope")

	if !g.checkRevocation(ev, inf.RevocationIDs) {
		return g.record(*ev, nil)
	}

	var contract toolcontract.Result
	checked := false
	preAuditFailed := false
	upstreamCtx := backend.WithRequestID(ctx, ev.CallID)
	callFn := func(ctx context.Context, client *backend.Client, name string, args map[string]any, verify func(*mcp.Tool) error) (backend.CallEvidence, error) {
		return client.CallVerifiedEvidence(ctx, name, args, verify)
	}
	if g.cfg.CallUpstream != nil {
		callFn = g.cfg.CallUpstream
	}
	callEv, err := callFn(upstreamCtx, route.Client, req.Tool.Tool, upstreamArgs, func(current *mcp.Tool) error {
		contract = g.cfg.Registry.Check(route, current)
		if !contract.OK() || contract.Actual != req.Contract {
			return fmt.Errorf("status %s", contract.Status)
		}
		// Bind the ambient contract to this connection's live definition.
		// Repeat authorization at dispatch so time and revocation cannot
		// become stale while the upstream catalog is read.
		if err := recheck(g.cfg.Now(), contract.Actual); err != nil {
			denyAuth(ev, err, audit.CapabilityScopeDenied)
			return err
		}
		if !g.checkRevocation(ev, inf.RevocationIDs) {
			return errors.New("revoked")
		}
		// Persist the pre-dispatch authorization decision before calling the
		// backend so a failing audit sink aborts the call (fail closed) with
		// zero backend executions rather than losing evidence after execution.
		preEv := *ev
		preEv.Time = g.cfg.Now().UTC()
		preEv.Contract = audit.Contract{Status: contract.Status, Expected: contract.Expected, Actual: contract.Actual}
		preEv.ChecksPassed = append(append([]string(nil), ev.ChecksPassed...), "tool_contract_fingerprint")
		preEv.Outcome = audit.Allow
		preEv.Category = CategoryPreDispatch
		preEv.BackendAttempted = false
		preEv.ExecutionOutcome = ""
		if err := g.cfg.Audit.Record(preEv); err != nil {
			preAuditFailed = true
			return err
		}
		checked = true
		ev.Contract = preEv.Contract
		marker.mark(ev.RequestID)
		return nil
	})
	ev.BackendAttempted = callEv.Attempted
	if !callEv.Attempted {
		marker.clear()
	}
	if contract.Status != "" {
		ev.Contract = audit.Contract{Status: contract.Status, Expected: contract.Expected, Actual: contract.Actual}
	}
	if preAuditFailed {
		ev.ExecutionOutcome = audit.ExecutionDenied
		deny(ev, audit.AuditUnavailable, "pre-dispatch decision log could not be written; call aborted before backend execution")
		return Response{
			Decision:        ev.Outcome,
			Category:        ev.Category,
			Reason:          ev.Reason,
			RequestID:       ev.RequestID,
			BackendExecuted: false,
			CapabilityID:    ev.CapabilityID,
		}
	}
	if ev.Category != "" {
		ev.ExecutionOutcome = audit.ExecutionDenied
		return g.record(*ev, nil)
	}
	switch {
	case errors.Is(err, backend.ErrContract) || err == nil && !checked:
		ev.ExecutionOutcome = audit.ExecutionDenied
		deny(ev, audit.ToolContractMismatch,
			auth.ErrPolicyChanged.Error()+" (upstream contract "+ev.Contract.Status+")")
		return g.record(*ev, nil)
	case err != nil:
		if callEv.Outcome == backend.OutcomeUnknown {
			ev.ExecutionOutcome = audit.ExecutionUnknown
		} else {
			ev.ExecutionOutcome = audit.ExecutionNotSent
		}
		deny(ev, audit.UpstreamUnavailable, "the protected tool server could not be reached or verified; failing closed")
		return g.record(*ev, nil)
	}
	ev.ExecutionOutcome = audit.ExecutionCompleted
	ev.ToolError = callEv.ToolError
	ev.ChecksPassed = append(ev.ChecksPassed, "tool_contract_fingerprint")

	prof, _ := g.cfg.Verifier.Profiles().Lookup(req.Tool)
	result, err := route.Client.Output(req.Tool.Tool, req.Contract, upstreamArgs, callEv.Result, prof.Output.MaxBytes)
	if err != nil {
		deny(ev, audit.UpstreamResultDenied, "the protected tool returned an invalid or unexpected structured output")
		return g.record(*ev, nil)
	}
	ev.ChecksPassed = append(ev.ChecksPassed, "typed_upstream_output")
	ev.Outcome = audit.Allow
	ev.Category = audit.AuthAllowed
	return g.record(*ev, result)
}

// ---- orchestrator tools ----------------------------------------------------

// GetTaskCapability hands the orchestrator a reference to the currently active
// human-approved mission capability (dynamic mode) or static task capability.
func (g *Gateway) GetTaskCapability(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, "get_task_capability")
	rateKey := callerRateKey(ctx, endpoint)
	if !g.cfg.Limiter.Allow(rateKey) {
		deny(&ev, audit.RateLimited, "too many invalid authorization attempts; try again after cooldown")
		return g.finish(ev, nil)
	}
	if err := decodeStrict(raw, &noArgs{}); err != nil {
		g.cfg.Limiter.RecordInvalid(rateKey)
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	authSess, hasSession := callerSessionFromContext(ctx)
	if hasSession {
		if authSess.err != nil {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(&ev, audit.SessionDenied, "caller session authentication failed")
			return g.finish(ev, nil)
		}
		if authSess.session.Role != policy.RoleOrchestrator {
			g.cfg.Limiter.RecordInvalid(rateKey)
			deny(&ev, audit.SessionDenied, "only orchestrator sessions may retrieve task capabilities")
			return g.finish(ev, nil)
		}
		ev.SessionID = authSess.session.ID
		ev.ContextID = authSess.session.ContextID
	}
	// Brokered session callers with an active mission are bound server-side
	// and never receive a bearer handle.
	if hasSession && g.cfg.Broker != nil && g.cfg.ApprovalClient != nil {
		if mission, err := g.cfg.ApprovalClient.ActiveMission(ctx); err == nil && mission != nil && mission.Token != "" {
			if tokenBytes, decErr := auth.Decode(mission.Token); decErr == nil {
				if inf, inspErr := g.cfg.Verifier.Inspect(tokenBytes); inspErr == nil {
					if !matchesIssuedGrant(inf, mission) {
						deny(&ev, audit.InvalidCapability, "approved scope mismatch")
						return g.finish(ev, nil)
					}
					setCapability(&ev, inf)
					if ev.ContextID == "" {
						ev.ContextID = mission.ContextID
					}
					if !g.checkRevocation(&ev, inf.RevocationIDs) {
						return g.finish(ev, nil)
					}
					if mission.ContextID != "" && mission.ContextID != authSess.session.ContextID {
						deny(&ev, audit.SessionDenied, "active mission belongs to a different authorization context")
						return g.finish(ev, nil)
					}
					view, bindErr := g.cfg.Broker.BindRoot(authSess.session, tokenBytes, mission.ExpiresAt)
					if bindErr != nil {
						deny(&ev, audit.SessionDenied, bindErr.Error())
						return g.finish(ev, nil)
					}
					ev.GrantID = view.GrantID
					ev.Outcome = audit.Allow
					ev.Category = audit.TaskCapabilityIssued
					ev.ChecksPassed = append(ev.ChecksPassed, "human_approved_mission", "biscuit_signature_chain")
					return g.finish(ev, map[string]any{
						"grant_id":       view.GrantID,
						"capability_id":  inf.ID,
						"approved_scope": mission.ApprovedScope,
						"expires_at":     mission.ExpiresAt.UTC().Format(time.RFC3339),
						"policy":         inf.Dump,
						"note":           "Active human-approved mission capability bound to your broker session (zero bearer credentials exposed).",
					})
				}
			}
		}
	}
	root, ok := g.legacyRoot(ctx, &ev)
	if !ok {
		return g.finish(ev, nil)
	}
	ev.Outcome = audit.Allow
	ev.Category = audit.TaskCapabilityIssued
	if root.mission != nil {
		ev.ChecksPassed = append(ev.ChecksPassed, "human_approved_mission", "biscuit_signature_chain")
		out := map[string]any{
			"capability_id":  root.inf.ID,
			"approved_scope": root.mission.ApprovedScope,
			"expires_at":     root.mission.ExpiresAt.UTC().Format(time.RFC3339),
			"policy":         root.inf.Dump,
			"note":           "Active human-approved mission capability. Delegate ONLY within approved_scope; call request_approval ONLY if the task requires stepping outside this scope.",
		}
		if g.cfg.ImplicitWorkerGrant {
			out["note"] = "Active human-approved mission. No capability handle is needed: call delegate_capability WITHOUT a capability argument, only within approved_scope; call request_approval ONLY if the task requires stepping outside this scope."
		} else {
			out["capability"] = root.handle
		}
		return g.finish(ev, out)
	}
	ev.ChecksPassed = append(ev.ChecksPassed, "biscuit_signature_chain")
	out := map[string]any{
		"policy": root.inf.Dump,
		"note":   "Bearer reference to the administrator-issued capability. Delegate a narrower capability to subagents; never pass this one on.",
	}
	if g.cfg.ImplicitWorkerGrant {
		out["capability_id"] = root.inf.ID
		out["note"] = "Administrator-issued task capability is held by the gateway. No capability handle is needed: call delegate_capability WITHOUT a capability argument to create a narrower grant."
	} else {
		out["capability"] = root.handle
	}
	return g.finish(ev, out)
}

// legacyRootRef is the active root capability as seen by a legacy (non-session)
// caller: the human-approved mission if one is active, else the static task
// capability.
type legacyRootRef struct {
	handle  string
	inf     auth.Info
	mission *approval.IssuedGrant // nil for the static task capability
}

// legacyRoot resolves the root capability for legacy callers. It is the single
// source used by both get_task_capability and (in implicit mode)
// delegate_capability. On failure it records the denial in ev and returns false.
func (g *Gateway) legacyRoot(ctx context.Context, ev *audit.Event) (legacyRootRef, bool) {
	// Prefer an active human-approved mission from the trusted approval server
	// so follow-up tasks inside the approved mission run with zero popups.
	if g.cfg.ApprovalClient != nil {
		if mission, err := g.cfg.ApprovalClient.ActiveMission(ctx); err == nil && mission != nil && mission.Token != "" {
			tokenBytes, decErr := auth.Decode(mission.Token)
			if decErr == nil {
				inf, inspErr := g.cfg.Verifier.Inspect(tokenBytes)
				if inspErr == nil {
					if !matchesIssuedGrant(inf, mission) {
						deny(ev, audit.InvalidCapability, "approved scope mismatch")
						return legacyRootRef{}, false
					}
					setCapability(ev, inf)
					if ev.ContextID == "" {
						ev.ContextID = mission.ContextID
					}
					if !g.checkRevocation(ev, inf.RevocationIDs) {
						return legacyRootRef{}, false
					}
					mScope, haveScope := missionPolicyScope(g.cfg.Verifier.Profiles(), mission.ApprovedScope, mission.ContextID, mission.ExpiresAt)
					handle, putErr := g.cachedMissionHandle(inf.ID, tokenBytes, mission.ExpiresAt, mScope, haveScope)
					if putErr == nil {
						return legacyRootRef{handle: handle, inf: inf, mission: mission}, true
					}
				}
			}
		}
	}
	handle, inf, err := g.cfg.Delegation.TaskCapability()
	setCapability(ev, inf)
	if err != nil {
		if auth.KindOf(err) != 0 {
			denyAuth(ev, err, audit.InvalidCapability)
		} else {
			msg := err.Error()
			if g.cfg.ApprovalClient != nil {
				msg = "no active mission capability yet; call request_approval to propose a scope for human approval"
			}
			deny(ev, audit.TaskCapabilityMissing, msg)
		}
		return legacyRootRef{}, false
	}
	if !g.checkRevocation(ev, inf.RevocationIDs) {
		return legacyRootRef{}, false
	}
	return legacyRootRef{handle: handle, inf: inf}, true
}

// DelegateCapability attenuates a parent capability into a narrower child.
func (g *Gateway) DelegateCapability(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, "delegate_capability")
	if !g.cfg.Limiter.Allow(callerRateKey(ctx, endpoint)) {
		deny(&ev, audit.RateLimited, "too many invalid authorization attempts; try again after cooldown")
		return g.finish(ev, nil)
	}
	var a delegateArgs
	if err := decodeStrict(raw, &a); err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	// Never log proposed string slices before parsing/validation: a caller
	// could accidentally or maliciously put bearer material in targets or
	// artifact_ids.
	ev.Params = map[string]any{
		"target_count":   len(a.Targets),
		"port_count":     len(a.Ports),
		"artifact_count": len(a.ArtifactIDs),
		"ttl_seconds":    a.TTLSeconds,
		"capability":     refKind(a.Capability),
	}
	if a.TTLSeconds < 0 || a.TTLSeconds > 24*3600 {
		deny(&ev, audit.ToolArgumentDenied, "ttl_seconds is out of range")
		return g.finish(ev, nil)
	}
	for _, id := range a.ArtifactIDs {
		if !policy.ValidArtifactID(id) {
			deny(&ev, audit.ToolArgumentDenied, "artifact_ids must be predefined lab artifact identifiers")
			return g.finish(ev, nil)
		}
	}

	var ports []int
	if a.Ports != nil {
		ports = make([]int, len(a.Ports))
	}
	for i, v := range a.Ports {
		if v < 1 || v > 65535 {
			deny(&ev, audit.ToolArgumentDenied, "invalid port")
			return g.finish(ev, nil)
		}
		ports[i] = int(v)
	}
	// A universal prefix is a scope violation, even before subset checking.
	for _, target := range a.Targets {
		if prefix, err := netip.ParsePrefix(target); err == nil && prefix.Bits() == 0 {
			deny(&ev, audit.DelegationScopeViolation, "universal prefixes are forbidden")
			return g.finish(ev, nil)
		}
	}
	grants, err := requestedGrants(g.cfg.Verifier.Profiles(), a.Grants, a.Targets, ports, a.ArtifactIDs)
	if err != nil {
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	// Brokered session delegation path: returns ONLY non-secret grant metadata.
	if authSess, hasSession := callerSessionFromContext(ctx); hasSession {
		if authSess.err != nil {
			deny(&ev, audit.SessionDenied, "caller session authentication failed")
			return g.finish(ev, nil)
		}
		if g.cfg.Broker == nil {
			deny(&ev, audit.SessionDenied, "session broker is not configured on this gateway")
			return g.finish(ev, nil)
		}
		ev.SessionID = authSess.session.ID
		ev.ContextID = authSess.session.ContextID
		scope := policy.ScopeV2{Version: 2, Audience: g.cfg.Verifier.Audience(), Grants: grants}
		out, err := g.cfg.Broker.Delegate(authSess.session, strings.TrimSpace(a.GrantID), scope, time.Duration(a.TTLSeconds)*time.Second)
		if err != nil {
			switch {
			case errors.Is(err, revocation.ErrUnavailable):
				deny(&ev, audit.RevocationUnavailable, "revocation state is unavailable or corrupted; failing closed")
			case errors.Is(err, broker.ErrGrantRevoked):
				deny(&ev, audit.CapabilityRevoked, "parent capability grant has been revoked")
			case errors.Is(err, broker.ErrUnauthorizedGrant):
				deny(&ev, audit.SessionDenied, err.Error())
			case auth.KindOf(err) != 0:
				denyAuth(&ev, err, audit.DelegationScopeViolation)
			default:
				deny(&ev, audit.ToolArgumentDenied, delegation.ErrBadRequest.Error())
			}
			return g.finish(ev, nil)
		}
		view := out.Grant.Scope
		ev.GrantID = out.Grant.GrantID
		ev.CapabilityID = out.Grant.CapabilityID
		ev.RootCapabilityID = out.Grant.RootCapabilityID
		depth := out.Grant.DelegationDepth
		ev.DelegationDepth = &depth
		ev.Params = map[string]any{
			"targets":      a.Targets,
			"ports":        a.Ports,
			"artifact_ids": a.ArtifactIDs,
			"ttl_seconds":  a.TTLSeconds,
			"capability":   "broker_session",
		}
		ev.Outcome = audit.Allow
		ev.Category = audit.DelegationIssued
		ev.ChecksPassed = []string{"typed_arguments", "authenticated_session", "biscuit_signature_chain", "revocation_checked", "requested_scope_within_parent", "biscuit_attenuation_block_appended"}
		// Return ONLY non-secret metadata — never raw Biscuit or bearer credentials.
		return g.finish(ev, map[string]any{
			"grant_id":          out.Grant.GrantID,
			"worker_session_id": out.WorkerSession.ID,
			"context_id":        out.Grant.ContextID,
			"expires_at":        out.Grant.ExpiresAt.UTC().Format(time.RFC3339),
			"scope":             view,
			"delegation_depth":  out.Grant.DelegationDepth,
			"note":              "Child capability is stored server-side in the ScopeLock broker bound to worker_session_id. No raw token or bearer handle is exposed.",
		})
	}

	capParam := refKind(a.Capability)
	if strings.TrimSpace(a.Capability) == "" && g.cfg.ImplicitWorkerGrant {
		// Implicit grant: the parent is the active mission (the same source
		// get_task_capability uses); no handle ever travels through the model.
		root, ok := g.legacyRoot(ctx, &ev)
		if !ok {
			return g.finish(ev, nil)
		}
		a.Capability = root.handle
		capParam = "implicit_active_mission"
		ev.Params["capability"] = capParam
	}
	if strings.TrimSpace(a.Capability) == "" {
		g.cfg.Limiter.RecordInvalid(callerRateKey(ctx, endpoint))
		deny(&ev, audit.InvalidCapability, "missing parent capability")
		return g.finish(ev, nil)
	}
	// Check parent revocation before delegating.
	if g.cfg.Revocation != nil {
		if parentBytes, _, rerr := g.cfg.Delegation.Store.Resolve(a.Capability); rerr == nil {
			if pinf, ierr := g.cfg.Verifier.Inspect(parentBytes); ierr == nil {
				setCapability(&ev, pinf)
				if !g.checkRevocation(&ev, pinf.RevocationIDs) {
					return g.finish(ev, nil)
				}
			}
		}
	}
	res, err := g.cfg.Delegation.Delegate(delegation.Request{
		Parent: a.Capability,
		Grants: grants,
		TTL:    time.Duration(a.TTLSeconds) * time.Second,
	})
	setCapability(&ev, res.Parent)
	if err != nil {
		if errors.Is(err, delegation.ErrBadRequest) {
			deny(&ev, audit.ToolArgumentDenied, delegation.ErrBadRequest.Error())
		} else {
			if auth.KindOf(err) == auth.KindInvalid {
				g.cfg.Limiter.RecordInvalid(callerRateKey(ctx, endpoint))
			}
			denyAuth(&ev, err, audit.DelegationScopeViolation)
		}
		return g.finish(ev, nil)
	}
	view := res.Scope
	ev.Params = map[string]any{
		"targets":      a.Targets,
		"ports":        a.Ports,
		"artifact_ids": a.ArtifactIDs,
		"ttl_seconds":  a.TTLSeconds,
		"capability":   capParam,
	}
	setCapability(&ev, res.Child)
	ev.Outcome = audit.Allow
	ev.Category = audit.DelegationIssued
	ev.ChecksPassed = []string{"typed_arguments", "biscuit_signature_chain", "requested_scope_within_parent", "biscuit_attenuation_block_appended"}
	out := map[string]any{
		"expires_at":           res.ExpiresAt.UTC().Format(time.RFC3339),
		"scope":                view,
		"delegation_depth":     res.Child.Depth,
		"parent_capability_id": res.Parent.ID,
	}
	if g.cfg.ImplicitWorkerGrant {
		// The child handle never enters model context; the worker endpoint
		// resolves the newest delegated child server-side.
		out["capability_id"] = res.Child.ID
		out["note"] = "The investigator uses this grant automatically; do not pass any capability."
	} else {
		out["capability"] = res.Handle
		out["note"] = "Give this capability (and only this one) to the worker subagent. It is a short-lived bearer reference limited to the scope shown."
	}
	return g.finish(ev, out)
}

// InspectCapability describes a capability without authorizing anything.
func (g *Gateway) InspectCapability(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult {
	ev := g.newEvent(endpoint, "inspect_capability")
	rateKey := callerRateKey(ctx, endpoint)
	if !g.cfg.Limiter.Allow(rateKey) {
		deny(&ev, audit.RateLimited, "too many invalid authorization attempts; try again after cooldown")
		return g.finish(ev, nil)
	}
	var a inspectArgs
	if err := decodeStrict(raw, &a); err != nil {
		g.cfg.Limiter.RecordInvalid(rateKey)
		deny(&ev, audit.ToolArgumentDenied, err.Error())
		return g.finish(ev, nil)
	}
	ev.Params = map[string]any{"capability": refKind(a.Capability)}
	token, _, err := g.cfg.Delegation.Store.Resolve(a.Capability)
	if err != nil {
		g.cfg.Limiter.RecordInvalid(rateKey)
		denyAuth(&ev, err, audit.InvalidCapability)
		return g.finish(ev, nil)
	}
	inf, err := g.cfg.Verifier.Inspect(token)
	if err != nil {
		g.cfg.Limiter.RecordInvalid(rateKey)
		denyAuth(&ev, err, audit.InvalidCapability)
		return g.finish(ev, nil)
	}
	setCapability(&ev, inf)
	ev.Outcome = audit.Allow
	ev.Category = audit.CapabilityInspected
	ev.ChecksPassed = []string{"biscuit_signature_chain"}
	return g.finish(ev, map[string]any{
		"capability_id":      inf.ID,
		"root_capability_id": inf.RootID,
		"delegation_depth":   inf.Depth,
		"biscuit":            inf.Dump,
		"note":               "Signature chain verified. Whether a specific request is authorized is decided only when a tool is called.",
	})
}
