package firewall

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/session"
)

// Endpoint names, headers, and URL paths.
const (
	EndpointOrchestrator = "orchestrator"
	EndpointWorker       = "worker"

	PathOrchestrator = "/orchestrator/mcp"
	PathWorker       = "/worker/mcp"

	// HeaderSessionToken carries the broker-issued authenticated session token
	// supplied by a trusted adapter/harness (never from untrusted tool args).
	HeaderSessionToken = "X-ScopeLock-Session-Token"
)

type callerSessionCtxKey struct{}
type callerHostCtxKey struct{}

type authenticatedSession struct {
	session session.Session
	err     error
}

func callerSessionFromContext(ctx context.Context) (authenticatedSession, bool) {
	v, ok := ctx.Value(callerSessionCtxKey{}).(authenticatedSession)
	return v, ok
}

func callerHostFromContext(ctx context.Context) string {
	v, _ := ctx.Value(callerHostCtxKey{}).(string)
	return v
}

// The tool definitions below are the gateway's own reviewed text. They are
// what the agent sees. Upstream tool descriptions are never relayed.

const grantsParam = `"grants":{"type":"array","minItems":1,"maxItems":32,"description":"Independent ScopeV2 grants. Omit targets, ports and artifact_ids when using grants.","items":{
 "type":"object","additionalProperties":false,"required":["tool","contract","profile","constraints"],"properties":{
 "tool":{"type":"object","additionalProperties":false,"required":["upstream","tool"],"properties":{"upstream":{"type":"string"},"tool":{"type":"string"}}},
 "contract":{"type":"string"},"profile":{"type":"string"},
 "constraints":{"type":"object","additionalProperties":{"type":"object","additionalProperties":false,"required":["primitive","values"],"properties":{"primitive":{"type":"string"},"values":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":64}}}}
 }}}`
const capabilityParam = `"capability":{"type":"string","description":"Optional capability reference (cap_... handle or base64url Biscuit token) when not using an authenticated broker session."}`
const grantIDParam = `"grant_id":{"type":"string","description":"Optional non-secret broker grant identifier when multiple grants are bound to the session."}`

var (
	scanTool = &mcp.Tool{
		Name:        "scan_tcp",
		Description: "Check TCP port state on ONE approved lab host (simulated lab network). Requires an authorized capability (bound to your broker session or presented explicitly) whose scope covers the target address and every requested port; if any port is outside the scope the whole call is denied. A response with \"decision\":\"deny\" means nothing was executed.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["target","ports"],"properties":{` +
			`"target":{"type":"string","description":"Literal IP address of the lab host, e.g. 192.168.56.110. No hostnames or CIDR ranges."},` +
			`"ports":{"type":"array","minItems":1,"maxItems":64,"items":{"type":"integer","minimum":1,"maximum":65535},"description":"TCP ports to check."},` +
			capabilityParam + `,` + grantIDParam + `}}`),
	}
	artifactTool = &mcp.Tool{
		Name:        "read_lab_artifact",
		Description: "Read one predefined synthetic lab artifact (for example a log excerpt) by identifier. Requires an authorized capability whose scope includes that artifact. This is not a file reader: paths are rejected.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["artifact_id"],"properties":{` +
			`"artifact_id":{"type":"string","pattern":"^[a-z0-9][a-z0-9_-]{0,63}$","description":"Identifier of a predefined lab artifact, e.g. auth-log-01."},` +
			capabilityParam + `,` + grantIDParam + `}}`),
	}
	taskCapabilityTool = &mcp.Tool{
		Name:        "get_task_capability",
		Description: "Return a reference to the currently active human-approved mission capability (or static lab capability) together with its approved scope. Always call this FIRST before request_approval so tasks inside the active mission run without extra popups. If result.capability (cap_...) is present, use it ONLY as the parent for delegate_capability; if it is absent (implicit-grant mode), call delegate_capability without a capability argument.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
	}
	delegateTool = &mcp.Tool{
		Name:        "delegate_capability",
		Description: "Create a NARROWER capability for a worker subagent from a parent capability (Biscuit attenuation). Request only what the worker's task needs. Requests that exceed the parent's networks, ports, artifacts or lifetime are refused.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{` +
			`"capability":{"type":"string","description":"Parent capability reference (omit when using an authenticated broker session, or when the gateway is in implicit-grant mode and get_task_capability returned no capability)."},` +
			grantIDParam + `,` +
			grantsParam + `,` +
			`"targets":{"type":"array","maxItems":64,"items":{"type":"string"},"description":"Hosts or networks the worker may scan: IP addresses or CIDR prefixes, e.g. [\"192.168.56.110\"]. Requires ports."},` +
			`"ports":{"type":"array","maxItems":64,"items":{"type":"integer","minimum":1,"maximum":65535},"description":"TCP ports the worker may scan, e.g. [80,443]. Requires targets."},` +
			`"artifact_ids":{"type":"array","maxItems":64,"items":{"type":"string"},"description":"Lab artifacts the worker may read. Omit if none."},` +
			`"ttl_seconds":{"type":"integer","minimum":1,"maximum":300,"description":"Lifetime of the delegated capability in seconds (maximum and default 300)."}}}`),
	}
	inspectTool = &mcp.Tool{
		Name:        "inspect_capability",
		Description: "Show the verified Biscuit blocks (authority and attenuations) of a capability. Read-only; authorizes nothing.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["capability"],"properties":{` + capabilityParam + `}}`),
	}
	requestApprovalTool = &mcp.Tool{
		Name:        "request_approval",
		Description: "Request Just-in-Time Step-Up human approval when no active mission exists (get_task_capability returned TASK_CAPABILITY_UNAVAILABLE) OR when the user's task requires targets, ports, or artifacts outside the active mission's approved_scope. Clearly separate explicit user requirements from AI-inferred permissions. Returns the human-approved scope (and result.capability (cap_...) unless the gateway is in implicit-grant mode) on approval, or decision:deny if rejected or timed out.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["task_summary"],"properties":{` +
			`"task_summary":{"type":"string","maxLength":500,"description":"Concise plain-English summary of the user's task and why these permissions are requested."},` +
			grantsParam + `,` +
			`"targets":{"type":"array","maxItems":64,"items":{"type":"string"},"description":"Requested lab IP addresses or CIDR ranges for scan_tcp, e.g. [\"192.168.56.110\"]. Requires ports."},` +
			`"ports":{"type":"array","maxItems":64,"items":{"type":"integer","minimum":1,"maximum":65535},"description":"Requested TCP ports for scan_tcp, e.g. [80, 443]. Requires targets."},` +
			`"artifact_ids":{"type":"array","maxItems":64,"items":{"type":"string"},"description":"Requested lab artifact IDs for read_lab_artifact, e.g. [\"web-access-01\"]. Omit if none."},` +
			`"ttl_seconds":{"type":"integer","minimum":10,"maximum":1800,"description":"Requested grant lifetime in seconds (default 600)."},` +
			`"allow_delegation":{"type":"boolean","description":"Whether delegating narrower capabilities to worker subagents is requested (default true)."},` +
			`"max_delegation_depth":{"type":"integer","minimum":0,"maximum":3,"description":"Maximum delegation depth requested (default 1)."},` +
			`"explicit_requirements":{"type":"array","maxItems":16,"items":{"type":"string"},"description":"Permissions explicitly stated by the user in their prompt."},` +
			`"inferred_permissions":{"type":"array","maxItems":16,"items":{"type":"string"},"description":"Permissions inferred by the AI (highlighted for human review)."},` +
			`"ambiguous_or_missing":{"type":"array","maxItems":16,"items":{"type":"string"},"description":"Any unclear or missing requirements the human should verify."}}}`),
	}
)

type rawHandler func(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult

func (g *Gateway) buildServer(endpoint string, tools map[*mcp.Tool]rawHandler) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "scopelock-" + endpoint, Version: "1.0.0"}, nil)
	known := map[string]bool{}
	for tool, handler := range tools {
		known[tool.Name] = true
		srv.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return handler(ctx, endpoint, req.Params.Arguments), nil
		})
	}
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && !known[p.Name] {
					ev := g.newEvent(endpoint, "(unknown)")
					deny(&ev, audit.UnknownTool, "tool is not exposed by this endpoint")
					_ = g.cfg.Audit.Record(ev)
				}
			}
			return next(ctx, method, req)
		}
	})
	return srv
}

// OrchestratorServer exposes capability management only.
func (g *Gateway) OrchestratorServer() *mcp.Server {
	return g.buildServer(EndpointOrchestrator, map[*mcp.Tool]rawHandler{
		taskCapabilityTool:  g.GetTaskCapability,
		requestApprovalTool: g.RequestApproval,
		delegateTool:        g.DelegateCapability,
		inspectTool:         g.InspectCapability,
	})
}

// WorkerServer exposes the protected tools only. It has no way to obtain the
// task capability or to mint handles.
func (g *Gateway) WorkerServer() *mcp.Server {
	return g.buildServer(EndpointWorker, map[*mcp.Tool]rawHandler{
		scanTool:     g.ScanTCP,
		artifactTool: g.ReadLabArtifact,
		inspectTool:  g.InspectCapability,
	})
}

func requireBearer(secret string, next http.Handler) http.Handler {
	want := []byte("Bearer " + secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secret == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (g *Gateway) withCallerContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		host := r.RemoteAddr
		if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			host = h
		}
		ctx = context.WithValue(ctx, callerHostCtxKey{}, host)

		if tok := strings.TrimSpace(r.Header.Get(HeaderSessionToken)); tok != "" {
			var as authenticatedSession
			if g.cfg.Broker == nil {
				as.err = session.ErrUnknownSession
			} else {
				as.session, as.err = g.cfg.Broker.Sessions.Authenticate(tok)
				// Host tokens cannot bypass adapter controls via the MCP listener.
				if strings.HasPrefix(as.session.ExternalRef, session.HostRefPrefix) {
					as = authenticatedSession{err: session.ErrUnknownSession}
				}
			}
			ctx = context.WithValue(ctx, callerSessionCtxKey{}, as)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Handler returns the gateway's HTTP handler:
//
//	/orchestrator/mcp   get_task_capability, request_approval, delegate_capability, inspect_capability (mandatory bearer auth)
//	/worker/mcp         scan_tcp, read_lab_artifact, inspect_capability (optional bearer auth + Biscuit/broker session)
//	/healthz            liveness
func (g *Gateway) Handler() http.Handler { return g.HandlerWithAdapter(nil) }

// HandlerWithAdapter keeps the optional host API under the same request
// size, host and cross-origin protections as the MCP endpoints.
func (g *Gateway) HandlerWithAdapter(adapter http.Handler) http.Handler {
	opts := &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		MaxRequestBodyBytes:          128 << 10,
		PropagateRequestCancellation: true,
	}
	orch, worker := g.OrchestratorServer(), g.WorkerServer()
	orchHandler := requireBearer(
		g.cfg.OrchestratorToken,
		g.withCallerContext(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return orch }, opts)),
	)
	workerHandler := g.withCallerContext(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return worker }, opts))
	if g.cfg.WorkerToken != "" {
		workerHandler = requireBearer(g.cfg.WorkerToken, workerHandler)
	}

	mux := http.NewServeMux()
	if adapter != nil {
		mux.Handle("/adapter/v1/", adapter)
	}
	mux.Handle(PathOrchestrator, orchHandler)
	mux.Handle(PathWorker, workerHandler)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return withAllowedHostCheck(http.NewCrossOriginProtection().Handler(http.MaxBytesHandler(mux, 1<<20)))
}

// withAllowedHostCheck rejects unexpected HTTP Host headers to mitigate DNS
// rebinding attacks against the local MCP gateway while permitting loopback
// addresses and the Docker Compose internal "gateway" service hostname.
func withAllowedHostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if h, _, ok := strings.Cut(host, ":"); ok && !strings.HasPrefix(host, "[") {
			host = h
		} else if strings.HasPrefix(host, "[") {
			if end := strings.Index(host, "]"); end > 0 {
				host = host[1:end]
			}
		}
		if host != "127.0.0.1" && host != "localhost" && host != "::1" && host != "gateway" {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
