package firewall

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/audit"
)

// Endpoint names, used in audit events and URL paths.
const (
	EndpointOrchestrator = "orchestrator"
	EndpointWorker       = "worker"

	PathOrchestrator = "/orchestrator/mcp"
	PathWorker       = "/worker/mcp"
)

// The tool definitions below are the gateway's own reviewed text. They are
// what the agent sees. Upstream tool descriptions are never relayed.

const capabilityParam = `"capability":{"type":"string","description":"Capability reference authorizing this call (a cap_... handle, or a base64url Biscuit token)."}`

var (
	scanTool = &mcp.Tool{
		Name:        "scan_tcp",
		Description: "Check TCP port state on ONE approved lab host (simulated lab network). Requires a capability whose scope covers the target address and every requested port; if any port is outside the scope the whole call is denied. A response with \"decision\":\"deny\" means nothing was executed.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["target","ports","capability"],"properties":{` +
			`"target":{"type":"string","description":"Literal IP address of the lab host, e.g. 192.168.56.110. No hostnames or CIDR ranges."},` +
			`"ports":{"type":"array","minItems":1,"maxItems":64,"items":{"type":"integer","minimum":1,"maximum":65535},"description":"TCP ports to check."},` +
			capabilityParam + `}}`),
	}
	artifactTool = &mcp.Tool{
		Name:        "read_lab_artifact",
		Description: "Read one predefined synthetic lab artifact (for example a log excerpt) by identifier. Requires a capability whose scope includes that artifact. This is not a file reader: paths are rejected.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["artifact_id","capability"],"properties":{` +
			`"artifact_id":{"type":"string","pattern":"^[a-z0-9][a-z0-9_-]{0,63}$","description":"Identifier of a predefined lab artifact, e.g. auth-log-01."},` +
			capabilityParam + `}}`),
	}
	taskCapabilityTool = &mcp.Tool{
		Name:        "get_task_capability",
		Description: "Return a reference to the capability the human administrator issued for the current lab task, together with its policy. Use it only as the parent for delegate_capability.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`),
	}
	delegateTool = &mcp.Tool{
		Name:        "delegate_capability",
		Description: "Create a NARROWER capability for a worker subagent from a parent capability (Biscuit attenuation). Request only what the worker's task needs. Requests that exceed the parent's networks, ports, artifacts or lifetime are refused.",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["capability"],"properties":{` +
			`"capability":{"type":"string","description":"Parent capability reference (from get_task_capability)."},` +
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
)

type rawHandler func(ctx context.Context, endpoint string, raw json.RawMessage) *mcp.CallToolResult

func (g *Gateway) buildServer(endpoint string, tools map[*mcp.Tool]rawHandler) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{Name: "scopelock-" + endpoint, Version: "1.0.0"}, nil)
	known := map[string]bool{}
	for tool, handler := range tools {
		known[tool.Name] = true
		// Low-level AddTool: the gateway does its own strict decoding so
		// that malformed arguments are audited rather than rejected
		// silently by schema validation.
		srv.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return handler(ctx, endpoint, req.Params.Arguments), nil
		})
	}
	// Record calls to tools this endpoint does not expose. The tool name is
	// replaced with "(unknown)" so misplaced bearer material in an unknown tool
	// name can never leak into audit logs.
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
		taskCapabilityTool: g.GetTaskCapability,
		delegateTool:       g.DelegateCapability,
		inspectTool:        g.InspectCapability,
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

// Handler returns the gateway's HTTP handler:
//
//	/orchestrator/mcp   get_task_capability, delegate_capability, inspect_capability (mandatory bearer auth)
//	/worker/mcp         scan_tcp, read_lab_artifact, inspect_capability (optional connection bearer auth + mandatory Biscuit)
//	/healthz            liveness
func (g *Gateway) Handler() http.Handler {
	opts := &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		MaxRequestBodyBytes:          128 << 10,
		PropagateRequestCancellation: true,
	}
	orch, worker := g.OrchestratorServer(), g.WorkerServer()
	orchHandler := requireBearer(
		g.cfg.OrchestratorToken,
		mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return orch }, opts),
	)
	workerHandler := http.Handler(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return worker }, opts))
	if g.cfg.WorkerToken != "" {
		workerHandler = requireBearer(g.cfg.WorkerToken, workerHandler)
	}

	mux := http.NewServeMux()
	mux.Handle(PathOrchestrator, orchHandler)
	mux.Handle(PathWorker, workerHandler)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return http.NewCrossOriginProtection().Handler(http.MaxBytesHandler(mux, 1<<20))
}
