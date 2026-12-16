// Package backend is the gateway's authenticated client for the protected
// upstream MCP server. Every response from the upstream is treated as untrusted
// input: connections require a bearer secret, HTTP redirects are disabled,
// response sizes are bounded, and tool outputs are strictly schema-validated.
package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/strictjson"
)

const (
	maxUpstreamResponseBytes = 1 << 20 // 1 MiB cap on raw HTTP response body
	maxCatalogPages          = 4
	maxCatalogTools          = 32
	maxArtifactContentBytes  = 16 << 10
)

// ErrUnavailable means the upstream could not be reached or did not complete
// the MCP exchange. Callers must fail closed.
var ErrUnavailable = errors.New("upstream MCP server unavailable")

// ErrContract means the caller's verify function rejected the upstream's
// current tool definition; the tool was not called.
var ErrContract = errors.New("upstream tool contract rejected")

// ErrResult means the upstream tool ran but returned an error or malformed,
// unexpected structured output.
var ErrResult = errors.New("upstream tool result rejected")

// Upstream is what the firewall needs from the protected backend.
type Upstream interface {
	// CallVerified fetches the upstream's current definition of the named
	// tool, passes it to verify (nil if the tool is not advertised), and
	// calls the tool only if verify returns nil. attempted reports whether a
	// tools/call request was actually sent.
	CallVerified(ctx context.Context, name string, args map[string]any, verify func(*mcp.Tool) error) (res *mcp.CallToolResult, attempted bool, err error)
}

// HeaderRequestID propagates the gateway's unique request_id to the protected
// backend so the backend can record independent correlated execution logs.
const HeaderRequestID = "X-ScopeLock-Request-ID"

type reqIDKey struct{}

// WithRequestID attaches the gateway request_id to ctx for upstream correlation.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, reqIDKey{}, requestID)
}

func requestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(reqIDKey{}).(string)
	return v
}

type authTransport struct {
	base   http.RoundTripper
	secret string
}

func (t authTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header = r.Header.Clone()
	if t.secret != "" {
		clone.Header.Set("Authorization", "Bearer "+t.secret)
	}
	if rid := requestIDFromContext(r.Context()); rid != "" {
		clone.Header.Set(HeaderRequestID, rid)
	}
	resp, err := t.base.RoundTrip(clone)
	if err != nil {
		return nil, err
	}
	resp.Body = &limitedBody{ReadCloser: resp.Body, remaining: maxUpstreamResponseBytes}
	return resp, nil
}

type limitedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, errors.New("upstream response size limit exceeded")
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// Client talks to an upstream MCP server over authenticated streamable HTTP.
type Client struct {
	Endpoint string
	Secret   string
	Timeout  time.Duration
	HTTP     *http.Client
}

// New returns an authenticated client with bounded timeouts, disabled
// redirects, and response-size limits.
func New(endpoint, secret string, timeout time.Duration) *Client {
	return NewWithTransport(endpoint, secret, timeout, http.DefaultTransport.(*http.Transport))
}

// NewWithTransport keeps the authenticated, request-correlating transport
// wrapper when using a custom dialer (including in-memory HTTP tests).
func NewWithTransport(endpoint, secret string, timeout time.Duration, transport *http.Transport) *Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	base := transport.Clone()
	base.ResponseHeaderTimeout = min(timeout, 3*time.Second)
	base.DisableKeepAlives = true
	hc := &http.Client{
		Timeout:   timeout,
		Transport: authTransport{base: base, secret: secret},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("upstream MCP redirects disabled")
		},
	}
	return &Client{Endpoint: endpoint, Secret: secret, Timeout: timeout, HTTP: hc}
}

func (c *Client) connect(ctx context.Context) (*mcp.ClientSession, error) {
	if !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
		return nil, fmt.Errorf("%w: HTTP(S) upstream endpoint required", ErrUnavailable)
	}
	if c.Secret == "" {
		return nil, fmt.Errorf("%w: upstream connection secret is required", ErrUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "scopelock-gateway", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             c.Endpoint,
		HTTPClient:           c.HTTP,
		MaxRetries:           -1, // fail fast; the gateway fails closed
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return cs, nil
}

func listAll(ctx context.Context, cs *mcp.ClientSession) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	params := &mcp.ListToolsParams{}
	for page := 0; page < maxCatalogPages; page++ {
		res, err := cs.ListTools(ctx, params)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if len(tools)+len(res.Tools) > maxCatalogTools {
			return nil, fmt.Errorf("%w: upstream tool catalog exceeds limit", ErrUnavailable)
		}
		tools = append(tools, res.Tools...)
		if res.NextCursor == "" {
			return tools, nil
		}
		params.Cursor = res.NextCursor
	}
	return nil, fmt.Errorf("%w: tool list pagination limit exceeded", ErrUnavailable)
}

// ListTools returns the upstream's current tool definitions. The
// administrator uses it when reviewing and pinning contracts.
func (c *Client) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cs, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer cs.Close()
	return listAll(ctx, cs)
}

// CallVerified implements Upstream. The definition check and the call share
// one MCP session, which narrows (but cannot close) the window between
// checking the contract and using the tool.
func (c *Client) CallVerified(ctx context.Context, name string, args map[string]any, verify func(*mcp.Tool) error) (*mcp.CallToolResult, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cs, err := c.connect(ctx)
	if err != nil {
		return nil, false, err
	}
	defer cs.Close()

	tools, err := listAll(ctx, cs)
	if err != nil {
		return nil, false, err
	}
	var current *mcp.Tool
	for _, t := range tools {
		if t == nil {
			return nil, false, fmt.Errorf("%w: upstream returned nil tool definition", ErrUnavailable)
		}
		if t.Name == name {
			if current != nil {
				return nil, false, fmt.Errorf("%w: tool %q advertised twice", ErrContract, name)
			}
			current = t
		}
	}
	if err := verify(current); err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrContract, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return nil, true, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return res, true, nil
}

// Typed upstream output structures. The gateway never relays arbitrary
// upstream text, resource links, or _meta fields to the agent.

type portResult struct {
	Port  int    `json:"port"`
	State string `json:"state"`
}

type scanOutput struct {
	Target    string       `json:"target"`
	Results   []portResult `json:"results"`
	Simulated bool         `json:"simulated"`
}

type artifactOutput struct {
	ArtifactID string `json:"artifact_id"`
	Content    string `json:"content"`
	Synthetic  bool   `json:"synthetic"`
}

// ValidateOutput strictly checks an untrusted upstream CallToolResult against
// the expected tool schema and requested arguments, returning only the
// validated structured payload.
func ValidateOutput(name string, reqArgs map[string]any, res *mcp.CallToolResult) (any, error) {
	if res == nil {
		return nil, fmt.Errorf("%w: upstream returned no result", ErrResult)
	}
	if res.IsError {
		return nil, fmt.Errorf("%w: protected tool reported an error", ErrResult)
	}
	if res.StructuredContent == nil {
		return nil, fmt.Errorf("%w: upstream omitted structured content", ErrResult)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return nil, fmt.Errorf("%w: upstream structured content is not serializable", ErrResult)
	}
	switch name {
	case policy.OpScanTCP:
		wantTarget, _ := reqArgs["target"].(string)
		wantPorts, _ := reqArgs["ports"].([]int)
		if values, ok := reqArgs["ports"].([]int64); ok {
			for _, v := range values {
				wantPorts = append(wantPorts, int(v))
			}
		}
		var out scanOutput
		if err := strictjson.Decode(raw, &out); err != nil {
			return nil, fmt.Errorf("%w: malformed scan output: %v", ErrResult, err)
		}
		if !out.Simulated || out.Target != wantTarget || len(out.Results) != len(wantPorts) {
			return nil, fmt.Errorf("%w: scan output does not match requested target or ports", ErrResult)
		}
		for i, r := range out.Results {
			if r.Port != wantPorts[i] || (r.State != "open" && r.State != "closed" && r.State != "filtered") {
				return nil, fmt.Errorf("%w: unexpected port or state in scan output", ErrResult)
			}
		}
		return out, nil
	case policy.OpReadLabArtifact:
		wantID, _ := reqArgs["artifact_id"].(string)
		var out artifactOutput
		if err := strictjson.Decode(raw, &out); err != nil {
			return nil, fmt.Errorf("%w: malformed artifact output: %v", ErrResult, err)
		}
		if !out.Synthetic || out.ArtifactID != wantID || len(out.Content) == 0 || len(out.Content) > maxArtifactContentBytes {
			return nil, fmt.Errorf("%w: artifact output does not match requested artifact or size bounds", ErrResult)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unapproved tool %q", ErrResult, name)
	}
}
