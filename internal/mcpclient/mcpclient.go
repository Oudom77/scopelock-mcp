// Package mcpclient is a small deterministic MCP client for the gateway,
// shared by the integration tests and the demo command. It speaks real MCP
// over streamable HTTP using the official SDK.
package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/firewall"
)

// Client is one MCP session with a gateway endpoint.
type Client struct {
	cs *mcp.ClientSession
}

type headerTransport struct {
	bearer  string
	session string
	next    http.RoundTripper
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header = r.Header.Clone()
	if h.bearer != "" {
		r.Header.Set("Authorization", "Bearer "+h.bearer)
	}
	if h.session != "" {
		r.Header.Set(firewall.HeaderSessionToken, h.session)
	}
	return h.next.RoundTrip(r)
}

// Connect opens a session. bearerToken may be empty.
func Connect(ctx context.Context, endpoint, bearerToken string) (*Client, error) {
	return ConnectWithSession(ctx, endpoint, bearerToken, "")
}

// ConnectWithSession opens a session with an optional bearer token and an
// optional broker-issued session authentication token header.
func ConnectWithSession(ctx context.Context, endpoint, bearerToken, sessionToken string) (*Client, error) {
	hc := &http.Client{Timeout: 15 * time.Second}
	if bearerToken != "" || sessionToken != "" {
		hc.Transport = headerTransport{bearer: bearerToken, session: sessionToken, next: http.DefaultTransport}
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "scopelock-test-client", Version: "1.0.0"}, nil)
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, HTTPClient: hc, MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		return nil, err
	}
	return &Client{cs: cs}, nil
}

// Close ends the session.
func (c *Client) Close() error { return c.cs.Close() }

// ListTools returns the tools the endpoint advertises.
func (c *Client) ListTools(ctx context.Context) ([]*mcp.Tool, error) {
	res, err := c.cs.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		return nil, err
	}
	return res.Tools, nil
}

// Reply is a decoded gateway response.
type Reply struct {
	firewall.Response
	// Result re-typed for convenient access.
	Result json.RawMessage `json:"result"`
	// IsError mirrors the MCP tool result flag.
	IsError bool `json:"-"`
}

// Allowed reports whether the gateway allowed the call.
func (r Reply) Allowed() bool { return r.Decision == "allow" && !r.IsError }

// String renders the result field as a string when it is one.
func (r Reply) Field(name string) string {
	var m map[string]any
	if json.Unmarshal(r.Result, &m) != nil {
		return ""
	}
	s, _ := m[name].(string)
	return s
}

// Call invokes a tool with arbitrary arguments (anything JSON-marshalable,
// including deliberately malformed shapes) and decodes the gateway reply.
// A returned error is an MCP protocol-level failure, not a denial.
func (c *Client) Call(ctx context.Context, tool string, args any) (Reply, error) {
	res, err := c.cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return Reply{}, err
	}
	if len(res.Content) == 0 {
		return Reply{}, errors.New("gateway returned no content")
	}
	text, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		return Reply{}, errors.New("gateway returned non-text content")
	}
	var reply Reply
	if err := json.Unmarshal([]byte(text.Text), &reply); err != nil {
		return Reply{}, fmt.Errorf("gateway reply is not JSON: %w", err)
	}
	reply.IsError = res.IsError
	return reply, nil
}
