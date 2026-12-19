// Package backend is the gateway's authenticated client for the protected
// upstream MCP server. Every response from the upstream is treated as untrusted
// input: connections require a bearer secret, HTTP redirects are disabled,
// response sizes are bounded, and tool outputs are strictly schema-validated.
package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/strictjson"
)

const (
	maxUpstreamResponseBytes = 1 << 20 // 1 MiB cap on raw HTTP response body
	maxCatalogPages          = 4
	maxCatalogTools          = 512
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

// HeaderRequestID propagates the gateway's unique call/request ID to the
// protected HTTP backend so the backend can record independent correlated
// execution logs.
const HeaderRequestID = "X-ScopeLock-Request-ID"

// MetaKeyCallID is the MCP params._meta key carrying the gateway's unique
// call ID on tools/call requests across both HTTP and stdio transports.
const MetaKeyCallID = "scopelock.mcp/call_id"

// DispatchOutcome classifies the wire-level outcome of one upstream tools/call
// attempt. It is distinct from authorization decisions and from state changes.
type DispatchOutcome string

const (
	// OutcomeNotSent means no bytes of the tools/call request reached the upstream.
	OutcomeNotSent DispatchOutcome = "not_sent"
	// OutcomeUnknown means at least some bytes of the tools/call request were
	// written toward the upstream, but no MCP CallToolResult reply was received
	// (e.g. timeout, connection dropped, killed upstream, protocol error).
	OutcomeUnknown DispatchOutcome = "unknown"
	// OutcomeCompleted means the upstream replied with an MCP CallToolResult
	// (including tool-level isError results).
	OutcomeCompleted DispatchOutcome = "completed"
)

// CallEvidence describes the wire-level outcome of one CallVerifiedEvidence call.
type CallEvidence struct {
	Result    *mcp.CallToolResult
	Outcome   DispatchOutcome
	Attempted bool
	ToolError bool
}

type reqIDKey struct{}
type wireTrackerKey struct{}

// WithRequestID attaches the gateway call/request ID to ctx for upstream correlation.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, reqIDKey{}, requestID)
}

func requestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(reqIDKey{}).(string)
	return v
}

type wireTracker struct {
	stdio           bool
	httpAuthWrapped bool

	writeEntered     atomic.Bool
	writeReturnedErr atomic.Bool

	// HTTP-side positive-proof state (monotonic once set).
	roundTripEntered atomic.Bool
	httpGetConn      atomic.Bool
	httpGotConn      atomic.Bool
	httpAnyWrite     atomic.Bool

	// Stdio-side positive-proof state (monotonic once set).
	writingToolCall     atomic.Bool
	stdioWriteAttempted atomic.Bool
	stdioBytesWritten   atomic.Bool
	stdioZeroByteErr    atomic.Bool
}

// provenNotSent returns true only when we have positive proof that zero bytes
// of the tools/call request left this process. Any error after a connection is
// acquired, after a partial write, or from an uninstrumented transport returns
// false so CallVerifiedEvidence conservatively reports OutcomeUnknown.
func (t *wireTracker) provenNotSent() bool {
	if !t.writeEntered.Load() {
		return true
	}
	if !t.writeReturnedErr.Load() {
		return false
	}
	if t.stdio {
		if !t.stdioWriteAttempted.Load() {
			return true
		}
		return !t.stdioBytesWritten.Load() && t.stdioZeroByteErr.Load()
	}
	if t.httpGotConn.Load() || t.httpAnyWrite.Load() {
		return false
	}
	if t.httpAuthWrapped && !t.roundTripEntered.Load() {
		return true
	}
	return t.httpGetConn.Load()
}

func withWireTracker(ctx context.Context, t *wireTracker) context.Context {
	return context.WithValue(ctx, wireTrackerKey{}, t)
}

func wireTrackerFromContext(ctx context.Context) *wireTracker {
	v, _ := ctx.Value(wireTrackerKey{}).(*wireTracker)
	return v
}

type trackingReadCloser struct {
	io.ReadCloser
	tracker *wireTracker
}

func (r *trackingReadCloser) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		r.tracker.httpAnyWrite.Store(true)
	}
	return n, err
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
	if tracker := wireTrackerFromContext(r.Context()); tracker != nil {
		tracker.roundTripEntered.Store(true)
		if clone.Body != nil {
			clone.Body = &trackingReadCloser{ReadCloser: clone.Body, tracker: tracker}
		}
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
	Command   []string
	Anonymous bool
	Endpoint  string
	Secret    string
	Timeout   time.Duration
	HTTP      *http.Client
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
	return c.session(ctx, nil, nil)
}

type trackingTransport struct {
	base    mcp.Transport
	tracker *wireTracker
	stdio   bool
}

func (t *trackingTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &trackingConn{Connection: conn, tracker: t.tracker, stdio: t.stdio}, nil
}

type trackingConn struct {
	mcp.Connection
	tracker *wireTracker
	stdio   bool
	writeMu sync.Mutex
}

func (c *trackingConn) Write(ctx context.Context, msg jsonrpc.Message) error {
	req, isCall := msg.(*jsonrpc.Request)
	isToolCall := isCall && req.Method == "tools/call"
	if c.stdio {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if isToolCall {
			c.tracker.writeEntered.Store(true)
			c.tracker.writingToolCall.Store(true)
			defer c.tracker.writingToolCall.Store(false)
		}
		err := c.Connection.Write(ctx, msg)
		if isToolCall && err != nil {
			c.tracker.writeReturnedErr.Store(true)
		}
		return err
	}
	if isToolCall {
		c.tracker.writeEntered.Store(true)
		ctx = withWireTracker(ctx, c.tracker)
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GetConn: func(string) {
				c.tracker.httpGetConn.Store(true)
			},
			GotConn: func(httptrace.GotConnInfo) {
				c.tracker.httpGotConn.Store(true)
			},
			WroteHeaderField: func(string, []string) {
				c.tracker.httpAnyWrite.Store(true)
			},
			WroteHeaders: func() {
				c.tracker.httpAnyWrite.Store(true)
			},
			WroteRequest: func(httptrace.WroteRequestInfo) {
				c.tracker.httpAnyWrite.Store(true)
			},
		})
	}
	err := c.Connection.Write(ctx, msg)
	if isToolCall && err != nil {
		c.tracker.writeReturnedErr.Store(true)
	}
	return err
}

type trackedCommandTransport struct {
	cmd               *exec.Cmd
	terminateDuration time.Duration
	tracker           *wireTracker
}

func (t *trackedCommandTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	stdout, err := t.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stdin, err := t.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := t.cmd.Start(); err != nil {
		return nil, err
	}
	td := t.terminateDuration
	if td <= 0 {
		td = time.Second
	}
	ioTransport := &mcp.IOTransport{
		Reader: io.NopCloser(stdout),
		Writer: &trackedCmdWriter{
			cmd:               t.cmd,
			stdin:             stdin,
			terminateDuration: td,
			tracker:           t.tracker,
		},
	}
	return ioTransport.Connect(ctx)
}

type trackedCmdWriter struct {
	cmd               *exec.Cmd
	stdin             io.WriteCloser
	terminateDuration time.Duration
	tracker           *wireTracker
	closeOnce         sync.Once
	closeErr          error
}

func (w *trackedCmdWriter) Write(p []byte) (int, error) {
	writingCall := w.tracker.writingToolCall.Load()
	if writingCall {
		w.tracker.stdioWriteAttempted.Store(true)
	}
	n, err := w.stdin.Write(p)
	if writingCall {
		if n == 0 && err != nil {
			w.tracker.stdioZeroByteErr.Store(true)
		} else {
			w.tracker.stdioBytesWritten.Store(true)
		}
	}
	return n, err
}

func (w *trackedCmdWriter) Close() error {
	w.closeOnce.Do(func() {
		stdinErr := w.stdin.Close()
		resChan := make(chan error, 1)
		go func() {
			resChan <- w.cmd.Wait()
		}()
		wait := func() (error, bool) {
			select {
			case err := <-resChan:
				return err, true
			case <-time.After(w.terminateDuration):
				return nil, false
			}
		}
		if err, ok := wait(); ok {
			if stdinErr != nil {
				w.closeErr = fmt.Errorf("closing stdin: %v", stdinErr)
			} else {
				w.closeErr = err
			}
			return
		}
		if w.cmd.Process != nil {
			if err := w.cmd.Process.Signal(syscall.SIGTERM); err == nil {
				if err, ok := wait(); ok {
					w.closeErr = err
					return
				}
			}
			if err := w.cmd.Process.Kill(); err != nil {
				w.closeErr = err
				return
			}
			if err, ok := wait(); ok {
				w.closeErr = err
				return
			}
		}
		w.closeErr = fmt.Errorf("unresponsive subprocess")
	})
	return w.closeErr
}

func (c *Client) session(ctx context.Context, changed func(), tracker *wireTracker) (*mcp.ClientSession, error) {
	if ctx.Err() != nil || c.Secret == "" && !c.Anonymous {
		return nil, ErrUnavailable
	}
	opts := &mcp.ClientOptions{}
	if changed != nil {
		opts.ToolListChangedHandler = func(context.Context, *mcp.ToolListChangedRequest) { changed() }
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "scopelock-gateway", Version: "1.0.0"}, opts)
	var transport mcp.Transport
	if len(c.Command) > 0 {
		cmd := exec.CommandContext(ctx, c.Command[0], c.Command[1:]...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		if c.Secret != "" {
			cmd.Env = append(cmd.Env, "MCP_TOKEN="+c.Secret)
		}
		if tracker != nil {
			tracker.stdio = true
			transport = &trackingTransport{
				base:    &trackedCommandTransport{cmd: cmd, terminateDuration: time.Second, tracker: tracker},
				tracker: tracker,
				stdio:   true,
			}
		} else {
			transport = &mcp.CommandTransport{Command: cmd, TerminateDuration: time.Second}
		}
	} else {
		if !strings.HasPrefix(c.Endpoint, "http://") && !strings.HasPrefix(c.Endpoint, "https://") {
			return nil, ErrUnavailable
		}
		transport = &mcp.StreamableClientTransport{Endpoint: c.Endpoint, HTTPClient: c.HTTP, MaxRetries: -1, DisableStandaloneSSE: changed == nil}
		if tracker != nil {
			if c.HTTP != nil {
				if _, ok := c.HTTP.Transport.(authTransport); ok {
					tracker.httpAuthWrapped = true
				}
			}
			transport = &trackingTransport{base: transport, tracker: tracker}
		}
	}
	cs, err := client.Connect(ctx, transport, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	return cs, nil
}

// Watch keeps an independent MCP notification session. Calls still list and
// check the definition on their own session, even while reconnecting.
func (c *Client) Watch(ctx context.Context, update func([]*mcp.Tool)) {
	for ctx.Err() == nil {
		changes := make(chan struct{}, 1)
		cs, err := c.session(ctx, func() {
			select {
			case changes <- struct{}{}:
			default:
			}
		}, nil)
		if err == nil {
			closed := make(chan struct{})
			go func() { _ = cs.Wait(); close(closed) }()
			refresh := func() {
				deadline, cancel := context.WithTimeout(ctx, c.Timeout)
				defer cancel()
				if tools, err := listAll(deadline, cs); err == nil {
					update(tools)
				}
			}
			refresh()
		loop:
			for {
				select {
				case <-ctx.Done():
					break loop
				case <-closed:
					break loop
				case <-changes:
					refresh()
				}
			}
			_ = cs.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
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
	ev, err := c.CallVerifiedEvidence(ctx, name, args, verify)
	return ev.Result, ev.Attempted, err
}

// CallVerifiedEvidence verifies the upstream's live tool contract and executes
// the tool on the same MCP session, classifying the wire-level dispatch
// outcome into OutcomeNotSent, OutcomeUnknown, or OutcomeCompleted.
func (c *Client) CallVerifiedEvidence(ctx context.Context, name string, args map[string]any, verify func(*mcp.Tool) error) (CallEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	tracker := &wireTracker{}
	cs, err := c.session(ctx, nil, tracker)
	if err != nil {
		return CallEvidence{Outcome: OutcomeNotSent}, err
	}
	defer cs.Close()

	tools, err := listAll(ctx, cs)
	if err != nil {
		return CallEvidence{Outcome: OutcomeNotSent}, err
	}
	var current *mcp.Tool
	for _, t := range tools {
		if t == nil {
			return CallEvidence{Outcome: OutcomeNotSent}, fmt.Errorf("%w: upstream returned nil tool definition", ErrUnavailable)
		}
		if t.Name == name {
			if current != nil {
				_ = verify(nil)
				return CallEvidence{Outcome: OutcomeNotSent}, fmt.Errorf("%w: tool %q advertised twice", ErrContract, name)
			}
			current = t
		}
	}
	if err := verify(current); err != nil {
		return CallEvidence{Outcome: OutcomeNotSent}, fmt.Errorf("%w: %v", ErrContract, err)
	}
	if err := ctx.Err(); err != nil {
		return CallEvidence{Outcome: OutcomeNotSent}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	params := &mcp.CallToolParams{Name: name, Arguments: args}
	if rid := requestIDFromContext(ctx); rid != "" {
		params.Meta = mcp.Meta{MetaKeyCallID: rid}
	}
	res, err := cs.CallTool(ctx, params)
	if err != nil {
		if tracker.provenNotSent() {
			return CallEvidence{Outcome: OutcomeNotSent, Attempted: false}, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		return CallEvidence{Outcome: OutcomeUnknown, Attempted: true}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return CallEvidence{
		Result:    res,
		Outcome:   OutcomeCompleted,
		Attempted: true,
		ToolError: res != nil && res.IsError,
	}, nil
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

// Output releases only bounded, structured JSON or plain text. Never pass
// through resource links, tool metadata, credentials or error bodies.
func (c *Client) Output(name, contract string, args map[string]any, r *mcp.CallToolResult, limit int) (any, error) {
	if r == nil || r.IsError {
		return nil, ErrResult
	}
	value := r.StructuredContent
	if value == nil {
		var parts []string
		for _, part := range r.Content {
			text, ok := part.(*mcp.TextContent)
			if !ok {
				return nil, ErrResult
			}
			parts = append(parts, text.Text)
		}
		if len(parts) == 0 {
			return nil, ErrResult
		}
		value = parts
	}
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > limit {
		return nil, ErrResult
	}
	if c.Secret != "" {
		secret, _ := json.Marshal(c.Secret)
		if bytes.Contains(raw, secret[1:len(secret)-1]) {
			return nil, ErrResult
		}
	}
	// The reviewed lab contracts additionally require request/result
	// correlation. Select that validator by fingerprint, never name alone.
	if p, ok := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: "lab", Tool: name}); ok && p.Contract == contract {
		return ValidateOutput(name, args, r)
	}
	return value, nil
}
