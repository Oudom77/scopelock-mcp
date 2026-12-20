package registry

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/statefile"
	"scopelock-mcp/internal/toolcontract"
)

const defaultCallTimeout = 10 * time.Second

func (s Source) callTimeout() time.Duration {
	if s.CallTimeoutSeconds == 0 {
		return defaultCallTimeout
	}
	return time.Duration(s.CallTimeoutSeconds) * time.Second
}

func (s Source) client(root string) (*backend.Client, error) {
	if len(s.Command) == 0 && s.Credential == "" && !s.AllowAnonymous {
		return nil, errors.New("registry: anonymous HTTP upstream is not allowed")
	}
	var secret string
	if s.Credential != "" {
		var err error
		secret, err = auth.LoadSecret(filepath.Join(root, "secrets", s.Credential))
		if err != nil {
			return nil, err
		}
	}
	c := backend.NewWithTransport(s.URL, secret, s.callTimeout(), http.DefaultTransport.(*http.Transport))
	c.Command = s.Command
	c.Anonymous = s.Credential == ""
	return c, nil
}

type Route struct {
	Key    policy.ToolKey
	Client *backend.Client
	pins   *toolcontract.Pins
	digest string
}
type Runtime struct {
	profiles *policy.ProfileMap
	clients  map[string]*backend.Client
	routes   map[string]Route
	mu       sync.RWMutex
	states   map[string]State
	dir      string
}

func (m *Manifest) Runtime(root string) (*Runtime, error) {
	clients := map[string]*backend.Client{}
	for id, src := range m.Upstreams {
		c, err := src.client(root)
		if err != nil {
			return nil, err
		}
		clients[id] = c
	}
	return NewRuntime(m, clients, filepath.Join(root, "state", "disabled"))
}

func NewRuntime(m *Manifest, clients map[string]*backend.Client, dir string) (*Runtime, error) {
	pm, err := m.Profiles()
	if err != nil {
		return nil, err
	}
	r := &Runtime{profiles: pm, clients: maps.Clone(clients), routes: map[string]Route{}, states: map[string]State{}, dir: dir}
	for id, src := range m.Upstreams {
		c := clients[id]
		if c == nil || c.Endpoint != src.URL || !slices.Equal(c.Command, src.Command) {
			return nil, errors.New("registry: upstream identity mismatch")
		}
	}
	for op, e := range m.Tools {
		r.states[op] = e.State
		if e.State != Enabled {
			continue
		}
		id, name, _ := strings.Cut(op, "/")
		k := policy.ToolKey{Upstream: id, Tool: name}
		p, _ := pm.Lookup(k)
		digest, err := p.Digest()
		if err != nil {
			return nil, err
		}
		pins := &toolcontract.Pins{Tools: map[string]toolcontract.Pin{name: {Fingerprint: p.Contract}}}
		route := Route{Key: k, Client: clients[id], pins: pins, digest: digest}
		r.routes[PublicName(k)] = route
		if dir != "" {
			if _, err := os.Lstat(marker(dir, digest)); !errors.Is(err, os.ErrNotExist) {
				r.states[op] = Disabled
			}
		}
	}
	return r, nil
}

func marker(dir, digest string) string {
	return filepath.Join(dir, strings.TrimPrefix(digest, "sha256:"))
}
func (r *Runtime) Profiles() *policy.ProfileMap      { return r.profiles }
func (r *Runtime) Resolve(name string) (Route, bool) { route, ok := r.routes[name]; return route, ok }
func (r *Runtime) State(op string) State             { r.mu.RLock(); defer r.mu.RUnlock(); return r.states[op] }

func (r *Runtime) Check(route Route, t *mcp.Tool) toolcontract.Result {
	op, _ := route.Key.OperationID()
	result := route.pins.Check(route.Key.Tool, t)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.states[op] != Enabled {
		return toolcontract.Result{Status: "disabled"}
	}
	if !result.OK() {
		r.states[op] = Disabled
		if r.dir != "" {
			if err := statefile.WriteAtomic(marker(r.dir, route.digest), op); err != nil {
				result.Status = "disabled_persistence_failed"
			}
		}
	}
	return result
}

func (r *Runtime) Watch(ctx context.Context) {
	for id, c := range r.clients {
		go c.Watch(ctx, func(tools []*mcp.Tool) { r.reconcile(id, tools) })
	}
}
func (r *Runtime) ListChanged(ctx context.Context, id string) error {
	_, err := r.refresh(ctx, id)
	return err
}

func (r *Runtime) refresh(ctx context.Context, id string) ([]*mcp.Tool, error) {
	c, ok := r.clients[id]
	if !ok {
		return nil, backend.ErrUnavailable
	}
	tools, err := c.ListTools(ctx)
	if err != nil {
		return nil, err
	}
	return r.reconcile(id, tools), nil
}

func (r *Runtime) reconcile(id string, tools []*mcp.Tool) []*mcp.Tool {
	live := map[string]*mcp.Tool{}
	for _, t := range tools {
		if t == nil {
			continue
		}
		if _, dup := live[t.Name]; dup {
			live[t.Name] = nil
		} else {
			live[t.Name] = t
		}
		op := id + "/" + t.Name
		r.mu.Lock()
		if _, ok := r.states[op]; !ok {
			r.states[op] = Quarantined
		}
		r.mu.Unlock()
	}
	var out []*mcp.Tool
	for alias, route := range r.routes {
		if route.Key.Upstream != id {
			continue
		}
		t := live[route.Key.Tool]
		if !r.Check(route, t).OK() {
			continue
		}
		p, _ := r.profiles.Lookup(route.Key)
		out = append(out, &mcp.Tool{Name: alias, Description: p.Card.Verb, InputSchema: t.InputSchema, Annotations: t.Annotations, Title: t.Title, OutputSchema: t.OutputSchema})
	}
	return out
}
func (r *Runtime) Tools(ctx context.Context) ([]*mcp.Tool, error) {
	type result struct {
		list []*mcp.Tool
		err  error
	}
	done := make(chan result, len(r.clients))
	for id := range r.clients {
		go func() { list, err := r.refresh(ctx, id); done <- result{list, err} }()
	}
	out := []*mcp.Tool{}
	var failures int
	for range r.clients {
		res := <-done
		if res.err != nil {
			failures++
		}
		out = append(out, res.list...)
	}
	if failures > 0 && failures == len(r.clients) {
		return nil, backend.ErrUnavailable
	}
	slices.SortFunc(out, func(a, b *mcp.Tool) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// NewLabRuntime adapts the in-process lab's explicit offline pins to the same
// routing and drift checks. The gateway binary only uses a signed Manifest.
func NewLabRuntime(pm *policy.ProfileMap, c *backend.Client, pins *toolcontract.Pins) (*Runtime, error) {
	if pins.Upstream != "" && pins.Upstream != c.Endpoint {
		return nil, errors.New("registry: mismatched lab upstream")
	}
	r := &Runtime{profiles: pm, clients: map[string]*backend.Client{"lab": c}, routes: map[string]Route{}, states: map[string]State{}}
	for name, pin := range pins.Tools {
		k := policy.ToolKey{Upstream: "lab", Tool: name}
		p, ok := pm.Lookup(k)
		if !ok || p.Contract != pin.Fingerprint {
			continue
		}
		r.routes[name] = Route{Key: k, Client: c, pins: pins}
		r.states["lab/"+name] = Enabled
	}
	return r, nil
}
