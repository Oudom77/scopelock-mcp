// Package registry manages the operator's signed catalog and the gateway's
// fail-closed view of that catalog. Discovery never confers authority.
package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/statefile"
	"scopelock-mcp/internal/strictjson"
	"scopelock-mcp/internal/toolcontract"
)

type State string

const (
	Discovered  State = "discovered"
	Quarantined State = "quarantined"
	Reviewed    State = "reviewed"
	Enabled     State = "enabled"
	Disabled    State = "disabled"
	Removed     State = "removed"
)

type Source struct {
	Command            []string `json:"command,omitempty"`
	URL                string   `json:"url"`
	Credential         string   `json:"credential_file"`
	AllowAnonymous     bool     `json:"allow_anonymous,omitempty"`
	CallTimeoutSeconds int      `json:"call_timeout_seconds,omitempty"`
}
type Entry struct {
	Previewed     bool             `json:"previewed,omitempty"`
	State         State            `json:"state"`
	Definition    *mcp.Tool        `json:"definition,omitempty"`
	Profile       *profile.Profile `json:"profile,omitempty"`
	PolicyVersion uint64           `json:"policy_version"`
}
type Manifest struct {
	Version   uint64            `json:"version"`
	Upstreams map[string]Source `json:"upstreams"`
	Tools     map[string]*Entry `json:"tools"`
}

func New() *Manifest { return &Manifest{Upstreams: map[string]Source{}, Tools: map[string]*Entry{}} }

func (s Source) validate(id string) error {
	if profile.ValidateOpPart(id) != nil || id == "." || id == ".." || strings.Contains(id, "__") || strings.HasSuffix(id, "_") {
		return errors.New("registry: invalid upstream id")
	}
	if s.CallTimeoutSeconds < 0 || s.CallTimeoutSeconds > 300 {
		return errors.New("registry: call_timeout_seconds must be 1 to 300 (0 uses the default)")
	}
	if s.Credential != "" && (profile.ValidateOpPart(s.Credential) != nil || !strings.HasSuffix(s.Credential, ".secret")) {
		return errors.New("registry: credential must name a .secret file")
	}
	if len(s.Command) > 0 {
		if s.URL != "" || s.Command[0] == "" {
			return errors.New("registry: expected one transport")
		}
		if s.AllowAnonymous {
			return errors.New("registry: allow_anonymous only applies to HTTP upstreams")
		}
		for _, arg := range s.Command {
			// A stdio command is a literal argv, never a credential channel.
			opt, _, _ := strings.Cut(strings.ToLower(arg), "=")
			opt = strings.ReplaceAll(strings.TrimLeft(opt, "-"), "_", "-")
			for _, suffix := range []string{"password", "token", "secret", "api-key", "apikey", "authorization", "credential"} {
				if strings.HasSuffix(opt, suffix) {
					return errors.New("registry: use a named credential instead of a secret argument")
				}
			}
			if u, err := url.Parse(arg); err == nil && (u.User != nil || u.RawQuery != "") {
				return errors.New("registry: credentials in command URL are forbidden")
			}
		}
		return nil
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("registry: invalid upstream URL")
	}
	if s.Credential == "" && !s.AllowAnonymous {
		return errors.New("registry: HTTP upstream requires credential_file unless allow_anonymous is explicitly set")
	}
	if s.Credential != "" && s.AllowAnonymous {
		return errors.New("registry: allow_anonymous cannot be combined with credential_file")
	}
	return nil
}
func (m *Manifest) AddSource(id string, s Source) error {
	if err := s.validate(id); err != nil {
		return err
	}
	if _, exists := m.Upstreams[id]; exists {
		return errors.New("registry: upstream id already assigned")
	}
	m.Upstreams[id] = s
	return nil
}

// PublicName reserves short names for the original lab. Other names have
// a unique, MCP-safe prefix independent of catalog size and discovery order.
func PublicName(k policy.ToolKey) string {
	if k.Upstream == "lab" {
		return k.Tool
	}
	return k.Upstream + "__" + k.Tool
}

func (m *Manifest) Discover(id string, t *mcp.Tool) error {
	if _, ok := m.Upstreams[id]; !ok || t == nil {
		return errors.New("registry: unknown upstream or missing definition")
	}
	op, err := (profile.ToolRef{Upstream: id, Name: t.Name}).OperationID()
	if err != nil {
		return err
	}
	old := m.Tools[op]
	if old != nil && old.State != Quarantined && old.State != Disabled && old.State != Removed {
		return errors.New("registry: disable before rediscovery")
	}
	raw, err := toolcontract.Definition(t)
	if err != nil {
		return err
	}
	var def mcp.Tool
	if err = json.Unmarshal(raw, &def); err != nil {
		return err
	}
	e := &Entry{State: Discovered, Definition: &def}
	if old != nil {
		e.PolicyVersion = old.PolicyVersion
	}
	m.Tools[op] = e
	e.State = Quarantined
	return nil
}

func Preview(w io.Writer, id string, t *mcp.Tool) error {
	def, err := toolcontract.Definition(t)
	if err != nil {
		return err
	}
	fp, err := toolcontract.Fingerprint(t)
	if err != nil {
		return err
	}
	p, err := scaffold(id, t, fp)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Definition json.RawMessage `json:"definition"`
		Scaffold   profile.Profile `json:"scaffold"`
	}{def, p})
}

func (m *Manifest) Review(op string, raw []byte) error {
	e := m.Tools[op]
	if e == nil || e.State != Quarantined {
		return errors.New("registry: review requires quarantine")
	}
	id, _, _ := strings.Cut(op, "/")
	p, err := profile.LoadForTool(id, raw, e.Definition)
	if err != nil {
		return err
	}
	if err = checkBindings(p, e.Definition); err != nil {
		return err
	}
	if p.RegistryBinding != "" {
		return errors.New("registry: binding is derived, not configurable")
	}
	e.Profile = p
	e.PolicyVersion++
	e.State = Reviewed
	return nil
}
func (m *Manifest) Enable(op string) error {
	e := m.Tools[op]
	if e == nil || e.State != Reviewed {
		return errors.New("registry: review required")
	}
	if _, err := m.Profiles(); err != nil {
		return err
	}
	e.State = Enabled
	return nil
}
func (m *Manifest) Disable(op string) error {
	e := m.Tools[op]
	if e == nil || e.State != Enabled {
		return errors.New("registry: enabled tool required")
	}
	e.State = Disabled
	return nil
}
func (m *Manifest) Remove(op string) error {
	e := m.Tools[op]
	if e == nil || e.State != Disabled {
		return errors.New("registry: disable before removal")
	}
	*e = Entry{State: Removed, PolicyVersion: e.PolicyVersion}
	return nil
}

// Profiles revalidates the complete signed configuration. Profile.Contract
// is the pin. Never include the global manifest version in a grant.
func (m *Manifest) Profiles() (*policy.ProfileMap, error) {
	if m.Upstreams == nil || m.Tools == nil {
		return nil, errors.New("registry: missing upstreams or tools")
	}
	for id, s := range m.Upstreams {
		if err := s.validate(id); err != nil {
			return nil, err
		}
	}
	var ps []*profile.Profile
	for op, e := range m.Tools {
		id, name, _ := strings.Cut(op, "/")
		src, ok := m.Upstreams[id]
		k := policy.ToolKey{Upstream: id, Tool: name}
		_, err := k.OperationID()
		if e != nil && e.State == Removed && e.Profile == nil && e.Definition == nil && err == nil {
			continue
		}
		if !ok || err != nil || e == nil {
			return nil, fmt.Errorf("registry: invalid entry %q", op)
		}
		if e.Definition == nil || e.Definition.Name != name {
			return nil, fmt.Errorf("registry: missing or inconsistent definition %q", op)
		}
		if e.State == Quarantined && e.Profile == nil {
			continue
		}
		if (e.State != Reviewed && e.State != Enabled && e.State != Disabled) || e.Profile == nil || e.PolicyVersion == 0 || e.Profile.RegistryBinding != "" {
			return nil, fmt.Errorf("registry: invalid review %q", op)
		}
		if id == "lab" && strings.Contains(name, "__") || PublicName(k) == "inspect_capability" || len(PublicName(k)) > 128 {
			return nil, errors.New("registry: reserved or oversized public name")
		}
		for _, n := range []string{"capability", "grant_id"} {
			if _, used := e.Profile.Arguments[n]; used {
				return nil, errors.New("registry: reserved credential argument")
			}
		}
		for _, c := range e.Profile.Composites {
			for _, n := range c.Fields {
				if n == "capability" || n == "grant_id" {
					return nil, errors.New("registry: reserved credential argument")
				}
			}
		}
		binding, err := json.Marshal([]any{compile.SemanticsV2, id, src, e.PolicyVersion})
		if err != nil {
			return nil, err
		}
		p := e.Profile.Clone()
		p.RegistryBinding = fmt.Sprintf("sha256:%x", sha256.Sum256(binding))
		raw, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		verified, err := profile.LoadForTool(id, raw, e.Definition)
		if err != nil {
			return nil, err
		}
		if err = checkBindings(verified, e.Definition); err != nil {
			return nil, err
		}
		if e.State == Enabled {
			ps = append(ps, verified)
		}
	}
	return policy.NewProfileMap(ps...)
}

const domain = "scopelock-registry-v1\n"

type signed struct {
	Manifest  json.RawMessage `json:"manifest"`
	Signature []byte          `json:"signature"`
}
type checkpoint struct {
	Version uint64   `json:"version"`
	Digest  [32]byte `json:"digest"`
}

// Publish is an offline, single-writer operation. The checkpoint lives with
// the admin public key, outside the replaceable manifest. A torn publication
// fails closed. Neither server creates or repairs the checkpoint.
func (m *Manifest) Publish(path, anchor string, key ed25519.PrivateKey) error {
	if _, err := m.Profiles(); err != nil {
		return err
	}
	if len(key) != ed25519.PrivateKeySize || path == anchor {
		return errors.New("registry: invalid publication parameters")
	}
	if m.Version == 0 {
		for _, f := range []string{path, anchor} {
			if _, err := os.Lstat(f); !errors.Is(err, os.ErrNotExist) {
				return errors.New("registry: refusing to overwrite existing registry")
			}
		}
	} else {
		old, err := read(path, anchor, key.Public().(ed25519.PublicKey))
		if err != nil {
			return err
		}
		if old.Version != m.Version {
			return errors.New("registry: stale edit")
		}
	}
	next := *m
	next.Version++
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(key, append([]byte(domain), raw...))
	doc := signed{raw, sig}
	if err = statefile.WriteAtomic(path, doc); err != nil {
		return err
	}
	if err = statefile.WriteAtomic(anchor, checkpoint{next.Version, sha256.Sum256(raw)}); err != nil {
		return err
	}
	m.Version = next.Version
	return nil
}
func Open(path, anchor string, admin, issuer ed25519.PublicKey) (*Manifest, error) {
	if len(issuer) != ed25519.PublicKeySize || admin.Equal(issuer) {
		return nil, errors.New("registry: distinct admin and issuer keys required")
	}
	return read(path, anchor, admin)
}
func read(path, anchor string, admin ed25519.PublicKey) (*Manifest, error) {
	var doc signed
	if err := statefile.ReadVerified(path, &doc); err != nil {
		return nil, err
	}
	if len(admin) != ed25519.PublicKeySize || !ed25519.Verify(admin, append([]byte(domain), doc.Manifest...), doc.Signature) {
		return nil, errors.New("registry: invalid signature")
	}
	var m Manifest
	if err := strictjson.DecodeBounded(doc.Manifest, &m, statefile.MaxStateBytes); err != nil {
		return nil, err
	}
	var cp checkpoint
	if err := statefile.ReadVerified(anchor, &cp); err != nil {
		return nil, err
	}
	if m.Version == 0 || m.Version != cp.Version || sha256.Sum256(doc.Manifest) != cp.Digest {
		return nil, errors.New("registry: rollback or inconsistent publication")
	}
	if _, err := m.Profiles(); err != nil {
		return nil, err
	}
	return &m, nil
}
