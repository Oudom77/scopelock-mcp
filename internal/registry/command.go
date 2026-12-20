package registry

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
	"scopelock-mcp/internal/toolcontract"
)

func paths(root string) (string, string, string) {
	admin := filepath.Join(root, "secrets", "registry-admin")
	return filepath.Join(root, "state", "registry.json"), filepath.Join(admin, "latest"), admin
}
func Load(root string, issuer ed25519.PublicKey) (*Manifest, error) {
	path, anchor, admin := paths(root)
	pub, err := auth.LoadPublicKey(filepath.Join(admin, "issuer.pub"))
	if err != nil {
		return nil, err
	}
	return Open(path, anchor, pub, issuer)
}

// Command is shared by the admin binary and the offline operator tests.
func Command(root string, w io.Writer, args []string) error {
	if len(args) < 2 {
		return errors.New("expected upstream add|remove or tools discover|review|bind|enable|list|disable|remove")
	}
	action := args[0] + " " + args[1]
	if len(args) < 3 && action != "tools list" {
		return errors.New("missing upstream or operation")
	}
	var target string
	if len(args) > 2 {
		target = args[2]
	}
	issuer, err := auth.LoadPublicKey(filepath.Join(root, "secrets", "issuer.pub"))
	if err != nil {
		return err
	}
	path, anchor, admin := paths(root)
	var m *Manifest
	if _, err = os.Lstat(path); errors.Is(err, os.ErrNotExist) && action == "upstream add" {
		if _, err = os.Lstat(anchor); !errors.Is(err, os.ErrNotExist) {
			return errors.New("registry: missing manifest with existing checkpoint")
		}
		if _, err = os.Lstat(filepath.Join(admin, "issuer.key")); errors.Is(err, os.ErrNotExist) {
			pub, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				return err
			}
			if _, _, err = auth.WriteKeyPair(admin, pub, priv); err != nil {
				return err
			}
		}
		m = New()
	} else {
		m, err = Load(root, issuer)
		if err != nil {
			return err
		}
	}
	if action == "tools list" {
		pm, err := m.Profiles()
		if err != nil {
			return err
		}
		for _, op := range slices.Sorted(maps.Keys(m.Tools)) {
			e := m.Tools[op]
			state := e.State
			id, name, _ := strings.Cut(op, "/")
			k := policy.ToolKey{Upstream: id, Tool: name}
			var digest, pin string
			if p, ok := pm.Lookup(k); ok {
				digest, _ = p.Digest()
				pin = p.Contract
				if _, err := os.Lstat(marker(filepath.Join(root, "state", "disabled"), digest)); !errors.Is(err, os.ErrNotExist) {
					state = Disabled
				}
			}
			fmt.Fprintln(w, op, state, PublicName(k), digest, pin)
		}
		return nil
	}
	key, err := auth.LoadPrivateKey(filepath.Join(admin, "issuer.key"))
	if err != nil {
		return err
	}
	pub, err := auth.LoadPublicKey(filepath.Join(admin, "issuer.pub"))
	if err != nil || !pub.Equal(key.Public()) || pub.Equal(issuer) {
		return errors.New("registry: invalid or reused admin key")
	}
	if action != "upstream add" && len(args) != 3 {
		return errors.New("unexpected arguments")
	}
	switch action {
	case "upstream add":
		fs := flag.NewFlagSet(action, flag.ContinueOnError)
		url := fs.String("url", "", "HTTP(S) endpoint")
		stdio := fs.String("stdio", "", "program and space-separated arguments, no shell")
		credential := fs.String("credential", "", "name of backend .secret file")
		allowAnonymous := fs.Bool("allow-anonymous", false, "explicitly allow an unauthenticated HTTP upstream (reviewed and signed in manifest)")
		callTimeout := fs.Int("call-timeout", 0, "per-upstream call timeout in seconds (default 10, allowed 1..300)")
		lab := fs.Bool("lab-profiles", false, "install the two pre-reviewed embedded lab definitions")
		if err = fs.Parse(args[3:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("unexpected arguments")
		}
		src := Source{URL: *url, Command: strings.Fields(*stdio), Credential: *credential, AllowAnonymous: *allowAnonymous, CallTimeoutSeconds: *callTimeout}
		if err = m.AddSource(target, src); err != nil {
			return err
		}
		if *allowAnonymous {
			fmt.Fprintf(w, "Upstream %s: allow_anonymous=true (WARNING: unauthenticated HTTP upstream %s)\n", target, src.URL)
		}
		if *lab {
			if target != "lab" || *url == "" {
				return errors.New("expected HTTP lab upstream")
			}
			for name, t := range labpolicy.Definitions() {
				op := "lab/" + name
				if err = m.Discover(target, t); err != nil {
					return err
				}
				if err = Preview(w, target, t); err != nil {
					return err
				}
				p, _ := labpolicy.Profiles().Lookup(policy.ToolKey{Upstream: target, Tool: name})
				raw, err := json.Marshal(p)
				if err != nil {
					return err
				}
				if err = m.Review(op, raw); err != nil {
					return err
				}
				if err = m.Enable(op); err != nil {
					return err
				}
			}
		}
	case "upstream remove":
		if _, ok := m.Upstreams[target]; !ok {
			return errors.New("unknown upstream")
		}
		for op, e := range m.Tools {
			if strings.HasPrefix(op, target+"/") {
				*e = Entry{State: Removed, PolicyVersion: e.PolicyVersion}
			}
		}
		delete(m.Upstreams, target)
	case "tools discover":
		src, ok := m.Upstreams[target]
		if !ok {
			return errors.New("unknown upstream")
		}
		client, err := src.client(root)
		if err != nil {
			return err
		}
		tools, err := client.ListTools(context.Background())
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, t := range tools {
			if t == nil || seen[t.Name] {
				return errors.New("ambiguous catalog")
			}
			seen[t.Name] = true
			op := target + "/" + t.Name
			e := m.Tools[op]
			if e != nil && (e.State == Enabled || e.State == Reviewed) {
				fp, err := toolcontract.Fingerprint(t)
				if err != nil {
					return err
				}
				if fp != e.Profile.Contract {
					e.State = Disabled
				}
			} else if err = m.Discover(target, t); err != nil {
				return err
			}
			fmt.Fprintln(w, op, m.Tools[op].State)
		}
		for op, e := range m.Tools {
			if strings.HasPrefix(op, target+"/") && (e.State == Enabled || e.State == Reviewed) && !seen[e.Definition.Name] {
				e.State = Disabled
			}
		}
	default:
		e := m.Tools[target]
		if e == nil {
			return errors.New("unknown operation")
		}
		id, name, _ := strings.Cut(target, "/")
		file := filepath.Join(root, "configs", "tools", id, name+".json")
		switch action {
		case "tools review":
			if e.State != Quarantined {
				return errors.New("discover a quarantined definition first")
			}
			if err = Preview(w, id, e.Definition); err != nil {
				return err
			}
			fp, err := toolcontract.Fingerprint(e.Definition)
			if err != nil {
				return err
			}
			p, err := scaffold(id, e.Definition, fp)
			if err != nil {
				return err
			}
			raw, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return err
			}
			if err = os.MkdirAll(filepath.Dir(file), 0755); err != nil {
				return err
			}
			f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err == nil {
				_, err = f.Write(append(raw, '\n'))
				closeErr := f.Close()
				if err != nil {
					return err
				}
				if closeErr != nil {
					return closeErr
				}
			} else if !errors.Is(err, os.ErrExist) {
				return err
			}
			fmt.Fprintln(w, "Edit", file, "(existing files preserved)")
			writeUpstreamAuthSummary(w, id, m.Upstreams[id])
			if existing, loadErr := profile.LoadFileForTool(id, file, e.Definition); loadErr == nil && checkBindings(existing, e.Definition) == nil {
				writeBindingSummary(w, existing)
			}
			e.Previewed = true
		case "tools bind":
			if !e.Previewed {
				return errors.New("run tools review first")
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			if err = m.Review(target, raw); err != nil {
				return err
			}
			writeUpstreamAuthSummary(w, id, m.Upstreams[id])
			writeBindingSummary(w, e.Profile)
		case "tools enable":
			if e.State != Reviewed {
				return errors.New("bind the reviewed profile first")
			}
			current, err := profile.LoadFileForTool(id, file, e.Definition)
			if err != nil {
				return err
			}
			got, _ := current.Digest()
			want, _ := e.Profile.Digest()
			if got != want {
				return errors.New("profile changed after review")
			}
			if err = m.Enable(target); err != nil {
				return err
			}
		case "tools disable":
			if err = m.Disable(target); err != nil {
				return err
			}
		case "tools remove":
			if err = m.Remove(target); err != nil {
				return err
			}
		default:
			return errors.New("unknown registry command")
		}
	}
	return m.Publish(path, anchor, key)
}

func writeUpstreamAuthSummary(w io.Writer, id string, src Source) {
	if len(src.Command) == 0 && src.AllowAnonymous {
		fmt.Fprintf(w, "Upstream %s auth: allow_anonymous=true (WARNING: unauthenticated HTTP upstream %s)\n", id, src.URL)
	}
}
