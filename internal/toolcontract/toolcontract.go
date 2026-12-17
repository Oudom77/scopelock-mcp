// Package toolcontract pins the reviewed definition of an upstream MCP tool
// and detects later changes to it ("rug pulls").
//
// A contract fingerprint is
//
//	SHA-256( "scopelock-tool-contract-v1\n" || canonical-JSON(contract) )
//
// where contract is an object holding the tool's name, title, description,
// inputSchema, outputSchema and annotations. Absent fields are hashed as
// null so that adding one later changes the fingerprint.
//
// Deliberately excluded: _meta (free-form transport metadata) and icons
// (never shown to the model by the gateway). Neither affects what the tool
// accepts or how it is described.
//
// The fingerprint covers the advertised definition only. It says nothing
// about what the upstream implementation actually does when called.
package toolcontract

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/strictjson"
)

const maxCanonDepth = 64

const domain = "scopelock-tool-contract-v1\n"

// Canonicalize re-encodes any JSON document deterministically:
//
//   - object members sorted by key (byte-wise on the UTF-8 key);
//   - no insignificant whitespace;
//   - strings re-escaped by encoding/json with HTML escaping off, so "A"
//     and "A" encode identically;
//   - numbers that are mathematically integers below 2^53 printed without
//     fraction or exponent (1, 1.0 and 1e0 are identical); other numbers in
//     Go's shortest round-trip form;
//   - duplicate object keys rejected rather than silently resolved.
//
// This follows the spirit of RFC 8785 (JCS) but is not a complete JCS
// implementation (JCS sorts by UTF-16 code units and mandates ECMAScript
// number formatting). Both sides of every comparison in ScopeLock use this
// same function, which is the property that matters here.
func Canonicalize(doc []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var out bytes.Buffer
	if err := canonValue(dec, &out, 0); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("canonicalize: trailing data after JSON value")
	}
	return out.Bytes(), nil
}

func canonValue(dec *json.Decoder, out *bytes.Buffer, depth int) error {
	if depth > maxCanonDepth {
		return errors.New("canonicalize: JSON nesting exceeds depth limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("canonicalize: %w", err)
	}
	return canonToken(dec, tok, out, depth)
}

func canonToken(dec *json.Decoder, tok json.Token, out *bytes.Buffer, depth int) error {
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			type member struct {
				key string
				val []byte
			}
			var members []member
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return fmt.Errorf("canonicalize: %w", err)
				}
				key, ok := kt.(string)
				if !ok {
					return errors.New("canonicalize: object key is not a string")
				}
				if seen[key] {
					return fmt.Errorf("canonicalize: duplicate object key %q", key)
				}
				seen[key] = true
				var val bytes.Buffer
				if err := canonValue(dec, &val, depth+1); err != nil {
					return err
				}
				members = append(members, member{key, val.Bytes()})
			}
			if _, err := dec.Token(); err != nil { // consume '}'
				return fmt.Errorf("canonicalize: %w", err)
			}
			sort.Slice(members, func(i, j int) bool { return members[i].key < members[j].key })
			out.WriteByte('{')
			for i, m := range members {
				if i > 0 {
					out.WriteByte(',')
				}
				writeString(out, m.key)
				out.WriteByte(':')
				out.Write(m.val)
			}
			out.WriteByte('}')
		case '[':
			out.WriteByte('[')
			for i := 0; dec.More(); i++ {
				if i > 0 {
					out.WriteByte(',')
				}
				if err := canonValue(dec, out, depth+1); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil { // consume ']'
				return fmt.Errorf("canonicalize: %w", err)
			}
			out.WriteByte(']')
		default:
			return errors.New("canonicalize: unexpected delimiter")
		}
	case string:
		writeString(out, v)
	case json.Number:
		// Preserve exact 64-bit integer precision before falling back to float64.
		if i64, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			out.WriteString(strconv.FormatInt(i64, 10))
		} else {
			f, err := strconv.ParseFloat(v.String(), 64)
			if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
				return fmt.Errorf("canonicalize: unsupported number %q", v.String())
			}
			if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
				out.WriteString(strconv.FormatInt(int64(f), 10))
			} else {
				out.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
			}
		}
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case nil:
		out.WriteString("null")
	default:
		return fmt.Errorf("canonicalize: unexpected token %T", tok)
	}
	return nil
}

func writeString(out *bytes.Buffer, s string) {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // encoding a string cannot fail
	out.Truncate(out.Len() - 1)
}

// Fingerprint computes the contract fingerprint of an MCP tool definition,
// formatted as "sha256:<hex>".
func Fingerprint(t *mcp.Tool) (string, error) {
	canon, err := Definition(t)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(canon)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Definition is the complete canonical input to Fingerprint, also used for review.
func Definition(t *mcp.Tool) ([]byte, error) {
	if t == nil {
		return nil, errors.New("fingerprint: nil tool")
	}
	contract := map[string]any{
		"name":         t.Name,
		"title":        nullIfEmpty(t.Title),
		"description":  nullIfEmpty(t.Description),
		"inputSchema":  t.InputSchema,
		"outputSchema": t.OutputSchema,
		"annotations":  t.Annotations,
	}
	raw, err := json.Marshal(contract)
	if err != nil {
		return nil, fmt.Errorf("fingerprint: %w", err)
	}
	return Canonicalize(raw)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Pin is one approved tool contract.
type Pin struct {
	Fingerprint string `json:"fingerprint"`
	// Description is the reviewed description, kept for humans reading the
	// pin file. Only Fingerprint is compared at runtime.
	Description string `json:"reviewed_description,omitempty"`
}

// Pins is the administrator-approved set of upstream tool contracts. It is
// stored with the gateway, never fetched from the upstream server.
type Pins struct {
	Upstream string         `json:"upstream,omitempty"`
	PinnedAt time.Time      `json:"pinned_at"`
	Tools    map[string]Pin `json:"tools"`
}

// NewPins fingerprints the given reviewed tool definitions.
func NewPins(upstream string, tools []*mcp.Tool, now time.Time) (*Pins, error) {
	p := &Pins{Upstream: upstream, PinnedAt: now.UTC().Truncate(time.Second), Tools: map[string]Pin{}}
	for _, t := range tools {
		fp, err := Fingerprint(t)
		if err != nil {
			return nil, err
		}
		if _, dup := p.Tools[t.Name]; dup {
			return nil, fmt.Errorf("upstream advertises tool %q more than once", t.Name)
		}
		p.Tools[t.Name] = Pin{Fingerprint: fp, Description: t.Description}
	}
	return p, nil
}

// Load reads a pin file strictly (rejecting duplicate/unknown keys and invalid
// fingerprint formats).
func Load(path string) (*Pins, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Pins
	if err := strictjson.Decode(raw, &p); err != nil {
		return nil, fmt.Errorf("pin file %s: %w", path, err)
	}
	if len(p.Tools) == 0 {
		return nil, fmt.Errorf("pin file %s approves no tools", path)
	}
	for name, pin := range p.Tools {
		if !validFingerprint(pin.Fingerprint) {
			return nil, fmt.Errorf("pin file %s: tool %q has invalid SHA-256 fingerprint", path, name)
		}
	}
	return &p, nil
}

func validFingerprint(fp string) bool {
	if len(fp) != len("sha256:")+64 || fp[:len("sha256:")] != "sha256:" {
		return false
	}
	for _, c := range fp[len("sha256:"):] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Save writes a pin file.
func (p *Pins) Save(path string) error {
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

// Status values reported by Check.
const (
	StatusMatch     = "match"
	StatusMismatch  = "mismatch"
	StatusNotPinned = "not_pinned"
	StatusMissing   = "not_advertised"
)

// Result describes one contract comparison.
type Result struct {
	Status   string `json:"status"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
}

// OK reports whether the upstream definition matches its pin.
func (r Result) OK() bool { return r.Status == StatusMatch }

// Check compares the upstream's current definition of tool `name` with the
// approved pin. current is nil when the upstream no longer advertises it.
// Anything other than an exact fingerprint match is a failure.
func (p *Pins) Check(name string, current *mcp.Tool) Result {
	if p == nil {
		return Result{Status: StatusNotPinned}
	}
	pin, ok := p.Tools[name]
	if !ok {
		return Result{Status: StatusNotPinned}
	}
	if current == nil {
		return Result{Status: StatusMissing, Expected: pin.Fingerprint}
	}
	actual, err := Fingerprint(current)
	if err != nil || current.Name != name {
		return Result{Status: StatusMismatch, Expected: pin.Fingerprint}
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(pin.Fingerprint)) != 1 {
		return Result{Status: StatusMismatch, Expected: pin.Fingerprint, Actual: actual}
	}
	return Result{Status: StatusMatch, Expected: pin.Fingerprint, Actual: actual}
}
