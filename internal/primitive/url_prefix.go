package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
)

// URLPrefix authorizes absolute HTTP(S) URLs by exact origin and a case-sensitive,
// slash-delimited path prefix. Queries are preserved for forwarding and ignored
// for matching. Host comparison is lexical and does not use DNS.
type URLPrefix struct{}

func (URLPrefix) Name() string  { return "url_prefix" }
func (URLPrefix) MaxFacts() int { return 1 }

func canonicalURL(raw string, allowQuery bool) (string, error) {
	if !utf8.ValidString(raw) || strings.ContainsAny(raw, "\\#") ||
		strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", errors.New("url_prefix: URL contains a fragment, backslash, whitespace, or control character")
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	scheme = strings.ToLower(scheme)
	if !ok || (scheme != "http" && scheme != "https") {
		return "", errors.New("url_prefix: expected an absolute HTTP(S) URL")
	}
	authority := rest
	if end := strings.IndexAny(rest, "/?"); end >= 0 {
		authority = rest[:end]
	}
	if authority == "" || strings.ContainsAny(authority, "@%") || strings.HasSuffix(authority, ":") {
		return "", errors.New("url_prefix: invalid authority")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("url_prefix: invalid URL")
	}
	if !validURLHost(u.Hostname(), strings.HasPrefix(authority, "[")) {
		return "", errors.New("url_prefix: invalid host")
	}
	host := strings.ToLower(u.Hostname())
	if strings.HasPrefix(authority, "[") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", errors.New("url_prefix: invalid port")
		}
		port = strconv.FormatUint(n, 10)
		if (scheme == "http" && port != "80") || (scheme == "https" && port != "443") {
			host += ":" + port
		}
	}

	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		return "", errors.New("url_prefix: expected an absolute path")
	}
	if escaped := strings.ToLower(path); strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") {
		return "", errors.New("url_prefix: encoded path separators are forbidden")
	}
	// Parse decodes path escapes, so this also catches encoded and mixed dot segments.
	for segment := range strings.SplitSeq(u.Path, "/") {
		if segment == "." || segment == ".." {
			return "", errors.New("url_prefix: dot segments are forbidden")
		}
	}
	canonical := scheme + "://" + host + path
	if u.ForceQuery || u.RawQuery != "" {
		if !allowQuery {
			return "", errors.New("url_prefix: query is forbidden in an allowed prefix")
		}
		if _, err := url.QueryUnescape(u.RawQuery); err != nil {
			return "", errors.New("url_prefix: invalid query escape")
		}
		canonical += "?" + u.RawQuery
	}
	return canonical, nil
}

func validURLHost(host string, bracketed bool) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return bracketed == addr.Is6()
	}
	if bracketed || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.HasPrefix(strings.ToLower(label), "xn--") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return !isNumericHostname(strings.ToLower(host))
}

func (URLPrefix) Canonical(raw string) (string, error) {
	return canonicalURL(raw, false)
}

func (p URLPrefix) CanonicalArg(arg json.RawMessage) (Arg, error) {
	raw, err := decodeStrictString(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("url_prefix: %w", err)
	}
	canonical, err := canonicalURL(raw, true)
	if err != nil {
		return Arg{}, err
	}
	return Arg{Primitive: p.Name(), Canonical: canonical, valid: true}, nil
}

// A canonical URL always has a slash after its authority, so comparing its
// query-free form at path boundaries also requires the entire origin to match.
func (p URLPrefix) matchKey(a Arg) (string, bool) {
	if !a.valid || a.Absent || a.Primitive != p.Name() {
		return "", false
	}
	canonical, err := canonicalURL(a.Canonical, true)
	if err != nil || canonical != a.Canonical {
		return "", false
	}
	key, _, _ := strings.Cut(canonical, "?")
	return key, true
}

func urlPrefixMatches(prefix, key string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(key, prefix)
	}
	return key == prefix || strings.HasPrefix(key, prefix+"/")
}

func (p URLPrefix) Covers(c []string, a Arg) bool {
	key, ok := p.matchKey(a)
	return ok && p.SubsetOf([]string{key}, c)
}

func (p URLPrefix) SubsetOf(child, parent []string) bool {
	children, err := canonicalizeConstraintSlice(p, child)
	if err != nil {
		return false
	}
	parents, err := canonicalizeConstraintSlice(p, parent)
	if err != nil {
		return false
	}
	for _, key := range children {
		if !slices.ContainsFunc(parents, func(prefix string) bool { return urlPrefixMatches(prefix, key) }) {
			return false
		}
	}
	return true
}

func (p URLPrefix) Facts(field string, a Arg) []Fact {
	key, ok := p.matchKey(a)
	if field == "" || !ok {
		return nil
	}
	return []Fact{{Name: "arg_url", Args: []biscuit.Term{biscuit.String(field), biscuit.String(key)}}}
}

func (URLPrefix) Check(_, param string) string {
	return fmt.Sprintf("arg_url({%s_f}, $v_%s), $v_%s.matches({%s})", param, param, param, param)
}

func (p URLPrefix) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	values, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil, err
	}
	// Quote every prefix and anchor it at the origin. This implements the same
	// path boundaries as Covers with one fact, regardless of path depth.
	alternatives := make([]string, 0, len(values))
	for _, prefix := range values {
		pattern := regexp.QuoteMeta(prefix)
		if !strings.HasSuffix(prefix, "/") {
			pattern += "(?:/|$)"
		}
		alternatives = append(alternatives, pattern)
	}
	return []CheckBranch{{
		Datalog: p.Check(field, param),
		Params: parser.ParametersMap{
			param + "_f": biscuit.String(field),
			param:        biscuit.String("^(?:" + strings.Join(alternatives, "|") + ")"),
		},
	}}, nil
}

func (p URLPrefix) Describe(c []string) []string {
	values, _ := canonicalizeConstraintSlice(p, c)
	return values
}
