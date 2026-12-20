package primitive_test

import (
	"encoding/json"
	"slices"
	"testing"

	"scopelock-mcp/internal/primitive"
)

func TestURLPrefixCanonical(t *testing.T) {
	p := primitive.URLPrefix{}
	for _, tc := range []struct{ input, want string }{
		{"HTTP://DOCS.LAB.INVALID:080", "http://docs.lab.invalid/"},
		{"https://DOCS.LAB.INVALID:443/api/", "https://docs.lab.invalid/api/"},
		{"http://127.0.0.1:18200/", "http://127.0.0.1:18200/"},
		{"http://[2001:DB8::A]:80/", "http://[2001:db8::a]/"},
		{"https://docs.lab.invalid/a%20b/file%2Etxt", "https://docs.lab.invalid/a%20b/file%2Etxt"},
		{"http://127.0.0.1:18200@evil.lab/", ""},
		{"http://evil.lab#@127.0.0.1:18200/", ""},
		{"http://127.0.0.1:18200.evil.lab/", ""},
		{"http://127.0.0.1:18200/%2e%2e/x", ""},
		{"http://127.0.0.1:18200/a/../b", ""},
		{"https://docs.lab.invalid/api/.%2E/x", ""},
		{"https://docs.lab.invalid/api/%2E/x", ""},
		{"https://docs.lab.invalid/api/./x", ""},
		{"https://docs.lab.invalid/api%2Fx", ""},
		{"https://docs.lab.invalid/api%5cx", ""},
		{"https://docs.lab.invalid/api%", ""},
		{"http://0x7f000001:18200/", ""},
		{"http://127.1:18200/", ""},
		{"http://0177.0.0.1/", ""},
		{"file:///etc/passwd", ""},
		{"http:docs.lab.invalid", ""},
		{"//docs.lab.invalid/", ""},
		{"http:///api", ""},
		{"http://docs.lab.invalid./", ""},
		{"http://docs..lab.invalid/", ""},
		{"http://%64ocs.lab.invalid/", ""},
		{"http://döcs.lab.invalid/", ""},
		{"http://xn--bcher-kva.lab.invalid/", ""},
		{"http://::1/", ""},
		{"http://[127.0.0.1]/", ""},
		{"http://[fe80::1%25eth0]/", ""},
		{"http://docs.lab.invalid:/", ""},
		{"http://docs.lab.invalid:65536/", ""},
		{"http://docs.lab.invalid/#", ""},
		{"http://docs.lab.invalid/\\x", ""},
		{"http://docs.lab.invalid/?q= a", ""},
		{"http://docs.lab.invalid/\u00a0", ""},
		{"http://docs.lab.invalid/\u007f", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := p.Canonical(tc.input)
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("Canonical = %q, %v; want %q", got, err, tc.want)
			}
			raw, _ := json.Marshal(tc.input)
			arg, err := p.CanonicalArg(raw)
			if arg.Canonical != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("CanonicalArg = %q, %v; want %q", arg.Canonical, err, tc.want)
			}
		})
	}
	for _, raw := range []json.RawMessage{nil, json.RawMessage(`null`), json.RawMessage(`123`), json.RawMessage(`[]`)} {
		if _, err := p.CanonicalArg(raw); err == nil {
			t.Errorf("CanonicalArg(%s) accepted a non-string", raw)
		}
	}

	for _, query := range []string{"?", "?q=a%2Fb&ref=@docs"} {
		rawURL := "https://docs.lab.invalid/" + query
		if _, err := p.Canonical(rawURL); err == nil {
			t.Errorf("Canonical(%q) accepted a query in a prefix", rawURL)
		}
		raw, _ := json.Marshal(rawURL)
		arg, err := p.CanonicalArg(raw)
		value, ok := arg.ForwardValue()
		if err != nil || !ok || value != rawURL {
			t.Errorf("forwarding %q got %q, %v", rawURL, value, err)
		}
	}
}

func TestURLPrefixMatches(t *testing.T) {
	const local = "http://127.0.0.1:18200/"
	const docs = "https://docs.lab.invalid/api"
	p, ok := primitive.Lookup("url_prefix")
	if !ok {
		t.Fatal("url_prefix is missing from the primitive registry")
	}
	pub, priv := testKeypair(t)
	for _, tc := range []struct {
		prefix, input string
		want          bool
	}{
		{local, "HTTP://127.0.0.1:18200/", true},
		{local, "http://127.0.0.1:18200/a?q=lookup", true},
		{local, "http://127.0.0.1:18201/", false},
		{local, "http://[::1]:18200/", false},
		{local, "http://localhost:18200/", false},
		{local, "https://127.0.0.1:18200/", false},
		{local, "http://127.0.0.1.evil.lab:18200/", false},
		{"http://h/", "http://h:80/", true},
		{"http://h:80/", "http://h/", true},
		{"http://[::1]:18200/", "http://[::1]:18200/a", true},
		{docs, "https://DOCS.lab.invalid:443/api", true},
		{docs, docs + "?page=2", true},
		{docs, docs + "/x", true},
		{docs, docs + "X", false},
		{docs, "https://docs.lab.invalid/API", false},
		{docs + "/", docs, false},
		{docs + "/", docs + "/", true},
		{docs + "/", docs + "/x", true},
		{docs + "/(a+b)", docs + "/(a+b)/x", true},
		{docs + "/(a+b)", docs + "/aaab/x", false},
	} {
		t.Run(tc.prefix+" "+tc.input, func(t *testing.T) {
			raw, _ := json.Marshal(tc.input)
			arg, err := p.CanonicalArg(raw)
			if err != nil {
				t.Fatal(err)
			}
			allowed := []string{tc.prefix, "https://another.lab.invalid/"}
			if got := p.Covers(allowed, arg); got != tc.want {
				t.Errorf("Covers = %v, want %v", got, tc.want)
			}
			facts := p.Facts("url", arg)
			if len(facts) != 1 || len(facts) > p.MaxFacts() {
				t.Fatalf("unexpected URL facts: %v", facts)
			}
			if got := evalCheckToken(t, pub, buildCheckToken(t, priv, p, "url", allowed), facts); got != tc.want {
				t.Errorf("Biscuit check = %v, want %v", got, tc.want)
			}
		})
	}
	if got := p.Describe([]string{docs, local}); !slices.Equal(got, []string{local, docs}) {
		t.Errorf("Describe = %v, want plain URL values", got)
	}
}

func TestURLPrefixSubsetOf(t *testing.T) {
	p := primitive.URLPrefix{}
	const docs = "https://docs.lab.invalid/api"
	const local = "http://127.0.0.1:18200/"
	for _, tc := range []struct {
		name          string
		child, parent []string
		want          bool
	}{
		{"multiple origins", []string{docs + "/", local + "pub"}, []string{docs, local}, true},
		{"default port", []string{docs}, []string{"HTTPS://DOCS.LAB.INVALID:443/api"}, true},
		{"sibling", []string{docs + "X"}, []string{docs}, false},
		{"removed trailing slash", []string{docs}, []string{docs + "/"}, false},
		{"changed port", []string{"http://127.0.0.1:18201/"}, []string{local}, false},
		{"extra origin", []string{docs + "/v1", local}, []string{docs}, false},
		{"invalid child", []string{docs + "/%2e%2e/"}, []string{docs}, false},
		{"invalid parent", []string{docs}, []string{docs, docs + "?q=x"}, false},
		{"empty parent", []string{docs}, nil, false},
		{"empty child", nil, []string{docs}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.SubsetOf(tc.child, tc.parent); got != tc.want {
				t.Errorf("SubsetOf(%v, %v) = %v, want %v", tc.child, tc.parent, got, tc.want)
			}
		})
	}
}
