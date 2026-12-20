package primitive_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"scopelock-mcp/internal/primitive"
)

func TestPortListCanonical(t *testing.T) {
	p := primitive.PortList{}
	for _, tc := range []struct {
		input, canonical, forwarded string
	}{
		{"18200", "18200", "18200"},
		{"18200,18202", "18200, 18202", "18200,18202"},
		{"18200 , 18202", "18200, 18202", "18200,18202"},
		{"18202, 18200-18201, 18202", "18200-18202", "18200-18202"},
		{"80-80,65535", "80, 65535", "80,65535"},
		{"1-1024", "1-1024", "1-1024"},
		{strings.Repeat("80,", 63) + "80", "80", "80"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			canon, err := p.Canonical(tc.input)
			if err != nil || canon != tc.canonical {
				t.Fatalf("Canonical = %q, %v; want %q", canon, err, tc.canonical)
			}
			raw, _ := json.Marshal(tc.input)
			a, err := p.CanonicalArg(raw)
			value, ok := a.ForwardValue()
			if err != nil || !ok || value != tc.forwarded {
				t.Fatalf("forwarding got %q, %v; want %q", value, err, tc.forwarded)
			}
		})
	}

	for _, input := range []string{
		"", "0", "65536", "-p-", "18200;id", "1-65535", " 18200 ", "018200",
		"1-1025", strings.Repeat("80,", 64) + "80", "1-1024,1",
		"+80", "80-", "-90", "90-80", "80--90", "80 -90", "80- 90",
		"1-065", "22,,80", ",80", "80,", "80, ,90", " 80,90", "80,90 ",
		"80,\t90", "80,\n90", "http", "T:80", "U:53", "*", "８０",
	} {
		t.Run(input, func(t *testing.T) {
			if _, err := p.Canonical(input); err == nil {
				t.Error("Canonical accepted invalid input")
			}
			raw, _ := json.Marshal(input)
			if _, err := p.CanonicalArg(raw); err == nil {
				t.Error("CanonicalArg accepted invalid input")
			}
		})
	}
	for _, raw := range []string{`null`, `80`, `[80]`, `"80" "90"`} {
		if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
			t.Errorf("CanonicalArg(%s) should fail", raw)
		}
	}
}

func TestPortListMatchingAndDelegation(t *testing.T) {
	p, ok := primitive.Lookup("port_list")
	if !ok {
		t.Fatal("port_list is missing from the primitive registry")
	}
	pub, priv := testKeypair(t)
	for _, tc := range []struct {
		input   string
		allowed []string
		want    bool
	}{
		{"18200", []string{"18200", "18202"}, true},
		{"18200,18202", []string{"18200", "18202"}, true},
		{"18200-18202", []string{"18200", "18202"}, false},
		{"18201", []string{"18200", "18202"}, false},
		{"18200-18202", []string{"18200-18201", "18202"}, true},
		{"80-90", []string{"70-85,86-100"}, true},
		{"80-90", []string{"70-85,87-100"}, false},
		{"64512-65535", []string{"64512-65535"}, true},
	} {
		t.Run(tc.input+" in "+strings.Join(tc.allowed, "+"), func(t *testing.T) {
			raw, _ := json.Marshal(tc.input)
			arg, err := p.CanonicalArg(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Covers(tc.allowed, arg); got != tc.want {
				t.Errorf("Covers = %v, want %v", got, tc.want)
			}
			child := []string{tc.input}
			if got := p.SubsetOf(child, tc.allowed); got != tc.want {
				t.Errorf("SubsetOf = %v, want %v", got, tc.want)
			}
			facts := p.Facts("ports", arg)
			if len(facts) != p.MaxFacts() {
				t.Fatalf("got %d facts, want %d", len(facts), p.MaxFacts())
			}
			if got := evalCheckToken(t, pub, buildCheckToken(t, priv, p, "ports", tc.allowed), facts); got != tc.want {
				t.Errorf("Biscuit check = %v, want %v", got, tc.want)
			}
		})
	}

	allowed := []string{"18202", "18200"}
	if got := p.Describe(allowed); !slices.Equal(got, []string{"18200, 18202"}) {
		t.Errorf("Describe = %v, want plain port list", got)
	}
	arg, err := p.CanonicalArg(json.RawMessage(`"80"`))
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]string{nil, {"80", "0"}, {"80 ", "90"}, {"1-1024", "1025"}, {strings.Repeat("80,", 63) + "80", "90"}} {
		if p.Covers(invalid, arg) || p.SubsetOf([]string{"80"}, invalid) || p.SubsetOf(invalid, []string{"80"}) {
			t.Errorf("invalid constraint %v must fail closed", invalid)
		}
		if _, err := p.CompileConstraint("ports", "p0", invalid); err == nil {
			t.Errorf("CompileConstraint accepted invalid constraint %v", invalid)
		}
	}
}
