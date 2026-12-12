package policy

import (
	"net/netip"
	"testing"
	"time"
)

func TestContainingPrefixes(t *testing.T) {
	got := ContainingPrefixes(netip.MustParsePrefix("192.168.56.110/32"))
	if len(got) != 33 {
		t.Fatalf("want 33 prefixes for an IPv4 host, got %d", len(got))
	}
	want := map[string]bool{"192.168.56.110/32": true, "192.168.56.0/24": true, "192.168.0.0/16": true, "0.0.0.0/0": true}
	for _, p := range got {
		if !p.Contains(netip.MustParseAddr("192.168.56.110")) {
			t.Fatalf("%s does not contain the target", p)
		}
		delete(want, p.String())
	}
	if len(want) != 0 {
		t.Fatalf("missing prefixes: %v", want)
	}
	// A /24 is contained by /24../0 only: nothing narrower may be asserted.
	for _, p := range ContainingPrefixes(netip.MustParsePrefix("192.168.56.0/24")) {
		if p.Bits() > 24 {
			t.Fatalf("prefix %s is narrower than the probed network", p)
		}
	}
	if len(ContainingPrefixes(netip.MustParsePrefix("fd00::1/128"))) != 129 {
		t.Fatal("want 129 prefixes for an IPv6 host")
	}
	if ContainingPrefixes(netip.Prefix{}) != nil {
		t.Fatal("invalid prefix must yield nothing")
	}
}

func TestParseTarget(t *testing.T) {
	for _, bad := range []string{"", "example.com", "192.168.56.0/24", "192.168.56", "fe80::1%eth0", "1.2.3.4 ", "0x7f.1"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) should fail", bad)
		}
	}
	a, err := ParseTarget("::ffff:10.1.2.3")
	if err != nil || a.String() != "10.1.2.3" {
		t.Fatalf("mapped address should unmap, got %v %v", a, err)
	}
}

func TestValidatePorts(t *testing.T) {
	if got, err := ValidatePorts([]int64{443, 80, 443}); err != nil || len(got) != 2 || got[0] != 80 {
		t.Fatalf("got %v %v", got, err)
	}
	big := make([]int64, MaxPortsPerRequest+1)
	for i := range big {
		big[i] = int64(i + 1)
	}
	for name, in := range map[string][]int64{"empty": {}, "zero": {0}, "negative": {-1}, "too large": {65536}, "overflow wraps to 80": {65536 + 80}, "too many": big} {
		if _, err := ValidatePorts(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestValidArtifactID(t *testing.T) {
	for _, ok := range []string{"auth-log-01", "a", "web_access_2"} {
		if !ValidArtifactID(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "../etc/passwd", "a/b", `a\b`, "A", "a.txt", "-a", "a b", "a\x00", "C:"} {
		if ValidArtifactID(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestScopeNormalize(t *testing.T) {
	exp := time.Now().Add(time.Minute)
	s, err := Scope{
		Networks: []netip.Prefix{netip.MustParsePrefix("192.168.56.77/24"), netip.MustParsePrefix("192.168.56.0/24")},
		Ports:    []uint16{443, 80, 80},
		NotAfter: exp,
	}.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Networks) != 1 || s.Networks[0].String() != "192.168.56.0/24" || len(s.Ports) != 2 {
		t.Fatalf("not canonical: %+v", s)
	}
	bad := []Scope{
		{NotAfter: exp},
		{Networks: s.Networks, NotAfter: exp},
		{Ports: []uint16{80}, NotAfter: exp},
		{Networks: s.Networks, Ports: []uint16{0}, NotAfter: exp},
		{Artifacts: []string{"../x"}, NotAfter: exp},
		{Artifacts: []string{"a"}},
	}
	for i, b := range bad {
		if _, err := b.Normalize(); err == nil {
			t.Errorf("case %d should fail", i)
		}
	}
}

func TestIPv4MappedIPv6PrefixNormalization(t *testing.T) {
	// Valid IPv4-mapped IPv6 CIDR (bits >= 96) maps cleanly to IPv4 prefix.
	p, err := ParseNetwork("::ffff:192.168.56.10/120")
	if err != nil {
		t.Fatalf("expected ::ffff:192.168.56.10/120 to normalize, got %v", err)
	}
	if !p.IsValid() || p.String() != "192.168.56.0/24" {
		t.Fatalf("got %q (valid=%v), want 192.168.56.0/24", p.String(), p.IsValid())
	}

	// Ambiguous IPv4-mapped IPv6 CIDR with bits < 96 MUST be rejected (never silently turned into IPv4 /24).
	if _, err := ParseNetwork("::ffff:192.168.56.1/24"); err == nil {
		t.Fatal("expected ::ffff:192.168.56.1/24 to be rejected")
	}

	// ContainingPrefixes must never emit an invalid Prefix for IPv4-mapped IPv6 input.
	mappedHost := netip.MustParsePrefix("::ffff:192.168.56.110/128")
	cps := ContainingPrefixes(mappedHost)
	if len(cps) != 33 {
		t.Fatalf("expected 33 IPv4 prefixes, got %d", len(cps))
	}
	for _, cp := range cps {
		if !cp.IsValid() {
			t.Fatalf("ContainingPrefixes emitted invalid prefix: %+v", cp)
		}
	}
}
