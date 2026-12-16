package policy

import (
	"testing"
)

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

}
