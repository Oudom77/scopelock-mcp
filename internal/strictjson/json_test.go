package strictjson

import (
	"strings"
	"testing"
)

func TestRejectAmbiguousJSON(t *testing.T) {
	bad := []string{
		``,
		`null`,
		`[]`,
		`{"a":1,"a":2}`,
		`{"a":1,"A":2}`,
		`{"a":1} {}`,
		`{"a":1,"unknown":2}`,
		strings.Repeat(`{"a":`, MaxDepth+2) + `1` + strings.Repeat(`}`, MaxDepth+2),
	}
	for _, raw := range bad {
		var dst struct {
			A int `json:"a"`
		}
		if err := Decode([]byte(raw), &dst); err == nil {
			t.Fatalf("accepted ambiguous JSON: %q", raw)
		}
	}
	var dst struct {
		A int `json:"a"`
	}
	if err := Decode([]byte(`{"a":1}`), &dst); err != nil || dst.A != 1 {
		t.Fatalf("valid JSON rejected: err=%v dst=%+v", err, dst)
	}
}

func TestRejectInvalidUTF8(t *testing.T) {
	var dst struct {
		A string `json:"a"`
	}
	if err := Decode([]byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'}, &dst); err == nil {
		t.Fatal("accepted invalid UTF-8 JSON")
	}
}

func TestRejectOversizedJSON(t *testing.T) {
	big := `{"a":"` + strings.Repeat("x", MaxBytes+1) + `"}`
	var dst struct {
		A string `json:"a"`
	}
	if err := Decode([]byte(big), &dst); err == nil {
		t.Fatal("accepted oversized JSON")
	}
}
