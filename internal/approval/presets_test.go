package approval

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/auth"
)

func presetByKey(presets []MissionPreset, key string) (MissionPreset, bool) {
	for _, p := range presets {
		if p.Key == key {
			return p, true
		}
	}
	return MissionPreset{}, false
}

func assertPresetsValidForCeiling(t *testing.T, ceil *Ceiling, presets []MissionPreset) {
	t.Helper()
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-lab-gateway",
		Ceiling:   ceil,
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	_, _, ceilMaxDepth, err := ceil.parsed(labpolicy.Profiles())
	if err != nil {
		t.Fatalf("ceiling.parsed failed: %v", err)
	}
	allowDel := ceilMaxDepth > 0
	depth := min(2, ceilMaxDepth)

	for _, p := range presets {
		if strings.TrimSpace(p.Key) == "" {
			t.Fatalf("preset has empty key: %+v", p)
		}
		if strings.TrimSpace(p.Label) == "" {
			t.Fatalf("preset %q has empty label: %+v", p.Key, p)
		}
		if _, err := NormalizeAndValidate(p.Targets, p.Ports, p.ArtifactIDs, p.TTLSeconds, allowDel, depth, ceil); err != nil {
			t.Fatalf("preset %q failed NormalizeAndValidate: %v (preset=%+v)", p.Key, err, p)
		}
		prop, grant, err := svc.IssueDirectMission(p.Label, p.Targets, p.Ports, p.ArtifactIDs, p.TTLSeconds)
		if err != nil {
			t.Fatalf("preset %q failed IssueDirectMission: %v (preset=%+v)", p.Key, err, p)
		}
		if prop.CapabilityID == "" || grant.Token == "" {
			t.Fatalf("preset %q produced incomplete grant: prop=%+v", p.Key, prop)
		}
	}
}

func TestMissionPresetsDefaultTestCeiling(t *testing.T) {
	ceil := testCeiling()
	presets := MissionPresets(ceil)
	if len(presets) != 3 {
		t.Fatalf("expected 3 presets for testCeiling, got %d: %+v", len(presets), presets)
	}

	assertPresetsValidForCeiling(t, ceil, presets)

	web, ok := presetByKey(presets, "web")
	if !ok {
		t.Fatal("missing web preset")
	}
	if !slices.Equal(web.Targets, []string{"192.168.56.0/24"}) ||
		!slices.Equal(web.Ports, []int{80, 443}) ||
		!slices.Equal(web.ArtifactIDs, []string{"web-access-01"}) ||
		web.TTLSeconds != 1800 {
		t.Fatalf("unexpected web preset: %+v", web)
	}
	if !strings.Contains(web.Label, "192.168.56.0/24") || !strings.Contains(web.Label, ":80,443") || !strings.Contains(web.Label, "30m") {
		t.Fatalf("web label should describe actual scope, got %q", web.Label)
	}

	full, ok := presetByKey(presets, "full")
	if !ok {
		t.Fatal("missing full preset")
	}
	if !slices.Equal(full.Targets, []string{"192.168.56.0/24"}) ||
		!slices.Equal(full.Ports, []int{22, 80, 443, 8080}) ||
		!slices.Equal(full.ArtifactIDs, []string{"auth-log-01", "web-access-01"}) ||
		full.TTLSeconds != 1800 {
		t.Fatalf("unexpected full preset: %+v", full)
	}

	host, ok := presetByKey(presets, "host")
	if !ok {
		t.Fatal("missing host preset")
	}
	if !slices.Equal(host.Targets, []string{"192.168.56.1"}) ||
		!slices.Equal(host.Ports, []int{80, 443}) ||
		len(host.ArtifactIDs) != 0 ||
		host.TTLSeconds != 600 {
		t.Fatalf("unexpected host preset: %+v", host)
	}
	if !strings.Contains(host.Label, "192.168.56.1") || !strings.Contains(host.Label, ":80,443") || !strings.Contains(host.Label, "10m") {
		t.Fatalf("host label should describe actual scope, got %q", host.Label)
	}
}

func TestMissionPresetsCustomNonWebCeiling(t *testing.T) {
	ceil := &Ceiling{
		Audience:           "scopelock-lab-gateway",
		Networks:           []string{"10.20.0.0/24"},
		Ports:              []int{22, 8443},
		Artifacts:          []string{"auth-log-01"},
		MaxTTL:             15 * time.Minute,
		MaxTTLString:       "15m",
		MaxDelegationDepth: IntPtr(2),
	}

	presets := MissionPresets(ceil)
	assertPresetsValidForCeiling(t, ceil, presets)

	if _, ok := presetByKey(presets, "web"); ok {
		t.Fatalf("expected web preset to be omitted when ceiling has no ports 80/443 or web artifacts, got %+v", presets)
	}
	if len(presets) != 2 {
		t.Fatalf("expected 2 presets (full, host), got %d: %+v", len(presets), presets)
	}

	full, ok := presetByKey(presets, "full")
	if !ok {
		t.Fatal("missing full preset")
	}
	if !slices.Equal(full.Targets, []string{"10.20.0.0/24"}) ||
		!slices.Equal(full.Ports, []int{22, 8443}) ||
		!slices.Equal(full.ArtifactIDs, []string{"auth-log-01"}) ||
		full.TTLSeconds != 900 {
		t.Fatalf("unexpected full preset: %+v", full)
	}
	if !strings.Contains(full.Label, "10.20.0.0/24") || !strings.Contains(full.Label, ":22,8443") || !strings.Contains(full.Label, "15m") {
		t.Fatalf("full label should state actual scope, got %q", full.Label)
	}

	host, ok := presetByKey(presets, "host")
	if !ok {
		t.Fatal("missing host preset")
	}
	if !slices.Equal(host.Targets, []string{"10.20.0.1"}) ||
		!slices.Equal(host.Ports, []int{22}) ||
		len(host.ArtifactIDs) != 0 ||
		host.TTLSeconds != 600 {
		t.Fatalf("unexpected host preset: %+v", host)
	}
	if !strings.Contains(host.Label, "10.20.0.1") || !strings.Contains(host.Label, ":22") || !strings.Contains(host.Label, "10m") {
		t.Fatalf("host label should state actual scope, got %q", host.Label)
	}
}

func TestMissionPresetsEdgeCases(t *testing.T) {
	t.Run("short TTL clamps all presets", func(t *testing.T) {
		ceil := &Ceiling{
			Audience:     "scopelock-lab-gateway",
			Networks:     []string{"10.0.0.0/24"},
			Ports:        []int{80, 443},
			MaxTTL:       5 * time.Minute,
			MaxTTLString: "5m",
		}
		presets := MissionPresets(ceil)
		assertPresetsValidForCeiling(t, ceil, presets)
		for _, p := range presets {
			if p.TTLSeconds != 300 {
				t.Fatalf("preset %q TTL = %d, want 300", p.Key, p.TTLSeconds)
			}
			if !strings.Contains(p.Label, "5m") {
				t.Fatalf("preset %q label %q should contain 5m", p.Key, p.Label)
			}
		}
	})

	t.Run("ipv4 /32 host address preserved", func(t *testing.T) {
		ceil := &Ceiling{
			Audience: "scopelock-lab-gateway",
			Networks: []string{"10.20.0.42/32"},
			Ports:    []int{443},
			MaxTTL:   30 * time.Minute,
		}
		presets := MissionPresets(ceil)
		assertPresetsValidForCeiling(t, ceil, presets)
		host, ok := presetByKey(presets, "host")
		if !ok || !slices.Equal(host.Targets, []string{"10.20.0.42"}) {
			t.Fatalf("expected /32 host target 10.20.0.42, got %+v", host)
		}
	})

	t.Run("ipv6 /128 and /64 host derivation", func(t *testing.T) {
		ceil128 := &Ceiling{
			Audience: "scopelock-lab-gateway",
			Networks: []string{"2001:db8::9/128"},
			Ports:    []int{8443},
			MaxTTL:   30 * time.Minute,
		}
		p128 := MissionPresets(ceil128)
		assertPresetsValidForCeiling(t, ceil128, p128)
		host128, ok := presetByKey(p128, "host")
		if !ok || !slices.Equal(host128.Targets, []string{"2001:db8::9"}) {
			t.Fatalf("expected /128 host target 2001:db8::9, got %+v", host128)
		}

		ceil64 := &Ceiling{
			Audience: "scopelock-lab-gateway",
			Networks: []string{"2001:db8:1::/64"},
			Ports:    []int{80, 443},
			MaxTTL:   30 * time.Minute,
		}
		p64 := MissionPresets(ceil64)
		assertPresetsValidForCeiling(t, ceil64, p64)
		host64, ok := presetByKey(p64, "host")
		if !ok || !slices.Equal(host64.Targets, []string{"2001:db8:1::1"}) {
			t.Fatalf("expected /64 first usable host 2001:db8:1::1, got %+v", host64)
		}
	})

	t.Run("artifacts-only ceiling omits host preset", func(t *testing.T) {
		ceil := &Ceiling{
			Audience:  "scopelock-lab-gateway",
			Artifacts: []string{"auth-log-01", "web-access-01"},
			MaxTTL:    30 * time.Minute,
		}
		presets := MissionPresets(ceil)
		assertPresetsValidForCeiling(t, ceil, presets)
		if _, ok := presetByKey(presets, "host"); ok {
			t.Fatalf("expected host preset to be omitted for artifacts-only ceiling, got %+v", presets)
		}
		web, ok := presetByKey(presets, "web")
		if !ok || len(web.Targets) != 0 || len(web.Ports) != 0 || !slices.Equal(web.ArtifactIDs, []string{"web-access-01"}) {
			t.Fatalf("unexpected web preset for artifacts-only ceiling: %+v", web)
		}
		full, ok := presetByKey(presets, "full")
		if !ok || len(full.Targets) != 0 || len(full.Ports) != 0 || !slices.Equal(full.ArtifactIDs, []string{"auth-log-01", "web-access-01"}) {
			t.Fatalf("unexpected full preset for artifacts-only ceiling: %+v", full)
		}
	})

	t.Run("non-web ports with web artifact keeps valid artifact-only web preset", func(t *testing.T) {
		ceil := &Ceiling{
			Audience:  "scopelock-lab-gateway",
			Networks:  []string{"10.20.0.0/24"},
			Ports:     []int{22, 8443},
			Artifacts: []string{"web-access-01"},
			MaxTTL:    30 * time.Minute,
		}
		presets := MissionPresets(ceil)
		assertPresetsValidForCeiling(t, ceil, presets)
		web, ok := presetByKey(presets, "web")
		if !ok || len(web.Targets) != 0 || len(web.Ports) != 0 || !slices.Equal(web.ArtifactIDs, []string{"web-access-01"}) {
			t.Fatalf("unexpected web preset: %+v", web)
		}
	})

	t.Run("ceiling max TTL below MinGrantTTL yields empty presets", func(t *testing.T) {
		ceil := &Ceiling{
			Audience: "scopelock-lab-gateway",
			Networks: []string{"10.20.0.0/24"},
			Ports:    []int{80},
			MaxTTL:   5 * time.Second,
		}
		if got := MissionPresets(ceil); len(got) != 0 {
			t.Fatalf("expected no presets when maxTTL < MinGrantTTL, got %+v", got)
		}
	})
}

func TestMissionPresetsNilCeilingFallback(t *testing.T) {
	presets := MissionPresets(nil)
	if len(presets) != 3 {
		t.Fatalf("expected 3 fallback presets, got %d: %+v", len(presets), presets)
	}

	assertPresetsValidForCeiling(t, nil, presets)

	web, ok := presetByKey(presets, "web")
	if !ok || !slices.Equal(web.Targets, []string{"192.168.56.0/24"}) || !slices.Equal(web.Ports, []int{80, 443}) || !slices.Equal(web.ArtifactIDs, []string{"web-access-01"}) || web.TTLSeconds != 1800 {
		t.Fatalf("unexpected fallback web preset: %+v", web)
	}
	full, ok := presetByKey(presets, "full")
	if !ok || !slices.Equal(full.Targets, []string{"192.168.56.0/24"}) || !slices.Equal(full.Ports, []int{22, 80, 443, 8080}) || !slices.Equal(full.ArtifactIDs, []string{"auth-log-01", "web-access-01"}) || full.TTLSeconds != 1800 {
		t.Fatalf("unexpected fallback full preset: %+v", full)
	}
	host, ok := presetByKey(presets, "host")
	if !ok || !slices.Equal(host.Targets, []string{"192.168.56.110"}) || !slices.Equal(host.Ports, []int{80, 443}) || len(host.ArtifactIDs) != 0 || host.TTLSeconds != 600 {
		t.Fatalf("unexpected fallback host preset: %+v", host)
	}
}

func TestHTTPPresetsAuthAndActivation(t *testing.T) {
	_, priv, err := auth.GenerateIssuerKey()
	if err != nil {
		t.Fatal(err)
	}
	ceil := &Ceiling{
		Audience:           "scopelock-lab-gateway",
		Networks:           []string{"10.20.0.0/24"},
		Ports:              []int{22, 8443},
		Artifacts:          []string{"auth-log-01"},
		MaxTTL:             15 * time.Minute,
		MaxTTLString:       "15m",
		MaxDelegationDepth: IntPtr(2),
	}
	svc, err := NewService(ServiceConfig{
		IssuerKey: priv,
		Audience:  "scopelock-lab-gateway",
		Ceiling:   ceil,
	})
	if err != nil {
		t.Fatal(err)
	}
	gwSec := strings.Repeat("a", 64)
	opSec := strings.Repeat("b", 64)
	srv, err := NewHTTPServer(ServerConfig{
		Service:        svc,
		GatewaySecret:  gwSec,
		OperatorSecret: opSec,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated and gateway-secret callers must NOT access presets.
	for _, hdr := range []string{"", "Bearer " + gwSec} {
		req, _ := http.NewRequest("GET", ts.URL+"/operator/proposals", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET /operator/proposals with auth %q returned %d, want 401", hdr, resp.StatusCode)
		}
	}

	// Authenticated operator fetches presets derived from the custom ceiling.
	req, _ := http.NewRequest("GET", ts.URL+"/operator/proposals", nil)
	req.Header.Set("Authorization", "Bearer "+opSec)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /operator/proposals returned %d, want 200", resp.StatusCode)
	}
	var listResp OperatorListResponse
	if err := json.NewDecoder(resp.Body).Decode(&listResp); err != nil {
		t.Fatalf("decode operator list: %v", err)
	}
	if len(listResp.Presets) != 2 {
		t.Fatalf("expected 2 presets from custom ceiling, got %d: %+v", len(listResp.Presets), listResp.Presets)
	}

	// Every returned preset must succeed when posted directly to POST /operator/mission.
	for _, p := range listResp.Presets {
		payload, err := json.Marshal(missionRequest{
			Label:       p.Label,
			Targets:     p.Targets,
			Ports:       p.Ports,
			ArtifactIDs: p.ArtifactIDs,
			TTLSeconds:  p.TTLSeconds,
		})
		if err != nil {
			t.Fatal(err)
		}
		mReq, _ := http.NewRequest("POST", ts.URL+"/operator/mission", bytes.NewReader(payload))
		mReq.Header.Set("Authorization", "Bearer "+opSec)
		mReq.Header.Set("Content-Type", "application/json")
		mResp, err := http.DefaultClient.Do(mReq)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(mResp.Body)
		mResp.Body.Close()
		if mResp.StatusCode != http.StatusOK {
			t.Fatalf("POST /operator/mission for preset %q returned %d: %s", p.Key, mResp.StatusCode, string(body))
		}
	}

	// Dashboard HTML renders preset container dynamically and removes hardcoded PRESETS constant.
	dashReq, _ := http.NewRequest("GET", ts.URL+"/", nil)
	dashReq.Header.Set("Authorization", "Bearer "+opSec)
	dashResp, err := http.DefaultClient.Do(dashReq)
	if err != nil {
		t.Fatal(err)
	}
	dashBody, _ := io.ReadAll(dashResp.Body)
	dashResp.Body.Close()
	if dashResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / returned %d, want 200", dashResp.StatusCode)
	}
	html := string(dashBody)
	if !strings.Contains(html, `id="presetButtons"`) {
		t.Fatal("dashboard HTML missing dynamic presetButtons container")
	}
	if strings.Contains(html, "const PRESETS") {
		t.Fatal("dashboard HTML still contains hardcoded const PRESETS")
	}
}
