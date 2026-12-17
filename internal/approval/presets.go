package approval

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
)

const (
	defaultFullPresetTTLSec = 1800
	defaultWebPresetTTLSec  = 1800
	defaultHostPresetTTLSec = 600
)

// MissionPreset describes a 1-click mission preset offered to the authenticated
// human operator in the approval console.
type MissionPreset struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Targets     []string `json:"targets,omitempty"`
	Ports       []int    `json:"ports,omitempty"`
	ArtifactIDs []string `json:"artifact_ids,omitempty"`
	TTLSeconds  int      `json:"ttl_seconds"`
}

// MissionPresets derives the approval console's 1-click mission presets from
// the configured administrator ceiling so every button satisfies ceiling
// validation. When c is nil (no ceiling configured), it returns the default
// lab presets.
func MissionPresets(c *Ceiling) []MissionPreset {
	if c == nil {
		return fallbackMissionPresets()
	}

	_, maxTTL, _, err := c.parsed(labpolicy.Profiles())
	if err != nil {
		return []MissionPreset{}
	}
	if c.MaxTTL <= 0 && strings.TrimSpace(c.MaxTTLString) != "" {
		if d, perr := time.ParseDuration(strings.TrimSpace(c.MaxTTLString)); perr == nil && d > 0 && d < maxTTL {
			maxTTL = d
		}
	}

	// Preserve configured network order while normalizing each prefix so the
	// "host" preset derives from the administrator's first listed network.
	netPrefixes := make([]netip.Prefix, 0, len(c.Networks))
	targets := make([]string, 0, len(c.Networks))
	for _, raw := range c.Networks {
		p, perr := policy.ParseNetwork(raw)
		if perr != nil {
			continue
		}
		if !slices.Contains(netPrefixes, p) {
			netPrefixes = append(netPrefixes, p)
			targets = append(targets, p.String())
		}
	}

	ports := slices.Clone(c.Ports)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	artifacts := slices.Clone(c.Artifacts)
	slices.Sort(artifacts)
	artifacts = slices.Compact(artifacts)

	webPorts := intersectWebPorts(ports)
	webArtifacts := filterWebArtifacts(artifacts)

	presets := make([]MissionPreset, 0, 3)

	// "web": all networks with ports ∩ {80,443}, plus artifacts containing "web".
	if ttl, ok := clampPresetTTL(defaultWebPresetTTLSec, maxTTL); ok {
		var wTargets []string
		var wPorts []int
		if len(targets) > 0 && len(webPorts) > 0 {
			wTargets = slices.Clone(targets)
			wPorts = slices.Clone(webPorts)
		}
		if len(wTargets) > 0 || len(webArtifacts) > 0 {
			presets = append(presets, MissionPreset{
				Key:         "web",
				Label:       formatPresetLabel("Web triage", wTargets, wPorts, webArtifacts, ttl),
				Targets:     wTargets,
				Ports:       wPorts,
				ArtifactIDs: webArtifacts,
				TTLSeconds:  ttl,
			})
		}
	}

	// "full": all ceiling networks, all ports, all artifacts.
	if ttl, ok := clampPresetTTL(defaultFullPresetTTLSec, maxTTL); ok {
		var fTargets []string
		var fPorts []int
		if len(targets) > 0 && len(ports) > 0 {
			fTargets = slices.Clone(targets)
			fPorts = slices.Clone(ports)
		}
		if len(fTargets) > 0 || len(artifacts) > 0 {
			presets = append(presets, MissionPreset{
				Key:         "full",
				Label:       formatPresetLabel("Full scope", fTargets, fPorts, artifacts, ttl),
				Targets:     fTargets,
				Ports:       fPorts,
				ArtifactIDs: artifacts,
				TTLSeconds:  ttl,
			})
		}
	}

	// "host": first usable host of the first network, ports ∩ {80,443} or else
	// first ceiling port, no artifacts.
	if ttl, ok := clampPresetTTL(defaultHostPresetTTLSec, maxTTL); ok && len(netPrefixes) > 0 && len(ports) > 0 {
		if hostAddr, ok := firstUsableHost(netPrefixes[0]); ok {
			var hPorts []int
			if len(webPorts) > 0 {
				hPorts = slices.Clone(webPorts)
			} else {
				hPorts = []int{ports[0]}
			}
			hTargets := []string{hostAddr.String()}
			presets = append(presets, MissionPreset{
				Key:        "host",
				Label:      formatPresetLabel("Single host", hTargets, hPorts, nil, ttl),
				Targets:    hTargets,
				Ports:      hPorts,
				TTLSeconds: ttl,
			})
		}
	}

	return presets
}

func fallbackMissionPresets() []MissionPreset {
	webTargets := []string{"192.168.56.0/24"}
	webPorts := []int{80, 443}
	webArtifacts := []string{"web-access-01"}

	fullTargets := []string{"192.168.56.0/24"}
	fullPorts := []int{22, 80, 443, 8080}
	fullArtifacts := []string{"auth-log-01", "web-access-01"}

	hostTargets := []string{"192.168.56.110"}
	hostPorts := []int{80, 443}

	return []MissionPreset{
		{
			Key:         "web",
			Label:       formatPresetLabel("Web triage", webTargets, webPorts, webArtifacts, defaultWebPresetTTLSec),
			Targets:     webTargets,
			Ports:       webPorts,
			ArtifactIDs: webArtifacts,
			TTLSeconds:  defaultWebPresetTTLSec,
		},
		{
			Key:         "full",
			Label:       formatPresetLabel("Full scope", fullTargets, fullPorts, fullArtifacts, defaultFullPresetTTLSec),
			Targets:     fullTargets,
			Ports:       fullPorts,
			ArtifactIDs: fullArtifacts,
			TTLSeconds:  defaultFullPresetTTLSec,
		},
		{
			Key:        "host",
			Label:      formatPresetLabel("Single host", hostTargets, hostPorts, nil, defaultHostPresetTTLSec),
			Targets:    hostTargets,
			Ports:      hostPorts,
			TTLSeconds: defaultHostPresetTTLSec,
		},
	}
}

func intersectWebPorts(ports []int) []int {
	var out []int
	for _, p := range ports {
		if p == 80 || p == 443 {
			out = append(out, p)
		}
	}
	return out
}

func filterWebArtifacts(artifacts []string) []string {
	var out []string
	for _, a := range artifacts {
		if strings.Contains(strings.ToLower(a), "web") {
			out = append(out, a)
		}
	}
	return out
}

func clampPresetTTL(desiredSec int, maxTTL time.Duration) (int, bool) {
	minSec := int64(MinGrantTTL / time.Second)
	maxSec := int64(maxTTL / time.Second)
	if maxSec < minSec {
		return 0, false
	}
	ttl := min(int64(desiredSec), maxSec)
	if ttl < minSec {
		return 0, false
	}
	return int(ttl), true
}

func firstUsableHost(p netip.Prefix) (netip.Addr, bool) {
	if !p.IsValid() {
		return netip.Addr{}, false
	}
	addr := p.Addr()
	if addr.Zone() != "" {
		return netip.Addr{}, false
	}
	bits := p.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return netip.Addr{}, false
		}
		addr = addr.Unmap()
		bits -= 96
	}
	p = netip.PrefixFrom(addr, bits).Masked()
	if !p.IsValid() {
		return netip.Addr{}, false
	}
	if p.Bits() >= p.Addr().BitLen()-1 {
		// /32, /31 (IPv4) or /128, /127 (IPv6): prefix base address is directly usable.
		return p.Addr(), true
	}
	next := p.Addr().Next()
	if !next.IsValid() || !p.Contains(next) {
		return netip.Addr{}, false
	}
	return next, true
}

func formatPresetLabel(title string, targets []string, ports []int, artifacts []string, ttlSeconds int) string {
	var scopeParts []string
	if len(targets) > 0 && len(ports) > 0 {
		netPart := summarizeStrings(targets, 2)
		portStrs := make([]string, len(ports))
		for i, p := range ports {
			portStrs[i] = strconv.Itoa(p)
		}
		portPart := summarizeStrings(portStrs, 6)
		scopeParts = append(scopeParts, netPart+" :"+portPart)
	}
	if len(artifacts) > 0 {
		if len(artifacts) <= 2 {
			scopeParts = append(scopeParts, strings.Join(artifacts, ","))
		} else {
			scopeParts = append(scopeParts, fmt.Sprintf("%d artifacts", len(artifacts)))
		}
	}
	return fmt.Sprintf("%s: %s · %s", title, strings.Join(scopeParts, " + "), formatPresetTTL(ttlSeconds))
}

func summarizeStrings(items []string, maxShow int) string {
	if len(items) <= maxShow {
		return strings.Join(items, ",")
	}
	return fmt.Sprintf("%s+%d", strings.Join(items[:maxShow], ","), len(items)-maxShow)
}

func formatPresetTTL(seconds int) string {
	if seconds >= 3600 && seconds%3600 == 0 {
		return fmt.Sprintf("%dh", seconds/3600)
	}
	if seconds >= 60 && seconds%60 == 0 {
		return fmt.Sprintf("%dm", seconds/60)
	}
	if seconds > 60 {
		return fmt.Sprintf("%dm%ds", seconds/60, seconds%60)
	}
	return fmt.Sprintf("%ds", seconds)
}
