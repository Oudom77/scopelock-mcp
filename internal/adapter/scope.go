package adapter

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"scopelock-mcp/internal/policy"
)

type scope struct {
	Targets   []string `json:"targets"`
	Ports     []int    `json:"ports"`
	Artifacts []string `json:"artifacts"`
}

type difference struct {
	Current scope `json:"current"`
	Add     scope `json:"add"`
}

func display(sc policy.Scope) scope {
	out := scope{[]string{}, []int{}, append([]string{}, sc.Artifacts...)}
	for _, n := range sc.Networks {
		out.Targets = append(out.Targets, n.String())
	}
	for _, p := range sc.Ports {
		out.Ports = append(out.Ports, int(p))
	}
	return out
}

func narrow(req policy.Request) policy.Scope {
	if req.Operation == policy.OpScanTCP {
		return policy.Scope{Networks: []netip.Prefix{req.Target}, Ports: req.Ports}
	}
	return policy.Scope{Artifacts: []string{req.Artifact}}
}

// delta is for proposing a new signed root. It never authorizes the call.
func delta(sc policy.Scope, req policy.Request) difference {
	d := difference{Current: display(sc), Add: display(policy.Scope{})}
	if req.Operation == policy.OpScanTCP {
		if !slices.ContainsFunc(sc.Networks, func(n netip.Prefix) bool { return n.Contains(req.Target.Addr()) }) {
			d.Add.Targets = append(d.Add.Targets, req.Target.String())
		}
		for _, p := range req.Ports {
			if !slices.Contains(sc.Ports, p) {
				d.Add.Ports = append(d.Add.Ports, int(p))
			}
		}
	} else if !slices.Contains(sc.Artifacts, req.Artifact) {
		d.Add.Artifacts = append(d.Add.Artifacts, req.Artifact)
	}
	return d
}

func (d difference) empty() bool {
	return len(d.Add.Targets)+len(d.Add.Ports)+len(d.Add.Artifacts) == 0
}

func (sc scope) summary() string {
	var parts []string
	if len(sc.Targets) > 0 {
		var ports []string
		for _, p := range sc.Ports {
			ports = append(ports, strconv.Itoa(p))
		}
		var targets []string
		for _, t := range sc.Targets {
			if n, err := netip.ParsePrefix(t); err == nil && n.IsSingleIP() {
				t = n.Addr().String()
			}
			targets = append(targets, t)
		}
		parts = append(parts, fmt.Sprintf("scan %s on ports %s", strings.Join(targets, ", "), strings.Join(ports, ", ")))
	}
	if len(sc.Artifacts) > 0 {
		parts = append(parts, "read "+strings.Join(sc.Artifacts, ", "))
	}
	return strings.Join(parts, " and ")
}
