package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/policy"
)

// Scope-denial causes recorded in the audit Params["scope_denial_cause"].
const (
	causeTarget    = "target"
	causePorts     = "ports"
	causeArtifact  = "artifact"
	causeOperation = "operation"
	causeUnknown   = "unknown"
)

// denialDetail is the operator-facing explanation of a scope denial.
//
// Offending* values are what the caller REQUESTED (already parsed and
// validated by the gateway). Allowed* values are populated only when the
// gateway holds a TRUSTED record of the scope it granted (Trusted == true);
// they are never derived from the presented token, because Biscuit enforces
// the intersection of all blocks and an attacker can append arbitrary blocks.
type denialDetail struct {
	Cause   string
	Trusted bool

	OffendingTarget   string // CIDR form, e.g. 192.168.56.110/32
	OffendingPorts    []uint16
	OffendingArtifact string

	AllowedTargets   []string
	AllowedPorts     []uint16
	AllowedArtifacts []string

	Reason string
}

// describeScopeDenial compares the request with the trusted granted scope (if
// any) and classifies why it fell outside. It is pure: it never influences the
// authorization decision, which has already been made by the verifier.
//
// When trusted is false, granted is ignored and the result reports only the
// requested values with cause "unknown".
func describeScopeDenial(req policy.Request, granted policy.Scope, trusted bool) denialDetail {
	d := denialDetail{Cause: causeUnknown}
	switch req.Operation {
	case policy.OpScanTCP:
		if req.Target.IsValid() {
			d.OffendingTarget = req.Target.String()
		}
		d.OffendingPorts = slices.Clone(req.Ports)
	case policy.OpReadLabArtifact:
		d.OffendingArtifact = req.Artifact
	}
	if !trusted {
		d.Reason = untrustedReason(req)
		return d
	}

	d.Trusted = true
	for _, n := range granted.Networks {
		d.AllowedTargets = append(d.AllowedTargets, n.String())
	}
	d.AllowedPorts = slices.Clone(granted.Ports)
	d.AllowedArtifacts = slices.Clone(granted.Artifacts)

	switch req.Operation {
	case policy.OpScanTCP:
		if !granted.GrantsScan() {
			d.Cause = causeOperation
			d.Reason = "scan_tcp is not granted by this capability"
			return d
		}
		if !targetAllowed(req.Target, granted.Networks) {
			d.Cause = causeTarget
			d.Reason = fmt.Sprintf("target %s is outside the granted networks [%s]",
				req.Target.Addr(), strings.Join(d.AllowedTargets, ","))
			return d
		}
		var bad []uint16
		for _, p := range req.Ports {
			if !slices.Contains(granted.Ports, p) {
				bad = append(bad, p)
			}
		}
		if len(bad) > 0 {
			d.Cause = causePorts
			d.OffendingPorts = bad
			d.Reason = fmt.Sprintf("port(s) %s are outside the granted ports [%s]",
				joinPorts(bad), joinPorts(granted.Ports))
			return d
		}
	case policy.OpReadLabArtifact:
		if !granted.GrantsArtifacts() {
			d.Cause = causeOperation
			d.Reason = "read_lab_artifact is not granted by this capability"
			return d
		}
		if !slices.Contains(granted.Artifacts, req.Artifact) {
			d.Cause = causeArtifact
			d.Reason = fmt.Sprintf("artifact %s is outside the granted artifacts [%s]",
				req.Artifact, strings.Join(granted.Artifacts, ","))
			return d
		}
	default:
		d.Cause = causeOperation
		d.Reason = fmt.Sprintf("operation %s is not granted by this capability", req.Operation)
		return d
	}
	// The request fits the scope the gateway recorded, so the denial came from
	// something else (context, role, delegation depth, a narrower block...).
	d.Reason = untrustedReason(req)
	return d
}

func untrustedReason(req policy.Request) string {
	switch req.Operation {
	case policy.OpScanTCP:
		return fmt.Sprintf("scan_tcp of %s port(s) %s is not permitted by this capability",
			req.Target.Addr(), joinPorts(req.Ports))
	case policy.OpReadLabArtifact:
		return fmt.Sprintf("read_lab_artifact of %s is not permitted by this capability", req.Artifact)
	}
	return fmt.Sprintf("operation %s is not permitted by this capability", req.Operation)
}

func targetAllowed(target netip.Prefix, networks []netip.Prefix) bool {
	if !target.IsValid() {
		return false
	}
	addr := target.Addr().Unmap()
	for _, n := range networks {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

func joinPorts(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ",")
}

// hasScope reports whether a scope grants anything at all. An empty scope is
// treated as "no trusted record" (e.g. a broker root grant, whose GrantView
// does not carry a scope).
func hasScope(s policy.Scope) bool {
	return len(s.Networks) > 0 || len(s.Ports) > 0 || len(s.Artifacts) > 0
}

// enrichScopeDenial records the requested target/ports/artifact (and, only
// when the gateway holds a trusted record of what it granted, the granted
// scope) in the audit event and replaces the verbose verifier message with a
// concise, non-secret reason. It runs only after the authorization decision
// has been made and never changes it. Tokens, cap_ handles, and slsess_
// session tokens are never written.
func enrichScopeDenial(ev *audit.Event, req policy.Request, granted policy.Scope, trusted bool) {
	d := describeScopeDenial(req, granted, trusted)
	if ev.Params == nil {
		ev.Params = map[string]any{}
	}
	ev.Params["scope_denial_cause"] = d.Cause
	if d.OffendingTarget != "" {
		ev.Params["offending_target"] = d.OffendingTarget
	}
	if len(d.OffendingPorts) > 0 {
		ev.Params["offending_ports"] = d.OffendingPorts
	}
	if d.OffendingArtifact != "" {
		ev.Params["offending_artifact"] = d.OffendingArtifact
	}
	if d.Trusted {
		ev.Params["granted_targets"] = strings.Join(d.AllowedTargets, ",")
		ev.Params["granted_ports"] = d.AllowedPorts
		ev.Params["granted_artifacts"] = d.AllowedArtifacts
	}
	// activity.go distinguishes "scope AND expired" by this marker in the
	// verifier message; keep that message intact in that case.
	if strings.Contains(ev.Reason, "time($t)") {
		return
	}
	if d.Cause == causeUnknown && trusted {
		// Denied for a reason other than the requested values (role, context,
		// depth, a narrower block); keep the verifier's message, bounded.
		if len(ev.Reason) > 200 {
			ev.Reason = ev.Reason[:200] + "..."
		}
		return
	}
	ev.Reason = d.Reason
}
