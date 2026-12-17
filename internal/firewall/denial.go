package firewall

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/primitive"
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
func describeScopeDenial(req policy.Request, granted policy.ScopeV2, trusted bool) denialDetail {
	d := denialDetail{Cause: causeUnknown}
	if req.Args != nil {
		d.OffendingArtifact = req.Args.Constrained["artifact_id"].Canonical
		if target := req.Args.Constrained["target"]; target.Valid() {
			d.OffendingTarget = req.Grant().Constraints["target"].Values[0]
			for _, v := range req.Args.Constrained["ports"].Ints {
				d.OffendingPorts = append(d.OffendingPorts, uint16(v))
			}
		}
	}
	d.Reason = fmt.Sprintf("%s of %s port(s) %s is not permitted by this capability", req.Tool.Tool, d.OffendingTarget+d.OffendingArtifact, joinPorts(d.OffendingPorts))
	if !trusted {
		return d
	}
	d.Trusted = true
	var matches []policy.Grant
	for _, g := range granted.Grants {
		if g.Tool == req.Tool {
			matches = append(matches, g)
		}
	}
	if len(matches) == 0 {
		d.Cause = causeOperation
		d.Reason = req.Tool.Tool + " is not granted by this capability"
		return d
	}
	// A flat diagnostic is sound only for a single grant. Do not suggest
	// that a port from one applies to the networks of another.
	if len(matches) != 1 {
		return d
	}
	c := matches[0].Constraints
	if d.OffendingArtifact != "" {
		d.AllowedArtifacts = c["artifact_id"].Values
		if !slices.Contains(d.AllowedArtifacts, d.OffendingArtifact) {
			d.Cause = causeArtifact
			d.Reason = fmt.Sprintf("artifact %s is outside the granted artifacts [%s]", d.OffendingArtifact, strings.Join(d.AllowedArtifacts, ","))
		}
	} else if d.OffendingTarget != "" {
		d.AllowedTargets = c["target"].Values
		for _, raw := range c["ports"].Values {
			v, _ := strconv.Atoi(raw)
			d.AllowedPorts = append(d.AllowedPorts, uint16(v))
		}
		slices.Sort(d.AllowedPorts)
		target := req.Args.Constrained["target"]
		if !(primitive.CIDR{}).Covers(d.AllowedTargets, target) {
			d.Cause = causeTarget
			d.Reason = fmt.Sprintf("target %s is outside the granted networks [%s]", target.Canonical, strings.Join(d.AllowedTargets, ","))
		} else {
			d.OffendingPorts = slices.DeleteFunc(d.OffendingPorts, func(v uint16) bool { return slices.Contains(d.AllowedPorts, v) })
			if len(d.OffendingPorts) > 0 {
				d.Cause = causePorts
				d.Reason = fmt.Sprintf("port(s) %s are outside the granted ports [%s]", joinPorts(d.OffendingPorts), joinPorts(d.AllowedPorts))
			}
		}
	}
	return d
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
func hasScope(s policy.ScopeV2) bool {
	return len(s.Grants) > 0
}

// enrichScopeDenial records the requested target/ports/artifact (and, only
// when the gateway holds a trusted record of what it granted, the granted
// scope) in the audit event and replaces the verbose verifier message with a
// concise, non-secret reason. It runs only after the authorization decision
// has been made and never changes it. Tokens, cap_ handles, and slsess_
// session tokens are never written.
func enrichScopeDenial(ev *audit.Event, req policy.Request, granted policy.ScopeV2, trusted bool, rejection error) {
	if errors.Is(rejection, auth.ErrPolicyChanged) {
		ev.Reason = auth.ErrPolicyChanged.Error()
		return
	}
	// Field names alone cannot select legacy diagnostics. For other contracts
	// and bindings even a field named "target" could contain a command.
	ev.Reason = auth.DenialReason(rejection)
	p, ok := labpolicy.Profiles().Lookup(req.Tool)
	if !ok || p.Contract != req.Contract {
		return
	}
	fields := p.ConstrainedFields()
	if len(fields) != len(req.Args.Constrained) {
		return
	}
	for name, arg := range req.Args.Constrained {
		if fields[name] != arg.Primitive {
			return
		}
	}
	ev.Reason = rejection.Error()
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
