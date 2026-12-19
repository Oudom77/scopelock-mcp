package approval

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
)

// ActivityItem is a plain-English, operator-friendly view of one gateway
// authorization decision correlated with independent backend execution records.
type ActivityItem struct {
	Time            string `json:"time"`
	RequestID       string `json:"request_id"`
	Endpoint        string `json:"endpoint"`
	Tool            string `json:"tool"`
	Decision        string `json:"decision"`
	Category        string `json:"category"`
	Summary         string `json:"summary"`
	PlainReason     string `json:"plain_reason,omitempty"`
	BackendStatus   string `json:"backend_status"`
	CapabilityID    string `json:"capability_id,omitempty"`
	DelegationDepth *int   `json:"delegation_depth,omitempty"`
}

// LoadCorrelatedActivity reads the gateway JSONL audit log and the independent
// backend execution JSONL log, correlates them by request_id, and returns the
// newest `limit` events in plain-English form.
func LoadCorrelatedActivity(auditPath, execLogPath string, limit int) []ActivityItem {
	return loadActivity(auditPath, execLogPath, limit, labpolicy.Profiles())
}
func loadActivity(auditPath, execLogPath string, limit int, pm *policy.ProfileMap) []ActivityItem {
	if limit <= 0 {
		limit = 30
	}
	backendByReq := map[string]mocktool.ExecutionRecord{}
	if execLogPath != "" {
		if f, err := os.Open(execLogPath); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
			for sc.Scan() {
				var rec mocktool.ExecutionRecord
				if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.RequestID != "" {
					backendByReq[rec.RequestID] = rec
				}
			}
		}
	}

	var events []audit.Event
	preDispatchIdx := map[string]int{}
	if auditPath != "" {
		if f, err := os.Open(auditPath); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
			for sc.Scan() {
				var ev audit.Event
				// Read-only UI polling must not displace execution evidence.
				if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.RequestID != "" &&
					!(ev.Principal == "host-ui" && (ev.Tool == "activity" || ev.Tool == "proposals")) {
					if ev.Category == "AUTH_DISPATCHING" {
						preDispatchIdx[ev.RequestID] = len(events)
						events = append(events, ev)
						continue
					}
					if idx, ok := preDispatchIdx[ev.RequestID]; ok {
						events[idx] = ev
						delete(preDispatchIdx, ev.RequestID)
						continue
					}
					events = append(events, ev)
				}
			}
		}
	}

	if len(events) > limit {
		events = events[len(events)-limit:]
	}

	out := make([]ActivityItem, 0, len(events))
	// Return newest first.
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		_, ran := backendByReq[ev.RequestID]
		backendStatus := "N/A"
		if _, ok := pm.Lookup(activityKey(ev.Tool)); ok {
			if ran {
				backendStatus = "EXECUTED"
			} else if ev.Outcome == audit.Allow {
				backendStatus = "NO EXECUTION LOG"
			} else {
				backendStatus = "BLOCKED (0 ran)"
			}
		}
		decision := "DENY"
		if ev.Outcome == audit.Allow {
			decision = "ALLOW"
		}
		out = append(out, ActivityItem{
			Time:            ev.Time.Local().Format("01-02 15:04:05"),
			RequestID:       ev.RequestID,
			Endpoint:        ev.Endpoint,
			Tool:            ev.Tool,
			Decision:        decision,
			Category:        ev.Category,
			Summary:         summarizeEvent(ev, pm),
			PlainReason:     simplifyReason(ev),
			BackendStatus:   backendStatus,
			CapabilityID:    ev.CapabilityID,
			DelegationDepth: ev.DelegationDepth,
		})
	}
	return out
}

func activityKey(alias string) policy.ToolKey {
	id, name, prefixed := strings.Cut(alias, "__")
	if !prefixed {
		return policy.ToolKey{Upstream: "lab", Tool: alias}
	}
	return policy.ToolKey{Upstream: id, Tool: name}
}
func summarizeEvent(ev audit.Event, pm *policy.ProfileMap) string {
	if p, ok := pm.Lookup(activityKey(ev.Tool)); ok {
		parts := []string{p.Card.Verb}
		for _, field := range p.Card.Fields {
			if v, ok := ev.Params[field]; ok {
				parts = append(parts, fmt.Sprint(field, " ", v))
			}
		}
		return strings.Join(parts, " ")
	}
	switch ev.Tool {
	case "request_approval":
		targets := formatAnySlice(ev.Params["targets"])
		ports := formatAnySlice(ev.Params["ports"])
		arts := formatAnySlice(ev.Params["artifact_ids"])
		parts := []string{"request_approval"}
		if targets != "[]" {
			parts = append(parts, "targets="+targets)
		} else if tc, ok := ev.Params["target_count"].(float64); ok && tc > 0 {
			parts = append(parts, fmt.Sprintf("targets=%d", int(tc)))
		}
		if ports != "[]" {
			parts = append(parts, "ports="+ports)
		} else if pc, ok := ev.Params["port_count"].(float64); ok && pc > 0 {
			parts = append(parts, fmt.Sprintf("ports=%d", int(pc)))
		}
		if arts != "[]" {
			parts = append(parts, "artifacts="+arts)
		}
		return strings.Join(parts, " ")
	case "delegate_capability":
		targets := formatAnySlice(ev.Params["targets"])
		ports := formatAnySlice(ev.Params["ports"])
		if targets != "[]" || ports != "[]" {
			return fmt.Sprintf("delegate_capability targets=%s ports=%s", targets, ports)
		}
		if tc, ok := ev.Params["target_count"].(float64); ok && tc > 0 {
			return fmt.Sprintf("delegate_capability (%d targets)", int(tc))
		}
		return "delegate_capability"
	case "get_task_capability":
		return "get_task_capability (active mission)"
	case "withdraw_proposal":
		if pid, _ := ev.Params["proposal_id"].(string); pid != "" {
			return "withdraw_proposal " + pid
		}
		return "withdraw_proposal"
	case "operator_decide":
		pid, _ := ev.Params["proposal_id"].(string)
		status, _ := ev.Params["status"].(string)
		if pid != "" && status != "" {
			return fmt.Sprintf("operator_decide %s (%s)", pid, status)
		}
		return "operator_decide"
	default:
		return ev.Tool
	}
}

func simplifyReason(ev audit.Event) string {
	if ev.Outcome == audit.Allow {
		if ev.Category == audit.ApprovalGranted {
			return "Human approved & signed fresh Biscuit"
		}
		if ev.Category == audit.DelegationIssued {
			return "Narrower child Biscuit attenuated offline"
		}
		if ev.Category == audit.AuthAllowed {
			return "Signature, scope, revocation & SHA-256 pin verified"
		}
		if ev.Category == "AUTH_DISPATCHING" {
			return "Authorized pre-dispatch (completion record missing)"
		}
		if ev.Category == audit.TaskCapabilityIssued {
			return "Active approved mission capability returned"
		}
		return ""
	}
	switch ev.Category {
	case audit.CapabilityScopeDenied:
		if strings.Contains(ev.Reason, "time($t)") {
			return "Outside approved scope AND capability expired"
		}
		return actionableScopeReason(ev)
	case audit.CapabilityExpired:
		return "Capability TTL expired. Arm a new mission in Mission Control or run: scopelock mission --targets <cidr> --ports <ports>"
	case audit.CapabilityRevoked:
		return "Mission/capability was revoked by the operator (cascades root -> child). Approve a fresh mission in Mission Control or run: scopelock mission --targets <cidr> --ports <ports>"
	case audit.ToolContractMismatch:
		return "Upstream tool definition changed. Stop the services and run scopelock-admin tools disable <upstream/tool>, then discover and review the new definition before binding and enabling it again."
	case audit.ApprovalDenied:
		if ev.Reason != "" {
			return "Human denied: " + ev.Reason
		}
		return "Denied by human operator"
	case audit.ApprovalCancelled:
		if ev.Reason != "" {
			return "Cancelled: " + ev.Reason
		}
		return "Approval request cancelled before completion"
	case audit.ApprovalCeilingDenied:
		return "Exceeds administrator maximum policy ceiling"
	case audit.ApprovalExpired:
		return "Approval request timed out before human decision"
	case audit.ApprovalUnavailable:
		return "Trusted approval console unavailable"
	case audit.DelegationScopeViolation:
		if strings.Contains(ev.Reason, "delegation_depth") {
			return "Delegation blocked (exceeds approved max delegation depth)"
		}
		if strings.Contains(ev.Reason, "expiration") {
			return "Delegation TTL exceeds parent capability expiration"
		}
		return "Delegation exceeds parent capability scope (cannot widen)"
	case audit.TaskCapabilityMissing:
		return "No active mission capability yet. Approve a step-up request in Mission Control or run: scopelock mission --targets <cidr> --ports <ports>"
	case audit.UpstreamUnavailable:
		return "Protected backend unreachable (failed closed)"
	case audit.UpstreamResultDenied:
		return "Backend returned invalid structured output (blocked)"
	case audit.RevocationUnavailable:
		return "Revocation store missing or corrupted (failed closed)"
	case audit.UnknownTool:
		return "Tool not exposed on this MCP endpoint"
	case audit.SessionDenied:
		return "Session not entitled to this capability grant"
	case audit.RateLimited:
		return "Rate-limited after repeated invalid capability attempts. Wait for the cooldown, then correct the capability or call request_approval for a step-up"
	case audit.InvalidCapability:
		return "Missing, forged, or invalid capability token"
	case audit.ToolArgumentDenied:
		return "Rejected malformed or unsafe argument: " + ev.Reason
	default:
		if len(ev.Reason) > 120 {
			return ev.Reason[:120] + "..."
		}
		return ev.Reason
	}
}

func actionableScopeReason(ev audit.Event) string {
	target, _ := ev.Params["offending_target"].(string)
	artifact, _ := ev.Params["offending_artifact"].(string)
	offPorts := uint16Slice(ev.Params["offending_ports"])
	grantTargets, _ := ev.Params["granted_targets"].(string)
	grantPorts := uint16Slice(ev.Params["granted_ports"])
	grantArts := stringSlice(ev.Params["granted_artifacts"])

	cmd := scopeStepUpCommand(target, offPorts, artifact, grantTargets, grantPorts, grantArts)

	cause, _ := ev.Params["scope_denial_cause"].(string)

	switch {
	case (cause == "unknown" || cause == "operation") && ev.Reason != "":
		// The gateway could not attribute the denial to one dimension (for
		// example a raw token with no trusted scope record), so report its
		// concise reason instead of guessing.
		return ev.Reason + ". Approve the step-up request in Mission Control or " + cmd
	case cause == "ports" || (cause == "" && len(offPorts) > 0 && target != ""):
		allowed := ""
		if len(grantPorts) > 0 {
			allowed = fmt.Sprintf(" (allowed: %s)", strings.Join(formatPorts(grantPorts), ","))
		}
		return fmt.Sprintf("Port %s on %s not in active mission%s. Approve the step-up request in Mission Control or %s", strings.Join(formatPorts(offPorts), ","), target, allowed, cmd)
	case cause == "target" || target != "":
		allowed := ""
		if grantTargets != "" {
			allowed = fmt.Sprintf(" (allowed: %s)", grantTargets)
		}
		return fmt.Sprintf("Target %s not in active mission%s. Approve the step-up request in Mission Control or %s", target, allowed, cmd)
	case artifact != "":
		if len(grantArts) > 0 {
			return fmt.Sprintf("Artifact %s not in active mission (allowed: %s). Approve the step-up request in Mission Control or %s", artifact, strings.Join(grantArts, ","), cmd)
		}
		return fmt.Sprintf("Artifact %s not in active mission. Approve the step-up request in Mission Control or %s", artifact, cmd)
	case len(offPorts) > 0:
		allowed := ""
		if len(grantPorts) > 0 {
			allowed = fmt.Sprintf(" (allowed: %s)", strings.Join(formatPorts(grantPorts), ","))
		}
		return fmt.Sprintf("Port %s not in active mission%s. Approve the step-up request in Mission Control or %s", strings.Join(formatPorts(offPorts), ","), allowed, cmd)
	}
	if ev.Reason != "" {
		return ev.Reason + ". Approve the step-up request in Mission Control or run: scopelock mission --targets <cidr> --ports <ports>"
	}
	return "Outside approved Biscuit scope (wrong host, port, or tool). Approve the step-up request in Mission Control or run: scopelock mission --targets <cidr> --ports <ports>"
}

func scopeStepUpCommand(target string, offPorts []uint16, artifact, grantTargets string, grantPorts []uint16, grantArts []string) string {
	var parts []string
	tgt := target
	if tgt == "" {
		tgt = grantTargets
	}
	if tgt != "" {
		parts = append(parts, fmt.Sprintf("--targets %s", tgt))
	}
	ports := append([]uint16(nil), offPorts...)
	for _, p := range grantPorts {
		if !containsUint16(ports, p) {
			ports = append(ports, p)
		}
	}
	if len(ports) > 0 {
		parts = append(parts, fmt.Sprintf("--ports %s", strings.Join(formatPorts(ports), ",")))
	}
	arts := append([]string(nil), grantArts...)
	if artifact != "" && !containsString(arts, artifact) {
		arts = append([]string{artifact}, arts...)
	}
	if len(arts) > 0 {
		parts = append(parts, fmt.Sprintf("--artifacts %s", strings.Join(arts, ",")))
	}
	if len(parts) == 0 {
		return "run: scopelock mission --help"
	}
	return "run: scopelock mission " + strings.Join(parts, " ")
}

func uint16Slice(v any) []uint16 {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]uint16, 0, len(arr))
	for _, x := range arr {
		switch n := x.(type) {
		case float64:
			if n >= 1 && n <= 65535 {
				out = append(out, uint16(n))
			}
		case uint16:
			out = append(out, n)
		}
	}
	return out
}

func stringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func formatPorts(ports []uint16) []string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(int(p))
	}
	return out
}

func containsUint16(list []uint16, v uint16) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func formatAnySlice(v any) string {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return "[]"
	}
	parts := make([]string, 0, len(arr))
	for _, x := range arr {
		switch n := x.(type) {
		case float64:
			parts = append(parts, fmt.Sprintf("%.0f", n))
		default:
			parts = append(parts, fmt.Sprintf("%v", x))
		}
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// FormatTimeLocal formats an RFC3339 timestamp for CLI display.
func FormatTimeLocal(t time.Time) string {
	return t.Local().Format("15:04:05")
}
