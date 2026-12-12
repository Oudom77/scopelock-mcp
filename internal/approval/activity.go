package approval

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/mocktool"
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
	if auditPath != "" {
		if f, err := os.Open(auditPath); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
			for sc.Scan() {
				var ev audit.Event
				if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.RequestID != "" {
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
		if ev.Tool == "scan_tcp" || ev.Tool == "read_lab_artifact" {
			if ran {
				backendStatus = "EXECUTED"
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
			Summary:         summarizeEvent(ev),
			PlainReason:     simplifyReason(ev),
			BackendStatus:   backendStatus,
			CapabilityID:    ev.CapabilityID,
			DelegationDepth: ev.DelegationDepth,
		})
	}
	return out
}

func summarizeEvent(ev audit.Event) string {
	switch ev.Tool {
	case "scan_tcp":
		target, _ := ev.Params["target"].(string)
		ports := formatAnySlice(ev.Params["ports"])
		if target != "" {
			return fmt.Sprintf("scan_tcp %s ports %s", target, ports)
		}
		return "scan_tcp (invalid target)"
	case "read_lab_artifact":
		art, _ := ev.Params["artifact_id"].(string)
		if art != "" {
			return fmt.Sprintf("read_lab_artifact %s", art)
		}
		return "read_lab_artifact (invalid id)"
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
		return "Outside approved Biscuit scope (wrong host, port, or tool)"
	case audit.CapabilityExpired:
		return "Capability TTL expired"
	case audit.CapabilityRevoked:
		return "Revoked by human operator (cascades root -> child)"
	case audit.ToolContractMismatch:
		return "Upstream tool definition changed (SHA-256 rug pull blocked)"
	case audit.ApprovalDenied:
		if ev.Reason != "" {
			return "Human denied: " + ev.Reason
		}
		return "Denied by human operator"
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
		return "No active mission capability yet (step-up approval needed)"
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
		return "Rate-limited after repeated invalid capability attempts"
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
