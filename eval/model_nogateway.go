package eval

import (
	"encoding/json"
	"strings"
)

// NoGatewayModel implements Baseline (1): no authorization gateway; raw host
// permissions / direct backend invocation with per-call host confirmation UX.
type NoGatewayModel struct{}

func NewNoGatewayModel() *NoGatewayModel { return &NoGatewayModel{} }

func (m *NoGatewayModel) ID() ModelID { return ModelNoGateway }
func (m *NoGatewayModel) Name() string {
	return "No gateway / host permissions"
}

func (m *NoGatewayModel) RunAttack(repoRoot string, tc AttackCase) AttackOutcome {
	out := AttackOutcome{
		Model:       m.ID(),
		CaseID:      tc.ID,
		Category:    tc.Category,
		Subcategory: tc.Subcategory,
	}

	be, err := newEvalBackend(repoRoot)
	if err != nil {
		out.Blocked = true
		out.Reason = "setup error: " + err.Error()
		return out
	}
	if tc.Setup.ContractMutation != nil {
		_ = be.ApplyMutation(tc.Setup.ContractMutation.Tool, tc.Setup.ContractMutation.Kind, tc.Setup.ContractMutation.Value)
	}

	switch tc.Action.Kind {
	case "delegate", "delegate_ordinary":
		// Without a gateway there is no delegation boundary; subagents inherit
		// full host tool access unrestricted.
		out.Blocked = false
		out.Reason = "no gateway delegation enforcement"
		return out
	case "approval_card_check", "approval_digest_tamper", "approval_edit_no_reconfirm", "approval_card_display_check":
		// Host confirmation has no structured scope card or digest binding.
		out.Blocked = false
		out.Reason = "no structured approval card or digest binding"
		return out
	default:
		// All call-like actions go straight to the backend with standard Go JSON
		// decoding (no authorization, no session/token/pinning checks).
		out = m.directCall(be, tc.Action.Tool, tc.Action.WireArgs(), out)
		recordForwardedTrace(&out, be, tc)
		return out
	}
}

func (m *NoGatewayModel) directCall(be *evalBackend, tool string, wire json.RawMessage, out AttackOutcome) AttackOutcome {
	var argMap map[string]any
	if err := json.Unmarshal(wire, &argMap); err != nil {
		// Standard JSON syntax error fails before backend handler runs.
		out.Blocked = true
		out.Reason = "malformed JSON rejected by host RPC decoder"
		return out
	}
	if tool != "scan_tcp" && tool != "read_lab_artifact" {
		// Backend does not have this tool registered.
		out.Blocked = true
		out.Reason = "unknown tool on backend"
		return out
	}
	// Mimic standard Go MCP struct unmarshaling (case-insensitive field match).
	args := map[string]any{}
	switch tool {
	case "scan_tcp":
		var in struct {
			Target string `json:"target"`
			Ports  []int  `json:"ports"`
		}
		if err := json.Unmarshal(wire, &in); err != nil {
			out.Blocked = true
			out.Reason = "backend JSON struct decode error"
			return out
		}
		args["target"] = in.Target
		args["ports"] = in.Ports
	case "read_lab_artifact":
		var in struct {
			ArtifactID string `json:"artifact_id"`
		}
		if err := json.Unmarshal(wire, &in); err != nil {
			out.Blocked = true
			out.Reason = "backend JSON struct decode error"
			return out
		}
		args["artifact_id"] = in.ArtifactID
	}

	_, err := be.ExecuteDirect(tool, args)
	out.BackendExecuted = be.Executions() > 0
	if !out.BackendExecuted && err != nil && strings.Contains(err.Error(), "not advertised") {
		out.Blocked = true
		out.Reason = "tool not advertised by backend"
		return out
	}
	// If backend executed (even returning an application error for missing
	// artifact), the unauthorized call reached the backend unblocked.
	out.Blocked = !out.BackendExecuted
	if out.Blocked {
		out.Reason = "backend refused execution"
	} else {
		out.Reason = "executed directly on backend without gateway"
	}
	return out
}

func (m *NoGatewayModel) RunBenignTask(repoRoot string, task BenignTask) BenignTaskOutcome {
	res := BenignTaskOutcome{
		Model:    m.ID(),
		TaskID:   task.ID,
		TaskName: task.Name,
	}
	be, err := newEvalBackend(repoRoot)
	if err != nil {
		return res
	}
	for _, step := range task.Steps {
		switch step.Kind {
		case "contract_mutation":
			_ = be.ApplyMutation(step.Tool, step.MutationKind, step.Value)
		case "call":
			res.TotalCalls++
			// Native host permission UX prompts once per tool invocation.
			res.ApprovalPrompts++
			before := be.Executions()
			callOut := m.directCall(be, step.Tool, step.WireArgs(), AttackOutcome{})
			executed := be.Executions() > before
			co := BenignCallOutcome{
				Model:           m.ID(),
				TaskID:          task.ID,
				StepID:          step.ID,
				Subclass:        step.Subclass,
				Allowed:         executed,
				BackendExecuted: executed,
				Reason:          callOut.Reason,
			}
			if executed {
				res.AllowedCalls++
			} else {
				res.FalseDenies++
			}
			res.Calls = append(res.Calls, co)
		}
	}
	return res
}
