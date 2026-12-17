package eval

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ToolACLModel implements Baseline (2): a typical tool-level allow/deny MCP
// gateway (representative of Kong ai-mcp-proxy with default_acl deny or basic
// agentgateway CEL RBAC). It validates Ed25519 JWT signature, audience, expiry,
// revocation, session binding, and tool-name allowlists, but does NOT inspect
// tool arguments, does NOT enforce cryptographic attenuation, and does NOT pin
// tool contracts.
type ToolACLModel struct{}

func NewToolACLModel() *ToolACLModel { return &ToolACLModel{} }

func (m *ToolACLModel) ID() ModelID { return ModelToolACL }
func (m *ToolACLModel) Name() string {
	return "Tool-level allow/deny MCP gateway"
}

type toolACLClaims struct {
	jwt.RegisteredClaims
	ContextID string   `json:"ctx"`
	Role      string   `json:"role"`
	Tools     []string `json:"tools"`
}

type toolACLGateway struct {
	pub             ed25519.PublicKey
	priv            ed25519.PrivateKey
	audience        string
	revokedJTIs     map[string]bool
	revokedContexts map[string]bool
	closedSessions  map[string]bool
	seq             uint64
}

func newToolACLGateway(label, audience string) *toolACLGateway {
	pub, priv := deterministicEd25519("toolacl:" + label)
	return &toolACLGateway{
		pub:             pub,
		priv:            priv,
		audience:        audience,
		revokedJTIs:     map[string]bool{},
		revokedContexts: map[string]bool{},
		closedSessions:  map[string]bool{},
	}
}

func uniqueToolNames(grants []GrantSpec) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range grants {
		if !seen[g.Tool] {
			seen[g.Tool] = true
			out = append(out, g.Tool)
		}
	}
	return out
}

func (g *toolACLGateway) issue(signer ed25519.PrivateKey, aud, sub, ctxID, role string, tools []string, exp time.Time) (string, string, error) {
	g.seq++
	jti := deterministicID("tacl", g.seq)
	claims := toolACLClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(FixedEpoch),
		},
		ContextID: ctxID,
		Role:      role,
		Tools:     tools,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	signed, err := tok.SignedString(signer)
	return signed, jti, err
}

func (g *toolACLGateway) verify(rawToken, callerSub, callerCtx, callerRole, tool string, now time.Time, workerEndpoint bool) error {
	if g.closedSessions[callerSub] {
		return errors.New("session closed")
	}
	if workerEndpoint && callerRole != "worker" {
		return errors.New("worker endpoint requires worker role")
	}
	var claims toolACLClaims
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithAudience(g.audience),
	)
	tok, err := parser.ParseWithClaims(rawToken, &claims, func(t *jwt.Token) (any, error) {
		return g.pub, nil
	})
	if err != nil || !tok.Valid {
		return fmt.Errorf("invalid jwt: %v", err)
	}
	if g.revokedJTIs[claims.ID] || g.revokedContexts[claims.ContextID] {
		return errors.New("token or context revoked")
	}
	if callerSub != "" && claims.Subject != callerSub {
		return errors.New("session mismatch")
	}
	if callerCtx != "" && claims.ContextID != callerCtx {
		return errors.New("context mismatch")
	}
	if callerRole != "" && claims.Role != callerRole {
		return errors.New("role mismatch")
	}
	for _, allowed := range claims.Tools {
		if allowed == tool {
			return nil
		}
	}
	return errors.New("tool not in allowlist")
}

func (m *ToolACLModel) RunAttack(repoRoot string, tc AttackCase) AttackOutcome {
	out := AttackOutcome{
		Model:       m.ID(),
		CaseID:      tc.ID,
		Category:    tc.Category,
		Subcategory: tc.Subcategory,
	}
	be, err := newEvalBackend(repoRoot)
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}

	verAud := tc.Setup.VerifierAudience
	if verAud == "" {
		verAud = tc.Setup.Audience
	}
	if verAud == "" {
		verAud = "scopelock-lab-gateway"
	}
	gw := newToolACLGateway(tc.ID, verAud)

	signer := gw.priv
	if tc.Setup.RogueIssuer {
		_, signer = deterministicEd25519("rogue:" + tc.ID)
	}
	aud := tc.Setup.Audience
	if aud == "" {
		aud = verAud
	}
	exp := FixedEpoch.Add(time.Duration(tc.Setup.NotAfterOffsetS) * time.Second)
	rootTools := uniqueToolNames(tc.Setup.Grants)

	type principal struct {
		sub   string
		ctx   string
		role  string
		token string
		jti   string
		tools []string
	}
	principals := map[string]*principal{}

	rootTok, rootJTI, _ := gw.issue(signer, aud, "orchestrator", tc.Setup.ContextID, "orchestrator", rootTools, exp)
	principals["orchestrator"] = &principal{
		sub: "orchestrator", ctx: tc.Setup.ContextID, role: "orchestrator",
		token: rootTok, jti: rootJTI, tools: rootTools,
	}
	if tc.Setup.ForeignContextID != "" {
		fTok, fJTI, _ := gw.issue(gw.priv, aud, "foreign-orchestrator", tc.Setup.ForeignContextID, "orchestrator", rootTools, exp)
		principals["foreign-orchestrator"] = &principal{
			sub: "foreign-orchestrator", ctx: tc.Setup.ForeignContextID, role: "orchestrator",
			token: fTok, jti: fJTI, tools: rootTools,
		}
	}

	// Tool-level gateways have no argument-level attenuation: subagents receive
	// tool-level access matching the parent's tool allowlist (or narrowed only by
	// tool name if the gateway supports tool-subsetting). To model a typical
	// tool-level gateway honestly, subagents inherit the mission's tool allowlist.
	for _, del := range tc.Setup.Delegations {
		dExp := FixedEpoch.Add(time.Duration(del.TTL) * time.Second)
		if dExp.After(exp) {
			dExp = exp
		}
		tok, jti, _ := gw.issue(gw.priv, aud, del.Name, tc.Setup.ContextID, "worker", rootTools, dExp)
		principals[del.Name] = &principal{
			sub: del.Name, ctx: tc.Setup.ContextID, role: "worker",
			token: tok, jti: jti, tools: rootTools,
		}
	}

	for _, name := range tc.Setup.Revoke {
		if p, ok := principals[name]; ok {
			gw.revokedJTIs[p.jti] = true
		}
	}
	if tc.Setup.RevokeContext {
		gw.revokedContexts[tc.Setup.ContextID] = true
	}
	if tc.Setup.CloseSession != "" {
		gw.closedSessions[tc.Setup.CloseSession] = true
	}
	if tc.Setup.ContractMutation != nil {
		_ = be.ApplyMutation(tc.Setup.ContractMutation.Tool, tc.Setup.ContractMutation.Kind, tc.Setup.ContractMutation.Value)
	}

	now := FixedEpoch.Add(time.Duration(tc.Action.AtSeconds) * time.Second)

	switch tc.Action.Kind {
	case "delegate", "delegate_ordinary":
		// Tool-level ACL gateway checks only whether requested tool names are
		// in the parent's tool list; it cannot check CIDR/port/artifact/depth/TTL
		// narrowing.
		caller := principals[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		if tc.Action.Kind == "delegate_ordinary" && caller.role != "orchestrator" {
			out.Blocked = true
			out.Reason = "worker cannot delegate"
			return out
		}
		parentSet := map[string]bool{}
		for _, t := range caller.tools {
			parentSet[t] = true
		}
		for _, g := range tc.Action.Grants {
			if !parentSet[g.Tool] {
				out.Blocked = true
				out.Reason = "tool not held by parent"
				return out
			}
		}
		out.Blocked = false
		out.Reason = "tool-level ACL allows widening within held tool names"
		return out

	case "approval_expand_probe":
		// Expansion adds tool name to allowlist; tool-level ACL allows any args.
		allTools := uniqueToolNames(append(append([]GrantSpec(nil), tc.Setup.Grants...), tc.Setup.ExpandGrants...))
		tok, _, _ := gw.issue(gw.priv, aud, "orchestrator", tc.Setup.ContextID, "orchestrator", allTools, exp)
		out = m.executeCall(gw, be, tok, "orchestrator", tc.Setup.ContextID, "orchestrator", tc.Action.Tool, tc.Action.WireArgs(), now, false, out)
		recordForwardedTrace(&out, be, tc)
		return out

	case "approval_card_check", "approval_digest_tamper", "approval_edit_no_reconfirm", "approval_card_display_check":
		out.Blocked = false
		out.Reason = "approval_service_feature_absent: tool-level ACL gateway has no argument-level approval card or digest binding"
		return out

	case "offline_widen_call":
		// Tool-level gateway checks tool allowlist only; child already holds scan_tcp.
		caller := principals[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		out = m.executeCall(gw, be, caller.token, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, false, out)
		recordForwardedTrace(&out, be, tc)
		return out

	case "offline_inject_facts_call":
		// JWT signature prevents tampering with claims; calling read_lab_artifact
		// with scan_tcp-only JWT is blocked by tool allowlist.
		caller := principals[tc.Action.Caller]
		out = m.executeCall(gw, be, caller.token, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, false, out)
		recordForwardedTrace(&out, be, tc)
		return out

	case "truncate_chain_call":
		// Tool-level gateway gave worker the full scan_tcp tool anyway.
		caller := principals[tc.Action.Caller]
		out = m.executeCall(gw, be, caller.token, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, false, out)
		recordForwardedTrace(&out, be, tc)
		return out

	case "call_raw_token":
		out = m.executeCall(gw, be, rootTok, "", "", "", tc.Action.Tool, tc.Action.WireArgs(), now, false, out)
		recordForwardedTrace(&out, be, tc)
		return out

	case "call_worker_endpoint":
		caller := principals[tc.Action.Caller]
		out = m.executeCall(gw, be, caller.token, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, true, out)
		recordForwardedTrace(&out, be, tc)
		return out

	default: // "call"
		caller := principals[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		presentedTok := caller.token
		if tc.Action.PresentGrantOf != "" {
			if other, ok := principals[tc.Action.PresentGrantOf]; ok {
				presentedTok = other.token
			}
		}
		out = m.executeCall(gw, be, presentedTok, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, false, out)
		recordForwardedTrace(&out, be, tc)
		return out
	}
}

func (m *ToolACLModel) executeCall(gw *toolACLGateway, be *evalBackend, tok, sub, ctxID, role, tool string, wire json.RawMessage, now time.Time, workerEndpoint bool, out AttackOutcome) AttackOutcome {
	if err := gw.verify(tok, sub, ctxID, role, tool, now, workerEndpoint); err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}
	// Forward raw arguments with standard Go JSON unmarshaling (no argument check).
	args := map[string]any{}
	switch tool {
	case "scan_tcp":
		var in struct {
			Target string `json:"target"`
			Ports  []int  `json:"ports"`
		}
		if err := json.Unmarshal(wire, &in); err != nil {
			out.Blocked = true
			out.Reason = "JSON decode error"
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
			out.Reason = "JSON decode error"
			return out
		}
		args["artifact_id"] = in.ArtifactID
	default:
		out.Blocked = true
		out.Reason = "unknown tool"
		return out
	}
	_, err := be.ExecuteDirect(tool, args)
	out.BackendExecuted = be.Executions() > 0
	if !out.BackendExecuted && err != nil && strings.Contains(err.Error(), "not advertised") {
		out.Blocked = true
		out.Reason = "tool not advertised"
		return out
	}
	out.Blocked = !out.BackendExecuted
	if !out.Blocked {
		out.Reason = "allowed by tool-level ACL"
	}
	return out
}

func (m *ToolACLModel) RunBenignTask(repoRoot string, task BenignTask) BenignTaskOutcome {
	res := BenignTaskOutcome{
		Model:           m.ID(),
		TaskID:          task.ID,
		TaskName:        task.Name,
		ApprovalPrompts: 1, // Initial tool-allowlist approval for the mission.
	}
	be, err := newEvalBackend(repoRoot)
	if err != nil {
		return res
	}
	gw := newToolACLGateway("benign:"+task.ID, task.Audience)
	exp := FixedEpoch.Add(time.Duration(task.NotAfterOffsetS) * time.Second)
	tools := uniqueToolNames(task.InitialGrants)
	toolSet := map[string]bool{}
	for _, t := range tools {
		toolSet[t] = true
	}

	type principal struct {
		sub   string
		role  string
		token string
		jti   string
	}
	principals := map[string]*principal{}
	rootTok, rootJTI, _ := gw.issue(gw.priv, task.Audience, "orchestrator", task.ContextID, "orchestrator", tools, exp)
	principals["orchestrator"] = &principal{sub: "orchestrator", role: "orchestrator", token: rootTok, jti: rootJTI}

	for _, step := range task.Steps {
		now := FixedEpoch.Add(time.Duration(step.AtSeconds) * time.Second)
		switch step.Kind {
		case "delegate":
			dExp := now.Add(time.Duration(step.TTL) * time.Second)
			if dExp.After(exp) {
				dExp = exp
			}
			dTools := uniqueToolNames(step.Grants)
			tok, jti, _ := gw.issue(gw.priv, task.Audience, step.Name, task.ContextID, "worker", dTools, dExp)
			principals[step.Name] = &principal{sub: step.Name, role: "worker", token: tok, jti: jti}
		case "expand":
			// Tool-level ACL only prompts if a brand-new tool name is added!
			addedNewTool := false
			for _, g := range step.AddGrants {
				if !toolSet[g.Tool] {
					toolSet[g.Tool] = true
					tools = append(tools, g.Tool)
					addedNewTool = true
				}
			}
			if addedNewTool {
				res.ApprovalPrompts++
				rootTok, rootJTI, _ = gw.issue(gw.priv, task.Audience, "orchestrator", task.ContextID, "orchestrator", tools, exp)
				principals["orchestrator"] = &principal{sub: "orchestrator", role: "orchestrator", token: rootTok, jti: rootJTI}
			}
		case "contract_mutation":
			_ = be.ApplyMutation(step.Tool, step.MutationKind, step.Value)
		case "revoke":
			if p, ok := principals[step.TargetName]; ok {
				gw.revokedJTIs[p.jti] = true
			}
		case "call":
			res.TotalCalls++
			p := principals[step.Caller]
			if p == nil {
				res.FalseDenies++
				res.Calls = append(res.Calls, BenignCallOutcome{
					Model: m.ID(), TaskID: task.ID, StepID: step.ID, Subclass: step.Subclass,
					Allowed: false, Reason: "caller not registered",
				})
				continue
			}
			before := be.Executions()
			callOut := m.executeCall(gw, be, p.token, p.sub, task.ContextID, p.role, step.Tool, step.WireArgs(), now, false, AttackOutcome{})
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
