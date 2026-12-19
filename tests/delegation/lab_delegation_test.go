package delegation_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/mocktool"
	"scopelock-mcp/internal/policy"
)

// TestEndToEndOfflineDelegationLab demonstrates Steps 1-4 on the lab tools
// (scan_tcp, read_lab_artifact) across three production delegation paths:
//
//  1. Direct offline Biscuit attenuation (auth.Verifier.Attenuate, public key only)
//  2. Gateway MCP delegation (/orchestrator/mcp delegate_capability -> /worker/mcp)
//  3. Host adapter automatic child derivation (POST /adapter/v1/call -> broker.Delegate)
//
// All derivations and executions run with BOTH a forbid-calls test hook AND
// the loopback issuer/approval HTTP server completely stopped.
func TestEndToEndOfflineDelegationLab(t *testing.T) {
	t.Run("DirectOfflineAttenuationAndExplicitWorker", func(t *testing.T) {
		s := startLabStack(t)

		// Step 1: Issue parent mission capability via the real approval/issuer server (holds issuer.key).
		prop := s.issueMissionViaApproval(
			[]string{"192.168.56.0/24"},
			[]int{22, 80, 443, 8080},
			[]string{"auth-log-01", "web-access-01"},
			1800,
		)
		rootReply := s.callMCP(s.orch, "get_task_capability", map[string]any{})
		if !rootReply.Allowed() {
			t.Fatalf("get_task_capability denied: %+v", rootReply.Response)
		}
		rootHandle := rootReply.Field("capability")
		if !strings.HasPrefix(rootHandle, "cap_") {
			t.Fatalf("expected cap_ handle, got %q", rootHandle)
		}
		parentBytes, _, err := s.delegation.Store.Resolve(rootHandle)
		if err != nil {
			t.Fatalf("resolve root handle: %v", err)
		}
		parentInfo, err := s.verifier.Inspect(parentBytes)
		if err != nil {
			t.Fatalf("inspect parent: %v", err)
		}
		if parentInfo.Depth != 0 || parentInfo.ID != prop.CapabilityID {
			t.Fatalf("unexpected parent info: depth=%d id=%s want=%s", parentInfo.Depth, parentInfo.ID, prop.CapabilityID)
		}

		// Step 2: Take the issuer/approval service completely offline (hook + TCP Close).
		s.issuerMon.SetForbid(true)
		hitsBefore := s.issuerMon.Hits()
		s.stopIssuer()

		// Path A: Direct offline attenuation using ONLY auth.Verifier (ed25519.PublicKey).
		childScope := labpolicy.ScopeV2(
			labAudience,
			s.clock.Now().Add(2*time.Minute),
			[]string{"192.168.56.110/32"},
			[]int{80, 443},
			[]string{"auth-log-01"},
		)
		childScope.ContextID = parentInfo.Scope.ContextID
		childScope.AllowedRole = policy.RoleWorker
		childScope.MaxDelegationDepth = parentInfo.Scope.MaxDelegationDepth

		childBytes, err := s.verifier.Attenuate(parentBytes, childScope)
		if err != nil {
			t.Fatalf("offline Attenuate failed: %v", err)
		}
		childInfo, err := s.verifier.Inspect(childBytes)
		if err != nil {
			t.Fatalf("inspect child: %v", err)
		}
		if childInfo.Depth != 1 || childInfo.RootID != parentInfo.RootID || childInfo.ID == parentInfo.ID {
			t.Fatalf("unexpected child lineage: depth=%d root=%s parentRoot=%s id=%s", childInfo.Depth, childInfo.RootID, parentInfo.RootID, childInfo.ID)
		}

		// Path B: Gateway MCP delegate_capability with issuer stopped.
		delReply := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability":   rootHandle,
			"targets":      []string{"192.168.56.110"},
			"ports":        []int{80, 443},
			"artifact_ids": []string{"auth-log-01"},
			"ttl_seconds":  120,
		})
		if !delReply.Allowed() || delReply.Category != audit.DelegationIssued {
			t.Fatalf("offline delegate_capability failed: %+v", delReply.Response)
		}
		childHandle := delReply.Field("capability")
		if childHandle == "" || childHandle == rootHandle {
			t.Fatalf("expected distinct child handle, got %q", childHandle)
		}

		if got := s.issuerMon.Hits(); got != hitsBefore || s.issuerMon.ForbiddenHits() != 0 {
			t.Fatalf("issuer was contacted during offline derivation: hits before=%d after=%d forbidden=%d", hitsBefore, got, s.issuerMon.ForbiddenHits())
		}

		// Step 3: Worker holding ONLY the child executes authorised operations on both lab tools.
		rawChild := auth.Encode(childBytes)
		scanOK := s.callMCP(s.worker, "scan_tcp", map[string]any{
			"capability": rawChild,
			"target":     "192.168.56.110",
			"ports":      []int{80, 443},
		})
		if !scanOK.Allowed() || scanOK.Category != audit.AuthAllowed || !scanOK.BackendExecuted {
			t.Fatalf("authorised scan_tcp denied: %+v", scanOK.Response)
		}
		s.assertCorrelatedRecord(scanOK.RequestID, "scan_tcp")

		artOK := s.callMCP(s.worker, "read_lab_artifact", map[string]any{
			"capability":  childHandle,
			"artifact_id": "auth-log-01",
		})
		if !artOK.Allowed() || artOK.Category != audit.AuthAllowed || !artOK.BackendExecuted {
			t.Fatalf("authorised read_lab_artifact denied: %+v", artOK.Response)
		}
		s.assertCorrelatedRecord(artOK.RequestID, "read_lab_artifact")

		if execs := s.mock.Executions(); execs["scan_tcp"] != 1 || execs["read_lab_artifact"] != 1 {
			t.Fatalf("unexpected backend executions: %+v", execs)
		}

		// Step 4: Out-of-scope worker calls denied BEFORE the backend (0 upstream calls).
		beforeOOS := s.mock.TotalExecutions()
		oosCases := []struct {
			name string
			tool string
			args map[string]any
		}{
			{"host_in_parent_not_child", "scan_tcp", map[string]any{"capability": rawChild, "target": "192.168.56.111", "ports": []int{80}}},
			{"port_in_parent_not_child", "scan_tcp", map[string]any{"capability": rawChild, "target": "192.168.56.110", "ports": []int{22}}},
			{"partial_port_overlap", "scan_tcp", map[string]any{"capability": rawChild, "target": "192.168.56.110", "ports": []int{80, 8080}}},
			{"artifact_in_parent_not_child", "read_lab_artifact", map[string]any{"capability": childHandle, "artifact_id": "web-access-01"}},
			{"host_outside_parent_and_child", "scan_tcp", map[string]any{"capability": rawChild, "target": "10.0.0.1", "ports": []int{80}}},
		}
		for _, tc := range oosCases {
			r := s.callMCP(s.worker, tc.tool, tc.args)
			s.expectDeny(r, audit.CapabilityScopeDenied, beforeOOS)
		}
		if s.issuerMon.Hits() != hitsBefore || s.issuerMon.ForbiddenHits() != 0 {
			t.Fatalf("issuer contacted during worker execution/denial: hits before=%d after=%d", hitsBefore, s.issuerMon.Hits())
		}
	})

	t.Run("AdapterAutomaticOfflineChildDerivation", func(t *testing.T) {
		s := startLabStack(t)

		// Register root and child host sessions through /adapter/v1/sessions.
		reg := func(hostID, parentID string) (string, string, string) {
			t.Helper()
			body := map[string]any{"host": "opencode", "host_session_id": hostID}
			if parentID != "" {
				body["parent_host_session_id"] = parentID
			}
			code, raw, err := s.postJSON(s.gatewayURL+"/adapter/v1/sessions", s.adapterToken, "", body)
			if err != nil || code != http.StatusOK {
				t.Fatalf("register %s: code=%d err=%v body=%s", hostID, code, err, raw)
			}
			var out struct {
				SessionID    string `json:"session_id"`
				SessionToken string `json:"session_token"`
				ContextID    string `json:"context_id"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatalf("decode register: %v", err)
			}
			return out.SessionID, out.SessionToken, out.ContextID
		}
		rootSID, rootTok, ctxID := reg("root-host-1", "")
		childSID, childTok, childCtx := reg("worker-host-1", "root-host-1")
		if childCtx != ctxID || rootSID == childSID {
			t.Fatalf("expected child session in same context: root=%s/%s child=%s/%s", rootSID, ctxID, childSID, childCtx)
		}

		// Step 1: Root triggers a mission proposal through /adapter/v1/call and operator approves it.
		code, raw, err := s.postJSON(s.gatewayURL+"/adapter/v1/call", s.adapterToken, rootTok, map[string]any{
			"tool":   "scan_tcp",
			"args":   map[string]any{"target": "192.168.56.110", "ports": []int{80}},
			"intent": "Investigate lab host",
			"wait_s": 0,
		})
		if err != nil || code != http.StatusOK {
			t.Fatalf("adapter initial call: code=%d err=%v body=%s", code, err, raw)
		}
		var pending struct {
			Status     string `json:"status"`
			ProposalID string `json:"proposal_id"`
			Digest     string `json:"digest"`
		}
		if err := json.Unmarshal(raw, &pending); err != nil || pending.Status != "needs_approval" || pending.Digest == "" {
			t.Fatalf("expected needs_approval with digest, got %s", raw)
		}

		// Operator approves the mission proposal via /operator/decide.
		code, raw, err = s.postJSON(s.approvalURL+"/operator/decide", s.operatorApp, "", map[string]any{
			"proposal_id": pending.ProposalID,
			"approve":     true,
			"digest":      pending.Digest,
		})
		if err != nil || code != http.StatusOK {
			t.Fatalf("operator decide: code=%d err=%v body=%s", code, err, raw)
		}

		// Consume the approved root mission via the adapter poll.
		code, raw, err = s.postJSON(s.gatewayURL+"/adapter/v1/call", s.adapterToken, rootTok, map[string]any{
			"tool":        "scan_tcp",
			"args":        map[string]any{"target": "192.168.56.110", "ports": []int{80}},
			"proposal_id": pending.ProposalID,
			"wait_s":      5,
		})
		if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"status":"ok"`) {
			t.Fatalf("root call after approval failed: code=%d err=%v body=%s", code, err, raw)
		}

		// Step 2: Now STOP the issuer/approval server completely + arm forbid hook.
		s.issuerMon.SetForbid(true)
		hitsBefore := s.issuerMon.Hits()
		s.stopIssuer()

		// Step 3: Child host session calls /adapter/v1/call for an in-mission operation.
		// internal/adapter/call.go:grantLocked automatically derives a call-narrowed
		// child Biscuit offline via broker.Delegate without touching the approval server.
		code, raw, err = s.postJSON(s.gatewayURL+"/adapter/v1/call", s.adapterToken, childTok, map[string]any{
			"tool":   "scan_tcp",
			"args":   map[string]any{"target": "192.168.56.110", "ports": []int{80}},
			"wait_s": 0,
		})
		if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"status":"ok"`) {
			t.Fatalf("offline adapter child call failed: code=%d err=%v body=%s", code, err, raw)
		}
		if s.issuerMon.Hits() != hitsBefore || s.issuerMon.ForbiddenHits() != 0 {
			t.Fatalf("approval server hit during adapter offline delegation: before=%d after=%d", hitsBefore, s.issuerMon.Hits())
		}
		if execs := s.mock.Executions(); execs["scan_tcp"] != 2 {
			t.Fatalf("expected 2 scan_tcp execs (root + child), got %+v", execs)
		}

		// Verify audit recorded a depth-1 worker grant bound to childSID.
		ev, ok := s.recorder.Last()
		if !ok || ev.SessionID != childSID || ev.DelegationDepth == nil || *ev.DelegationDepth != 1 {
			t.Fatalf("expected depth-1 audit event for child session %s, got %+v", childSID, ev)
		}

		// Step 4: Child call outside mission scope attempts step-up approval -> denied
		// with approval_unavailable because issuer is offline, with 0 backend executions.
		execsBefore := s.mock.TotalExecutions()
		code, raw, err = s.postJSON(s.gatewayURL+"/adapter/v1/call", s.adapterToken, childTok, map[string]any{
			"tool":   "read_lab_artifact",
			"args":   map[string]any{"artifact_id": "web-access-01"},
			"wait_s": 1,
		})
		if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"reason":"approval_unavailable"`) {
			t.Fatalf("expected denied/approval_unavailable for out-of-scope child call with issuer offline, got code=%d err=%v body=%s", code, err, raw)
		}
		if s.mock.TotalExecutions() != execsBefore {
			t.Fatalf("out-of-scope adapter call reached backend")
		}
	})
}

// TestWideningRejectionsLab verifies Step 5: every widening attempt is rejected
// — across every constrained dimension, longer expiry, depth beyond the limit,
// different audience, and adversarial raw Biscuit block appending.
func TestWideningRejectionsLab(t *testing.T) {
	s := startLabStack(t)
	now := s.clock.Now()

	// Issue a parent with MaxDelegationDepth = 1 and 2-minute TTL.
	maxDepth1 := 1
	parentScope := labpolicy.ScopeV2(
		labAudience,
		now.Add(2*time.Minute),
		[]string{"192.168.56.0/24"},
		[]int{80, 443},
		[]string{"auth-log-01"},
	)
	parentScope.MaxDelegationDepth = &maxDepth1
	parentBytes, err := auth.Issue(s.priv, labAudience, parentScope, labpolicy.Profiles())
	if err != nil {
		t.Fatalf("issue parent: %v", err)
	}
	parentHandle, err := s.delegation.Store.PutWithScope(parentBytes, now.Add(10*time.Minute), parentScope)
	if err != nil {
		t.Fatalf("put parent: %v", err)
	}

	// Stop issuer to prove all widening rejections happen locally offline.
	s.stopIssuer()

	// Valid depth-1 child used as base for grandchild / depth-2 tests.
	childScope := labpolicy.ScopeV2(
		labAudience,
		now.Add(1*time.Minute),
		[]string{"192.168.56.110/32"},
		[]int{80},
		[]string{"auth-log-01"},
	)
	childScope.MaxDelegationDepth = &maxDepth1
	childBytes, err := s.verifier.Attenuate(parentBytes, childScope)
	if err != nil {
		t.Fatalf("valid depth-1 attenuate: %v", err)
	}

	// 1. Constrained dimension widening + expiry + audience + depth checks via ValidateSubset / Attenuate.
	wideningCases := []struct {
		name   string
		parent []byte
		scope  policy.ScopeV2
	}{
		{
			name:   "wider_cidr_supernet",
			parent: parentBytes,
			scope:  labpolicy.ScopeV2(labAudience, now.Add(time.Minute), []string{"192.168.56.0/23"}, []int{80}, nil),
		},
		{
			name:   "sibling_host_outside_child",
			parent: childBytes,
			scope:  labpolicy.ScopeV2(labAudience, now.Add(30*time.Second), []string{"192.168.56.111/32"}, []int{80}, nil),
		},
		{
			name:   "universal_cidr_0_0_0_0_0",
			parent: parentBytes,
			scope:  labpolicy.ScopeV2(labAudience, now.Add(time.Minute), []string{"0.0.0.0/0"}, []int{80}, nil),
		},
		{
			name:   "wider_ports_extra_port",
			parent: parentBytes,
			scope:  labpolicy.ScopeV2(labAudience, now.Add(time.Minute), []string{"192.168.56.110/32"}, []int{80, 8080}, nil),
		},
		{
			name:   "wider_artifact_id",
			parent: parentBytes,
			scope:  labpolicy.ScopeV2(labAudience, now.Add(time.Minute), nil, nil, []string{"auth-log-01", "web-access-01"}),
		},
		{
			name:   "longer_expiry_than_parent",
			parent: parentBytes,
			scope:  labpolicy.ScopeV2(labAudience, now.Add(3*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil),
		},
		{
			name:   "different_audience",
			parent: parentBytes,
			scope:  labpolicy.ScopeV2("other-gateway", now.Add(time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil),
		},
		{
			name:   "depth_exceeds_max_delegation_depth_1",
			parent: childBytes,
			scope: func() policy.ScopeV2 {
				sc := labpolicy.ScopeV2(labAudience, now.Add(30*time.Second), []string{"192.168.56.110/32"}, []int{80}, nil)
				sc.MaxDelegationDepth = &maxDepth1
				return sc
			}(),
		},
	}

	for _, tc := range wideningCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.verifier.ValidateSubset(tc.parent, tc.scope, now); err == nil {
				t.Fatalf("ValidateSubset unexpectedly allowed %s", tc.name)
			}
			if _, err := s.verifier.Attenuate(tc.parent, tc.scope); err == nil {
				t.Fatalf("Attenuate unexpectedly allowed %s", tc.name)
			}
		})
	}

	// 2. Adding an ungranted tool (read_lab_artifact from scan_tcp-only parent).
	t.Run("add_ungranted_tool", func(t *testing.T) {
		scanOnlyParent, err := auth.Issue(s.priv, labAudience,
			labpolicy.ScopeV2(labAudience, now.Add(2*time.Minute), []string{"192.168.56.0/24"}, []int{80}, nil),
			labpolicy.Profiles(),
		)
		if err != nil {
			t.Fatalf("issue scan-only parent: %v", err)
		}
		wantArt := labpolicy.ScopeV2(labAudience, now.Add(time.Minute), nil, nil, []string{"auth-log-01"})
		if _, err := s.verifier.Attenuate(scanOnlyParent, wantArt); err == nil {
			t.Fatal("Attenuate allowed adding read_lab_artifact from scan_tcp-only parent")
		}
	})

	// 3. MaxDelegationDepth = 0 blocks even depth-1 delegation.
	t.Run("max_depth_zero", func(t *testing.T) {
		zero := 0
		noDelScope := labpolicy.ScopeV2(labAudience, now.Add(2*time.Minute), []string{"192.168.56.0/24"}, []int{80}, nil)
		noDelScope.MaxDelegationDepth = &zero
		noDelTok, err := auth.Issue(s.priv, labAudience, noDelScope, labpolicy.Profiles())
		if err != nil {
			t.Fatalf("issue depth-0 parent: %v", err)
		}
		narrow := labpolicy.ScopeV2(labAudience, now.Add(time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
		narrow.MaxDelegationDepth = &zero
		if _, err := s.verifier.Attenuate(noDelTok, narrow); err == nil {
			t.Fatal("Attenuate allowed depth-1 delegation when MaxDelegationDepth=0")
		}
	})

	// 4. Hard chain length limit (auth.MaxBlocks = 8 -> at most 7 attenuation blocks).
	t.Run("hard_max_blocks_limit", func(t *testing.T) {
		seven := 7
		rootSc := labpolicy.ScopeV2(labAudience, now.Add(10*time.Minute), []string{"192.168.56.0/24"}, []int{80}, nil)
		rootSc.MaxDelegationDepth = &seven
		tok, err := auth.Issue(s.priv, labAudience, rootSc, labpolicy.Profiles())
		if err != nil {
			t.Fatalf("issue chain root: %v", err)
		}
		stepSc := labpolicy.ScopeV2(labAudience, now.Add(9*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil)
		stepSc.MaxDelegationDepth = &seven
		for depth := 1; depth <= 7; depth++ {
			tok, err = s.verifier.Attenuate(tok, stepSc)
			if err != nil {
				t.Fatalf("expected attenuation at depth %d to succeed: %v", depth, err)
			}
		}
		// Depth 8 (9th block > auth.MaxBlocks=8) must be rejected.
		if _, err := s.verifier.Attenuate(tok, stepSc); err == nil {
			t.Fatal("expected depth 8 (> MaxBlocks=8) to fail")
		}
	})

	// 5. Foreign-audience token presented directly to the gateway is rejected.
	t.Run("foreign_audience_at_gateway", func(t *testing.T) {
		otherTok, err := auth.Issue(s.priv, "other-gateway",
			labpolicy.ScopeV2("other-gateway", now.Add(2*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil),
			labpolicy.Profiles(),
		)
		if err != nil {
			t.Fatalf("issue foreign-audience token: %v", err)
		}
		before := s.mock.TotalExecutions()
		r := s.callMCP(s.worker, "scan_tcp", map[string]any{
			"capability": auth.Encode(otherTok),
			"target":     "192.168.56.110",
			"ports":      []int{80},
		})
		s.expectDeny(r, audit.CapabilityScopeDenied, before)
	})

	// 6. MCP delegate_capability rejects widening attempts (expiry, target, port, artifact).
	t.Run("mcp_delegate_rejects_widening", func(t *testing.T) {
		mcpCases := []struct {
			name string
			args map[string]any
		}{
			{"wider_target", map[string]any{"capability": parentHandle, "targets": []string{"192.168.56.0/23"}, "ports": []int{80}, "ttl_seconds": 60}},
			{"wider_port", map[string]any{"capability": parentHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80, 22}, "ttl_seconds": 60}},
			{"wider_artifact", map[string]any{"capability": parentHandle, "artifact_ids": []string{"web-access-01"}, "ttl_seconds": 60}},
			{"longer_expiry", map[string]any{"capability": parentHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 180}},
		}
		for _, tc := range mcpCases {
			r := s.callMCP(s.orch, "delegate_capability", tc.args)
			if r.Allowed() || r.Category != audit.DelegationScopeViolation {
				t.Fatalf("%s: expected DELEGATION_SCOPE_VIOLATION, got %+v", tc.name, r.Response)
			}
		}
	})

	// 7. Adversarial offline widening using raw biscuit-go (bypassing Verifier.Attenuate).
	// Proves cryptographic monotonicity: a holder appending a forged block with
	// broader checks or injected right/time/context facts cannot execute out of scope.
	t.Run("adversarial_raw_biscuit_append", func(t *testing.T) {
		parsed, err := biscuit.Unmarshal(childBytes)
		if err != nil {
			t.Fatalf("unmarshal child: %v", err)
		}
		blk, err := parser.FromStringBlock(`
			right("lab/read_lab_artifact");
			check if time($t), $t <= 2099-01-01T00:00:00Z;
		`)
		if err != nil {
			t.Fatalf("parse forged block: %v", err)
		}
		bb := parsed.CreateBlock()
		if err := bb.AddBlock(blk); err != nil {
			t.Fatalf("add forged block: %v", err)
		}
		forged, err := parsed.Append(rand.Reader, bb.Build())
		if err != nil {
			t.Fatalf("append forged block: %v", err)
		}
		forgedBytes, err := forged.Serialize()
		if err != nil {
			t.Fatalf("serialize forged: %v", err)
		}

		before := s.mock.TotalExecutions()
		r := s.callMCP(s.worker, "scan_tcp", map[string]any{
			"capability": auth.Encode(forgedBytes),
			"target":     "192.168.56.111",
			"ports":      []int{80},
		})
		s.expectDeny(r, audit.InvalidCapability, before)
	})
}

// TestSessionIsolationAndBearerSemantics verifies Step 6:
//   - Brokered session entitlement (internal/broker/broker.go ResolveForCaller)
//   - Endpoint role enforcement (internal/firewall/firewall.go enforce)
//   - Cryptographic Datalog context & caller_role checks (internal/compile/compile.go)
//   - Host adapter session isolation (internal/firewall/server.go + internal/adapter/call.go)
//   - Honest bearer semantics for explicit non-context-bound tokens (no PoP)
func TestSessionIsolationAndBearerSemantics(t *testing.T) {
	s := startLabStack(t)
	now := s.clock.Now()

	// Create two independent root contexts: ctxA and ctxB.
	orchA, orchATok, err := s.sessions.CreateRoot("ctx_demo_alpha", "", time.Hour)
	if err != nil {
		t.Fatalf("create root A: %v", err)
	}
	orchB, orchBTok, err := s.sessions.CreateRoot("ctx_demo_beta", "", time.Hour)
	if err != nil {
		t.Fatalf("create root B: %v", err)
	}

	// Issue context-bound root capabilities for ctxA and ctxB, then stop issuer.
	issueCtxRoot := func(ctxID string) []byte {
		sc := labpolicy.ScopeV2(labAudience, now.Add(30*time.Minute), []string{"192.168.56.0/24"}, []int{80, 443}, []string{"auth-log-01"})
		sc.ContextID = ctxID
		depth := 1
		sc.MaxDelegationDepth = &depth
		tok, err := auth.Issue(s.priv, labAudience, sc, labpolicy.Profiles())
		if err != nil {
			t.Fatalf("issue root for %s: %v", ctxID, err)
		}
		return tok
	}
	rootATok := issueCtxRoot(orchA.ContextID)
	rootBTok := issueCtxRoot(orchB.ContextID)
	s.stopIssuer()

	rootAView, err := s.broker.BindRoot(orchA, rootATok, now.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("bind root A: %v", err)
	}
	rootBView, err := s.broker.BindRoot(orchB, rootBTok, now.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("bind root B: %v", err)
	}

	// Derive two sibling worker children under ctxA and one worker child under ctxB (all offline).
	delA1, err := s.broker.Delegate(orchA, rootAView.GrantID,
		labpolicy.ScopeV2(labAudience, now.Add(2*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil),
		2*time.Minute,
	)
	if err != nil {
		t.Fatalf("delegate A1: %v", err)
	}
	delA2, err := s.broker.Delegate(orchA, rootAView.GrantID,
		labpolicy.ScopeV2(labAudience, now.Add(2*time.Minute), []string{"192.168.56.111/32"}, []int{443}, nil),
		2*time.Minute,
	)
	if err != nil {
		t.Fatalf("delegate A2: %v", err)
	}
	delB1, err := s.broker.Delegate(orchB, rootBView.GrantID,
		labpolicy.ScopeV2(labAudience, now.Add(2*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil),
		2*time.Minute,
	)
	if err != nil {
		t.Fatalf("delegate B1: %v", err)
	}
	_ = orchATok
	_ = orchBTok

	workerA1 := s.connectWithSession(s.workerURL, s.workerToken, delA1.WorkerAuthToken)
	workerA2 := s.connectWithSession(s.workerURL, s.workerToken, delA2.WorkerAuthToken)
	workerB1 := s.connectWithSession(s.workerURL, s.workerToken, delB1.WorkerAuthToken)
	orchOnWorker := s.connectWithSession(s.workerURL, s.workerToken, orchATok)

	// Sanity: workerA1 executes its own grant cleanly.
	okReply := s.callMCP(workerA1, "scan_tcp", map[string]any{
		"grant_id": delA1.Grant.GrantID,
		"target":   "192.168.56.110",
		"ports":    []int{80},
	})
	if !okReply.Allowed() || !okReply.BackendExecuted {
		t.Fatalf("workerA1 own grant denied: %+v", okReply.Response)
	}

	before := s.mock.TotalExecutions()

	// 1. Sibling workerA2 (same context ctxA) tries to use workerA1's grant_id.
	// Enforced by broker.ResolveForCaller (OwnerSessionID mismatch) -> firewall SESSION_DENIED.
	sibReply := s.callMCP(workerA2, "scan_tcp", map[string]any{
		"grant_id": delA1.Grant.GrantID,
		"target":   "192.168.56.110",
		"ports":    []int{80},
	})
	s.expectDeny(sibReply, audit.SessionDenied, before)

	// 2. Worker in unrelated context ctxB tries to use workerA1's grant_id from ctxA.
	// Enforced by broker.ResolveForCaller (OwnerSessionID & ContextID mismatch) -> SESSION_DENIED.
	crossCtxReply := s.callMCP(workerB1, "scan_tcp", map[string]any{
		"grant_id": delA1.Grant.GrantID,
		"target":   "192.168.56.110",
		"ports":    []int{80},
	})
	s.expectDeny(crossCtxReply, audit.SessionDenied, before)

	// 3. WorkerA1 tries to use orchestrator's root grant_id.
	// Enforced by broker.ResolveForCaller (OwnerSessionID & OwnerRole mismatch) -> SESSION_DENIED.
	rootUseReply := s.callMCP(workerA1, "scan_tcp", map[string]any{
		"grant_id": rootAView.GrantID,
		"target":   "192.168.56.110",
		"ports":    []int{80},
	})
	s.expectDeny(rootUseReply, audit.SessionDenied, before)

	// 4. Orchestrator session tries to invoke /worker/mcp directly.
	// Enforced by firewall.enforce (endpoint == EndpointWorker && Role != RoleWorker) -> SESSION_DENIED.
	orchCallReply := s.callMCP(orchOnWorker, "scan_tcp", map[string]any{
		"grant_id": rootAView.GrantID,
		"target":   "192.168.56.110",
		"ports":    []int{80},
	})
	s.expectDeny(orchCallReply, audit.SessionDenied, before)

	// 5. Cryptographic Datalog context & role checks directly on the child Biscuit bytes.
	childAToken, _, err := s.broker.ResolveForCaller(delA1.WorkerSession, delA1.Grant.GrantID)
	if err != nil {
		t.Fatalf("resolve childA token for direct Datalog test: %v", err)
	}
	reqArgs, err := policy.Extract(labpolicy.Profiles(), policy.ToolKey{Upstream: "lab", Tool: "scan_tcp"},
		[]byte(`{"target":"192.168.56.110","ports":[80]}`), now)
	if err != nil {
		t.Fatalf("extract args: %v", err)
	}
	// Wrong ContextID fails Biscuit `check if context("ctx_demo_alpha")`.
	wrongCtxReq := reqArgs
	wrongCtxReq.ContextID = orchB.ContextID
	wrongCtxReq.CallerRole = policy.RoleWorker
	if _, err := s.verifier.Authorize(childAToken, wrongCtxReq); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("expected Datalog KindScope for wrong ContextID, got %v", err)
	}
	// Wrong CallerRole fails Biscuit `check if caller_role("worker")`.
	wrongRoleReq := reqArgs
	wrongRoleReq.ContextID = orchA.ContextID
	wrongRoleReq.CallerRole = policy.RoleOrchestrator
	if _, err := s.verifier.Authorize(childAToken, wrongRoleReq); auth.KindOf(err) != auth.KindScope {
		t.Fatalf("expected Datalog KindScope for wrong CallerRole, got %v", err)
	}
	// Presenting context-bound raw Biscuit token to /worker/mcp WITHOUT a session header
	// omits ambient `context(...)`, so Biscuit `check if context("ctx_demo_alpha")` rejects it.
	noSessReply := s.callMCP(s.worker, "scan_tcp", map[string]any{
		"capability": auth.Encode(childAToken),
		"target":     "192.168.56.110",
		"ports":      []int{80},
	})
	s.expectDeny(noSessReply, audit.CapabilityScopeDenied, before)

	// 6. Host adapter session isolation:
	// (a) A host-registered session token (ExternalRef prefix "host:") is rejected
	//     when presented directly to /worker/mcp (internal/firewall/server.go:withCallerContext).
	// (b) An independent adapter root session in another context cannot inherit or
	//     use ctxA's mission or grants.
	code, raw, err := s.postJSON(s.gatewayURL+"/adapter/v1/sessions", s.adapterToken, "", map[string]any{
		"host": "opencode", "host_session_id": "isolated-host-other",
	})
	if err != nil || code != http.StatusOK {
		t.Fatalf("register adapter session: code=%d err=%v body=%s", code, err, raw)
	}
	var hostSess struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(raw, &hostSess); err != nil || hostSess.SessionToken == "" {
		t.Fatalf("decode adapter session: %v (%s)", err, raw)
	}
	hostOnWorker := s.connectWithSession(s.workerURL, s.workerToken, hostSess.SessionToken)
	hostBypass := s.callMCP(hostOnWorker, "scan_tcp", map[string]any{
		"grant_id": delA1.Grant.GrantID,
		"target":   "192.168.56.110",
		"ports":    []int{80},
	})
	s.expectDeny(hostBypass, audit.SessionDenied, before)

	// Calling /adapter/v1/call from the unrelated host session has no mission in its
	// own context; because the issuer is stopped, it fails closed (approval_unavailable)
	// with 0 backend executions rather than reusing ctxA's active mission.
	code, raw, err = s.postJSON(s.gatewayURL+"/adapter/v1/call", s.adapterToken, hostSess.SessionToken, map[string]any{
		"tool":   "scan_tcp",
		"args":   map[string]any{"target": "192.168.56.110", "ports": []int{80}},
		"wait_s": 0,
	})
	if err != nil || code != http.StatusOK || !strings.Contains(string(raw), `"status":"denied"`) {
		t.Fatalf("expected unrelated host context call to be denied, got code=%d err=%v body=%s", code, err, raw)
	}
	if s.mock.TotalExecutions() != before {
		t.Fatalf("unrelated host context call reached backend")
	}

	// 7. Plain bearer semantics check (honesty requirement):
	// An explicit capability issued WITHOUT ContextID is a bearer token — there is no
	// proof-of-possession key binding. A second independent worker client holding the
	// same child token succeeds within its narrowed scope.
	bearerParent, err := auth.Issue(s.priv, labAudience,
		labpolicy.ScopeV2(labAudience, now.Add(10*time.Minute), []string{"192.168.56.0/24"}, []int{80, 443}, nil),
		labpolicy.Profiles(),
	)
	if err != nil {
		t.Fatalf("issue bearer parent: %v", err)
	}
	bearerChild, err := s.verifier.Attenuate(bearerParent,
		labpolicy.ScopeV2(labAudience, now.Add(2*time.Minute), []string{"192.168.56.110/32"}, []int{80}, nil),
	)
	if err != nil {
		t.Fatalf("attenuate bearer child: %v", err)
	}
	secondWorker := s.connectWithSession(s.workerURL, s.workerToken, "")
	bearerReply := s.callMCP(secondWorker, "scan_tcp", map[string]any{
		"capability": auth.Encode(bearerChild),
		"target":     "192.168.56.110",
		"ports":      []int{80},
	})
	if !bearerReply.Allowed() || !bearerReply.BackendExecuted {
		t.Fatalf("expected bearer token without ContextID to work for any caller holding it, got %+v", bearerReply.Response)
	}
}

// TestOfflineExpiryLab verifies Step 7: the child stops working at its expiry
// without contacting the issuer, while the parent remains valid until its own
// expiry. Tested in both explicit Biscuit and brokered session modes.
func TestOfflineExpiryLab(t *testing.T) {
	s := startLabStack(t)
	now := s.clock.Now()

	// Issue parent (TTL 10m), bind to broker, stop issuer completely.
	orch, _, err := s.sessions.CreateRoot("ctx_expiry", "", time.Hour)
	if err != nil {
		t.Fatalf("create root session: %v", err)
	}
	parentSc := labpolicy.ScopeV2(labAudience, now.Add(10*time.Minute), []string{"192.168.56.0/24"}, []int{80, 443}, []string{"auth-log-01"})
	parentSc.ContextID = orch.ContextID
	parentBytes, err := auth.Issue(s.priv, labAudience, parentSc, labpolicy.Profiles())
	if err != nil {
		t.Fatalf("issue broker parent: %v", err)
	}
	bearerParentBytes, err := auth.Issue(s.priv, labAudience,
		labpolicy.ScopeV2(labAudience, now.Add(10*time.Minute), []string{"192.168.56.0/24"}, []int{80, 443}, []string{"auth-log-01"}),
		labpolicy.Profiles(),
	)
	if err != nil {
		t.Fatalf("issue bearer parent: %v", err)
	}

	s.issuerMon.SetForbid(true)
	hitsBefore := s.issuerMon.Hits()
	s.stopIssuer()

	// Derive both a brokered child (TTL 60s) and an explicit bearer child (TTL 60s) offline.
	rootView, err := s.broker.BindRoot(orch, parentBytes, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("bind root: %v", err)
	}
	del, err := s.broker.Delegate(orch, rootView.GrantID,
		labpolicy.ScopeV2(labAudience, now.Add(60*time.Second), []string{"192.168.56.110/32"}, []int{80}, nil),
		60*time.Second,
	)
	if err != nil {
		t.Fatalf("broker delegate: %v", err)
	}
	bearerChild, err := s.verifier.Attenuate(bearerParentBytes,
		labpolicy.ScopeV2(labAudience, now.Add(60*time.Second), []string{"192.168.56.110/32"}, []int{80}, nil),
	)
	if err != nil {
		t.Fatalf("bearer attenuate: %v", err)
	}
	brokerWorker := s.connectWithSession(s.workerURL, s.workerToken, del.WorkerAuthToken)

	// At T+30s: both children succeed offline.
	s.clock.Advance(30 * time.Second)
	if r := s.callMCP(brokerWorker, "scan_tcp", map[string]any{"grant_id": del.Grant.GrantID, "target": "192.168.56.110", "ports": []int{80}}); !r.Allowed() {
		t.Fatalf("broker child denied before expiry: %+v", r.Response)
	}
	if r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": auth.Encode(bearerChild), "target": "192.168.56.110", "ports": []int{80}}); !r.Allowed() {
		t.Fatalf("bearer child denied before expiry: %+v", r.Response)
	}

	// Advance past child expiry (T+61s). Both children must fail with CAPABILITY_EXPIRED.
	s.clock.Advance(31 * time.Second)
	execsBefore := s.mock.TotalExecutions()
	s.expectDeny(
		s.callMCP(brokerWorker, "scan_tcp", map[string]any{"grant_id": del.Grant.GrantID, "target": "192.168.56.110", "ports": []int{80}}),
		audit.CapabilityExpired, execsBefore,
	)
	s.expectDeny(
		s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": auth.Encode(bearerChild), "target": "192.168.56.110", "ports": []int{80}}),
		audit.CapabilityExpired, execsBefore,
	)

	// Parent capability is still valid at T+61s (expires at T+10m).
	if r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": auth.Encode(bearerParentBytes), "target": "192.168.56.110", "ports": []int{80}}); !r.Allowed() {
		t.Fatalf("parent unexpectedly expired at T+61s: %+v", r.Response)
	}

	// Advance past parent expiry (T+10m+1s): parent expires offline too.
	s.clock.Advance(9*time.Minute + 1*time.Second)
	execsBefore = s.mock.TotalExecutions()
	s.expectDeny(
		s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": auth.Encode(bearerParentBytes), "target": "192.168.56.110", "ports": []int{80}}),
		audit.CapabilityExpired, execsBefore,
	)

	if s.issuerMon.Hits() != hitsBefore || s.issuerMon.ForbiddenHits() != 0 {
		t.Fatalf("issuer contacted during expiry checks: hits before=%d after=%d", hitsBefore, s.issuerMon.Hits())
	}
}

// TestRevocationSemanticsAndOfflineIssuer verifies Step 8:
//  - Case 8a: Revocation recorded via /operator/revoke while issuer online ->
//    issuer stopped -> child is denied (CAPABILITY_REVOKED, cascading root->child).
//  - Case 8b: Issuer stopped -> /operator/revoke HTTP API fails (connection refused).
//  - Case 8c: Issuer stopped -> local CLI `scopelock-admin revoke` writes shared
//    state/revoked.json (no issuer.key needed) -> gateway immediately denies child
//    (selective child revocation leaves sibling working; root revocation cascades).
//  - Case 8d: Issuer stopped + corrupted revoked.json -> gateway fails closed
//    with REVOCATION_UNAVAILABLE.
func TestRevocationSemanticsAndOfflineIssuer(t *testing.T) {
	adminPath, _ := ensureBinaries(t)

	t.Run("RevokedOnlineThenIssuerStopped", func(t *testing.T) {
		s := startLabStack(t)
		prop := s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80, 443}, []string{"auth-log-01"}, 600)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		childHandle := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 120,
		}).Field("capability")

		// Works before revocation.
		if r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": childHandle, "target": "192.168.56.110", "ports": []int{80}}); !r.Allowed() {
			t.Fatalf("child denied before revocation: %+v", r.Response)
		}

		// Operator revokes ROOT capability via /operator/revoke while issuer is online.
		code, raw, err := s.revokeViaApproval(prop.CapabilityID, "", "compromised mission")
		if err != nil || code != http.StatusOK {
			t.Fatalf("POST /operator/revoke: code=%d err=%v body=%s", code, err, raw)
		}

		// Stop issuer completely.
		s.stopIssuer()

		// Child derived from revoked root is denied immediately with issuer down (0 execs).
		before := s.mock.TotalExecutions()
		s.expectDeny(
			s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": childHandle, "target": "192.168.56.110", "ports": []int{80}}),
			audit.CapabilityRevoked, before,
		)
	})

	t.Run("IssuerStoppedOperatorAPIFailsButLocalFileRevocationWorks", func(t *testing.T) {
		s := startLabStack(t)
		prop := s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80, 443}, []string{"auth-log-01"}, 600)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")

		// Stop issuer FIRST.
		s.stopIssuer()

		// Derive two sibling children offline while issuer is down.
		child1Reply := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 120,
		})
		child2Reply := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{443}, "ttl_seconds": 120,
		})
		if !child1Reply.Allowed() || !child2Reply.Allowed() {
			t.Fatalf("offline sibling delegation failed: c1=%+v c2=%+v", child1Reply.Response, child2Reply.Response)
		}
		child1Handle := child1Reply.Field("capability")
		child2Handle := child2Reply.Field("capability")
		child1Bytes, _, err := s.delegation.Store.Resolve(child1Handle)
		if err != nil {
			t.Fatalf("resolve child1: %v", err)
		}
		child1Info, err := s.verifier.Inspect(child1Bytes)
		if err != nil {
			t.Fatalf("inspect child1: %v", err)
		}

		// Case 8b: Trying to revoke via /operator/revoke HTTP API fails because issuer/approval is down.
		if _, _, err := s.revokeViaApproval(child1Info.ID, "", "offline api attempt"); err == nil {
			t.Fatal("expected /operator/revoke to fail when approval server is stopped")
		}

		// Case 8c(i): Revoke ONLY child1 via local `scopelock-admin revoke` (writes state/revoked.json; no issuer.key).
		cmd := exec.Command(adminPath, "revoke", "--revocations", s.revocationFile, "--id", child1Info.ID, "--reason", "revoke child1 locally")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("scopelock-admin revoke child1: %v\n%s", err, out)
		}
		before := s.mock.TotalExecutions()
		s.expectDeny(
			s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child1Handle, "target": "192.168.56.110", "ports": []int{80}}),
			audit.CapabilityRevoked, before,
		)
		// Sibling child2 is unaffected when only child1 was revoked.
		if r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child2Handle, "target": "192.168.56.110", "ports": []int{443}}); !r.Allowed() {
			t.Fatalf("sibling child2 should still work after child1-only revocation: %+v", r.Response)
		}

		// Case 8c(ii): Revoke ROOT capability via local `scopelock-admin revoke` -> cascades to child2 immediately.
		cmd = exec.Command(adminPath, "revoke", "--revocations", s.revocationFile, "--id", prop.CapabilityID, "--reason", "cascade root revocation")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("scopelock-admin revoke root: %v\n%s", err, out)
		}
		before = s.mock.TotalExecutions()
		s.expectDeny(
			s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child2Handle, "target": "192.168.56.110", "ports": []int{443}}),
			audit.CapabilityRevoked, before,
		)
	})

	t.Run("CorruptedRevocationFileFailsClosedOffline", func(t *testing.T) {
		s := startLabStack(t)
		s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80}, nil, 600)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		s.stopIssuer()

		childHandle := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 120,
		}).Field("capability")

		// Corrupt revoked.json on disk.
		if err := os.WriteFile(s.revocationFile, []byte(`{"version":1,"sha256":"deadbeef","payload":{}}`), 0o600); err != nil {
			t.Fatalf("corrupt revoked.json: %v", err)
		}
		before := s.mock.TotalExecutions()
		s.expectDeny(
			s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": childHandle, "target": "192.168.56.110", "ports": []int{80}}),
			audit.RevocationUnavailable, before,
		)
	})
}

// TestContractDriftDuringDelegation verifies Step 9: when one tool's upstream
// contract drifts after a multi-tool child capability is issued (with issuer
// offline), the child is denied for the drifted tool ONLY while continuing to
// work for the non-drifted tool.
func TestContractDriftDuringDelegation(t *testing.T) {
	for _, variant := range []string{mocktool.VariantDescriptionChanged, mocktool.VariantSchemaChanged} {
		t.Run(variant, func(t *testing.T) {
			s := startLabStack(t)
			s.issueMissionViaApproval(
				[]string{"192.168.56.0/24"},
				[]int{80, 443},
				[]string{"auth-log-01", "web-access-01"},
				600,
			)
			rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
			s.stopIssuer()

			// Derive a child granting BOTH scan_tcp AND read_lab_artifact offline.
			childHandle := s.callMCP(s.orch, "delegate_capability", map[string]any{
				"capability":   rootHandle,
				"targets":      []string{"192.168.56.110"},
				"ports":        []int{80},
				"artifact_ids": []string{"auth-log-01"},
				"ttl_seconds":  180,
			}).Field("capability")

			// Before drift: both tools execute cleanly.
			if r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": childHandle, "target": "192.168.56.110", "ports": []int{80}}); !r.Allowed() {
				t.Fatalf("scan_tcp denied before drift: %+v", r.Response)
			}
			if r := s.callMCP(s.worker, "read_lab_artifact", map[string]any{"capability": childHandle, "artifact_id": "auth-log-01"}); !r.Allowed() {
				t.Fatalf("read_lab_artifact denied before drift: %+v", r.Response)
			}
			if execs := s.mock.Executions(); execs["scan_tcp"] != 1 || execs["read_lab_artifact"] != 1 {
				t.Fatalf("unexpected pre-drift exec counts: %+v", execs)
			}

			// Mutate ONLY scan_tcp's contract on the upstream server.
			if err := s.mock.SetVariant(variant); err != nil {
				t.Fatalf("SetVariant(%s): %v", variant, err)
			}

			// scan_tcp is DENIED with TOOL_CONTRACT_MISMATCH (0 new scan_tcp executions).
			beforeDriftCall := s.mock.TotalExecutions()
			s.expectDeny(
				s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": childHandle, "target": "192.168.56.110", "ports": []int{80}}),
				audit.ToolContractMismatch, beforeDriftCall,
			)

			// read_lab_artifact with the EXACT SAME child STILL SUCCEEDS!
			artAfter := s.callMCP(s.worker, "read_lab_artifact", map[string]any{"capability": childHandle, "artifact_id": "auth-log-01"})
			if !artAfter.Allowed() || artAfter.Category != audit.AuthAllowed || !artAfter.BackendExecuted {
				t.Fatalf("non-drifted read_lab_artifact should still succeed: %+v", artAfter.Response)
			}
			if execs := s.mock.Executions(); execs["scan_tcp"] != 1 || execs["read_lab_artifact"] != 2 {
				t.Fatalf("unexpected post-drift exec counts: %+v", execs)
			}

			// Even if the upstream reverts to VariantApproved, scan_tcp remains disabled pending review,
			// while read_lab_artifact keeps working.
			if err := s.mock.SetVariant(mocktool.VariantApproved); err != nil {
				t.Fatalf("revert variant: %v", err)
			}
			beforeRevertCall := s.mock.TotalExecutions()
			s.expectDeny(
				s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": childHandle, "target": "192.168.56.110", "ports": []int{80}}),
				audit.ToolContractMismatch, beforeRevertCall,
			)
			if r := s.callMCP(s.worker, "read_lab_artifact", map[string]any{"capability": childHandle, "artifact_id": "auth-log-01"}); !r.Allowed() {
				t.Fatalf("read_lab_artifact should still work after scan_tcp disabled: %+v", r.Response)
			}
		})
	}
}

// TestIssuerAvailabilityMatrix measures Step 10 directly with the issuer
// ONLINE and with the issuer STOPPED (no inferred rows).
func TestIssuerAvailabilityMatrix(t *testing.T) {
	adminPath, _ := ensureBinaries(t)

	type row struct {
		step    string
		online  string
		offline string
	}
	var results []row

	// Helper to run one measurement stack with issuer online vs stopped.
	measure := func(name string, fn func(s *labStack, offline bool) (ok bool, detail string)) {
		t.Helper()
		sOn := startLabStack(t)
		okOn, detOn := fn(sOn, false)

		sOff := startLabStack(t)
		okOff, detOff := fn(sOff, true)

		fmtStatus := func(ok bool, d string) string {
			if ok {
				return "WORKS (" + d + ")"
			}
			return "FAILS (" + d + ")"
		}
		results = append(results, row{
			step:    name,
			online:  fmtStatus(okOn, detOn),
			offline: fmtStatus(okOff, detOff),
		})
	}

	// 1. Root mission issuance (POST /operator/mission).
	measure("Root mission issuance (/operator/mission)", func(s *labStack, offline bool) (bool, string) {
		if offline {
			s.stopIssuer()
		}
		code, _, err := s.postJSON(s.approvalURL+"/operator/mission", s.operatorApp, "", map[string]any{
			"label": "availability-test", "targets": []string{"192.168.56.0/24"}, "ports": []int{80}, "ttl_seconds": 300,
		})
		if err != nil {
			return false, "connection refused"
		}
		return code == http.StatusOK, "HTTP 200"
	})

	// 2. Dynamic step-up approval proposal (/orchestrator/mcp request_approval).
	measure("Dynamic approval proposal (request_approval)", func(s *labStack, offline bool) (bool, string) {
		if offline {
			s.stopIssuer()
			r := s.callMCP(s.orch, "request_approval", map[string]any{
				"task_summary": "Step up while offline",
				"targets":      []string{"192.168.56.110"},
				"ports":        []int{80},
				"ttl_seconds":  120,
			})
			return r.Allowed(), r.Category
		}
		// Online: submit proposal directly via approval client (equivalent to request_approval submit phase).
		client, err := approval.NewClient(s.approvalURL, s.gatewayApp)
		if err != nil {
			return false, err.Error()
		}
		sub, err := client.Submit(t.Context(), approval.ProposalInput{
			TaskSummary: "Step up while online",
			Grants:      labpolicy.Grants([]string{"192.168.56.110"}, []int{80}, nil),
			TTLSeconds:  120,
		})
		if err != nil {
			return false, err.Error()
		}
		return sub.Proposal.ID != "", "proposal queued"
	})

	// 3. Offline verification / inspection (inspect_capability).
	measure("Capability verification (inspect_capability)", func(s *labStack, offline bool) (bool, string) {
		s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80}, nil, 300)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		if offline {
			s.issuerMon.SetForbid(true)
			s.stopIssuer()
		}
		r := s.callMCP(s.worker, "inspect_capability", map[string]any{"capability": rootHandle})
		return r.Allowed(), r.Category
	})

	// 4. Child attenuation (delegate_capability & Verifier.Attenuate).
	measure("Child attenuation (delegate_capability)", func(s *labStack, offline bool) (bool, string) {
		s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80, 443}, nil, 300)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		if offline {
			s.issuerMon.SetForbid(true)
			s.stopIssuer()
		}
		r := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 120,
		})
		return r.Allowed(), r.Category
	})

	// 5. Authorised child tool execution (/worker/mcp scan_tcp).
	measure("Authorised child execution (scan_tcp)", func(s *labStack, offline bool) (bool, string) {
		s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80, 443}, nil, 300)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		if offline {
			s.issuerMon.SetForbid(true)
			s.stopIssuer()
		}
		child := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 120,
		}).Field("capability")
		r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child, "target": "192.168.56.110", "ports": []int{80}})
		return r.Allowed() && r.BackendExecuted, r.Category
	})

	// 6. Out-of-scope child denial (/worker/mcp).
	measure("Out-of-scope denial (0 backend execs)", func(s *labStack, offline bool) (bool, string) {
		s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80, 443}, nil, 300)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		if offline {
			s.issuerMon.SetForbid(true)
			s.stopIssuer()
		}
		child := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 120,
		}).Field("capability")
		r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child, "target": "192.168.56.111", "ports": []int{80}})
		return !r.Allowed() && r.Category == audit.CapabilityScopeDenied && s.mock.TotalExecutions() == 0, r.Category
	})

	// 7. Expiry enforcement.
	measure("Child expiry enforcement", func(s *labStack, offline bool) (bool, string) {
		s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80}, nil, 300)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		if offline {
			s.issuerMon.SetForbid(true)
			s.stopIssuer()
		}
		child := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 60,
		}).Field("capability")
		s.clock.Advance(61 * time.Second)
		r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child, "target": "192.168.56.110", "ports": []int{80}})
		return !r.Allowed() && r.Category == audit.CapabilityExpired && s.mock.TotalExecutions() == 0, r.Category
	})

	// 8. Revocation submission via approval HTTP API (/operator/revoke).
	measure("Revocation via approval API (/operator/revoke)", func(s *labStack, offline bool) (bool, string) {
		prop := s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80}, nil, 300)
		if offline {
			s.stopIssuer()
		}
		code, _, err := s.revokeViaApproval(prop.CapabilityID, "", "matrix revoke")
		if err != nil {
			return false, "connection refused"
		}
		return code == http.StatusOK, "HTTP 200"
	})

	// 9. Revocation via local CLI (scopelock-admin revoke -> state/revoked.json) + gateway enforcement.
	measure("Local-file revocation (CLI + gateway check)", func(s *labStack, offline bool) (bool, string) {
		prop := s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80}, nil, 300)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		if offline {
			s.stopIssuer()
		}
		child := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "ttl_seconds": 120,
		}).Field("capability")
		if out, err := exec.Command(adminPath, "revoke", "--revocations", s.revocationFile, "--id", prop.CapabilityID).CombinedOutput(); err != nil {
			return false, string(out)
		}
		r := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child, "target": "192.168.56.110", "ports": []int{80}})
		return !r.Allowed() && r.Category == audit.CapabilityRevoked && s.mock.TotalExecutions() == 0, r.Category
	})

	// 10. Contract drift enforcement (drifted tool denied, non-drifted tool allowed).
	measure("Contract drift isolation (drifted tool only)", func(s *labStack, offline bool) (bool, string) {
		s.issueMissionViaApproval([]string{"192.168.56.0/24"}, []int{80}, []string{"auth-log-01"}, 300)
		rootHandle := s.callMCP(s.orch, "get_task_capability", map[string]any{}).Field("capability")
		if offline {
			s.issuerMon.SetForbid(true)
			s.stopIssuer()
		}
		child := s.callMCP(s.orch, "delegate_capability", map[string]any{
			"capability": rootHandle, "targets": []string{"192.168.56.110"}, "ports": []int{80}, "artifact_ids": []string{"auth-log-01"}, "ttl_seconds": 120,
		}).Field("capability")
		_ = s.mock.SetVariant(mocktool.VariantDescriptionChanged)
		rScan := s.callMCP(s.worker, "scan_tcp", map[string]any{"capability": child, "target": "192.168.56.110", "ports": []int{80}})
		rArt := s.callMCP(s.worker, "read_lab_artifact", map[string]any{"capability": child, "artifact_id": "auth-log-01"})
		ok := !rScan.Allowed() && rScan.Category == audit.ToolContractMismatch && rArt.Allowed() && rArt.BackendExecuted
		return ok, rScan.Category + " / " + rArt.Category
	})

	// Assert expected online vs offline availability for every row and log table.
	expectedOffline := map[string]bool{
		"Root mission issuance (/operator/mission)":      false,
		"Dynamic approval proposal (request_approval)":   false,
		"Capability verification (inspect_capability)":   true,
		"Child attenuation (delegate_capability)":        true,
		"Authorised child execution (scan_tcp)":          true,
		"Out-of-scope denial (0 backend execs)":          true,
		"Child expiry enforcement":                       true,
		"Revocation via approval API (/operator/revoke)": false,
		"Local-file revocation (CLI + gateway check)":    true,
		"Contract drift isolation (drifted tool only)":   true,
	}
	for _, r := range results {
		t.Logf("MATRIX | %-48s | ONLINE: %-42s | OFFLINE: %s", r.step, r.online, r.offline)
		if !strings.HasPrefix(r.online, "WORKS") {
			t.Errorf("expected %q to WORK online, got %s", r.step, r.online)
		}
		wantOff := expectedOffline[r.step]
		gotOff := strings.HasPrefix(r.offline, "WORKS")
		if gotOff != wantOff {
			t.Errorf("step %q offline: got %s, want works=%v", r.step, r.offline, wantOff)
		}
	}
}
