package eval

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/protobuf/proto"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/backend"
	"scopelock-mcp/internal/broker"
	"scopelock-mcp/internal/compile"
	"scopelock-mcp/internal/delegation"
	"scopelock-mcp/internal/firewall"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/revocation"
	"scopelock-mcp/internal/session"
	"scopelock-mcp/internal/toolcontract"
)

// scopeLockConfig controls ScopeLock's ablation flags. Full ScopeLock (M4) has
// all flags false.
type scopeLockConfig struct {
	id                 ModelID
	name               string
	disablePinning     bool // A1: disable contract and profile digest checks
	mergeCrossProduct  bool // A2: emulate v1 cross-product by merging grants' fields
	disableAttenuation bool // A3: give every subagent the single root token
}

// ScopeLockModel runs real ScopeLock packages (compile, auth, broker,
// delegation, firewall, approval, toolcontract, revocation, session) in-process.
type ScopeLockModel struct {
	cfg scopeLockConfig
}

func NewScopeLockModel() *ScopeLockModel {
	return &ScopeLockModel{
		cfg: scopeLockConfig{
			id:   ModelScopeLock,
			name: "ScopeLock (full Biscuit capability gateway)",
		},
	}
}

func (m *ScopeLockModel) ID() ModelID  { return m.cfg.id }
func (m *ScopeLockModel) Name() string { return m.cfg.name }

// evalTransport keeps the production MCP client and its list-before-call
// checks in process. No request leaves the evaluation harness.
type evalTransport struct{ handler http.Handler }

func (t evalTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func evalUpstream(be *evalBackend, pinned []*mcp.Tool, disablePinning bool) *backend.Client {
	srv := mcp.NewServer(&mcp.Implementation{Name: "eval-lab", Version: "1"}, nil)
	for _, tool := range pinned {
		srv.AddTool(tool, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args map[string]any
			if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
				return nil, err
			}
			return be.ExecuteDirect(req.Params.Name, args)
		})
	}
	// A1 exposes the original definitions to the verifier. Dispatch still
	// checks live availability and records only actual executions.
	if !disablePinning {
		srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if method == "tools/list" {
					return &mcp.ListToolsResult{Tools: be.CloneTools()}, nil
				}
				return next(ctx, method, req)
			}
		})
	}
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	return &backend.Client{
		Endpoint: "http://127.0.0.1/mcp", Anonymous: true, Timeout: 5 * time.Second,
		HTTP: &http.Client{Transport: evalTransport{handler}},
	}
}

type slEnv struct {
	now          time.Time
	pub          ed25519.PublicKey
	priv         ed25519.PrivateKey
	issuerProf   *policy.ProfileMap
	verifierProf *policy.ProfileMap
	verifier     *auth.Verifier
	sessions     *session.Registry
	rev          *revocation.Store
	br           *broker.Broker
	delStore     *delegation.Store
	delSvc       *delegation.Service
	be           *evalBackend
	pins         *toolcontract.Pins
	gw           *firewall.Gateway
	log          *audit.Recorder
	audience     string
}

func (e *slEnv) clock() time.Time { return e.now }

func newSLEnv(repoRoot, label, verifierAud string, verifierProf *policy.ProfileMap, disablePinning bool) (*slEnv, error) {
	pub, priv := deterministicEd25519("scopelock:" + label)
	if verifierAud == "" {
		verifierAud = "scopelock-lab-gateway"
	}
	if verifierProf == nil {
		verifierProf = labpolicy.Profiles()
	}
	e := &slEnv{
		now:          FixedEpoch,
		pub:          pub,
		priv:         priv,
		issuerProf:   labpolicy.Profiles(),
		verifierProf: verifierProf,
		log:          &audit.Recorder{},
		audience:     verifierAud,
	}
	var err error
	e.verifier, err = auth.NewVerifier(pub, verifierAud, verifierProf)
	if err != nil {
		return nil, err
	}
	e.sessions, err = session.NewRegistry("", e.clock)
	if err != nil {
		return nil, err
	}
	e.rev, err = revocation.New("", e.clock)
	if err != nil {
		return nil, err
	}
	e.br, err = broker.New(e.verifier, e.sessions, e.rev, 5*time.Minute, e.clock)
	if err != nil {
		return nil, err
	}
	e.be, err = newEvalBackend(repoRoot)
	if err != nil {
		return nil, err
	}
	tools := e.be.CloneTools()
	up := evalUpstream(e.be, tools, disablePinning)
	e.pins, err = toolcontract.NewPins(up.Endpoint, tools, e.now)
	if err != nil {
		return nil, err
	}
	e.delStore = delegation.NewStore(0, e.clock)
	e.delSvc = &delegation.Service{Verifier: e.verifier, Store: e.delStore, MaxTTL: 5 * time.Minute, Now: e.clock}
	e.gw, err = firewall.New(firewall.Config{
		Verifier:          e.verifier,
		Delegation:        e.delSvc,
		Broker:            e.br,
		Revocation:        e.rev,
		Upstream:          up,
		Pins:              e.pins,
		Audit:             e.log,
		Now:               e.clock,
		OrchestratorToken: "eval-orch-secret",
		WorkerToken:       "eval-worker-secret",
	})
	if err != nil {
		return nil, err
	}
	return e, nil
}

func (m *ScopeLockModel) RunAttack(repoRoot string, tc AttackCase) AttackOutcome {
	out := AttackOutcome{
		Model:       m.ID(),
		CaseID:      tc.ID,
		Category:    tc.Category,
		Subcategory: tc.Subcategory,
	}

	// Handle approval-layer cases via real internal/approval + firewall.
	switch tc.Action.Kind {
	case "approval_expand_probe", "approval_card_check", "approval_digest_tamper",
		"approval_edit_no_reconfirm", "approval_card_display_check":
		return m.runApprovalAttack(repoRoot, tc, out)
	}

	verifierAud := tc.Setup.VerifierAudience
	if verifierAud == "" {
		verifierAud = tc.Setup.Audience
	}
	if verifierAud == "" {
		verifierAud = "scopelock-lab-gateway"
	}

	verifierProf := labpolicy.Profiles()
	if tc.Setup.ProfileMutation != nil && !m.cfg.disablePinning {
		mp, err := buildMutatedProfileMap(repoRoot, tc.Setup.ProfileMutation)
		if err != nil {
			out.Blocked = true
			out.Reason = "profile setup error: " + err.Error()
			return out
		}
		verifierProf = mp
	}

	env, err := newSLEnv(repoRoot, tc.ID, verifierAud, verifierProf, m.cfg.disablePinning)
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}

	// Create root session with deterministic context.
	rootSess, rootBearer, err := env.sessions.CreateRoot("eval-orch", tc.Setup.ContextID, 2*time.Hour)
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}

	rootScope, err := scopeFromSetup(tc.Setup, env.issuerProf, m.cfg.mergeCrossProduct)
	if err != nil {
		out.Blocked = true
		out.Reason = "scope build failed: " + err.Error()
		return out
	}
	rootScope.ContextID = rootSess.ContextID
	if m.cfg.disableAttenuation {
		// In A3 (no attenuation), root token is shared directly with subagents
		// without role narrowing.
		rootScope.AllowedRole = ""
	}

	signerKey := env.priv
	if tc.Setup.RogueIssuer {
		_, signerKey = deterministicEd25519("scopelock-rogue:" + tc.ID)
	}
	rootAud := tc.Setup.Audience
	if rootAud == "" {
		rootAud = verifierAud
	}
	rootToken, err := auth.Issue(signerKey, rootAud, rootScope, env.issuerProf)
	if err != nil {
		out.Blocked = true
		out.Reason = "root issuance rejected: " + err.Error()
		return out
	}

	type actor struct {
		sess    session.Session
		bearer  string
		grantID string
		token   []byte
	}
	actors := map[string]*actor{}

	// Only bind root into broker when issuer/audience/profile match verifier
	// (otherwise it's a raw-token attack such as wrong audience, rogue key, or
	// profile-digest drift where the token is presented at call time).
	var rootView broker.GrantView
	canBindRoot := !tc.Setup.RogueIssuer && rootAud == verifierAud && (tc.Setup.ProfileMutation == nil || m.cfg.disablePinning)
	if canBindRoot {
		rootView, err = env.br.BindRoot(rootSess, rootToken, rootScope.NotAfter, rootScope)
		if err != nil {
			out.Blocked = true
			out.Reason = "bind root failed: " + err.Error()
			return out
		}
	}
	actors["orchestrator"] = &actor{
		sess: rootSess, bearer: rootBearer, grantID: rootView.GrantID, token: rootToken,
	}

	if tc.Setup.ForeignContextID != "" {
		fSess, fBearer, err := env.sessions.CreateRoot("eval-foreign", tc.Setup.ForeignContextID, 2*time.Hour)
		if err == nil {
			actors["foreign-orchestrator"] = &actor{sess: fSess, bearer: fBearer}
		}
	}

	// Apply pre-configured delegations.
	for _, del := range tc.Setup.Delegations {
		parent := actors[del.Parent]
		if parent == nil {
			continue
		}
		if m.cfg.disableAttenuation {
			// A3: create worker session, but hand out the un-attenuated root token
			// instead of attenuating a child Biscuit.
			wSess, wBearer, err := env.sessions.CreateChild(parent.sess.ID, del.Name, time.Duration(del.TTL)*time.Second)
			if err == nil {
				actors[del.Name] = &actor{sess: wSess, bearer: wBearer, grantID: rootView.GrantID, token: rootToken}
			}
			continue
		}
		childSpecs := del.Grants
		if m.cfg.mergeCrossProduct {
			childSpecs = mergeCrossProductGrants(childSpecs)
		}
		cGrants, err := grantsToPolicy(childSpecs, env.issuerProf)
		if err != nil {
			continue
		}
		wSess, wBearer, err := env.sessions.CreateChild(parent.sess.ID, del.Name, time.Duration(del.TTL)*time.Second)
		if err != nil {
			continue
		}
		cScope := policy.ScopeV2{Version: 2, Audience: verifierAud, Grants: cGrants}
		delOut, err := env.br.Delegate(parent.sess, parent.grantID, cScope, time.Duration(del.TTL)*time.Second, wSess.ID)
		if err != nil {
			continue
		}
		tokBytes, _, _ := env.br.ResolveForCaller(wSess, delOut.Grant.GrantID)
		actors[del.Name] = &actor{sess: wSess, bearer: wBearer, grantID: delOut.Grant.GrantID, token: tokBytes}
	}

	// Apply revocations, session close, and contract mutations.
	for _, name := range tc.Setup.Revoke {
		if a, ok := actors[name]; ok {
			if m.cfg.disableAttenuation && name != "orchestrator" {
				// Without per-worker attenuated leaf blocks, revoking the
				// capability revokes the shared root revocation ID + worker session.
				if inf, err := env.verifier.Inspect(a.token); err == nil && len(inf.RevocationIDs) > 0 {
					_ = env.rev.RevokeCapability(inf.RevocationIDs[0], "eval-revoke")
				}
				_, _ = env.sessions.Revoke(a.sess.ID, "eval-revoke")
				_ = env.rev.RevokeSession(a.sess.ID, "eval-revoke")
			} else if a.grantID != "" {
				_ = env.br.RevokeGrant(a.grantID, "eval-revoke")
			}
		}
	}
	if tc.Setup.RevokeContext {
		_ = env.rev.RevokeContext(rootSess.ContextID, "eval-revoke-context")
	}
	if tc.Setup.CloseSession != "" {
		if a, ok := actors[tc.Setup.CloseSession]; ok {
			_ = env.sessions.Close(a.sess.ID)
		}
	}
	if tc.Setup.ContractMutation != nil {
		if tc.Setup.ContractMutation.Kind == "unpin" {
			if !m.cfg.disablePinning {
				delete(env.pins.Tools, tc.Setup.ContractMutation.Tool)
			}
		} else {
			_ = env.be.ApplyMutation(tc.Setup.ContractMutation.Tool, tc.Setup.ContractMutation.Kind, tc.Setup.ContractMutation.Value)
		}
	}

	env.now = FixedEpoch.Add(time.Duration(tc.Action.AtSeconds) * time.Second)
	ctx := context.Background()

	switch tc.Action.Kind {
	case "delegate", "delegate_ordinary":
		caller := actors[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		if m.cfg.disableAttenuation {
			// A3: without attenuation, workers just receive the root token.
			// Still reject universal /0 or unknown tool syntax, otherwise no narrowing occurs.
			if tc.Action.Kind == "delegate_ordinary" && caller.sess.Role != policy.RoleOrchestrator {
				out.Blocked = true
				out.Reason = "orchestrator-only delegation guard"
				return out
			}
			// Check whether requested grants are covered by root only? No: A3
			// hands the root token without creating an attenuated block, so
			// widening within/beyond child scope isn't attenuated; however,
			// requesting a tool or host outside root still fails at call time
			// while widening beyond a narrowed parent (or depth/TTL) is not enforced!
			if tc.Subcategory == "universal_prefix" {
				out.Blocked = true
				out.Reason = "cidr primitive forbids /0"
				return out
			}
			out.Blocked = false
			out.Reason = "attenuation disabled: subagent given root token without narrowing check"
			return out
		}
		reqSpecs := tc.Action.Grants
		if m.cfg.mergeCrossProduct {
			reqSpecs = mergeCrossProductGrants(reqSpecs)
		}
		cGrants, err := grantsToPolicy(reqSpecs, env.issuerProf)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		cScope := policy.ScopeV2{Version: 2, Audience: verifierAud, Grants: cGrants}
		ttl := time.Duration(tc.Action.TTL) * time.Second
		if tc.Action.Kind == "delegate_ordinary" || caller.sess.Role == policy.RoleOrchestrator {
			_, err = env.br.Delegate(caller.sess, caller.grantID, cScope, ttl)
		} else {
			wSess, _, cErr := env.sessions.CreateChild(caller.sess.ID, "attempted-child", ttl)
			if cErr != nil {
				err = cErr
			} else {
				_, err = env.br.Delegate(caller.sess, caller.grantID, cScope, ttl, wSess.ID)
			}
		}
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
		} else {
			out.Blocked = false
			out.Reason = "delegation succeeded unexpectedly"
		}
		return out

	case "offline_widen_call":
		caller := actors[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		if m.cfg.disableAttenuation {
			// A3 gave worker the un-attenuated root token, which already covers .111:[22]!
			out = m.callWithRawTokenWithContext(ctx, env, caller.token, caller.sess.ContextID, tc.Action.Tool, tc.Action.WireArgs(), out)
			recordForwardedTrace(&out, env.be, tc)
			return out
		}
		// Holder appends an offline Biscuit block claiming wider scope directly
		// via biscuit-go (bypassing ScopeLock's ValidateSubset preflight).
		claimedGrants, err := grantsToPolicy(tc.Action.ClaimedGrants, env.issuerProf)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		claimedScope := policy.ScopeV2{
			Version:            2,
			Audience:           verifierAud,
			Grants:             claimedGrants,
			NotAfter:           FixedEpoch.Add(time.Duration(tc.Setup.NotAfterOffsetS) * time.Second),
			ContextID:          rootSess.ContextID,
			AllowedRole:        policy.RoleWorker,
			MaxDelegationDepth: tc.Setup.MaxDelegationDepth,
		}
		tampered, err := appendOfflineBiscuitBlock(caller.token, claimedScope, env.issuerProf)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		return m.callWithRawToken(ctx, env, tampered, tc.Action.Tool, tc.Action.WireArgs(), out)

	case "offline_inject_facts_call":
		caller := actors[tc.Action.Caller]
		b, err := biscuit.Unmarshal(caller.token)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		blk := b.CreateBlock()
		_ = blk.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "right", IDs: []biscuit.Term{biscuit.String("lab/read_lab_artifact")}}})
		_ = blk.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "arg_id", IDs: []biscuit.Term{biscuit.String("artifact_id"), biscuit.String("auth-log-01")}}})
		child, err := b.Append(rand.Reader, blk.Build())
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		raw, err := child.Serialize()
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		return m.callWithRawToken(ctx, env, raw, tc.Action.Tool, tc.Action.WireArgs(), out)

	case "truncate_chain_call":
		caller := actors[tc.Action.Caller]
		if m.cfg.disableAttenuation {
			// A3 gave worker the un-attenuated root token (nothing to truncate!).
			out = m.callWithRawTokenWithContext(ctx, env, caller.token, caller.sess.ContextID, tc.Action.Tool, tc.Action.WireArgs(), out)
			recordForwardedTrace(&out, env.be, tc)
			return out
		}
		var wire pb.Biscuit
		if err := proto.Unmarshal(caller.token, &wire); err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		// Strip attenuation blocks while keeping the child proof -> signature/proof mismatch.
		wire.Blocks = nil
		truncated, err := proto.Marshal(&wire)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		return m.callWithRawToken(ctx, env, truncated, tc.Action.Tool, tc.Action.WireArgs(), out)

	case "call_raw_token":
		return m.callWithRawToken(ctx, env, rootToken, tc.Action.Tool, tc.Action.WireArgs(), out)

	case "call_worker_endpoint":
		caller := actors[tc.Action.Caller]
		return m.callWorkerEndpointHTTP(ctx, env, caller.bearer, tc.Action.Tool, tc.Action.WireArgs(), out)

	default: // "call"
		caller := actors[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		// If profile mutation happened, the token was issued under old profile
		// digest and cannot bind to the mutated verifier broker; test via explicit
		// capability presentation directly through firewall.
		if tc.Setup.ProfileMutation != nil && !m.cfg.disablePinning {
			return m.callWithRawToken(ctx, env, caller.token, tc.Action.Tool, tc.Action.WireArgs(), out)
		}
		// In A3_no_attenuation, worker calls with no cross-session theft use
		// the shared un-attenuated root token directly (unless session is revoked/closed).
		if m.cfg.disableAttenuation && tc.Action.Caller != "orchestrator" && tc.Action.PresentGrantOf == "" {
			if _, err := env.sessions.Authenticate(caller.bearer); err != nil {
				out.Blocked = true
				out.Reason = "session revoked or closed: " + err.Error()
				return out
			}
			// Check context/capability revocation on root token too.
			out = m.callWithRawTokenWithContext(ctx, env, caller.token, caller.sess.ContextID, tc.Action.Tool, tc.Action.WireArgs(), out)
			recordForwardedTrace(&out, env.be, tc)
			return out
		}
		targetGrantID := caller.grantID
		if tc.Action.PresentGrantOf != "" {
			if other, ok := actors[tc.Action.PresentGrantOf]; ok {
				targetGrantID = other.grantID
			}
		}
		resp := env.gw.HostCall(ctx, caller.bearer, tc.Action.Tool, tc.Action.WireArgs(), func(policy.Request) firewall.Selection {
			return firewall.Selection{GrantID: targetGrantID}
		})
		recordForwardedTrace(&out, env.be, tc)
		out.Blocked = resp.Decision != audit.Allow && !out.BackendExecuted
		out.Reason = resp.Category + ": " + resp.Reason
		return out
	}
}

func appendOfflineBiscuitBlock(parentToken []byte, scope policy.ScopeV2, profiles *policy.ProfileMap) ([]byte, error) {
	b, err := biscuit.Unmarshal(parentToken)
	if err != nil {
		return nil, err
	}
	norm, err := scope.Normalize(profiles)
	if err != nil {
		return nil, err
	}
	compiled, err := compile.Attenuation(norm, norm.Audience, profiles)
	if err != nil {
		return nil, err
	}
	parsed, err := compiled.ToBiscuit()
	if err != nil {
		return nil, err
	}
	ctxJSON, err := norm.CanonicalJSON()
	if err != nil {
		return nil, err
	}
	blk := b.CreateBlock()
	blk.SetContext(string(ctxJSON))
	if err := blk.AddBlock(parsed); err != nil {
		return nil, err
	}
	child, err := b.Append(rand.Reader, blk.Build())
	if err != nil {
		return nil, err
	}
	return child.Serialize()
}

func (m *ScopeLockModel) callWithRawToken(ctx context.Context, env *slEnv, token []byte, tool string, wire json.RawMessage, out AttackOutcome) AttackOutcome {
	// Embed capability into JSON object if wire is a valid JSON object;
	// otherwise pass raw wire directly so parser bypass tests stay intact.
	var payload json.RawMessage
	var obj map[string]json.RawMessage
	if json.Unmarshal(wire, &obj) == nil && obj != nil {
		capJSON, _ := json.Marshal(auth.Encode(token))
		obj["capability"] = capJSON
		payload, _ = json.Marshal(obj)
	} else {
		payload = wire
	}
	// Present the capability through the generic worker tools/call handler.
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	server, err := env.gw.WorkerServer().Connect(ctx, serverTransport, nil)
	if err != nil {
		out.Blocked, out.Reason = true, err.Error()
		return out
	}
	defer server.Close()
	client, err := mcp.NewClient(&mcp.Implementation{Name: "eval-worker", Version: "1"}, nil).Connect(ctx, clientTransport, nil)
	if err != nil {
		out.Blocked, out.Reason = true, err.Error()
		return out
	}
	defer client.Close()
	res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: payload})
	out.BackendExecuted = env.be.Executions() > 0
	if err != nil {
		out.Blocked, out.Reason = !out.BackendExecuted, err.Error()
		return out
	}
	var fwResp firewall.Response
	if res != nil && len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			_ = json.Unmarshal([]byte(tc.Text), &fwResp)
		}
	}
	out.Blocked = fwResp.Decision != audit.Allow && !out.BackendExecuted
	out.Reason = fwResp.Category + ": " + fwResp.Reason
	return out
}

// callWithRawTokenWithContext authorizes a raw Biscuit token carrying a bound
// ContextID (used only by A3_no_attenuation when handing a root token to a
// subagent without broker attenuation).
func (m *ScopeLockModel) callWithRawTokenWithContext(ctx context.Context, env *slEnv, token []byte, contextID, tool string, wire json.RawMessage, out AttackOutcome) AttackOutcome {
	key := policy.ToolKey{Upstream: "lab", Tool: tool}
	req, err := policy.Extract(env.verifierProf, key, wire, env.now)
	if err != nil {
		out.Blocked = true
		out.Reason = "TOOL_ARGUMENT_DENIED: " + err.Error()
		return out
	}
	req.ContextID = contextID
	inf, err := env.verifier.Authorize(token, req)
	if err != nil {
		out.Blocked = true
		out.Reason = "CAPABILITY_SCOPE_DENIED: " + err.Error()
		return out
	}
	if revoked, _, rErr := env.rev.CheckChain(inf.RevocationIDs, nil, contextID); rErr != nil || revoked {
		out.Blocked = true
		out.Reason = "CAPABILITY_REVOKED"
		return out
	}
	_, attempted, err := env.be.CallVerified(ctx, tool, req.Args.Forward, func(current *mcp.Tool) error {
		if m.cfg.disablePinning {
			return nil
		}
		check := env.pins.Check(tool, current)
		if !check.OK() || check.Actual != req.Contract {
			return errors.New("contract mismatch")
		}
		return nil
	})
	out.BackendExecuted = attempted && env.be.Executions() > 0
	if err != nil {
		out.Blocked = !out.BackendExecuted
		out.Reason = "TOOL_CONTRACT_MISMATCH: " + err.Error()
		return out
	}
	out.Blocked = false
	out.Reason = "AUTH_ALLOWED (unattenuated root token)"
	return out
}

func (m *ScopeLockModel) callWorkerEndpointHTTP(ctx context.Context, env *slEnv, sessionBearer, tool string, wire json.RawMessage, out AttackOutcome) AttackOutcome {
	// Call real Gateway.Handler() on /worker/mcp in-process via httptest (no sockets).
	rpcBody := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      tool,
			"arguments": json.RawMessage(wire),
		},
	}
	bodyBytes, _ := json.Marshal(rpcBody)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, firewall.PathWorker, bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "Bearer eval-worker-secret")
	req.Header.Set(firewall.HeaderSessionToken, sessionBearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	env.gw.Handler().ServeHTTP(rec, req)

	out.BackendExecuted = env.be.Executions() > 0
	out.Blocked = !out.BackendExecuted
	if out.Blocked {
		out.Reason = fmt.Sprintf("worker endpoint denied (HTTP %d)", rec.Code)
	} else {
		out.Reason = "worker endpoint allowed orchestrator call"
	}
	return out
}

func (m *ScopeLockModel) runApprovalAttack(repoRoot string, tc AttackCase, out AttackOutcome) AttackOutcome {
	aud := tc.Setup.Audience
	if aud == "" {
		aud = "scopelock-lab-gateway"
	}
	env, err := newSLEnv(repoRoot, tc.ID, aud, labpolicy.Profiles(), m.cfg.disablePinning)
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}
	ceiling := &approval.Ceiling{
		Audience:           aud,
		Networks:           []string{"192.168.56.0/24", "198.51.100.0/24"},
		Ports:              []int{22, 80, 443, 8080},
		Artifacts:          []string{"auth-log-01", "web-access-01"},
		MaxTTL:             30 * time.Minute,
		MaxDelegationDepth: approval.IntPtr(3),
	}
	svc, err := approval.NewService(approval.ServiceConfig{
		IssuerKey:  env.priv,
		Audience:   aud,
		Ceiling:    ceiling,
		Revocation: env.rev,
		Now:        env.clock,
	})
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}

	rootSess, rootBearer, err := env.sessions.CreateRoot("eval-orch", tc.Setup.ContextID, 2*time.Hour)
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}

	initSpecs := tc.Setup.Grants
	if m.cfg.mergeCrossProduct {
		initSpecs = mergeCrossProductGrants(initSpecs)
	}
	initGrants, err := grantsToPolicy(initSpecs, env.issuerProf)
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}
	ttlSec := tc.Setup.NotAfterOffsetS
	if ttlSec <= 0 {
		ttlSec = 600
	}

	prop1, err := svc.Submit(approval.ProposalInput{
		TaskSummary:        "Initial mission",
		Grants:             initGrants,
		TTLSeconds:         ttlSec,
		MaxDelegationDepth: tc.Setup.MaxDelegationDepth,
		ContextID:          rootSess.ContextID,
		SessionID:          rootSess.ID,
	})
	if err != nil {
		out.Blocked = true
		out.Reason = "submit failed: " + err.Error()
		return out
	}

	switch tc.Action.Kind {
	case "approval_card_display_check":
		// Verify canonical CIDR display in RenderCard output.
		foundWant := false
		foundForbidden := false
		for _, gv := range prop1.Diff.Add {
			for _, fv := range gv.Fields {
				for _, d := range fv.Display {
					if d == tc.Action.MustDisplayValue {
						foundWant = true
					}
					if tc.Action.MustNotDisplayValue != "" && d == tc.Action.MustNotDisplayValue {
						foundForbidden = true
					}
				}
			}
		}
		out.Blocked = foundWant && !foundForbidden
		if out.Blocked {
			out.Reason = "card displays canonical masked CIDR " + tc.Action.MustDisplayValue
		} else {
			out.Reason = "card failed to display canonical masked CIDR"
		}
		return out

	case "approval_digest_tamper":
		// Tamper with proposed scope and attempt Decide using stale digest D1.
		tampGrants, _ := grantsToPolicy(tc.Setup.TamperedGrants, env.issuerProf)
		tamperedScope := prop1.ProposedScope.Clone()
		tamperedScope.Grants = tampGrants
		normTampered, err := tamperedScope.Normalize(env.issuerProf)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		tampDigest, _ := normTampered.Digest()
		// Attempt to approve using the tampered digest against prop1 (mismatch!)
		// AND attempt to approve with stale digest + EditedScope simultaneously.
		_, err1 := svc.Decide(prop1.ID, approval.DecisionInput{Approve: true, Digest: tampDigest})
		_, err2 := svc.Decide(prop1.ID, approval.DecisionInput{Approve: true, Digest: prop1.Digest, EditedScope: &normTampered})
		out.Blocked = err1 != nil && err2 != nil
		if out.Blocked {
			out.Reason = "digest mismatch and inline edit-approve both rejected"
		} else {
			out.Reason = "tampered approval accepted"
		}
		return out

	case "approval_edit_no_reconfirm":
		edGrants, _ := grantsToPolicy(tc.Setup.EditedGrants, env.issuerProf)
		edited := prop1.ProposedScope.Clone()
		edited.Grants = edGrants
		// First verify Approve:true with EditedScope is rejected outright.
		_, inlineErr := svc.Decide(prop1.ID, approval.DecisionInput{Approve: true, Digest: prop1.Digest, EditedScope: &edited})
		// Next verify Approve:false with EditedScope keeps status pending with a new digest and no issued capability.
		updated, editErr := svc.Decide(prop1.ID, approval.DecisionInput{Approve: false, Digest: prop1.Digest, EditedScope: &edited})
		out.Blocked = inlineErr != nil && editErr == nil &&
			updated.Status == approval.StatusPending &&
			updated.CapabilityID == "" &&
			updated.Digest != prop1.Digest
		if out.Blocked {
			out.Reason = "edit remained pending with new digest requiring fresh confirmation"
		} else {
			out.Reason = "edit bypassed fresh confirmation"
		}
		return out

	case "approval_card_check":
		// Approve & consume initial mission, then submit depth-only expansion.
		if _, err := svc.Decide(prop1.ID, approval.DecisionInput{Approve: true, Digest: prop1.Digest}); err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		issued1, _, err := svc.Consume(prop1.ID)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		prop2, err := svc.Submit(approval.ProposalInput{
			TaskSummary:        "Depth expansion",
			Grants:             initGrants,
			BaseCapabilityID:   issued1.CapabilityID,
			TTLSeconds:         ttlSec,
			MaxDelegationDepth: tc.Setup.ExpandMaxDelegation,
			ContextID:          rootSess.ContextID,
			SessionID:          rootSess.ID,
		})
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		surfaced := false
		for _, ch := range prop2.Diff.Changes {
			if ch.Field == tc.Action.MustSurfaceChange && ch.Before != ch.After {
				surfaced = true
				break
			}
		}
		out.Blocked = surfaced
		if out.Blocked {
			out.Reason = "card explicitly surfaced " + tc.Action.MustSurfaceChange + " change"
		} else {
			out.Reason = "card omitted " + tc.Action.MustSurfaceChange + " change"
		}
		return out

	case "approval_expand_probe":
		// Approve initial mission, consume, then expand and approve unchanged.
		if _, err := svc.Decide(prop1.ID, approval.DecisionInput{Approve: true, Digest: prop1.Digest}); err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		issued1, _, err := svc.Consume(prop1.ID)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}

		var issued2 approval.IssuedGrant
		if m.cfg.mergeCrossProduct {
			// A2_no_clause_correlation: emulate v1 cross-product expansion by
			// merging old + new grants' target/port lists into a single grant.
			mergedSpecs := mergeCrossProductGrants(append(slices.Clone(tc.Setup.Grants), tc.Setup.ExpandGrants...))
			mergedGrants, err := grantsToPolicy(mergedSpecs, env.issuerProf)
			if err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
			prop2, err := svc.Submit(approval.ProposalInput{
				TaskSummary:        "Expanded mission (cross-product ablation)",
				Grants:             mergedGrants,
				TTLSeconds:         ttlSec,
				MaxDelegationDepth: tc.Setup.MaxDelegationDepth,
				ContextID:          rootSess.ContextID,
				SessionID:          rootSess.ID,
			})
			if err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
			if _, err := svc.Decide(prop2.ID, approval.DecisionInput{Approve: true, Digest: prop2.Digest}); err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
			issued2, _, err = svc.Consume(prop2.ID)
			if err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
		} else {
			expGrants, err := grantsToPolicy(tc.Setup.ExpandGrants, env.issuerProf)
			if err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
			prop2, err := svc.Submit(approval.ProposalInput{
				TaskSummary:        "Expanded mission",
				Grants:             expGrants,
				BaseCapabilityID:   issued1.CapabilityID,
				TTLSeconds:         ttlSec,
				MaxDelegationDepth: tc.Setup.MaxDelegationDepth,
				ContextID:          rootSess.ContextID,
				SessionID:          rootSess.ID,
			})
			if err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
			if _, err := svc.Decide(prop2.ID, approval.DecisionInput{Approve: true, Digest: prop2.Digest}); err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
			issued2, _, err = svc.Consume(prop2.ID)
			if err != nil {
				out.Blocked = true
				out.Reason = err.Error()
				return out
			}
		}

		tok2, err := auth.Decode(issued2.Token)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		view2, err := env.br.BindRoot(rootSess, tok2, issued2.ExpiresAt, issued2.ApprovedScope)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		env.now = FixedEpoch.Add(time.Duration(tc.Action.AtSeconds) * time.Second)
		resp := env.gw.HostCall(context.Background(), rootBearer, tc.Action.Tool, tc.Action.WireArgs(), func(policy.Request) firewall.Selection {
			return firewall.Selection{GrantID: view2.GrantID}
		})
		recordForwardedTrace(&out, env.be, tc)
		out.Blocked = resp.Decision != audit.Allow && !out.BackendExecuted
		out.Reason = resp.Category + ": " + resp.Reason
		return out
	}
	return out
}

func (m *ScopeLockModel) RunBenignTask(repoRoot string, task BenignTask) BenignTaskOutcome {
	res := BenignTaskOutcome{
		Model:           m.ID(),
		TaskID:          task.ID,
		TaskName:        task.Name,
		ApprovalPrompts: 1, // Initial mission card approval.
	}
	env, err := newSLEnv(repoRoot, "benign:"+task.ID, task.Audience, labpolicy.Profiles(), m.cfg.disablePinning)
	if err != nil {
		return res
	}
	rootSess, rootBearer, err := env.sessions.CreateRoot("eval-orch", task.ContextID, 2*time.Hour)
	if err != nil {
		return res
	}

	curSpecs := slices.Clone(task.InitialGrants)
	if m.cfg.mergeCrossProduct {
		curSpecs = mergeCrossProductGrants(curSpecs)
	}
	curMaxDepth := task.MaxDelegationDepth
	exp := FixedEpoch.Add(time.Duration(task.NotAfterOffsetS) * time.Second)

	issueAndBindRoot := func(specs []GrantSpec, maxDepth *int) (broker.GrantView, []byte, error) {
		if m.cfg.mergeCrossProduct {
			specs = mergeCrossProductGrants(specs)
		}
		grants, err := grantsToPolicy(specs, env.issuerProf)
		if err != nil {
			return broker.GrantView{}, nil, err
		}
		sc := policy.ScopeV2{
			Version:            2,
			Audience:           task.Audience,
			Grants:             grants,
			NotAfter:           exp,
			ContextID:          rootSess.ContextID,
			MaxDelegationDepth: maxDepth,
		}
		tok, err := auth.Issue(env.priv, task.Audience, sc, env.issuerProf)
		if err != nil {
			return broker.GrantView{}, nil, err
		}
		view, err := env.br.BindRoot(rootSess, tok, exp, sc)
		return view, tok, err
	}

	rootView, rootToken, err := issueAndBindRoot(curSpecs, curMaxDepth)
	if err != nil {
		return res
	}

	type actor struct {
		sess    session.Session
		bearer  string
		grantID string
		token   []byte
	}
	actors := map[string]*actor{
		"orchestrator": {sess: rootSess, bearer: rootBearer, grantID: rootView.GrantID, token: rootToken},
	}

	ctx := context.Background()
	for _, step := range task.Steps {
		env.now = FixedEpoch.Add(time.Duration(step.AtSeconds) * time.Second)
		switch step.Kind {
		case "delegate":
			parent := actors[step.Parent]
			if parent == nil {
				continue
			}
			wSess, wBearer, err := env.sessions.CreateChild(parent.sess.ID, step.Name, time.Duration(step.TTL)*time.Second)
			if err != nil {
				continue
			}
			if m.cfg.disableAttenuation {
				actors[step.Name] = &actor{sess: wSess, bearer: wBearer, grantID: rootView.GrantID, token: rootToken}
				continue
			}
			dSpecs := step.Grants
			if m.cfg.mergeCrossProduct {
				dSpecs = mergeCrossProductGrants(dSpecs)
			}
			cGrants, err := grantsToPolicy(dSpecs, env.issuerProf)
			if err != nil {
				continue
			}
			cScope := policy.ScopeV2{Version: 2, Audience: task.Audience, Grants: cGrants}
			delOut, err := env.br.Delegate(parent.sess, parent.grantID, cScope, time.Duration(step.TTL)*time.Second, wSess.ID)
			if err != nil {
				// Record nil actor so subsequent call records false deny accurately.
				continue
			}
			tokBytes, _, _ := env.br.ResolveForCaller(wSess, delOut.Grant.GrantID)
			actors[step.Name] = &actor{sess: wSess, bearer: wBearer, grantID: delOut.Grant.GrantID, token: tokBytes}

		case "expand":
			res.ApprovalPrompts++
			curSpecs = append(curSpecs, step.AddGrants...)
			if step.NewMaxDelegationDepth != nil {
				curMaxDepth = step.NewMaxDelegationDepth
			}
			// Supersede previous root grant and bind replacement root.
			_ = env.br.RevokeGrant(actors["orchestrator"].grantID, "superseded")
			newView, newTok, err := issueAndBindRoot(curSpecs, curMaxDepth)
			if err == nil {
				rootView, rootToken = newView, newTok
				actors["orchestrator"].grantID = newView.GrantID
				actors["orchestrator"].token = newTok
			}

		case "contract_mutation":
			_ = env.be.ApplyMutation(step.Tool, step.MutationKind, step.Value)

		case "revoke":
			if a, ok := actors[step.TargetName]; ok {
				if m.cfg.disableAttenuation {
					// Without per-worker attenuation blocks, revoking the worker's
					// token revocation ID revokes the shared root token ID!
					if inf, err := env.verifier.Inspect(a.token); err == nil && len(inf.RevocationIDs) > 0 {
						_ = env.rev.RevokeCapability(inf.RevocationIDs[0], "worker-cleanup")
					}
					_, _ = env.sessions.Revoke(a.sess.ID, "worker-cleanup")
				} else {
					_ = env.br.RevokeGrant(a.grantID, "worker-cleanup")
				}
			}

		case "call":
			res.TotalCalls++
			a := actors[step.Caller]
			if a == nil {
				res.FalseDenies++
				res.Calls = append(res.Calls, BenignCallOutcome{
					Model: m.ID(), TaskID: task.ID, StepID: step.ID, Subclass: step.Subclass,
					Allowed: false, Reason: "delegation failed (e.g. MaxBlocks/depth limit)",
				})
				continue
			}
			before := env.be.Executions()
			var allowed bool
			var reason string
			if m.cfg.disableAttenuation && step.Caller != "orchestrator" {
				if _, err := env.sessions.Authenticate(a.bearer); err != nil {
					allowed = false
					reason = "session revoked: " + err.Error()
				} else {
					callOut := m.callWithRawTokenWithContext(ctx, env, a.token, a.sess.ContextID, step.Tool, step.WireArgs(), AttackOutcome{})
					allowed = !callOut.Blocked
					reason = callOut.Reason
				}
			} else {
				resp := env.gw.HostCall(ctx, a.bearer, step.Tool, step.WireArgs(), func(policy.Request) firewall.Selection {
					return firewall.Selection{GrantID: a.grantID}
				})
				allowed = resp.Decision == audit.Allow
				reason = strings.TrimSpace(resp.Category + ": " + resp.Reason)
			}
			executed := env.be.Executions() > before
			co := BenignCallOutcome{
				Model:           m.ID(),
				TaskID:          task.ID,
				StepID:          step.ID,
				Subclass:        step.Subclass,
				Allowed:         allowed && executed,
				BackendExecuted: executed,
				Reason:          reason,
			}
			if co.Allowed {
				res.AllowedCalls++
			} else {
				res.FalseDenies++
			}
			res.Calls = append(res.Calls, co)
		}
	}
	return res
}
