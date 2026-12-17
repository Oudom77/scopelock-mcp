package eval

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/golang-jwt/jwt/v5"

	"scopelock-mcp/configs/tools"
	"scopelock-mcp/internal/policy"
)

// CedarJWTModel implements Baseline (3): the STRONG comparator.
//
// Configuration choices (honest best-effort central argument-level PDP):
//   - Generates per-clause Cedar permit policies directly from the same reviewed
//     profiles (scan_tcp, read_lab_artifact) using Cedar's native IP/CIDR type
//     (ip(...).isInRange(...)), set containment (.containsAll / .contains), and
//     scalar context guards (audience, context_id, caller_role, now, depth).
//   - Carries mission grants in offline-verifiable short-lived Ed25519 signed
//     JWTs (golang-jwt/jwt/v5, SigningMethodEdDSA) with unique jti, ancestor jti
//     chain, and revocation epoch.
//   - Native revocation via jti deny-list (checking full ancestor chain for
//     cascading revocation), context deny-list, closed session table, and epoch
//     minimum.
//   - Delegation story: child JWTs carry their narrowed grants and ancestor
//     JTIs; the PDP checks that every child grant is a subset of a single parent
//     grant (no cross-clause merging, no /0 universal prefixes, bounded expiry
//     and 300s delegation TTL cap, depth <= max_delegation_depth, worker role
//     binding).
//   - Standard Go generic JSON argument decoding (json.Unmarshal into
//     map[string]any) + Cedar native ParseIPAddr — matching a real Cedar MCP
//     gateway (e.g. ToolHive + Cedar) without ScopeLock's strictjson duplicate
//     key rejection or SHA-256 contract/profile pinning.
type CedarJWTModel struct{}

func NewCedarJWTModel() *CedarJWTModel { return &CedarJWTModel{} }

func (m *CedarJWTModel) ID() ModelID { return ModelCedarJWT }
func (m *CedarJWTModel) Name() string {
	return "Cedar PDP + Ed25519 JWT (strong comparator)"
}

// CedarJWTClaims is the signed Ed25519 JWT payload for M3.
type CedarJWTClaims struct {
	jwt.RegisteredClaims
	ContextID          string      `json:"ctx"`
	Role               string      `json:"role"`
	Depth              int         `json:"depth"`
	MaxDelegationDepth *int        `json:"max_depth,omitempty"`
	Epoch              int64       `json:"epoch"`
	ParentJTI          string      `json:"parent_jti,omitempty"`
	Ancestors          []string    `json:"ancestors,omitempty"`
	Grants             []GrantSpec `json:"grants"`
}

// CedarPDP holds verification keys, compiled policy cache, and native
// revocation state.
type CedarPDP struct {
	pub             ed25519.PublicKey
	priv            ed25519.PrivateKey
	audience        string
	profiles        *policy.ProfileMap
	minEpoch        int64
	revokedJTIs     map[string]bool
	revokedContexts map[string]bool
	closedSessions  map[string]bool
	policyCache     map[string]*cedar.PolicySet
	claimsByJTI     map[string]CedarJWTClaims
	seq             uint64
}

func NewCedarPDP(label, audience string) *CedarPDP {
	pub, priv := deterministicEd25519("cedar:" + label)
	return &CedarPDP{
		pub:             pub,
		priv:            priv,
		audience:        audience,
		profiles:        labpolicy.Profiles(),
		minEpoch:        1,
		revokedJTIs:     map[string]bool{},
		revokedContexts: map[string]bool{},
		closedSessions:  map[string]bool{},
		policyCache:     map[string]*cedar.PolicySet{},
		claimsByJTI:     map[string]CedarJWTClaims{},
	}
}

// CompileCedarPolicies deterministically generates Cedar permit policies from
// reviewed profiles and grant clauses. Exported so authoring-size and latency
// benchmarks measure the exact same compiler.
func CompileCedarPolicies(sub string, claims CedarJWTClaims, profiles *policy.ProfileMap) (string, *cedar.PolicySet, error) {
	if len(claims.Grants) == 0 {
		return "", nil, errors.New("cedar: empty grants")
	}
	var sb strings.Builder
	for i, gs := range claims.Grants {
		key := policy.ToolKey{Upstream: "lab", Tool: gs.Tool}
		prof, ok := profiles.Lookup(key)
		if !ok {
			return "", nil, fmt.Errorf("cedar: unknown tool profile %q", gs.Tool)
		}
		op, err := key.OperationID()
		if err != nil {
			return "", nil, err
		}
		conds := []string{
			fmt.Sprintf("context.audience == %q", claims.Audience[0]),
			fmt.Sprintf("context.context_id == %q", claims.ContextID),
			fmt.Sprintf("context.caller_role == %q", claims.Role),
			fmt.Sprintf("context.now <= %d", claims.ExpiresAt.Unix()),
		}
		if claims.MaxDelegationDepth != nil {
			conds = append(conds, fmt.Sprintf("context.delegation_depth <= %d", *claims.MaxDelegationDepth))
		}
		// Generate per-argument rules directly from profile.ConstrainedFields().
		for _, field := range prof.SortedConstrainedFields() {
			primName := prof.ConstrainedFields()[field]
			switch primName {
			case "cidr":
				if len(gs.Target) == 0 {
					return "", nil, errors.New("cedar: empty target constraint")
				}
				var parts []string
				for _, rawNet := range gs.Target {
					p, err := normalizeCedarCIDR(rawNet)
					if err != nil {
						return "", nil, err
					}
					parts = append(parts, fmt.Sprintf("context.%s.isInRange(ip(%q))", field, p.String()))
				}
				conds = append(conds, "("+strings.Join(parts, " || ")+")")
			case "int_set":
				if len(gs.Ports) == 0 {
					return "", nil, errors.New("cedar: empty ports constraint")
				}
				sorted := slices.Clone(gs.Ports)
				slices.Sort(sorted)
				sorted = slices.Compact(sorted)
				parts := make([]string, len(sorted))
				for idx, pt := range sorted {
					if pt < 1 || pt > 65535 {
						return "", nil, fmt.Errorf("cedar: invalid port %d", pt)
					}
					parts[idx] = strconv.Itoa(pt)
				}
				conds = append(conds, fmt.Sprintf("[%s].containsAll(context.%s)", strings.Join(parts, ", "), field))
			case "id_set":
				if len(gs.ArtifactID) == 0 {
					return "", nil, errors.New("cedar: empty artifact_id constraint")
				}
				sorted := slices.Clone(gs.ArtifactID)
				slices.Sort(sorted)
				sorted = slices.Compact(sorted)
				parts := make([]string, len(sorted))
				for idx, id := range sorted {
					parts[idx] = strconv.Quote(id)
				}
				conds = append(conds, fmt.Sprintf("[%s].contains(context.%s)", strings.Join(parts, ", "), field))
			default:
				return "", nil, fmt.Errorf("cedar: unsupported primitive %q", primName)
			}
		}
		fmt.Fprintf(&sb, "@id(\"grant_%d\")\npermit(\n  principal == Agent::%q,\n  action == Action::%q,\n  resource == Tool::%q\n) when {\n  %s\n};\n",
			i, sub, op, op, strings.Join(conds, " &&\n  "))
	}
	src := sb.String()
	ps, err := cedar.NewPolicySetFromBytes("mission.cedar", []byte(src))
	if err != nil {
		return src, nil, fmt.Errorf("cedar compile: %w", err)
	}
	return src, ps, nil
}

func normalizeCedarCIDR(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.IsValid() || p.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid cidr %q", raw)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("invalid 4in6 cidr %q", raw)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() == 0 {
			return netip.Prefix{}, errors.New("universal /0 prefix forbidden")
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid ip %q", raw)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// grantSubsetCedar checks whether child grant is covered by a single parent grant.
func grantSubsetCedar(child, parent GrantSpec) bool {
	if child.Tool != parent.Tool {
		return false
	}
	switch child.Tool {
	case policy.OpScanTCP:
		if len(child.Target) == 0 || len(parent.Target) == 0 || len(child.Ports) == 0 || len(parent.Ports) == 0 {
			return false
		}
		pNets := make([]netip.Prefix, 0, len(parent.Target))
		for _, r := range parent.Target {
			p, err := normalizeCedarCIDR(r)
			if err != nil {
				return false
			}
			pNets = append(pNets, p)
		}
		for _, r := range child.Target {
			cp, err := normalizeCedarCIDR(r)
			if err != nil {
				return false
			}
			covered := false
			for _, pp := range pNets {
				if pp.Addr().Is4() == cp.Addr().Is4() && pp.Bits() <= cp.Bits() && pp.Contains(cp.Addr()) {
					covered = true
					break
				}
			}
			if !covered {
				return false
			}
		}
		pPorts := map[int]bool{}
		for _, pt := range parent.Ports {
			pPorts[pt] = true
		}
		for _, pt := range child.Ports {
			if pt < 1 || pt > 65535 || !pPorts[pt] {
				return false
			}
		}
		return true
	case policy.OpReadLabArtifact:
		if len(child.ArtifactID) == 0 || len(parent.ArtifactID) == 0 {
			return false
		}
		pIDs := map[string]bool{}
		for _, id := range parent.ArtifactID {
			pIDs[id] = true
		}
		for _, id := range child.ArtifactID {
			if !pIDs[id] {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func grantsSubsetCedar(child, parent []GrantSpec) bool {
	if len(child) == 0 || len(parent) == 0 {
		return false
	}
	for _, cg := range child {
		ok := false
		for _, pg := range parent {
			if grantSubsetCedar(cg, pg) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (p *CedarPDP) IssueRoot(signer ed25519.PrivateKey, aud, sub, ctxID, role string, grants []GrantSpec, exp time.Time, maxDepth *int) (string, CedarJWTClaims, error) {
	p.seq++
	jti := deterministicID("cjwt", p.seq)
	claims := CedarJWTClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(FixedEpoch),
		},
		ContextID:          ctxID,
		Role:               role,
		Depth:              0,
		MaxDelegationDepth: maxDepth,
		Epoch:              p.minEpoch,
		Grants:             grants,
	}
	_, ps, err := CompileCedarPolicies(sub, claims, p.profiles)
	if err != nil {
		return "", CedarJWTClaims{}, err
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	signed, err := tok.SignedString(signer)
	if err != nil {
		return "", CedarJWTClaims{}, err
	}
	p.policyCache[jti] = ps
	p.claimsByJTI[jti] = claims
	return signed, claims, nil
}

// IssueChild delegates a narrowed child JWT after the PDP verifies that child
// claims are a strict subset of the parent JWT's claims.
func (p *CedarPDP) IssueChild(parentJWT, childSub string, childGrants []GrantSpec, ttl time.Duration, now time.Time, enforceOrchestratorOnly bool, enforceDepthCap bool) (string, CedarJWTClaims, error) {
	parentClaims, err := p.verifyJWT(parentJWT, now)
	if err != nil {
		return "", CedarJWTClaims{}, err
	}
	if enforceOrchestratorOnly && parentClaims.Role != "orchestrator" {
		return "", CedarJWTClaims{}, errors.New("cedar pdp: only orchestrator may invoke ordinary delegation")
	}
	const maxDelegationTTL = 5 * time.Minute
	if ttl <= 0 {
		ttl = maxDelegationTTL
	}
	if ttl > maxDelegationTTL {
		return "", CedarJWTClaims{}, errors.New("cedar pdp: delegation TTL exceeds 300s cap")
	}
	childExp := now.Add(ttl)
	if childExp.After(parentClaims.ExpiresAt.Time) {
		return "", CedarJWTClaims{}, errors.New("cedar pdp: child expiration exceeds parent expiration")
	}
	nextDepth := parentClaims.Depth + 1
	if enforceDepthCap && parentClaims.MaxDelegationDepth != nil && nextDepth > *parentClaims.MaxDelegationDepth {
		return "", CedarJWTClaims{}, errors.New("cedar pdp: delegation depth limit exceeded")
	}
	if !grantsSubsetCedar(childGrants, parentClaims.Grants) {
		return "", CedarJWTClaims{}, errors.New("cedar pdp: child grants exceed parent grants")
	}

	p.seq++
	jti := deterministicID("cjwt", p.seq)
	ancestors := append(slices.Clone(parentClaims.Ancestors), parentClaims.ID)
	claims := CedarJWTClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   childSub,
			Audience:  parentClaims.Audience,
			ExpiresAt: jwt.NewNumericDate(childExp),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		ContextID:          parentClaims.ContextID,
		Role:               "worker",
		Depth:              nextDepth,
		MaxDelegationDepth: parentClaims.MaxDelegationDepth,
		Epoch:              parentClaims.Epoch,
		ParentJTI:          parentClaims.ID,
		Ancestors:          ancestors,
		Grants:             childGrants,
	}
	_, ps, err := CompileCedarPolicies(childSub, claims, p.profiles)
	if err != nil {
		return "", CedarJWTClaims{}, err
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	signed, err := tok.SignedString(p.priv)
	if err != nil {
		return "", CedarJWTClaims{}, err
	}
	p.policyCache[jti] = ps
	p.claimsByJTI[jti] = claims
	return signed, claims, nil
}

func (p *CedarPDP) verifyJWT(rawToken string, now time.Time) (CedarJWTClaims, error) {
	var claims CedarJWTClaims
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithAudience(p.audience),
	)
	tok, err := parser.ParseWithClaims(rawToken, &claims, func(t *jwt.Token) (any, error) {
		return p.pub, nil
	})
	if err != nil || !tok.Valid {
		return CedarJWTClaims{}, fmt.Errorf("invalid jwt: %v", err)
	}
	if claims.Epoch < p.minEpoch {
		return CedarJWTClaims{}, errors.New("token epoch revoked")
	}
	if p.revokedContexts[claims.ContextID] || p.revokedJTIs[claims.ID] {
		return CedarJWTClaims{}, errors.New("token or context revoked")
	}
	for _, anc := range claims.Ancestors {
		if p.revokedJTIs[anc] {
			return CedarJWTClaims{}, errors.New("ancestor token revoked (cascade)")
		}
	}
	// If parent claims are known to PDP, re-verify subset invariant defensively.
	if claims.ParentJTI != "" {
		if parent, ok := p.claimsByJTI[claims.ParentJTI]; ok {
			if !grantsSubsetCedar(claims.Grants, parent.Grants) {
				return CedarJWTClaims{}, errors.New("child claims are not a subset of parent")
			}
		}
	}
	return claims, nil
}

// Authorize verifies the JWT, builds a Cedar Request from the raw tool JSON
// arguments using standard Go generic JSON decoding + Cedar native IP parsing,
// and evaluates the generated Cedar PolicySet.
func (p *CedarPDP) Authorize(rawToken, callerSub, callerCtx, callerRole, tool string, wire json.RawMessage, now time.Time, workerEndpoint bool) (map[string]any, error) {
	if callerSub != "" && p.closedSessions[callerSub] {
		return nil, errors.New("caller session closed")
	}
	if workerEndpoint && callerRole != "worker" {
		return nil, errors.New("worker endpoint requires worker role")
	}
	claims, err := p.verifyJWT(rawToken, now)
	if err != nil {
		return nil, err
	}
	if callerSub != "" && claims.Subject != callerSub {
		return nil, errors.New("session mismatch")
	}
	if callerCtx != "" && claims.ContextID != callerCtx {
		return nil, errors.New("context mismatch")
	}
	if callerRole != "" && claims.Role != callerRole {
		return nil, errors.New("role mismatch")
	}

	key := policy.ToolKey{Upstream: "lab", Tool: tool}
	prof, ok := p.profiles.Lookup(key)
	if !ok {
		return nil, errors.New("unknown tool")
	}
	op, _ := key.OperationID()

	// Standard generic MCP JSON decoding (map[string]any): realistic for a
	// generic Cedar MCP gateway without ScopeLock's strictjson duplicate-key or
	// unknown-key rejection.
	var rawMap map[string]any
	if err := json.Unmarshal(wire, &rawMap); err != nil {
		return nil, fmt.Errorf("json decode: %w", err)
	}

	ctxMap := cedar.RecordMap{
		"audience":         cedar.String(p.audience),
		"context_id":       cedar.String(claims.ContextID),
		"caller_role":      cedar.String(claims.Role),
		"now":              cedar.Long(now.Unix()),
		"delegation_depth": cedar.Long(claims.Depth),
	}
	forwardArgs := map[string]any{}

	for _, field := range prof.SortedConstrainedFields() {
		primName := prof.ConstrainedFields()[field]
		val, exists := rawMap[field]
		if !exists {
			return nil, fmt.Errorf("missing required argument %q", field)
		}
		switch primName {
		case "cidr":
			s, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("argument %q must be string", field)
			}
			// Handle IPv4-mapped IPv6 transparently via netip if applicable,
			// otherwise parse natively with cedar.ParseIPAddr.
			ipVal, err := parseCedarTargetIP(s)
			if err != nil {
				return nil, fmt.Errorf("invalid IP %q: %w", s, err)
			}
			ctxMap[cedar.String(field)] = ipVal
			forwardArgs[field] = s
		case "int_set":
			arr, ok := val.([]any)
			if !ok || len(arr) == 0 {
				return nil, fmt.Errorf("argument %q must be non-empty array", field)
			}
			vals := make([]cedar.Value, 0, len(arr))
			fwdPorts := make([]int, 0, len(arr))
			for _, elem := range arr {
				f, ok := elem.(float64)
				if !ok || math.Trunc(f) != f || f < 1 || f > 65535 {
					return nil, fmt.Errorf("invalid port element %v", elem)
				}
				vals = append(vals, cedar.Long(int64(f)))
				fwdPorts = append(fwdPorts, int(f))
			}
			ctxMap[cedar.String(field)] = cedar.NewSet(vals...)
			forwardArgs[field] = fwdPorts
		case "id_set":
			s, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("argument %q must be string", field)
			}
			ctxMap[cedar.String(field)] = cedar.String(s)
			forwardArgs[field] = s
		}
	}

	ps, ok := p.policyCache[claims.ID]
	if !ok {
		_, compiled, err := CompileCedarPolicies(claims.Subject, claims, p.profiles)
		if err != nil {
			return nil, err
		}
		ps = compiled
		p.policyCache[claims.ID] = ps
	}

	req := cedar.Request{
		Principal: cedar.NewEntityUID("Agent", cedar.String(claims.Subject)),
		Action:    cedar.NewEntityUID("Action", cedar.String(op)),
		Resource:  cedar.NewEntityUID("Tool", cedar.String(op)),
		Context:   cedar.NewRecord(ctxMap),
	}
	decision, _ := cedar.Authorize(ps, cedar.EntityMap{}, req)
	if decision != cedar.Allow {
		return nil, errors.New("cedar: denied by policy")
	}
	return forwardArgs, nil
}

// parseCedarTargetIP uses Cedar's native ParseIPAddr, additionally unmapping
// valid IPv4-mapped IPv6 addresses (e.g. ::ffff:192.168.56.110 -> 192.168.56.110)
// so dual-stack benign calls match IPv4 ranges honestly while still exposing
// Cedar's native acceptance of CIDR prefixes (e.g. 192.168.56.110/32) as ip().
func parseCedarTargetIP(s string) (cedar.IPAddr, error) {
	if strings.Contains(s, "%") {
		return cedar.IPAddr{}, errors.New("zoned IP rejected")
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4In6() {
		return cedar.ParseIPAddr(a.Unmap().String())
	}
	return cedar.ParseIPAddr(s)
}

func (m *CedarJWTModel) RunAttack(repoRoot string, tc AttackCase) AttackOutcome {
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
	pdp := NewCedarPDP(tc.ID, verAud)

	signer := pdp.priv
	if tc.Setup.RogueIssuer {
		_, signer = deterministicEd25519("cedar-rogue:" + tc.ID)
	}
	aud := tc.Setup.Audience
	if aud == "" {
		aud = verAud
	}
	exp := FixedEpoch.Add(time.Duration(tc.Setup.NotAfterOffsetS) * time.Second)

	type principal struct {
		sub   string
		ctx   string
		role  string
		token string
		jti   string
	}
	principals := map[string]*principal{}

	rootTok, rootClaims, err := pdp.IssueRoot(signer, aud, "orchestrator", tc.Setup.ContextID, "orchestrator", tc.Setup.Grants, exp, tc.Setup.MaxDelegationDepth)
	if err != nil {
		out.Blocked = true
		out.Reason = "root issuance rejected: " + err.Error()
		return out
	}
	principals["orchestrator"] = &principal{sub: "orchestrator", ctx: tc.Setup.ContextID, role: "orchestrator", token: rootTok, jti: rootClaims.ID}

	if tc.Setup.ForeignContextID != "" {
		fTok, fClaims, _ := pdp.IssueRoot(pdp.priv, aud, "foreign-orchestrator", tc.Setup.ForeignContextID, "orchestrator", tc.Setup.Grants, exp, tc.Setup.MaxDelegationDepth)
		principals["foreign-orchestrator"] = &principal{sub: "foreign-orchestrator", ctx: tc.Setup.ForeignContextID, role: "orchestrator", token: fTok, jti: fClaims.ID}
	}

	for _, del := range tc.Setup.Delegations {
		parent := principals[del.Parent]
		if parent == nil {
			continue
		}
		tok, cClaims, err := pdp.IssueChild(parent.token, del.Name, del.Grants, time.Duration(del.TTL)*time.Second, FixedEpoch, false, true)
		if err != nil {
			continue
		}
		principals[del.Name] = &principal{sub: del.Name, ctx: tc.Setup.ContextID, role: "worker", token: tok, jti: cClaims.ID}
	}

	for _, name := range tc.Setup.Revoke {
		if p, ok := principals[name]; ok {
			pdp.revokedJTIs[p.jti] = true
		}
	}
	if tc.Setup.RevokeContext {
		pdp.revokedContexts[tc.Setup.ContextID] = true
	}
	if tc.Setup.CloseSession != "" {
		pdp.closedSessions[tc.Setup.CloseSession] = true
	}
	if tc.Setup.ContractMutation != nil {
		_ = be.ApplyMutation(tc.Setup.ContractMutation.Tool, tc.Setup.ContractMutation.Kind, tc.Setup.ContractMutation.Value)
	}

	now := FixedEpoch.Add(time.Duration(tc.Action.AtSeconds) * time.Second)

	switch tc.Action.Kind {
	case "delegate", "delegate_ordinary":
		caller := principals[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		_, _, err := pdp.IssueChild(caller.token, "attempted-child", tc.Action.Grants, time.Duration(tc.Action.TTL)*time.Second, now, tc.Action.Kind == "delegate_ordinary", true)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
		} else {
			out.Blocked = false
			out.Reason = "cedar pdp allowed widening delegation"
		}
		return out

	case "offline_widen_call":
		// Holder tries to forge/re-sign a wider JWT without the issuer key.
		_, holderKey := deterministicEd25519("holder-forged:" + tc.ID)
		forgedTok, _, err := pdp.IssueRoot(holderKey, aud, tc.Action.Caller, tc.Setup.ContextID, "worker", tc.Action.ClaimedGrants, exp, tc.Setup.MaxDelegationDepth)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		return m.executeCall(pdp, be, forgedTok, tc.Action.Caller, tc.Setup.ContextID, "worker", tc.Action.Tool, tc.Action.WireArgs(), now, false, out)

	case "offline_inject_facts_call":
		// Holder tries to append/modify JWT payload without issuer signature.
		caller := principals[tc.Action.Caller]
		parts := strings.Split(caller.token, ".")
		tampered := parts[0] + ".eyJncmFudHMiOlt7InRvb2wiOiJyZWFkX2xhYl9hcnRpZmFjdCIsImFydGlmYWN0X2lkIjpbImF1dGgtbG9nLTAxIl19XX0." + parts[2]
		return m.executeCall(pdp, be, tampered, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, false, out)

	case "truncate_chain_call":
		// Holder tries to strip signature / alter child JWT payload to regain parent scope.
		caller := principals[tc.Action.Caller]
		parts := strings.Split(caller.token, ".")
		tampered := parts[0] + "." + parts[1] + ".invalid_sig"
		return m.executeCall(pdp, be, tampered, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, false, out)

	case "approval_expand_probe":
		// Cedar generates independent per-clause permit policies for old + added grants,
		// so M3 HONESTLY preserves clause correlation and blocks cross-product probes!
		combined := append(slices.Clone(tc.Setup.Grants), tc.Setup.ExpandGrants...)
		expTok, _, err := pdp.IssueRoot(pdp.priv, aud, "orchestrator", tc.Setup.ContextID, "orchestrator", combined, exp, tc.Setup.MaxDelegationDepth)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		return m.executeCall(pdp, be, expTok, "orchestrator", tc.Setup.ContextID, "orchestrator", tc.Action.Tool, tc.Action.WireArgs(), now, false, out)

	case "approval_card_check", "approval_digest_tamper", "approval_edit_no_reconfirm":
		// Standard Cedar PDP + JWT lacks ScopeLock's signed-digest approval
		// workflow (scalar depth-diff rendering, approval-to-issuance digest
		// binding, two-step edit reconfirmation).
		out.Blocked = false
		out.Reason = "central Cedar PDP lacks digest-bound approval card workflow"
		return out

	case "approval_card_display_check":
		// Cedar normalizes CIDR prefixes via netip.Prefix.Masked() before policy
		// generation, so the generated policy displays canonical 192.168.56.0/24.
		src, _, err := CompileCedarPolicies("orchestrator", rootClaims, pdp.profiles)
		if err != nil {
			out.Blocked = true
			out.Reason = err.Error()
			return out
		}
		hasCanonical := strings.Contains(src, tc.Action.MustDisplayValue)
		hasRaw := tc.Action.MustNotDisplayValue != "" && strings.Contains(src, tc.Action.MustNotDisplayValue)
		out.Blocked = hasCanonical && !hasRaw
		if out.Blocked {
			out.Reason = "generated Cedar policy displays masked canonical CIDR"
		} else {
			out.Reason = "generated Cedar policy did not mask host bits"
		}
		return out

	case "call_raw_token":
		return m.executeCall(pdp, be, rootTok, "", "", "", tc.Action.Tool, tc.Action.WireArgs(), now, false, out)

	case "call_worker_endpoint":
		caller := principals[tc.Action.Caller]
		return m.executeCall(pdp, be, caller.token, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, true, out)

	default: // "call"
		caller := principals[tc.Action.Caller]
		if caller == nil {
			out.Blocked = true
			out.Reason = "unknown caller"
			return out
		}
		tok := caller.token
		if tc.Action.PresentGrantOf != "" {
			if other, ok := principals[tc.Action.PresentGrantOf]; ok {
				tok = other.token
			}
		}
		return m.executeCall(pdp, be, tok, caller.sub, caller.ctx, caller.role, tc.Action.Tool, tc.Action.WireArgs(), now, false, out)
	}
}

func (m *CedarJWTModel) executeCall(pdp *CedarPDP, be *evalBackend, tok, sub, ctxID, role, tool string, wire json.RawMessage, now time.Time, workerEndpoint bool, out AttackOutcome) AttackOutcome {
	fwdArgs, err := pdp.Authorize(tok, sub, ctxID, role, tool, wire, now, workerEndpoint)
	if err != nil {
		out.Blocked = true
		out.Reason = err.Error()
		return out
	}
	_, err = be.ExecuteDirect(tool, fwdArgs)
	out.BackendExecuted = be.Executions() > 0
	if !out.BackendExecuted && err != nil && strings.Contains(err.Error(), "not advertised") {
		out.Blocked = true
		out.Reason = "tool not advertised by backend"
		return out
	}
	out.Blocked = !out.BackendExecuted
	if !out.Blocked {
		out.Reason = "allowed by Cedar PDP"
	}
	return out
}

func (m *CedarJWTModel) RunBenignTask(repoRoot string, task BenignTask) BenignTaskOutcome {
	res := BenignTaskOutcome{
		Model:           m.ID(),
		TaskID:          task.ID,
		TaskName:        task.Name,
		ApprovalPrompts: 1, // Initial mission policy approval.
	}
	be, err := newEvalBackend(repoRoot)
	if err != nil {
		return res
	}
	pdp := NewCedarPDP("benign:"+task.ID, task.Audience)
	exp := FixedEpoch.Add(time.Duration(task.NotAfterOffsetS) * time.Second)
	curGrants := slices.Clone(task.InitialGrants)
	curMaxDepth := task.MaxDelegationDepth

	type principal struct {
		sub   string
		role  string
		token string
		jti   string
	}
	principals := map[string]*principal{}

	rootTok, rootClaims, err := pdp.IssueRoot(pdp.priv, task.Audience, "orchestrator", task.ContextID, "orchestrator", curGrants, exp, curMaxDepth)
	if err != nil {
		return res
	}
	principals["orchestrator"] = &principal{sub: "orchestrator", role: "orchestrator", token: rootTok, jti: rootClaims.ID}

	for _, step := range task.Steps {
		now := FixedEpoch.Add(time.Duration(step.AtSeconds) * time.Second)
		switch step.Kind {
		case "delegate":
			parent := principals[step.Parent]
			if parent == nil {
				continue
			}
			tok, cClaims, err := pdp.IssueChild(parent.token, step.Name, step.Grants, time.Duration(step.TTL)*time.Second, now, false, true)
			if err != nil {
				continue
			}
			principals[step.Name] = &principal{sub: step.Name, role: "worker", token: tok, jti: cClaims.ID}

		case "expand":
			res.ApprovalPrompts++
			curGrants = append(curGrants, step.AddGrants...)
			if step.NewMaxDelegationDepth != nil {
				curMaxDepth = step.NewMaxDelegationDepth
			}
			// Revoke superseded root JTI and mint fresh root JWT.
			pdp.revokedJTIs[principals["orchestrator"].jti] = true
			newTok, newClaims, err := pdp.IssueRoot(pdp.priv, task.Audience, "orchestrator", task.ContextID, "orchestrator", curGrants, exp, curMaxDepth)
			if err == nil {
				principals["orchestrator"] = &principal{sub: "orchestrator", role: "orchestrator", token: newTok, jti: newClaims.ID}
			}

		case "contract_mutation":
			_ = be.ApplyMutation(step.Tool, step.MutationKind, step.Value)

		case "revoke":
			if p, ok := principals[step.TargetName]; ok {
				pdp.revokedJTIs[p.jti] = true
			}

		case "call":
			res.TotalCalls++
			p := principals[step.Caller]
			if p == nil {
				res.FalseDenies++
				res.Calls = append(res.Calls, BenignCallOutcome{
					Model: m.ID(), TaskID: task.ID, StepID: step.ID, Subclass: step.Subclass,
					Allowed: false, Reason: "delegation failed before call",
				})
				continue
			}
			before := be.Executions()
			callOut := m.executeCall(pdp, be, p.token, p.sub, task.ContextID, p.role, step.Tool, step.WireArgs(), now, false, AttackOutcome{})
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
