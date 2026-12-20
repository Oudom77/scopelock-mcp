// Package bench measures production ScopeLock authorization outside transport and dispatch.
package bench

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/onboard"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/profile"
)

type decision struct {
	Label     string          `json:"label"`
	Agent     string          `json:"agent"`
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
	Allow     bool            `json:"allow"`
}

type missionInput struct {
	Reviews string                          `json:"reviews"`
	Catalog map[string]map[string]*mcp.Tool `json:"catalog"`
	Cases   []decision                      `json:"cases"`
}

type measurement struct {
	Runtime       string `json:"runtime"`
	Samples       int    `json:"samples"`
	MedianNS      int64  `json:"median_ns"`
	P95NS         int64  `json:"p95_ns"`
	RootRawBytes  int    `json:"root_raw_bytes"`
	RootWireBytes int    `json:"root_base64url_bytes"`
	WorkRawBytes  int    `json:"worker_raw_bytes"`
	WorkWireBytes int    `json:"worker_base64url_bytes"`
	Contacts      int    `json:"issuer_or_broker_contacts"`
	Offline       bool   `json:"attenuation_with_issuer_and_broker_absent"`
}

func benchmarkScope(b *testing.B, input missionInput, now time.Time) (*policy.ProfileMap, policy.ScopeV2) {
	b.Helper()
	depth := 2
	scope := policy.ScopeV2{
		Version: 2, ContextID: "cedar-comparison-mission", MaxDelegationDepth: &depth,
	}
	var profiles []*profile.Profile
	for _, upstream := range []string{"fs", "git", "kali", "fetch"} {
		review, err := onboard.LoadApproveFile(filepath.Join(input.Reviews, "approve-"+upstream+".json"))
		if err != nil {
			b.Fatal(err)
		}
		ttl, err := time.ParseDuration(review.TTL)
		if err != nil || ttl <= 0 || review.Audience == "" || review.Upstream != upstream {
			b.Fatalf("invalid benchmark review metadata for %s", upstream)
		}
		if scope.Audience == "" {
			scope.Audience, scope.NotAfter = review.Audience, now.Add(ttl)
		}
		if scope.Audience != review.Audience || !scope.NotAfter.Equal(now.Add(ttl)) {
			b.Fatal("review audiences and lifetimes must agree")
		}
		for name, approved := range review.Tools {
			prof, constraints, err := onboard.ValidateApprovedTool(upstream, name, approved, input.Catalog[upstream][name])
			if err != nil {
				b.Fatal(err)
			}
			digest, err := prof.Digest()
			if err != nil {
				b.Fatal(err)
			}
			profiles = append(profiles, prof)
			scope.Grants = append(scope.Grants, policy.Grant{
				Tool: policy.ToolKey{Upstream: upstream, Tool: name}, Contract: prof.Contract,
				Profile: digest, Constraints: constraints,
			})
		}
	}
	profileMap, err := policy.NewProfileMap(profiles...)
	if err != nil {
		b.Fatal(err)
	}
	return profileMap, scope
}

func benchmarkRequest(b *testing.B, profiles *policy.ProfileMap, scope policy.ScopeV2, now time.Time, tc decision) policy.Request {
	b.Helper()
	upstream, name, ok := strings.Cut(tc.Tool, "__")
	if !ok {
		b.Fatalf("%s has an invalid tool name", tc.Label)
	}
	req, err := policy.Extract(profiles, policy.ToolKey{Upstream: upstream, Tool: name}, tc.Arguments, now)
	if err != nil {
		b.Fatalf("%s did not reach the authorizer: %v", tc.Label, err)
	}
	req.ContextID = scope.ContextID
	switch tc.Agent {
	case "lead":
		req.CallerRole = policy.RoleOrchestrator
	case "recon", "web":
		req.CallerRole = policy.RoleWorker
	default:
		b.Fatalf("%s has an invalid agent", tc.Label)
	}
	return req
}

func authorize(b *testing.B, verifier *auth.Verifier, token []byte, req policy.Request, tc decision) int64 {
	b.Helper()
	start := time.Now()
	_, err := verifier.Authorize(token, req)
	elapsed := time.Since(start).Nanoseconds()
	if (err == nil) != tc.Allow || (!tc.Allow && auth.KindOf(err) != auth.KindScope) {
		b.Fatalf("%s: want allow=%v, authorization returned %v", tc.Label, tc.Allow, err)
	}
	return elapsed
}

func benchmarkCredentials(b *testing.B, profiles *policy.ProfileMap, scope policy.ScopeV2, now time.Time) (*auth.Verifier, []byte, []byte) {
	b.Helper()
	public, private, err := auth.GenerateIssuerKey()
	if err != nil {
		b.Fatal(err)
	}
	root, err := auth.Issue(private, scope.Audience, scope, profiles)
	if err != nil {
		b.Fatal(err)
	}
	verifier, err := auth.NewVerifier(public, scope.Audience, profiles)
	if err != nil {
		b.Fatal(err)
	}

	// The holder has the token and public-key verifier only. No approval
	// listener or broker is constructed for either attenuation or validation.
	allowed := decision{"Worker uses narrowed URL", "web", "fetch__fetch",
		json.RawMessage(`{"url":"http://127.0.0.1:18200/admin"}`), true}
	sibling := decision{"Worker uses another parent URL", "web", "fetch__fetch",
		json.RawMessage(`{"url":"http://127.0.0.1:18200/health"}`), true}
	workerReq := benchmarkRequest(b, profiles, scope, now, allowed)
	siblingReq := benchmarkRequest(b, profiles, scope, now, sibling)
	authorize(b, verifier, root, siblingReq, sibling)
	childScope := scope
	childScope.NotAfter = now.Add(min(time.Minute, scope.NotAfter.Sub(now)))
	childScope.AllowedRole = policy.RoleWorker
	childScope.Grants = []policy.Grant{workerReq.Grant()}
	worker, err := verifier.Attenuate(root, childScope)
	if err != nil {
		b.Fatal(err)
	}
	authorize(b, verifier, worker, workerReq, allowed)
	sibling.Allow = false
	authorize(b, verifier, worker, siblingReq, sibling)
	return verifier, root, worker
}

func BenchmarkMissionAuthorization(b *testing.B) {
	inputPath := os.Getenv("SCOPELOCK_BENCH_MISSION_INPUT")
	if inputPath == "" {
		b.Skip("run through scripts/mission/cedar-compare.sh for the live mission fixture")
	}
	outputPath := os.Getenv("SCOPELOCK_BENCH_MISSION_OUTPUT")
	data, err := os.ReadFile(inputPath)
	if err != nil {
		b.Fatal(err)
	}
	var input missionInput
	if err := json.Unmarshal(data, &input); err != nil || len(input.Cases) == 0 {
		b.Fatalf("invalid benchmark input: %v", err)
	}
	if b.N >= 1000 && b.N%len(input.Cases) != 0 {
		b.Fatal("sample count must cover an equal number of iterations of each request")
	}

	now := time.Now().UTC().Truncate(time.Second)
	profiles, scope := benchmarkScope(b, input, now)
	verifier, root, worker := benchmarkCredentials(b, profiles, scope, now)
	requests := make([]policy.Request, len(input.Cases))
	for i, tc := range input.Cases {
		requests[i] = benchmarkRequest(b, profiles, scope, now, tc)
		authorize(b, verifier, root, requests[i], tc)
	}

	durations := make([]int64, b.N)
	b.ResetTimer()
	for i := range durations {
		caseIndex := i % len(requests)
		durations[i] = authorize(b, verifier, root, requests[caseIndex], input.Cases[caseIndex])
	}
	b.StopTimer()
	if b.N < 1000 || outputPath == "" {
		return
	}
	slices.Sort(durations)
	middle := len(durations) / 2
	median := durations[middle]
	if len(durations)%2 == 0 {
		median = (durations[middle-1] + median) / 2
	}
	p95 := durations[int(math.Ceil(0.95*float64(len(durations))))-1]
	result := measurement{
		Runtime: runtime.Version(), Samples: len(durations), MedianNS: median, P95NS: p95,
		RootRawBytes: len(root), RootWireBytes: len(auth.Encode(root)),
		WorkRawBytes: len(worker), WorkWireBytes: len(auth.Encode(worker)),
		Contacts: 0, Offline: true,
	}
	body, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(outputPath, append(body, '\n'), 0o600); err != nil {
		b.Fatal(err)
	}
	b.ReportMetric(float64(median), "median-ns/decision")
	b.ReportMetric(float64(p95), "p95-ns/decision")
}
