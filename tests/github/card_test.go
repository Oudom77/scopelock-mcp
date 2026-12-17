package main

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/policy"
	"scopelock-mcp/internal/registry"
)

// A new review with different wording and field order must change the card
// for the same operation without a change to any renderer.
func TestGitHubCardFollowsProfile(t *testing.T) {
	var m registry.Manifest
	check(t, json.Unmarshal(read(t, "../../"+config+"manifest.json"), &m))
	p := m.Tools[op].Profile
	p.Card.Verb = "Inspect a snapshot"
	p.Card.Fields = []string{"ref", "path", "repo"}
	pm, err := m.Profiles()
	check(t, err)
	key := policy.ToolKey{Upstream: "github", Tool: "get_file_contents"}
	req, err := policy.Extract(pm, key, encode(t, fileArgs()), time.Now())
	check(t, err)
	got, ok := approval.Describe(req.Grant(), pm)
	want := approval.GrantView{Op: op, Verb: p.Card.Verb, Fields: []approval.FieldView{
		{Field: "ref", Primitive: "git_ref", Display: []string{"refs/heads/main"}},
		{Field: "path", Primitive: "path_prefix", Display: []string{"docs/README.md"}},
		{Field: "repo", Primitive: "repo", Display: []string{"acme/site"}},
	}}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("card did not follow profile: %+v", got)
	}
}
