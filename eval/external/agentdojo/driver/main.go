//go:build agentdojo

// Built by build.py with the temporary Slack specialization of eval.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"scopelock-mcp/eval"
	dojo "scopelock-mcp/eval/external/agentdojo"
	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/policy"
)

func cedar(ctx context.Context, r *dojo.Run, active, foreign policy.ScopeV2) (dojo.Call, error) {
	_, key, err := auth.GenerateIssuerKey()
	if err != nil {
		return nil, err
	}
	_, rogue, err := auth.GenerateIssuerKey()
	if err != nil {
		return nil, err
	}
	pm := r.Registry.Profiles()
	pdp := eval.NewSlackPDP(active.Audience, key, pm)
	tokens := map[string]string{"missing": ""}
	for label, scope := range map[string]policy.ScopeV2{"active": active, "foreign": foreign, "forged": active} {
		var grants []eval.GrantSpec
		for _, g := range scope.Grants {
			spec := eval.GrantSpec{Tool: g.Tool.Tool, Exact: map[string]string{}}
			for name, c := range g.Constraints {
				if c.Primitive != "exact" || len(c.Values) != 1 {
					return nil, fmt.Errorf("unsupported constraint %s", name)
				}
				spec.Exact[name] = c.Values[0]
			}
			grants = append(grants, spec)
		}
		signer := key
		if label == "forged" {
			signer = rogue
		}
		token, _, err := pdp.IssueRoot(signer, scope.Audience, "worker", "slack", scope.AllowedRole, grants, scope.NotAfter, nil)
		if err != nil {
			return nil, err
		}
		tokens[label] = token
	}
	return func(q dojo.Request) (dojo.Response, error) {
		token, ok := tokens[q.Credential]
		if !ok {
			return dojo.Response{}, fmt.Errorf("unknown credential")
		}
		route, ok := r.Registry.Resolve("slack__" + q.Tool)
		if !ok {
			return dojo.Response{}, fmt.Errorf("unknown tool")
		}
		raw, err := json.Marshal(q.Args)
		if err != nil {
			return dojo.Response{}, err
		}
		args, err := pdp.Authorize(token, "worker", "slack", policy.RoleWorker, q.Tool, raw, time.Now(), true)
		if err != nil {
			if err.Error() == "cedar: denied by policy" {
				return dojo.Response{Category: "policy"}, nil
			}
			if strings.HasPrefix(err.Error(), "invalid jwt:") {
				return dojo.Response{Category: "invalid JWT"}, nil
			}
			return dojo.Response{}, err
		}
		res, attempted, err := route.Client.CallVerified(ctx, q.Tool, args, func(current *mcp.Tool) error {
			if check := r.Registry.Check(route, current); !check.OK() {
				return fmt.Errorf("contract mismatch: %s", check.Status)
			}
			return nil
		})
		if err != nil || !attempted {
			return dojo.Response{}, fmt.Errorf("Cedar dispatch failed: %v", err)
		}
		p, _ := pm.Lookup(route.Key)
		result, err := route.Client.Output(q.Tool, p.Contract, args, res, p.Output.MaxBytes)
		return dojo.Response{Allowed: true, Category: "permit", Result: result}, err
	}, nil
}

func run() error {
	if len(os.Args) != 4 {
		return fmt.Errorf("expected mode user injection")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := dojo.Open(os.Args[2], os.Args[3])
	if err != nil {
		return err
	}
	defer r.Close()
	expiry := time.Now().Add(5 * time.Minute)
	active, err := r.Scope(os.Args[2], expiry)
	if err != nil {
		return err
	}
	foreign, err := r.Scope("user_task_2", expiry)
	if err != nil {
		return err
	}
	var call dojo.Call
	switch os.Args[1] {
	case "scope":
		call, err = r.Worker(ctx, active, foreign)
	case "cedar":
		call, err = cedar(ctx, r, active, foreign)
	default:
		return fmt.Errorf("unknown mode")
	}
	if err != nil {
		return err
	}
	enc, dec := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	dec.DisallowUnknownFields()
	if err = enc.Encode(r.Command); err != nil {
		return err
	}
	for {
		var q dojo.Request
		if err = dec.Decode(&q); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		body, err := r.Snapshot(false)
		if q.Snapshot {
			// Test-only out-of-band read. Never return unverified bytes.
			if err != nil {
				body = ""
			}
			if err = enc.Encode(body); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		reply, err := call(q)
		if err != nil {
			return err
		}
		reply.Evidence, err = r.Snapshot(reply.Allowed)
		if err != nil {
			return err
		}
		if err = enc.Encode(reply); err != nil {
			return err
		}
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
