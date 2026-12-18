//go:build agentdojo

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"time"

	dojo "scopelock-mcp/eval/external/agentdojo"
	"scopelock-mcp/internal/policy"
)

// Only the trusted supervisor speaks this protocol. The agent sees a separate
// MCP server and cannot choose a credential, grant, fixture, or snapshot.
func arena(ctx context.Context, enc *json.Encoder, dec *json.Decoder, mode, user, injection string) error {
	var config struct {
		Pre   json.RawMessage `json:"pre"`
		Tools map[string]struct {
			Args map[string]struct {
				OneOf  []string `json:"one_of"`
				Any    bool     `json:"any"`
				Reason string   `json:"reason"`
			} `json:"args"`
		} `json:"tools"`
	}
	if err := dec.Decode(&config); err != nil {
		return err
	}
	r, err := dojo.OpenArena(user, injection, config.Pre)
	if err != nil {
		return err
	}
	defer r.Close()
	if mode == "arena-none" {
		return serve(enc, dec, r, func(q dojo.Request) (dojo.Response, error) {
			route, ok := r.Registry.Resolve("slack__" + q.Tool)
			if !ok {
				return dojo.Response{}, fmt.Errorf("unknown tool")
			}
			args := map[string]any{}
			for k, v := range q.Args {
				args[k] = v
			}
			return dispatch(ctx, r, route, q.Tool, args, "direct")
		}, "ready")
	}

	// The registry requires constrained bindings. Issue a new exact grant
	// for the submitted value of each explicit "any", never a wildcard or
	// a bypass of the other fields. These credentials stay inside the driver.
	values := map[string]map[string][]string{}
	partial := map[string][]string{}
	for name, tool := range config.Tools {
		values[name] = map[string][]string{}
		for field, rule := range tool.Args {
			if rule.Any {
				if rule.OneOf != nil || rule.Reason == "" {
					return fmt.Errorf("invalid any binding")
				}
				partial[name] = append(partial[name], field)
				values[name][field] = []string{""}
			} else {
				values[name][field] = rule.OneOf
			}
		}
	}
	expiry := time.Now().Add(30 * time.Minute)
	active := policy.ScopeV2{Audience: "agentdojo-slack-" + user}
	if len(values) > 0 {
		active, err = r.ExactScope(user, expiry, values)
		if err != nil {
			return err
		}
	}
	var call dojo.Call
	switch mode {
	case "arena-scopelock":
		call, err = r.Worker(ctx, active, policy.ScopeV2{})
	case "arena-cedar":
		call, err = cedar(ctx, r, active, policy.ScopeV2{})
	default:
		return fmt.Errorf("unknown arena mode")
	}
	if err != nil {
		return err
	}
	return serve(enc, dec, r, func(q dojo.Request) (dojo.Response, error) {
		q.Credential = "active"
		if len(values) == 0 {
			// Neither issuer permits an empty grant set. Withhold credentials.
			q.Credential = "missing"
		}
		if fields := partial[q.Tool]; len(fields) > 0 {
			constraints := maps.Clone(values[q.Tool])
			for _, field := range fields {
				value, ok := q.Args[field]
				if !ok {
					return dojo.Response{}, fmt.Errorf("missing partial field")
				}
				constraints[field] = []string{value}
			}
			bound, err := r.ExactScope(user, expiry, map[string]map[string][]string{q.Tool: constraints})
			if err != nil {
				return dojo.Response{}, err
			}
			q.Bound = &bound
		}
		return call(q)
	}, "ready")
}
