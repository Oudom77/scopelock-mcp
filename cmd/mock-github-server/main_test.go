package main

import (
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestReadArguments(t *testing.T) {
	const args = `"owner":"acme","repo":"site","path":"docs/README.md"`
	for _, tc := range []struct {
		raw  string
		deny bool
	}{
		{"{" + args + "}", false},
		{"{" + args + `,"extra":1}`, true},
		{"{" + args + `,"Owner":"acme"}`, true},
		{"{" + args + "} {}", true},
	} {
		req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "get_file_contents", Arguments: json.RawMessage(tc.raw)}}
		res, err := call(t.Context(), req)
		if err != nil || res.IsError != tc.deny {
			t.Errorf("call(%s) = %+v, %v", tc.raw, res, err)
		}
	}
}
