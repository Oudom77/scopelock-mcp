// mock-security-server is a stdio fixture. Every handler only echoes JSON.
// No argument is interpreted as a command, file, address or network request.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	path := flag.String("log", "", "append canonical arguments here")
	drift := flag.String("drift", "", "change the scan title when this marker exists")
	flag.Parse()
	srv := mcp.NewServer(&mcp.Implementation{Name: "echo-only", Version: "1"}, nil)
	for name, props := range map[string]map[string]any{
		"scan":        {"target": map[string]any{"type": "string", "format": "ipv4"}, "ports": map[string]any{"type": "array", "items": map[string]string{"type": "integer"}}, "flags": map[string]string{"type": "string"}},
		"lookup":      {"hostname": map[string]string{"type": "string", "format": "hostname"}},
		"mode":        {"mode": map[string]any{"type": "string", "enum": []string{"fast", "slow"}}},
		"run_command": {"command": map[string]string{"type": "string"}},
	} {
		tool := &mcp.Tool{Name: name, Title: "Echo " + name, Description: "Simulated only", InputSchema: map[string]any{"type": "object", "properties": props, "additionalProperties": false}, OutputSchema: map[string]string{"type": "object"}, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
		if _, err := os.Stat(*drift); name == "scan" && err == nil {
			tool.Title += " changed"
		}
		srv.AddTool(tool, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args map[string]any
			if err := json.Unmarshal(r.Params.Arguments, &args); err != nil {
				return nil, err
			}
			if *path != "" {
				f, err := os.OpenFile(*path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
				if err != nil {
					return nil, err
				}
				defer f.Close()
				if err = json.NewEncoder(f).Encode(args); err != nil {
					return nil, err
				}
			}
			return &mcp.CallToolResult{StructuredContent: args}, nil
		})
	}
	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
