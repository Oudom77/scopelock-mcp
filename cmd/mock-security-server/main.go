// mock-security-server is a stdio fixture. Every handler only echoes JSON.
// No argument is interpreted as a command, file, address or network request.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/backend"
)

type execLogRecord struct {
	CallID    string         `json:"call_id,omitempty"`
	Tool      string         `json:"tool"`
	Args      map[string]any `json:"args"`
	ToolError bool           `json:"tool_error,omitempty"`
}

func main() {
	path := flag.String("log", "", "append correlated execution records here")
	drift := flag.String("drift", "", "change the scan title when this marker exists")
	failTool := flag.String("fail-tool", "", "return a tool-level isError result for this tool name")
	hangTool := flag.String("hang-tool", "", "block mid-call for this tool name until killed or canceled")
	readyFile := flag.String("ready-file", "", "write pid and call_id here when -hang-tool begins executing")
	flag.Parse()
	srv := mcp.NewServer(&mcp.Implementation{Name: "echo-only", Version: "1"}, nil)
	for name, props := range map[string]map[string]any{
		"scan":        {"target": map[string]any{"type": "string", "format": "ipv4"}, "ports": map[string]any{"type": "array", "items": map[string]string{"type": "integer"}}, "flags": map[string]string{"type": "string"}},
		"lookup":      {"hostname": map[string]string{"type": "string", "format": "hostname"}},
		"mode":        {"mode": map[string]any{"type": "string", "enum": []string{"fast", "slow"}}},
		"run_command": {"command": map[string]string{"type": "string"}},
	} {
		toolName := name
		tool := &mcp.Tool{Name: toolName, Title: "Echo " + toolName, Description: "Simulated only", InputSchema: map[string]any{"type": "object", "properties": props, "additionalProperties": false}, OutputSchema: map[string]string{"type": "object"}, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
		if _, err := os.Stat(*drift); toolName == "scan" && err == nil {
			tool.Title += " changed"
		}
		srv.AddTool(tool, func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args map[string]any
			if err := json.Unmarshal(r.Params.Arguments, &args); err != nil {
				return nil, err
			}
			callID, _ := r.Params.GetMeta()[backend.MetaKeyCallID].(string)
			isToolErr := *failTool != "" && *failTool == toolName
			if *path != "" {
				f, err := os.OpenFile(*path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
				if err != nil {
					return nil, err
				}
				encErr := json.NewEncoder(f).Encode(execLogRecord{
					CallID:    callID,
					Tool:      toolName,
					Args:      args,
					ToolError: isToolErr,
				})
				closeErr := f.Close()
				if encErr != nil {
					return nil, encErr
				}
				if closeErr != nil {
					return nil, closeErr
				}
			}
			if *hangTool != "" && *hangTool == toolName {
				if *readyFile != "" {
					tmp := *readyFile + ".tmp"
					body := fmt.Sprintf("%d\n%s\n", os.Getpid(), callID)
					if err := os.WriteFile(tmp, []byte(body), 0600); err == nil {
						_ = os.Rename(tmp, *readyFile)
					}
				}
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if isToolErr {
				return &mcp.CallToolResult{
					Content: []mcp.Content{&mcp.TextContent{Text: "simulated tool error"}},
					IsError: true,
				}, nil
			}
			return &mcp.CallToolResult{StructuredContent: args}, nil
		})
	}
	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
