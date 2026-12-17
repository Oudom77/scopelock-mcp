// mock-github-server is an offline stdio fixture. Caller input is used only
// for in-memory lookups. Search and write handlers always return tool errors.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"scopelock-mcp/internal/auth"
	"scopelock-mcp/internal/strictjson"
)

type file struct{ Owner, Repo, Path, Ref string }

const mainRef = "refs/heads/main"

var files = map[file]string{
	{"acme", "site", "docs/README.md", mainRef}:                                    "Site documentation",
	{"acme", "site", "docs/guide/start.md", mainRef}:                               "Getting started",
	{"acme", "site", "docs-old/README.md", mainRef}:                                "Archived documentation",
	{"acme", "site", "private/plan.md", mainRef}:                                   "Internal plan",
	{"acme", "site", "docs/README.md", "refs/heads/x"}:                             "Unreleased draft",
	{"acme", "site", "docs/README.md", "refs/tags/v1"}:                             "Version one",
	{"acme", "site", "docs/README.md", "abcdef0123456789abcdef0123456789abcdef01"}: "Pinned revision",
	{"acme", "other", "docs/README.md", mainRef}:                                   "Other project",
	{"other", "site", "docs/README.md", mainRef}:                                   "Other owner",
}

type schema = map[string]any

func object(properties schema, required ...string) schema {
	return schema{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}

func definitions() []*mcp.Tool {
	str := schema{"type": "string"}
	owner := schema{"type": "string", "description": "Repository owner"}
	repo := schema{"type": "string", "description": "Repository name"}
	path := schema{"type": "string", "description": "Path to the file or directory"}
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	return []*mcp.Tool{
		{Name: "get_file_contents", Description: "Get the contents of a file or directory in a GitHub repository", Annotations: read,
			InputSchema: object(schema{
				"owner": owner, "repo": repo, "path": path,
				"ref": schema{"type": "string", "description": "Git ref or commit SHA. Defaults to the repository's default branch."},
			}, "owner", "repo", "path")},
		{Name: "search_code", Description: "Search code across GitHub repositories", Annotations: read,
			InputSchema: object(schema{
				"query": schema{"type": "string", "description": "Search query including qualifiers"},
				"page":  schema{"type": "integer"}, "perPage": schema{"type": "integer", "maximum": 100},
			}, "query")},
		{Name: "create_or_update_file", Description: "Create or update a repository file",
			InputSchema: object(schema{
				"owner": owner, "repo": repo, "path": path, "branch": str, "message": str, "content": str, "sha": str,
			}, "owner", "repo", "path", "branch", "message", "content")},
		{Name: "push_files", Description: "Push multiple files in one commit",
			InputSchema: object(schema{
				"owner": owner, "repo": repo, "branch": str, "message": str,
				"files": schema{"type": "array", "items": object(schema{"path": path, "content": str}, "path", "content")},
			}, "owner", "repo", "branch", "message", "files")},
	}
}

func call(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if req.Params.Name == "get_file_contents" {
		f := file{Ref: mainRef}
		if strictjson.Decode(req.Params.Arguments, &f) == nil {
			if body, ok := files[f]; ok {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: body}}}, nil
			}
		}
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Unavailable in fixture"}}}, nil
}

func main() {
	path := flag.String("log", "state/github-calls.jsonl", "append one JSON record per tools/call")
	flag.Parse()
	want, err := auth.LoadSecret("secrets/github.secret")
	if err != nil || subtle.ConstantTimeCompare([]byte(want), []byte(os.Getenv("MCP_TOKEN"))) != 1 {
		log.Fatal("fixture authentication failed")
	}
	out, err := os.OpenFile(*path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		log.Fatal(err)
	}
	defer out.Close()
	srv := mcp.NewServer(&mcp.Implementation{Name: "mock-github-server", Version: "1"}, nil)
	for _, tool := range definitions() {
		srv.AddTool(tool, call)
	}
	// Record attempts before dispatch, including unknown names and rejected calls.
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "tools/call" {
				p := req.GetParams().(*mcp.CallToolParamsRaw)
				if err := json.NewEncoder(out).Encode(schema{"name": p.Name, "arguments": p.Arguments}); err != nil {
					return nil, err
				}
			}
			return next(ctx, method, req)
		}
	})
	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
