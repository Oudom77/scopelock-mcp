package adapter

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Flow must never select grants by recency (delegation.NewestDelegated).
func TestAdapterNeverReferencesNewestDelegated(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob adapter files: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		checked++
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if strings.Contains(string(src), "NewestDelegated") {
			t.Fatalf("%s references forbidden NewestDelegated symbol", path)
		}
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == "NewestDelegated" {
				t.Fatalf("%s:%d references forbidden identifier NewestDelegated", path, fset.Position(id.Pos()).Line)
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("no non-test Go files checked in internal/adapter")
	}
}
