package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// wallUses lists each file with a time.Now, in the three packages. Each use is
// a wall or a monotonic use (ADR-043 decision 1). It has a comment on its
// line or the line above. Add a new use here only if it stores no time.
var wallUses = []string{
	"../../internal/event/record.go",
	"../../internal/listener/server.go",
	"../../internal/listener/static.go",
	"main.go",
	"retire.go",
}

// T-U-30: the time.Now uses of internal/event, internal/listener and
// cmd/phantom are the ones in wallUses, and each has a comment.
func TestTU30TimeNowUsesAreTheListedWallUses(t *testing.T) {
	var got []string
	for _, dir := range []string{".", "../../internal/event", "../../internal/listener"} {
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, de := range files {
			if !strings.HasSuffix(de.Name(), ".go") || strings.HasSuffix(de.Name(), "_test.go") {
				continue
			}
			file := path.Join(dir, de.Name())
			if dir == "." {
				file = de.Name()
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			commented := map[int]bool{}
			for _, g := range f.Comments {
				for l := fset.Position(g.Pos()).Line; l <= fset.Position(g.End()).Line; l++ {
					commented[l] = true
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" && sel.Sel.Name == "Now" {
					line := fset.Position(sel.Pos()).Line
					if !commented[line] && !commented[line-1] {
						t.Errorf("%s:%d: time.Now has no comment on its line or the line above", file, line)
					}
					got = append(got, file)
				}
				return true
			})
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, wallUses) {
		t.Errorf("files with time.Now\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wallUses, "\n"))
	}
}
