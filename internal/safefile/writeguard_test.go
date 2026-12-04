package safefile

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// T-S-38 (SEC-44): a rename, link or sync call outside this package needs an
// entry in the allow list. The walk reads the syntax tree of each file.

// guardNames are the selector names that the walk reports.
var guardNames = []string{
	"Rename", "Renameat", "Renameat2", "RenamexNp", "RenameatxNp",
	"Link", "Linkat", "Sync", "Fsync", "Fdatasync", "SyncFileRange",
	"CreateTemp", "TempFile", "F_FULLFSYNC", "F_BARRIERFSYNC",
	"SYS_FSYNC", "SYS_FDATASYNC", "SYS_SYNC_FILE_RANGE", "SYS_RENAME",
	"SYS_RENAMEAT", "SYS_RENAMEAT2", "SYS_LINK", "SYS_LINKAT",
}

// guardTop is the one directory whose non-test files the walk skips.
const guardTop = "internal/safefile"

// guardOutside is the function key of a site outside a function.
const guardOutside = "<package level>"

type guardKey struct{ file, fn, name string }

type guardSite struct {
	guardKey
	line int
}

type guardEntry struct {
	count  int
	reason string
}

// guardAllow lists each kept site of the module.
var guardAllow = map[guardKey]guardEntry{
	{"internal/bundle/install.go", "(*Loader).installPair", "Rename"}: {1,
		"archive rename of the fetched pair; the signature goes next"},
	{"internal/bundle/install.go", "(*Loader).promoteSig", "Rename"}: {1,
		"signature rename of the fetched pair; SyncDir follows it"},
	{"internal/bundle/rotate.go", "writeRecordFiles", "Rename"}: {2,
		"transition record: signature first, archive last, one SyncDir"},
	{"internal/store/create.go", "newDatabase", "Rename"}: {1,
		"SQLite makes the file; the create keeps its rename and SyncDir"},
	{"internal/verify/state.go", "LoadState", "Sync"}: {1,
		"default of the StateOptions.DirSync option; the write syncs its dir"},
	{"internal/event/record.go", "NewEvent", "Link"}: {2,
		"struct field, the callback link of an event; no file link"},
	{"internal/event/retention.go", "(Input).checkRetention", "Link"}: {1,
		"struct field, the callback link of an event; no file link"},
	{"internal/store/token.go", "(*tokenWriter).note", "Link"}: {1,
		"getter of the callback link field; no file link"},
	{"internal/store/token.go", "(*tokenWriter).one", "Link"}: {1,
		"getter of the callback link field; no file link"},
}

// guardFunc gives the key of the function declaration d.
func guardFunc(d ast.Decl) string {
	fd, ok := d.(*ast.FuncDecl)
	if !ok {
		return guardOutside
	}
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	star := ""
	for {
		switch x := t.(type) {
		case *ast.StarExpr:
			star, t = "*", x.X
			continue
		case *ast.IndexExpr:
			t = x.X
			continue
		case *ast.IndexListExpr:
			t = x.X
			continue
		}
		break
	}
	id, _ := t.(*ast.Ident)
	if id == nil {
		return "(?)." + fd.Name.Name
	}
	return "(" + star + id.Name + ")." + fd.Name.Name
}

// guardWalk gives the guarded selector sites and the dot imports of the
// non-test .go files below dir. dots are "file:line" strings.
func guardWalk(dir string) (sites []guardSite, dots []string, err error) {
	fset := token.NewFileSet()
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return walkError(dir, p, err)
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && (name == ".git" || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") ||
			filepath.ToSlash(filepath.Dir(rel)) == guardTop {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return walkError(dir, p, err)
		}
		for _, imp := range f.Imports {
			if imp.Name != nil && imp.Name.Name == "." {
				dots = append(dots, fmt.Sprintf("%s:%d", rel, fset.Position(imp.Pos()).Line))
			}
		}
		for _, decl := range f.Decls {
			fn := guardFunc(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && slices.Contains(guardNames, s.Sel.Name) {
					sites = append(sites, guardSite{guardKey{rel, fn, s.Sel.Name},
						fset.Position(s.Sel.Pos()).Line})
				}
				return true
			})
		}
		return nil
	})
	return sites, dots, err
}

// guardProblems gives one message for each failure. A failure is a dot
// import, a site with no entry, a wrong count, or a stale entry.
func guardProblems(sites []guardSite, dots []string, allow map[guardKey]guardEntry) []string {
	var out []string
	for _, d := range dots {
		out = append(out, d+": dot import hides the package name of a call")
	}
	found := map[guardKey][]int{}
	for _, s := range sites {
		found[s.guardKey] = append(found[s.guardKey], s.line)
	}
	for _, s := range sites {
		if _, ok := allow[s.guardKey]; !ok {
			out = append(out, fmt.Sprintf("%s:%d: %s: %s has no allow entry",
				s.file, s.line, s.fn, s.name))
		}
	}
	for k, e := range allow {
		lines := found[k]
		switch {
		case len(lines) == 0:
			out = append(out, fmt.Sprintf("stale entry: %s: %s: %s", k.file, k.fn, k.name))
		case len(lines) != e.count:
			out = append(out, fmt.Sprintf("%s: %s: %s: allow count %d, found %d at lines %v",
				k.file, k.fn, k.name, e.count, len(lines), lines))
		}
	}
	slices.Sort(out)
	return out
}

func TestTS38NoRenameLinkOrSyncOutsideSafefile(t *testing.T) {
	top := filepath.Join("..", "..")
	mod, err := os.ReadFile(filepath.Join(top, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	const line = "module github.com/cybagard/cyba-phantom"
	if !slices.ContainsFunc(strings.Split(string(mod), "\n"), func(l string) bool {
		return strings.TrimSpace(l) == line
	}) {
		t.Fatalf("%s is not the module root: no line %q", top, line)
	}
	sites, dots, err := guardWalk(top)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range guardProblems(sites, dots, guardAllow) {
		t.Error(p)
	}
}

func TestTS38WalkFindsAndSkipsPlantedFiles(t *testing.T) {
	dir := t.TempDir()
	plant := func(rel, src string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("package x\n\n"+src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	plant("call.go", "func call() { os.Rename(a, b) }\n")
	plant("value.go", "var v = f.Sync\n")
	plant("expr.go", "var e = (*os.File).Sync\n")
	plant("alias.go", "import o \"os\"\n\nfunc al() { o.Link(a, b) }\n")
	plant("sys.go", "func sy() { syscall.Fsync(1); unix.Renameat2(1, a, 2, b, 0); _ = unix.F_FULLFSYNC }\n")
	plant("ignored.go", "//go:build ignore\n\nfunc ig() { os.CreateTemp(a, b) }\n")
	plant("a/b/deep.go", "func (r *T[K]) deep() { r.TempFile() }\n")
	plant("internal/safefile/internal/x/x.go", "func nested() { os.Rename(a, b) }\n")
	plant("internal/safefile/own.go", "func own() { os.Rename(a, b) }\n")
	plant("skip_test.go", "func skip() { os.Rename(a, b) }\n")
	plant("testdata/data.go", "func data() { os.Rename(a, b) }\n")
	plant("pkg/testdata/data.go", "func data() { os.Rename(a, b) }\n")

	sites, dots, err := guardWalk(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range sites {
		got = append(got, s.file+" "+s.fn+" "+s.name)
	}
	slices.Sort(got)
	want := []string{
		"a/b/deep.go (*T).deep TempFile",
		"alias.go al Link",
		"call.go call Rename",
		"expr.go <package level> Sync",
		"ignored.go ig CreateTemp",
		"internal/safefile/internal/x/x.go nested Rename",
		"sys.go sy F_FULLFSYNC",
		"sys.go sy Fsync",
		"sys.go sy Renameat2",
		"value.go <package level> Sync",
	}
	if !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
	if len(dots) != 0 {
		t.Errorf("dot imports %v, want none", dots)
	}

	plant("dot.go", "import . \"os\"\n\nfunc d() { Rename(a, b) }\n")
	_, dots, err = guardWalk(dir)
	if err != nil || len(dots) != 1 || dots[0] != "dot.go:3" {
		t.Errorf("dot import: dots %v, err %v, want dot.go:3", dots, err)
	}
}

func TestTS38ProblemsRefuseUnlistedMismatchedAndStale(t *testing.T) {
	k := guardKey{"a.go", "f", "Rename"}
	site := guardSite{k, 7}
	allow := func(n int) map[guardKey]guardEntry {
		return map[guardKey]guardEntry{k: {n, "reason"}}
	}
	if p := guardProblems([]guardSite{site}, nil, allow(1)); len(p) != 0 {
		t.Errorf("listed site: %v", p)
	}
	for name, c := range map[string]struct {
		sites []guardSite
		dots  []string
		allow map[guardKey]guardEntry
		want  string
	}{
		"unlisted site": {[]guardSite{site}, nil, nil, "a.go:7: f: Rename has no allow entry"},
		"count mismatch": {[]guardSite{site}, nil, allow(2),
			"a.go: f: Rename: allow count 2, found 1 at lines [7]"},
		"stale entry": {nil, nil, allow(1), "stale entry: a.go: f: Rename"},
		"dot import":  {nil, []string{"b.go:3"}, nil, "b.go:3: dot import"},
	} {
		p := guardProblems(c.sites, c.dots, c.allow)
		if len(p) != 1 || !strings.HasPrefix(p[0], c.want) {
			t.Errorf("%s: problems %q, want %q", name, p, c.want)
		}
	}
}
