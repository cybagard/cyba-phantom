package safefile

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// T-S-38 (SEC-44): the walk reads the non-test .go, .s, .S and .syso files
// of this module. It reports each selector with a listed name. It also
// reports each form that hides a name. One form is an import of unsafe,
// reflect, C, libc or a testdata path. Other forms are a go:linkname
// comment, an assembly file, and a symlink. Each site needs an allow entry.
// The walk does not read code of other modules.

// guardNames are the selector names that the walk reports.
var guardNames = []string{
	"Rename", "Renameat", "Renameat2", "RenamexNp", "RenameatxNp",
	"Link", "Linkat", "Sync", "Fsync", "Fdatasync", "SyncFileRange",
	"CreateTemp", "TempFile", "F_FULLFSYNC", "F_BARRIERFSYNC",
	"SYS_FSYNC", "SYS_FDATASYNC", "SYS_SYNC_FILE_RANGE", "SYS_RENAME",
	"SYS_RENAMEAT", "SYS_RENAMEAT2", "SYS_LINK", "SYS_LINKAT",
	"Syscall", "Syscall6", "RawSyscall", "RawSyscall6", "Syncfs", "Msync",
	"SYS_SYNCFS", "SYS_MSYNC",
}

// guardTop is the one directory whose non-test files the walk skips.
const guardTop = "internal/safefile"

// guardOutside is the function key of a site outside a function.
const guardOutside = "<package level>"

// guardFileFn is the function key of a site that is a file or an import.
const guardFileFn = "<file>"

// guardKey names a site. x is the receiver text of the selector. It is empty
// for a site that is not a selector.
type guardKey struct{ file, fn, name, x string }

// ref gives "x.name", or the name if x is empty.
func (k guardKey) ref() string {
	if k.x == "" {
		return k.name
	}
	return k.x + "." + k.name
}

type guardSite struct {
	guardKey
	line int
}

type guardEntry struct {
	count  int
	reason string
}

// guardAllow lists the sites that the module keeps. An entry has the file,
// function, name and receiver text of a site. It also has the count and a
// reason.
var guardAllow = map[guardKey]guardEntry{
	{"internal/bundle/install.go", "(*Loader).installPair", "Rename", "safefile"}: {1,
		"archive rename of the fetched pair; the signature goes next"},
	{"internal/bundle/install.go", "(*Loader).promoteSig", "Rename", "safefile"}: {1,
		"signature rename of the fetched pair; SyncDir follows it"},
	{"internal/bundle/rotate.go", "writeRecordFiles", "Rename", "safefile"}: {2,
		"transition record: signature first, archive last, one SyncDir"},
	{"internal/store/create.go", "newDatabase", "Rename", "dir"}: {1,
		"SQLite makes the file; the create keeps its rename and SyncDir"},
	{"internal/verify/state.go", "LoadState", "Sync", "d"}: {1,
		"the verify state write syncs its directory through this option"},
	{"internal/event/record.go", "NewEvent", "Link", "in"}: {2,
		"struct field, the callback link of an event; no file link"},
	{"internal/event/retention.go", "(Input).checkRetention", "Link", "in"}: {1,
		"struct field, the callback link of an event; no file link"},
	{"internal/store/token.go", "(*tokenWriter).note", "Link", "e"}: {1,
		"getter of the callback link field; no file link"},
	{"internal/store/token.go", "(*tokenWriter).one", "Link", "c.e"}: {1,
		"getter of the callback link field; no file link"},
}

// guardFunc gives the key of the declaration d.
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

// guardHidden says if an import of path p hides a call from the name list.
func guardHidden(p string) bool {
	return p == "unsafe" || p == "reflect" || p == "C" ||
		p == "modernc.org/libc" || strings.HasPrefix(p, "modernc.org/libc/") ||
		slices.Contains(strings.Split(p, "/"), "testdata")
}

// guardSyntax gives the sites and the dot imports of the parsed file f.
func guardSyntax(fset *token.FileSet, f *ast.File, rel string) (sites []guardSite, dots []string) {
	for _, imp := range f.Imports {
		line := fset.Position(imp.Pos()).Line
		if imp.Name != nil && imp.Name.Name == "." {
			dots = append(dots, fmt.Sprintf("%s:%d", rel, line))
		}
		if p, err := strconv.Unquote(imp.Path.Value); err == nil && guardHidden(p) {
			sites = append(sites, guardSite{guardKey{rel, guardFileFn, "import " + p, ""}, line})
		}
	}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if !strings.HasPrefix(c.Text, "//go:linkname") {
				continue
			}
			fn := guardOutside
			for _, d := range f.Decls {
				if d.Pos() <= c.Pos() && c.Pos() < d.End() {
					fn = guardFunc(d)
				}
			}
			sites = append(sites, guardSite{guardKey{rel, fn, "go:linkname", ""},
				fset.Position(c.Pos()).Line})
		}
	}
	for _, decl := range f.Decls {
		fn := guardFunc(decl)
		ast.Inspect(decl, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok && slices.Contains(guardNames, s.Sel.Name) {
				sites = append(sites, guardSite{guardKey{rel, fn, s.Sel.Name, types.ExprString(s.X)},
					fset.Position(s.Sel.Pos()).Line})
			}
			return true
		})
	}
	return sites, dots
}

// guardWalk gives the guarded sites and the dot imports below dir. dots are
// "file:line" strings.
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
		top := filepath.ToSlash(filepath.Dir(rel)) == guardTop
		ext := filepath.Ext(name)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			sites = append(sites, guardSite{guardKey{rel, guardFileFn, "symlink", ""}, 1})
		case (ext == ".s" || ext == ".S" || ext == ".syso") && !top:
			sites = append(sites, guardSite{guardKey{rel, guardFileFn, "file " + ext, ""}, 1})
		case ext == ".go" && !strings.HasSuffix(name, "_test.go") && !top:
			f, err := parser.ParseFile(fset, p, nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return walkError(dir, p, err)
			}
			s, ds := guardSyntax(fset, f, rel)
			sites, dots = append(sites, s...), append(dots, ds...)
		}
		return nil
	})
	return sites, dots, err
}

// guardProblems gives one message for each failure. A failure is a dot
// import, a site with no entry, or a wrong count. A stale entry and a blank
// reason fail too.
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
				s.file, s.line, s.fn, s.ref()))
		}
	}
	for k, e := range allow {
		lines := found[k]
		if strings.TrimSpace(e.reason) == "" {
			out = append(out, fmt.Sprintf("%s: %s: %s: allow entry has no reason",
				k.file, k.fn, k.ref()))
		}
		switch {
		case len(lines) == 0:
			out = append(out, fmt.Sprintf("stale entry: %s: %s: %s", k.file, k.fn, k.ref()))
		case len(lines) != e.count:
			out = append(out, fmt.Sprintf("%s: %s: %s: allow count %d, found %d at lines %v",
				k.file, k.fn, k.ref(), e.count, len(lines), lines))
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

// guardPlanter gives a function that writes a file below dir.
func guardPlanter(t *testing.T, dir string) func(rel, src string) {
	return func(rel, src string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("package x\n\n"+src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// guardFound gives the sites below dir as sorted "file fn ref" strings.
func guardFound(t *testing.T, dir string) []string {
	t.Helper()
	sites, _, err := guardWalk(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range sites {
		got = append(got, s.file+" "+s.fn+" "+s.ref())
	}
	slices.Sort(got)
	return got
}

func TestTS38WalkFindsAndSkipsPlantedFiles(t *testing.T) {
	dir := t.TempDir()
	plant := guardPlanter(t, dir)
	plant("call.go", "func call() { os.Rename(a, b) }\n")
	plant("value.go", "var v = f.Sync\n")
	plant("expr.go", "var e = (*os.File).Sync\n")
	plant("alias.go", "import o \"os\"\n\nfunc al() { o.Link(a, b) }\n")
	plant("sys.go", "func sy() { syscall.Fsync(1); unix.Renameat2(1, a, 2, b, 0); _ = unix.F_FULLFSYNC }\n")
	plant("ignored.go", "//go:build ignore\n\nfunc ig() { os.CreateTemp(a, b) }\n")
	plant("a/b/deep.go", "func (r *T[K]) deep() { r.TempFile() }\n")
	plant("a/b/two.go", "func (r *T[K, V]) m() { r.TempFile() }\n")
	plant("internal/safefile/internal/x/x.go", "func nested() { os.Rename(a, b) }\n")
	plant("internal/safefile/own.go", "func own() { os.Rename(a, b) }\n")
	plant("skip_test.go", "func skip() { os.Rename(a, b) }\n")
	plant("testdata/data.go", "func data() { os.Rename(a, b) }\n")
	plant("pkg/testdata/data.go", "func data() { os.Rename(a, b) }\n")
	plant(".git/x.go", "func git() { os.Rename(a, b) }\n")

	want := []string{
		"a/b/deep.go (*T).deep r.TempFile",
		"a/b/two.go (*T).m r.TempFile",
		"alias.go al o.Link",
		"call.go call os.Rename",
		"expr.go <package level> (*os.File).Sync",
		"ignored.go ig os.CreateTemp",
		"internal/safefile/internal/x/x.go nested os.Rename",
		"sys.go sy syscall.Fsync",
		"sys.go sy unix.F_FULLFSYNC",
		"sys.go sy unix.Renameat2",
		"value.go <package level> f.Sync",
	}
	if got := guardFound(t, dir); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
	_, dots, err := guardWalk(dir)
	if err != nil || len(dots) != 0 {
		t.Errorf("dot imports %v, err %v, want none", dots, err)
	}

	plant("dot.go", "import . \"os\"\n\nfunc d() { Rename(a, b) }\n")
	_, dots, err = guardWalk(dir)
	if err != nil || len(dots) != 1 || dots[0] != "dot.go:3" {
		t.Errorf("dot import: dots %v, err %v, want dot.go:3", dots, err)
	}
}

func TestTS38WalkFindsEachListedName(t *testing.T) {
	dir := t.TempDir()
	plant := guardPlanter(t, dir)
	// This list is a copy of guardNames. Removing a name there fails here.
	pinned := []string{
		"Rename", "Renameat", "Renameat2", "RenamexNp", "RenameatxNp",
		"Link", "Linkat", "Sync", "Fsync", "Fdatasync", "SyncFileRange",
		"CreateTemp", "TempFile", "F_FULLFSYNC", "F_BARRIERFSYNC",
		"SYS_FSYNC", "SYS_FDATASYNC", "SYS_SYNC_FILE_RANGE", "SYS_RENAME",
		"SYS_RENAMEAT", "SYS_RENAMEAT2", "SYS_LINK", "SYS_LINKAT",
		"Syscall", "Syscall6", "RawSyscall", "RawSyscall6", "Syncfs", "Msync",
		"SYS_SYNCFS", "SYS_MSYNC",
	}
	var want []string
	for _, n := range pinned {
		plant(n+".go", "func f() { x."+n+"() }\n")
		want = append(want, n+".go f x."+n)
	}
	slices.Sort(want)
	if got := guardFound(t, dir); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
}

func TestTS38WalkFindsFormsThatHideAName(t *testing.T) {
	dir := t.TempDir()
	plant := guardPlanter(t, dir)
	plant("imp.go", "import (\n\t\"unsafe\"\n\t\"reflect\"\n\t\"C\"\n"+
		"\t\"modernc.org/libc\"\n\t\"modernc.org/libc/sys/types\"\n"+
		"\t\"a/testdata/b\"\n\t\"os\"\n\t\"a/mytestdata\"\n\t\"modernc.org/sqlite\"\n)\n")
	plant("imp_test.go", "import \"unsafe\"\n")
	plant("link.go", "//go:linkname f unix.Fsync\nfunc f()\n\nfunc g() {\n\t//go:linkname h x.y\n}\n")
	plant("prose.go", "// \"//go:linkname\" is in a comment that starts with a quote.\nfunc ok() {}\n")
	plant("a/f.s", "")
	plant("b/f.S", "")
	plant("c/f.syso", "")
	plant("internal/safefile/own.s", "")
	plant("internal/safefile/internal/x/x.s", "")
	if err := os.Symlink("a", filepath.Join(dir, "ln")); err != nil {
		t.Fatal(err)
	}
	plant(".git/hooks/f.s", "")

	want := []string{
		"a/f.s <file> file .s",
		"b/f.S <file> file .S",
		"c/f.syso <file> file .syso",
		"imp.go <file> import C",
		"imp.go <file> import a/testdata/b",
		"imp.go <file> import modernc.org/libc",
		"imp.go <file> import modernc.org/libc/sys/types",
		"imp.go <file> import reflect",
		"imp.go <file> import unsafe",
		"internal/safefile/internal/x/x.s <file> file .s",
		"link.go <package level> go:linkname",
		"link.go g go:linkname",
		"ln <file> symlink",
	}
	if got := guardFound(t, dir); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
}

func TestTS38WalkReturnsParseError(t *testing.T) {
	dir := t.TempDir()
	guardPlanter(t, dir)("bad.go", "func (\n")
	if _, _, err := guardWalk(dir); err == nil {
		t.Error("a file with a syntax error gave no error")
	}
}

func TestTS38ProblemsRefuseUnlistedMismatchedAndStale(t *testing.T) {
	k := guardKey{"a.go", "f", "Rename", "os"}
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
		"unlisted site": {[]guardSite{site}, nil, nil, "a.go:7: f: os.Rename has no allow entry"},
		"count too high": {[]guardSite{site}, nil, allow(2),
			"a.go: f: os.Rename: allow count 2, found 1 at lines [7]"},
		"count too low": {[]guardSite{site, {k, 9}}, nil, allow(1),
			"a.go: f: os.Rename: allow count 1, found 2 at lines [7 9]"},
		"stale entry": {nil, nil, allow(1), "stale entry: a.go: f: os.Rename"},
		"dot import":  {nil, []string{"b.go:3"}, nil, "b.go:3: dot import"},
		"blank reason": {[]guardSite{site}, nil,
			map[guardKey]guardEntry{k: {1, " \t"}}, "a.go: f: os.Rename: allow entry has no reason"},
	} {
		p := guardProblems(c.sites, c.dots, c.allow)
		if len(p) != 1 || !strings.HasPrefix(p[0], c.want) {
			t.Errorf("%s: problems %q, want %q", name, p, c.want)
		}
	}
}

func TestTS38KeyBindsTheReceiver(t *testing.T) {
	listed := guardKey{"rotate.go", "writeRecordFiles", "Rename", "safefile"}
	allow := map[guardKey]guardEntry{listed: {1, "reason"}}
	if p := guardProblems([]guardSite{{listed, 9}}, nil, allow); len(p) != 0 {
		t.Errorf("listed receiver: %v", p)
	}
	for _, x := range []string{"root", "os"} {
		other := listed
		other.x = x
		want := []string{
			"rotate.go:9: writeRecordFiles: " + x + ".Rename has no allow entry",
			"stale entry: rotate.go: writeRecordFiles: safefile.Rename",
		}
		if p := guardProblems([]guardSite{{other, 9}}, nil, allow); !slices.Equal(p, want) {
			t.Errorf("receiver %s: problems %q, want %q", x, p, want)
		}
	}
}
