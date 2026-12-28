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

	"golang.org/x/mod/modfile"
)

// T-S-38 (SEC-44): the walk reads the non-test .go files of this module.
// It reports the names of .s, .S and .syso files, and does not read them.
// A .syso file is an object file. The walk reports each selector with a
// listed name. These names rename, link, sync or make a temporary file.
// They also open a file for writing, make or clone a file, and change a
// size. They also make a symlink or start a process.
// The walk also reports an import of unsafe, reflect, C, libc, os/exec,
// golang.org/x/sys/execabs or plugin. It reports an import of a testdata,
// "_" or "." path. It reports a go:linkname comment and a symlink.
// guardModSites reports each replace line of go.mod. Each site needs an
// allow entry. The walk skips test files, testdata, and directories that
// start with "_" or ".". It skips the .go, .s, .S and .syso files of the
// top-level internal/safefile directory, but not a symlink there. It reads
// a nested module below the root, and the tools directory.
// The walk reads names. It does not see a flag value with no listed name.
// Examples are OpenFile(name, 1, 0) and a constant of another name. It does
// not see syscall.Exec or unix.Exec, or a call through a template. It does
// not see a write by SQLite. It does not read dependencies or a module
// outside the root, as in a go.work file. A pass does not prove that each
// write is safe.

// guardNames are the selector names that the walk reports.
var guardNames = []string{
	"Rename", "Renameat", "Renameat2", "RenamexNp", "RenameatxNp",
	"Link", "Linkat", "Sync", "Fsync", "Fdatasync", "SyncFileRange",
	"CreateTemp", "TempFile", "F_FULLFSYNC", "F_BARRIERFSYNC",
	"SYS_FSYNC", "SYS_FDATASYNC", "SYS_SYNC_FILE_RANGE", "SYS_RENAME",
	"SYS_RENAMEAT", "SYS_RENAMEAT2", "SYS_LINK", "SYS_LINKAT",
	"Syscall", "Syscall6", "RawSyscall", "RawSyscall6", "Syncfs", "Msync",
	"SYS_SYNCFS", "SYS_MSYNC", "SyscallNoError", "RawSyscallNoError",
	"Syscall9", "FcntlInt", "Exchangedata",
	"O_WRONLY", "O_RDWR", "O_APPEND", "O_TRUNC", "O_CREATE", "O_CREAT",
	"Create", "Creat", "WriteFile", "NewFile", "CopyFS", "Mknod", "Mknodat",
	"Truncate", "Ftruncate", "Symlink", "Symlinkat",
	"Clonefile", "Clonefileat", "Fclonefileat", "IoctlFileClone",
	"IoctlFileCloneRange", "FICLONE", "FICLONERANGE",
	"StartProcess", "ForkExec",
}

// guardTop is the directory whose own non-test files the walk skips. The
// walk reads its subdirectories.
const guardTop = "internal/safefile"

// guardOutside is the function key of a site outside a function.
const guardOutside = "<package level>"

// guardFileFn is the function key of a file, symlink, import or replace site.
const guardFileFn = "<file>"

// guardKey names a site. q is the qualifier: the text before the dot of the
// selector, a package name or a value. It is empty for another site.
type guardKey struct{ file, fn, name, q string }

// ref gives "q.name", or the name if q is empty.
func (k guardKey) ref() string {
	if k.q == "" {
		return k.name
	}
	return k.q + "." + k.name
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
// function, name and qualifier of a site. It also has the count and a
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
	{"internal/store/marker.go", "makeMarker", "O_WRONLY", "os"}: {1,
		"makes an empty marker file; a safefile sync follows it"},
	{"internal/store/marker.go", "makeMarker", "O_CREATE", "os"}: {1,
		"makes an empty marker file; a safefile sync follows it"},
	{"cmd/phantom/start.go", "lockStore", "O_WRONLY", "os"}: {1,
		"makes an empty lock file; it has no content, so it needs no sync"},
	{"cmd/phantom/start.go", "lockStore", "O_CREATE", "os"}: {1,
		"makes an empty lock file; it has no content, so it needs no sync"},
	{"internal/store/open.go", "open", "O_WRONLY", "os"}: {1,
		"temporary database file of the create; newDatabase syncs and renames it"},
	{"internal/store/open.go", "open", "O_CREATE", "os"}: {1,
		"temporary database file of the create; newDatabase syncs and renames it"},
	{"internal/safefile/move/move_linux.go", "renameat2", "Renameat2", "unix"}: {1,
		"move to another parent with no replace; checked parents, syncs follow"},
	{"tools/dco/main.go", guardFileFn, "import os/exec", ""}: {1,
		"dev tool; runs git"},
	{"tools/mutatepkg/main.go", guardFileFn, "import os/exec", ""}: {1,
		"dev tool; runs go"},
	{"tools/stelint/main.go", guardFileFn, "import os/exec", ""}: {1,
		"dev tool; runs git"},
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
// An import of a testdata, "_" or "." path hides code, not a call.
func guardHidden(p string) bool {
	return p == "unsafe" || p == "reflect" || p == "C" || p == "plugin" ||
		p == "os/exec" || p == "golang.org/x/sys/execabs" ||
		p == "modernc.org/libc" || strings.HasPrefix(p, "modernc.org/libc/") ||
		slices.ContainsFunc(strings.Split(p, "/"), guardSkipped)
}

// guardSkipped says if the walk skips a directory of this name.
func guardSkipped(name string) bool {
	return name == "testdata" || strings.HasPrefix(name, "_") ||
		strings.HasPrefix(name, ".")
}

// guardModSites gives one site for each replace line of the go.mod in dir.
func guardModSites(dir string) ([]guardSite, error) {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return nil, err
	}
	f, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, err
	}
	var sites []guardSite
	for _, r := range f.Replace {
		sites = append(sites, guardSite{guardKey{"go.mod", guardFileFn,
			"replace " + r.Old.Path, ""}, r.Syntax.Start.Line})
	}
	return sites, nil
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
			if p != dir && guardSkipped(name) {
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
			sites = append(sites, guardSite{guardKey{rel, guardFileFn, "symlink", ""}, 0})
		case (ext == ".s" || ext == ".S" || ext == ".syso") && !top:
			sites = append(sites, guardSite{guardKey{rel, guardFileFn, "file " + ext, ""}, 0})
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
		if _, ok := allow[s.guardKey]; ok {
			continue
		}
		at := s.file
		if s.line != 0 {
			at = fmt.Sprintf("%s:%d", s.file, s.line)
		}
		out = append(out, fmt.Sprintf("%s: %s: %s has no allow entry",
			at, s.fn, s.ref()))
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
	mods, err := guardModSites(top)
	if err != nil {
		t.Fatal(err)
	}
	sites = append(sites, mods...)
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
		"SYS_SYNCFS", "SYS_MSYNC", "SyscallNoError", "RawSyscallNoError",
		"Syscall9", "FcntlInt", "Exchangedata",
		"O_WRONLY", "O_RDWR", "O_APPEND", "O_TRUNC", "O_CREATE", "O_CREAT",
		"Create", "Creat", "WriteFile", "NewFile", "CopyFS", "Mknod", "Mknodat",
		"Truncate", "Ftruncate", "Symlink", "Symlinkat",
		"Clonefile", "Clonefileat", "Fclonefileat", "IoctlFileClone",
		"IoctlFileCloneRange", "FICLONE", "FICLONERANGE",
		"StartProcess", "ForkExec",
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
		"\t\"a/testdata/b\"\n\t\"os\"\n\t\"a/mytestdata\"\n\t\"modernc.org/sqlite\"\n"+
		"\t\"a/_x/b\"\n\t\"a/.x/b\"\n)\n")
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
	for _, d := range []string{"_tmp-x", ".hid"} {
		plant(d+"/skip.go", "func skip() { os.Rename(a, b) }\n")
		if err := os.Symlink("skip.go", filepath.Join(dir, d, "ln")); err != nil {
			t.Fatal(err)
		}
	}

	want := []string{
		"a/f.s <file> file .s",
		"b/f.S <file> file .S",
		"c/f.syso <file> file .syso",
		"imp.go <file> import C",
		"imp.go <file> import a/.x/b",
		"imp.go <file> import a/_x/b",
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
	sites, _, err := guardWalk(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sites {
		if s.line == 0 != (s.fn == guardFileFn && !strings.HasPrefix(s.name, "import")) {
			t.Errorf("site %v has line %d", s.guardKey, s.line)
		}
	}
}

func TestTS38WalkFindsImportsOfProcessAndPlugin(t *testing.T) {
	dir := t.TempDir()
	plant := guardPlanter(t, dir)
	plant("exec.go", "import \"os/exec\"\n")
	plant("alias.go", "import ex \"os/exec\"\n")
	plant("group.go", "import (\n\t\"golang.org/x/sys/execabs\"\n\t\"plugin\"\n)\n")
	plant("near.go", "import (\n\t\"os/execx\"\n\t\"pluginx\"\n\t\"x/plugin\"\n"+
		"\t\"golang.org/x/sys/execabsx\"\n\t\"golang.org/x/sys/unix\"\n)\n")
	want := []string{
		"alias.go <file> import os/exec",
		"exec.go <file> import os/exec",
		"group.go <file> import golang.org/x/sys/execabs",
		"group.go <file> import plugin",
	}
	if got := guardFound(t, dir); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
}

func TestTS38WalkFindsWriteCallsWithTheirQualifier(t *testing.T) {
	dir := t.TempDir()
	plant := guardPlanter(t, dir)
	plant("open.go", "func o() { root.OpenFile(n, os.O_WRONLY|os.O_TRUNC, 0) }\n")
	plant("calls.go", "func c() {\n\tos.WriteFile(n, b, 0)\n\tr.Create(n)\n\tf.Truncate(0)\n"+
		"\tos.StartProcess(n, a, p)\n}\n")
	plant("clone_darwin.go", "//go:build darwin\n\nfunc cl() { unix.Clonefile(a, b, 0) }\n")
	plant("clone_linux.go", "//go:build linux\n\nfunc cl() { unix.IoctlFileClone(1, 2) }\n")
	plant("mknod.go", "func mk() { syscall.Mknod(n, syscall.S_IFREG|0o600, 0) }\n")
	plant("mknodat_linux.go", "//go:build linux\n\n"+
		"func mkat() { unix.Mknodat(d, n, unix.S_IFREG|0o600, 0) }\n")
	want := []string{
		"calls.go c f.Truncate",
		"calls.go c os.StartProcess",
		"calls.go c os.WriteFile",
		"calls.go c r.Create",
		"clone_darwin.go cl unix.Clonefile",
		"clone_linux.go cl unix.IoctlFileClone",
		"mknod.go mk syscall.Mknod",
		"mknodat_linux.go mkat unix.Mknodat",
		"open.go o os.O_TRUNC",
		"open.go o os.O_WRONLY",
	}
	if got := guardFound(t, dir); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
}

func TestTS38ModSitesFindReplace(t *testing.T) {
	dir := t.TempDir()
	write := func(src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("module m\n\ngo 1.22\n")
	if s, err := guardModSites(dir); err != nil || len(s) != 0 {
		t.Errorf("no replace: sites %v, err %v", s, err)
	}
	write("module m\n\ngo 1.22\n\nreplace a.test/old => ./old\n\nreplace (\n\tb.test/old v1.0.0 => ./b\n)\n")
	s, err := guardModSites(dir)
	want := []guardSite{
		{guardKey{"go.mod", guardFileFn, "replace a.test/old", ""}, 5},
		{guardKey{"go.mod", guardFileFn, "replace b.test/old", ""}, 8},
	}
	if err != nil || !slices.Equal(s, want) {
		t.Errorf("sites %v, err %v, want %v", s, err, want)
	}
	if _, err := guardModSites(t.TempDir()); err == nil {
		t.Error("a missing go.mod gave no error")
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
		"file site": {[]guardSite{{guardKey{"a/f.s", guardFileFn, "file .s", ""}, 0}}, nil, nil,
			"a/f.s: <file>: file .s has no allow entry"},
		"dot import": {nil, []string{"b.go:3"}, nil, "b.go:3: dot import"},
		"blank reason": {[]guardSite{site}, nil,
			map[guardKey]guardEntry{k: {1, " \t"}}, "a.go: f: os.Rename: allow entry has no reason"},
	} {
		p := guardProblems(c.sites, c.dots, c.allow)
		if len(p) != 1 || !strings.HasPrefix(p[0], c.want) {
			t.Errorf("%s: problems %q, want %q", name, p, c.want)
		}
	}
}

func TestTS38KeyBindsTheQualifier(t *testing.T) {
	listed := guardKey{"rotate.go", "writeRecordFiles", "Rename", "safefile"}
	allow := map[guardKey]guardEntry{listed: {1, "reason"}}
	if p := guardProblems([]guardSite{{listed, 9}}, nil, allow); len(p) != 0 {
		t.Errorf("listed qualifier: %v", p)
	}
	for _, x := range []string{"root", "os"} {
		other := listed
		other.q = x
		want := []string{
			"rotate.go:9: writeRecordFiles: " + x + ".Rename has no allow entry",
			"stale entry: rotate.go: writeRecordFiles: safefile.Rename",
		}
		if p := guardProblems([]guardSite{{other, 9}}, nil, allow); !slices.Equal(p, want) {
			t.Errorf("qualifier %s: problems %q, want %q", x, p, want)
		}
	}
}
