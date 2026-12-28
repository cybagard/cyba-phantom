package move

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

var rule = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelf}

// tree makes src/f, src/d/in and an empty dst below a new directory, and
// opens it as a root.
func tree(t *testing.T) (string, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"src/d", "dst"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for n, c := range map[string]string{"src/f": "data-f", "src/d/in": "data-in"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return dir, root
}

func exists(dir, rel string) bool {
	_, err := os.Lstat(filepath.Join(dir, rel))
	return err == nil
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return "missing"
	}
	return string(b)
}

// onlyOne checks that the entry is at from or at to, never at both.
func onlyOne(t *testing.T, dir, from, to string) (atTarget bool) {
	t.Helper()
	a, b := exists(dir, from), exists(dir, to)
	if a == b {
		t.Fatalf("entry at source %v, at target %v: want one place", a, b)
	}
	return b
}

// moveCase is a move of a file or of a directory with content. leaf is the
// name of the content below the entry, or empty for a file.
type moveCase struct {
	name, from, to, fdir, leaf, content string
}

var moveCases = []moveCase{
	{"file", "src/f", "dst/f", "src", "", "data-f"},
	{"dir", "src/d", "dst/d", "src", "/in", "data-in"},
}

// checkSide checks that the entry is at one side only, and that its content
// is at that side.
func (c moveCase) checkSide(t *testing.T, dir string, wantTarget bool) {
	t.Helper()
	got := onlyOne(t, dir, c.from, c.to)
	if got != wantTarget {
		t.Errorf("entry at target is %v", got)
	}
	side := c.from
	if got {
		side = c.to
	}
	if read(t, filepath.Join(dir, side+c.leaf)) != c.content {
		t.Errorf("content at %s is wrong", side)
	}
}

func noPath(t *testing.T, err error, dir string, names ...string) {
	t.Helper()
	for _, n := range append(names, dir, "src", "dst") {
		if strings.Contains(err.Error(), n) {
			t.Errorf("error text %q holds %q", err, n)
		}
	}
}

// T-S-38: a file and a directory move to another parent.
func TestTS38_MoveMovesFileAndDirectory(t *testing.T) {
	dir, root := tree(t)
	if err := Move(root, "src/f", "dst/g", rule); err != nil {
		t.Fatal(err)
	}
	if err := Move(root, "src/d", "dst/e", rule); err != nil {
		t.Fatal(err)
	}
	if err := Move(root, "dst/g", "top", rule); err != nil {
		t.Fatal(err)
	}
	if read(t, filepath.Join(dir, "top")) != "data-f" || exists(dir, "src/f") || exists(dir, "dst/g") {
		t.Error("the file did not move")
	}
	if read(t, filepath.Join(dir, "dst/e/in")) != "data-in" || exists(dir, "src/d") {
		t.Error("the directory did not move")
	}
}

// T-S-38: an existing target gives the exists error and nothing moves.
func TestTS38_MoveRefusesExistingTarget(t *testing.T) {
	dir, root := tree(t)
	mk := func(rel string, content *string) {
		p := filepath.Join(dir, rel)
		if content == nil {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			return
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(*content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keep := "keep"
	mk("dst/file", &keep)
	mk("dst/empty", nil)
	mk("dst/full/x", &keep)
	if err := os.Symlink("nowhere", filepath.Join(dir, "dst/dangling")); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"src/f", "src/d"} {
		for _, to := range []string{"dst/file", "dst/empty", "dst/full", "dst/dangling"} {
			err := Move(root, from, to, rule)
			var me *Error
			if !errors.As(err, &me) || me.Step != ErrExist || !errors.Is(err, fs.ErrExist) {
				t.Errorf("%s to %s: error %v", from, to, err)
				continue
			}
			if errors.Is(err, ErrMayBeRenamed) {
				t.Errorf("%s to %s: exists error says the entry can be moved", from, to)
			}
			noPath(t, err, dir, "empty", "dangling")
			if !exists(dir, from) {
				t.Errorf("%s to %s: the source is gone", from, to)
			}
		}
	}
	if read(t, filepath.Join(dir, "dst/file")) != "keep" || read(t, filepath.Join(dir, "dst/full/x")) != "keep" {
		t.Error("an existing target changed")
	}
	if _, err := os.Lstat(filepath.Join(dir, "dst/dangling")); err != nil {
		t.Error("the dangling link changed")
	}
}

// T-S-38: a link at the source, to a file or to a directory, is refused. The
// link and what it points at stay.
func TestTS38_MoveRefusesLinkSource(t *testing.T) {
	dir, root := tree(t)
	for name, target := range map[string]string{"lf": "f", "ld": "d"} {
		if err := os.Symlink(target, filepath.Join(dir, "src", name)); err != nil {
			t.Fatal(err)
		}
		err := Move(root, "src/"+name, "dst/"+name, rule)
		if !errors.Is(err, safefile.ErrSymlink) {
			t.Errorf("%s: error %v", name, err)
		}
		if !exists(dir, "src/"+name) || exists(dir, "dst/"+name) {
			t.Errorf("%s: the link moved", name)
		}
	}
	if !exists(dir, "src/f") || !exists(dir, "src/d/in") {
		t.Error("an entry that a link points at moved")
	}
}

// T-S-38: a link at any part of a parent is refused, in the middle or at the
// end. This holds for the source and the target. Nothing moves.
func TestTS38_MoveRefusesLinkParent(t *testing.T) {
	dir, root := tree(t)
	for _, d := range []string{"a/real/c", "z"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "a/real/c/f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for p, target := range map[string]string{"a/ln": "real", "a/real/mid": "c",
		"a/last": "../src", "top": "a/real"} {
		if err := os.Symlink(target, filepath.Join(dir, p)); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct{ from, to string }{
		{"a/ln/c/f", "z/f"}, {"a/real/mid/f", "z/f"}, {"top/c/f", "z/f"},
		{"a/last/f", "z/f"},
		{"src/f", "a/ln/c/new"}, {"src/f", "a/real/mid/new"}, {"src/f", "top/new"},
		{"src/f", "a/last/new"},
	}
	for _, c := range cases {
		err := Move(root, c.from, c.to, rule)
		var me *Error
		if !errors.Is(err, safefile.ErrSymlink) || !errors.As(err, &me) || me.Step != ErrOpen {
			t.Errorf("%s to %s: error %v", c.from, c.to, err)
		}
	}
	if !exists(dir, "src/f") || !exists(dir, "a/real/c/f") || exists(dir, "z/f") ||
		exists(dir, "a/real/c/new") || exists(dir, "src/new") || exists(dir, "a/real/new") {
		t.Error("an entry moved through a link")
	}
}

// T-S-38: a parent that becomes a link after the check, and before the open,
// is refused. The open of each parent runs the safe open of safefile.
func TestTS38_MoveRefusesParentSwappedAfterCheck(t *testing.T) {
	dir, root := tree(t)
	if err := os.Mkdir(filepath.Join(dir, "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	swapped := false
	safefiletest.Set(t, safefiletest.Hooks{AfterCheck: func(name string) {
		if name != "dst" {
			return
		}
		swapped = true
		if err := os.Rename(filepath.Join(dir, "dst"), filepath.Join(dir, "old")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink("other", filepath.Join(dir, "dst")); err != nil {
			t.Error(err)
		}
	}})
	err := Move(root, "src/f", "dst/f", rule)
	if !swapped || !errors.Is(err, safefile.ErrChanged) {
		t.Errorf("swapped %v, error %v", swapped, err)
	}
	if !exists(dir, "src/f") || exists(dir, "other/f") || exists(dir, "old/f") {
		t.Error("the entry moved")
	}
}

// T-S-38: a nil root, a bad name or a bad source type moves nothing. A bad
// name runs no step.
func TestTS38_MoveRefusesArgumentsAndSource(t *testing.T) {
	dir, root := tree(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "src/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	var steps []string
	safefiletest.Set(t, safefiletest.Hooks{Step: func(s, n string) error {
		steps = append(steps, s+" "+n)
		return nil
	}})
	if err := Move(nil, "src/f", "dst/f", rule); !errors.Is(err, safefile.ErrRule) {
		t.Errorf("nil root: %v", err)
	}
	for _, n := range []string{"", ".", "..", "/a", "a/", "a//b", "a/./b", "a/../b"} {
		for _, p := range [][2]string{{n, "dst/f"}, {"src/f", n}} {
			if err := Move(root, p[0], p[1], rule); !errors.Is(err, safefile.ErrName) {
				t.Errorf("%q to %q: %v", p[0], p[1], err)
			}
		}
	}
	if len(steps) != 0 {
		t.Errorf("steps ran: %v", steps)
	}
	if err := Move(root, "src/missing", "dst/f", rule); !errors.Is(err, safefile.ErrExamine) || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing source: %v", err)
	}
	if err := Move(root, "src/fifo", "dst/f", rule); !errors.Is(err, safefile.ErrType) {
		t.Errorf("fifo source: %v", err)
	}
	if err := Move(root, "src/f", "nodir/f", rule); !errors.Is(err, ErrOpen) || errors.Is(err, ErrMayBeRenamed) {
		t.Errorf("missing target parent: %v", err)
	}
	if err := Move(root, "src/f", "dst/f", safefile.Rule{}); !errors.Is(err, safefile.ErrRule) {
		t.Errorf("zero rule: %v", err)
	}
	if exists(dir, "dst/f") || !exists(dir, "src/f") {
		t.Error("a refused move changed the tree")
	}
}

// T-S-38: the errno of the rename call maps to its own fixed error. This test
// calls the mapping with the errno values.
func TestTS38_MoveClassifiesErrno(t *testing.T) {
	for _, c := range []struct {
		errno   error
		step    error
		may     bool
		another []error
	}{
		{syscall.EXDEV, ErrExdev, false, []error{ErrBusy, ErrExist, ErrRename}},
		{syscall.EBUSY, ErrBusy, false, []error{ErrExdev, ErrExist, ErrRename}},
		{syscall.EEXIST, ErrExist, false, []error{ErrExdev, ErrBusy, ErrRename}},
		{syscall.EIO, ErrRename, true, []error{ErrExdev, ErrBusy, ErrExist}},
	} {
		err := classify(&os.LinkError{Op: "rename", Old: "/secret/a", New: "/secret/b", Err: c.errno})
		if !errors.Is(err, c.step) || !errors.Is(err, c.errno) || errors.Is(err, ErrMayBeRenamed) != c.may {
			t.Errorf("%v: error %v", c.errno, err)
		}
		for _, o := range c.another {
			if errors.Is(err, o) {
				t.Errorf("%v: error also matches %v", c.errno, o)
			}
		}
		if strings.Contains(err.Error(), "secret") || err.Error() != c.step.Error() {
			t.Errorf("%v: text %q", c.errno, err)
		}
	}
}

// T-S-38: the test sets a rename call that fails with EXDEV or EBUSY. Move
// gives the fixed error and moves nothing.
func TestTS38_MoveReportsInjectedErrno(t *testing.T) {
	dir, root := tree(t)
	old := renameNoReplace
	t.Cleanup(func() { renameNoReplace = old })
	for errno, step := range map[error]error{syscall.EXDEV: ErrExdev, syscall.EBUSY: ErrBusy} {
		renameNoReplace = func(_, _ *os.File, _, _ string) error { return errno }
		err := Move(root, "src/f", "dst/f", rule)
		if !errors.Is(err, step) || errors.Is(err, ErrMayBeRenamed) {
			t.Errorf("%v: error %v", errno, err)
		}
		noPath(t, err, dir)
		if onlyOne(t, dir, "src/f", "dst/f") {
			t.Errorf("%v: the entry moved", errno)
		}
	}
}

// T-S-38: a real rename between two file systems gives the EXDEV error. It
// needs /dev/shm on another device than the temporary directory.
func TestTS38_MoveRealExdev(t *testing.T) {
	a := t.TempDir()
	b, err := os.MkdirTemp("/dev/shm", "move")
	if err != nil {
		t.Skipf("no /dev/shm: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(b) })
	var sa, sb syscall.Stat_t
	if syscall.Stat(a, &sa) != nil || syscall.Stat(b, &sb) != nil || sa.Dev == sb.Dev {
		t.Skip("the two directories share a device")
	}
	if err := os.WriteFile(filepath.Join(a, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	anyOwner := safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerAny}
	err = Move(root, strings.TrimPrefix(a, "/")+"/f", strings.TrimPrefix(b, "/")+"/f", anyOwner)
	if errors.Is(err, safefile.ErrSymlink) {
		t.Skip("a path part is a link")
	}
	if !errors.Is(err, ErrExdev) || errors.Is(err, ErrBusy) {
		t.Fatalf("error %v", err)
	}
	if err.Error() != ErrExdev.Error() {
		t.Errorf("text %q", err)
	}
	noPath(t, err, a, b, "/f")
	for _, p := range []string{a, b, "/f"} {
		if strings.Contains(fmt.Sprintf("%v", err), p) {
			t.Errorf("formatted error %v holds %q", err, p)
		}
	}
	if !exists(a, "f") || exists(b, "f") {
		t.Error("the entry moved")
	}
}

// T-S-38: the steps run in order, and a crash at each one stops the move with
// no later step. The entry is then at the source or at the target, never at
// both and never at neither.
func TestTS38_MoveCrashAtEachStep(t *testing.T) {
	for _, c := range moveCases {
		want := []string{"open " + c.fdir, "open dst", "rename " + c.from,
			"sync " + c.fdir, "sync dst"}
		for i := range want {
			t.Run(c.name+"/"+want[i], func(t *testing.T) {
				dir, root := tree(t)
				var steps []string
				safefiletest.Set(t, safefiletest.Hooks{Step: func(s, n string) error {
					steps = append(steps, s+" "+n)
					if len(steps) == i+1 {
						return safefiletest.Crash
					}
					return nil
				}})
				err := Move(root, c.from, c.to, rule)
				if !errors.Is(err, safefiletest.Crash) {
					t.Errorf("error %v", err)
				}
				var me *Error
				if errors.As(err, &me) {
					t.Error("a crash is a move error")
				}
				if len(steps) != i+1 || steps[i] != want[i] {
					t.Errorf("steps %v", steps)
				}
				c.checkSide(t, dir, i >= 3)
			})
		}
		t.Run(c.name+"/all", func(t *testing.T) {
			dir, root := tree(t)
			var steps []string
			safefiletest.Set(t, safefiletest.Hooks{Step: func(s, n string) error {
				steps = append(steps, s+" "+n)
				return nil
			}})
			if err := Move(root, c.from, c.to, rule); err != nil || strings.Join(steps, ",") != strings.Join(want, ",") {
				t.Errorf("error %v, steps %v, want %v", err, steps, want)
			}
			c.checkSide(t, dir, true)
		})
	}
}

// T-S-38: a hook error that is not a crash fails its step with the fixed
// error. After the rename the error says that the entry can be moved.
func TestTS38_MoveHookErrorFailsStep(t *testing.T) {
	boom := errors.New("injected")
	steps := []string{"open", "open", "rename", "sync", "sync"}
	stepErr := []error{ErrOpen, ErrOpen, ErrRename, ErrDirSync, ErrDirSync}
	for _, c := range moveCases {
		for i := range steps {
			t.Run(c.name+"/"+steps[i]+string(rune('0'+i)), func(t *testing.T) {
				dir, root := tree(t)
				n := 0
				safefiletest.Set(t, safefiletest.Hooks{Step: func(string, string) error {
					n++
					if n == i+1 {
						return boom
					}
					return nil
				}})
				err := Move(root, c.from, c.to, rule)
				var me *Error
				if !errors.As(err, &me) || me.Step != stepErr[i] || !errors.Is(err, boom) {
					t.Fatalf("error %v", err)
				}
				if may := i >= 2; errors.Is(err, ErrMayBeRenamed) != may {
					t.Errorf("may be renamed is %v", !may)
				}
				if strings.Contains(err.Error(), "src") || err.Error() != stepErr[i].Error() {
					t.Errorf("text %q", err)
				}
				c.checkSide(t, dir, i >= 3)
			})
		}
	}
}

// T-S-38: the sync runs on the parent directories that the rename used. A
// parent that another process swaps at the source sync still gets its sync,
// and the move gives no error.
func TestTS38_MoveSyncsHeldParents(t *testing.T) {
	dir, root := tree(t)
	var steps []string
	safefiletest.Set(t, safefiletest.Hooks{Step: func(s, n string) error {
		steps = append(steps, s+" "+n)
		if s == "sync" && n == "src" {
			if err := os.Rename(filepath.Join(dir, "dst"), filepath.Join(dir, "dst.old")); err != nil {
				t.Error(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "dst"), 0o700); err != nil {
				t.Error(err)
			}
		}
		return nil
	}})
	err := Move(root, "src/f", "dst/f", rule)
	want := "open src,open dst,rename src/f,sync src,sync dst"
	if err != nil || strings.Join(steps, ",") != want {
		t.Errorf("error %v, steps %v", err, steps)
	}
	if read(t, filepath.Join(dir, "dst.old/f")) != "data-f" || exists(dir, "dst/f") {
		t.Error("the entry is not in the old directory")
	}
}

// T-S-38: the open files of the process do not grow with the calls of Move.
// This holds for a success and for each early failure. The test does not run
// in parallel, so no other test changes the count.
func TestTS38_MoveLeavesNoOpenFile(t *testing.T) {
	_, root := tree(t)
	count := func() int {
		runtime.GC()
		runtime.GC()
		es, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Skipf("no /proc/self/fd: %v", err)
		}
		return len(es)
	}
	round := func() {
		for _, c := range [][2]string{{"src/f", "dst/f"}, {"dst/f", "src/f"},
			{"src/f", "nodir/f"}, {"src/missing", "dst/x"}, {"src/f", "src/d"}} {
			_ = Move(root, c[0], c[1], rule)
		}
	}
	round()
	before := count()
	for i := 0; i < 60; i++ {
		round()
	}
	if after := count(); after != before {
		t.Errorf("open files %d before, %d after", before, after)
	}
}

// T-S-38: a root that breaks the rule is refused, for a parent at the root and
// for a deeper parent. The entry stays at the source.
func TestTS38_MoveChecksRootRule(t *testing.T) {
	dir, root := tree(t)
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("data-top"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	strict := safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelf, Forbid: 0o077}
	for _, c := range [][2]string{{"f", "dst/f"}, {"src/f", "dst/f"}} {
		err := Move(root, c[0], c[1], strict)
		if !errors.Is(err, ErrOpen) || !errors.Is(err, safefile.ErrMode) {
			t.Errorf("%s to %s: error %v", c[0], c[1], err)
		}
		if !exists(dir, c[0]) || exists(dir, c[1]) {
			t.Errorf("%s to %s: the entry moved", c[0], c[1])
		}
	}
}

// T-S-38: a system with no rename call gives the not-supported error, runs no
// step and moves nothing. This is the path of a unix system that is not linux.
func TestTS38_MoveNotSupported(t *testing.T) {
	dir, root := tree(t)
	old := renameNoReplace
	renameNoReplace = nil
	t.Cleanup(func() { renameNoReplace = old })
	safefiletest.Set(t, safefiletest.Hooks{Step: func(s, n string) error {
		t.Errorf("step %s %s ran", s, n)
		return nil
	}})
	err := Move(root, "src/f", "dst/f", rule)
	if !errors.Is(err, ErrUnsupported) || errors.Is(err, ErrMayBeRenamed) {
		t.Errorf("error %v", err)
	}
	if onlyOne(t, dir, "src/f", "dst/f") {
		t.Error("the entry moved")
	}
}

// T-S-38: the rename call fails when a file is closed.
func TestTS38_Renameat2ClosedFile(t *testing.T) {
	dir := t.TempDir()
	a, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if err := renameat2(a, b, "x", "y"); err == nil {
		t.Error("closed source: no error")
	}
	b.Close()
	a, _ = os.Open(dir)
	defer a.Close()
	if err := renameat2(a, b, "x", "y"); err == nil {
		t.Error("closed target: no error")
	}
	b, _ = os.Open(dir)
	defer b.Close()
	if err := renameat2(a, b, "x", "y"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing entry: %v", err)
	}
}
