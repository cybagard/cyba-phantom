//go:build unix && !aix && !solaris

package safefile

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/cybagard/cyba-phantom/internal/safefile/internal/seam"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

func TestTS38_FsyncMarkStepTable(t *testing.T) {
	for name, step := range stepErrs {
		want := name == "sync" || name == "dirsync"
		hook := &seam.Hooks{Step: func(string, string) error { return syscall.ENOSPC }}
		for kind, run := range map[string]func() error{
			"hook": func() error {
				return runStep(hook, name, "n", false, func() error { return nil })
			},
			"real": func() error {
				return runStep(&seam.Hooks{}, name, "n", false,
					func() error { return syscall.EIO })
			},
		} {
			err := run()
			if !errors.Is(err, step) {
				t.Errorf("%s %s: err = %v, want the step", name, kind, err)
			}
			if got := errors.Is(err, ErrFsyncFailed); got != want {
				t.Errorf("%s %s: mark = %v, want %v", name, kind, got, want)
			}
		}
	}
}

func TestTS38_FsyncMarkCrash(t *testing.T) {
	for _, name := range []string{"sync", "dirsync"} {
		h := &seam.Hooks{Step: func(string, string) error { return seam.Crash }}
		err := runStep(h, name, "n", false, func() error { return nil })
		if !errors.Is(err, seam.Crash) || errors.Is(err, ErrFsyncFailed) {
			t.Errorf("%s: err = %v, want Crash with no mark", name, err)
		}
	}
}

func TestTS38_FsyncMarkDirClose(t *testing.T) {
	h := &seam.Hooks{}
	err := syncAndClose(h, "d", &fakeDir{closeErr: syscall.EBADF})
	if !errors.Is(err, ErrDirSync) || errors.Is(err, ErrFsyncFailed) {
		t.Errorf("close error: err = %v, want ErrDirSync with no mark", err)
	}
	err = syncAndClose(h, "d", &fakeDir{syncErr: syscall.EIO, closeErr: syscall.EBADF})
	if !errors.Is(err, ErrFsyncFailed) {
		t.Errorf("sync error first: err = %v, want the mark", err)
	}
}

func TestTS38_FsyncMarkPublic(t *testing.T) {
	ops := map[string]func(*testing.T) error{
		"replace": func(t *testing.T) error {
			r, _ := privateRoot(t)
			w := fixedRule
			w.Check = func() error { return nil }
			return Replace(r, "f", []byte("x"), w)
		},
		"create": func(t *testing.T) error {
			r, _ := privateRoot(t)
			return CreateNew(r, "f", []byte("x"), fixedRule)
		},
	}
	for op, run := range ops {
		for name, step := range stepErrs {
			if op == "replace" && name == "link" || op == "create" &&
				(name == "check" || name == "rename") {
				continue
			}
			t.Run(op+"/"+name, func(t *testing.T) {
				safefiletest.Set(t, safefiletest.Hooks{Step: func(s, _ string) error {
					if s == name {
						return syscall.EIO
					}
					return nil
				}})
				err := run(t)
				if !errors.Is(err, step) {
					t.Fatalf("err = %v, want the step", err)
				}
				want := name == "sync" || name == "dirsync"
				if got := errors.Is(err, ErrFsyncFailed); got != want {
					t.Errorf("mark = %v, want %v", got, want)
				}
			})
		}
	}
}

func TestTS38_FsyncMarkJoin(t *testing.T) {
	t.Run("sync and remove", func(t *testing.T) {
		r, _ := privateRoot(t)
		synced := false
		safefiletest.Set(t, safefiletest.Hooks{Step: func(s, _ string) error {
			switch {
			case s == "sync":
				synced = true
				return syscall.EIO
			case s == "remove" && synced:
				return syscall.ENOSPC
			}
			return nil
		}})
		err := Replace(r, "f", []byte("x"), fixedRule)
		for _, want := range []error{ErrSync, ErrTempRemove, ErrFsyncFailed} {
			if !errors.Is(err, want) {
				t.Errorf("err = %v, does not match %v", err, want)
			}
		}
	})
	t.Run("remove and dirsync", func(t *testing.T) {
		r, _ := privateRoot(t)
		linked := false
		safefiletest.Set(t, safefiletest.Hooks{Step: func(s, _ string) error {
			switch {
			case s == "link":
				linked = true
			case s == "remove" && linked:
				return syscall.ENOSPC
			case s == "dirsync":
				return syscall.EIO
			}
			return nil
		}})
		err := CreateNew(r, "f", []byte("x"), fixedRule)
		for _, want := range []error{ErrTempRemove, ErrDirSync, ErrFsyncFailed} {
			if !errors.Is(err, want) {
				t.Errorf("err = %v, does not match %v", err, want)
			}
		}
	})
}

func TestTS38_FsyncMarkRuleRefusal(t *testing.T) {
	r, dir := root(t)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err := SyncDir(r, ".", dirRule)
	if !errors.Is(err, ErrMode) || errors.Is(err, ErrFsyncFailed) {
		t.Errorf("err = %v, want ErrMode with no mark", err)
	}
}

func TestTS38_FsyncMarkArgumentRefusal(t *testing.T) {
	r, dir := root(t)
	tree(t, dir)
	tests := []struct {
		name string
		root *os.Root
		rule Rule
	}{
		{"nil root", nil, dirRule},
		{"zero rule", r, Rule{}},
		{"file rule", r, base},
	}
	for _, tc := range tests {
		for _, name := range []string{".", "a"} {
			err := SyncDir(tc.root, name, tc.rule)
			if !errors.Is(err, ErrDirSync) || !errors.Is(err, ErrRule) {
				t.Errorf("%s %q: err = %v, want ErrDirSync and ErrRule", tc.name, name, err)
			}
			if errors.Is(err, ErrFsyncFailed) {
				t.Errorf("%s %q: err = %v, want no mark", tc.name, name, err)
			}
		}
	}
}

func TestTS38_FsyncMarkDirOpenEACCES(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the mode")
	}
	r, dir := root(t)
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err := SyncDir(r, ".", dirRule)
	if !errors.Is(err, syscall.EACCES) || errors.Is(err, ErrFsyncFailed) {
		t.Errorf("err = %v, want EACCES with no mark", err)
	}
}

// TestTS38_FsyncMarkDirOpenEMFILE runs in a child process, so no other test
// sees the lowered descriptor limit.
func TestTS38_FsyncMarkDirOpenEMFILE(t *testing.T) {
	const env = "SAFEFILE_EMFILE_CHILD"
	if os.Getenv(env) != "1" {
		cmd := exec.Command(os.Args[0], "-test.timeout=60s",
			"-test.run=^TestTS38_FsyncMarkDirOpenEMFILE$")
		cmd.Env = append(os.Environ(), env+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "emfile-ok") {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}
	r, _ := privateRoot(t)
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	lim.Cur = min(lim.Cur, 64)
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := os.Open(os.DevNull)
		if errors.Is(err, syscall.EMFILE) {
			break
		}
		if err != nil {
			t.Fatalf("fill: %v", err)
		}
		defer f.Close()
	}
	err := SyncDir(r, ".", dirRule)
	if !errors.Is(err, syscall.EMFILE) || !errors.Is(err, ErrDirSync) ||
		errors.Is(err, ErrFsyncFailed) {
		t.Fatalf("err = %v, want ErrDirSync with EMFILE and no mark", err)
	}
	fmt.Println("emfile-ok")
}
