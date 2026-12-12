package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// tmpfsMagic is the filesystem type number of tmpfs in statfs(2).
const tmpfsMagic = 0x01021994

// stateRoot makes the state directory of tempState on a memory filesystem.
func stateRoot(t *testing.T) string { return memoryRoot(t) }

// memoryRoot makes a state directory on a memory filesystem (tmpfs). The test
// cleanup removes it after the sensor stops.
func memoryRoot(t testing.TB) string {
	t.Helper()
	requireTmpfs(t, "/dev/shm")
	root, err := os.MkdirTemp("/dev/shm", "phantom-state-")
	mustOK(t, err)
	requireTmpfs(t, root)
	t.Cleanup(func() { removeStateDir(t, root) })
	mustOK(t, os.Chmod(root, 0o700))
	return root
}

// removeStateDir removes root. A failed remove fails the test with the path.
func removeStateDir(t testing.TB, root string) {
	t.Helper()
	if err := os.RemoveAll(root); err != nil {
		t.Errorf("remove of the state directory %s: %v", root, err)
	}
}

// errorRecorder is a testing.TB that records the Errorf calls and the
// cleanup functions. A call to a method that it does not define reaches the
// embedded test.
type errorRecorder struct {
	testing.TB
	errs     []string
	cleanups []func()
}

func (r *errorRecorder) Helper() {}

func (r *errorRecorder) Cleanup(f func()) { r.cleanups = append(r.cleanups, f) }

// runCleanups runs the recorded cleanup functions, last first.
func (r *errorRecorder) runCleanups() {
	for i := len(r.cleanups) - 1; i >= 0; i-- {
		r.cleanups[i]()
	}
}

func (r *errorRecorder) Errorf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

// TestRemoveStateDirReportsError makes the remove fail with a subdirectory
// that has mode 0o500 and holds a file. The remove must call Errorf once, with
// the path of the directory and the error of the remove.
func TestRemoveStateDirReportsError(t *testing.T) {
	root := lockedTree(t, t.TempDir())
	var rec errorRecorder
	removeStateDir(&rec, root)
	checkRemoveError(t, &rec, root)
}

// TestMemoryRootCleanupReportsError makes the remove of the root of memoryRoot
// fail. The cleanup that memoryRoot registers must call Errorf once, with the
// path and the error. So memoryRoot reports the error through removeStateDir.
func TestMemoryRootCleanupReportsError(t *testing.T) {
	rec := &errorRecorder{TB: t}
	root := memoryRoot(rec)
	// This runs after the mode restore of lockedTree, so /dev/shm stays clean.
	t.Cleanup(func() { removeStateDir(t, root) })
	lockedTree(t, root)
	rec.runCleanups()
	checkRemoveError(t, rec, root)
}

// lockedTree makes a subdirectory of root that has mode 0o500 and holds a
// file, so a remove of root fails. It skips the test for root. It returns root.
func lockedTree(t *testing.T, root string) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root can remove a directory that has mode 0o500")
	}
	locked := filepath.Join(root, "locked")
	mustOK(t, os.Mkdir(locked, 0o700))
	mustOK(t, os.WriteFile(filepath.Join(locked, "f"), nil, 0o600))
	mustOK(t, os.Chmod(locked, 0o500))
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	return root
}

// checkRemoveError checks for one Errorf call. It must have the error text
// and the path of the file that the remove fails on. That file is below root.
func checkRemoveError(t *testing.T, rec *errorRecorder, root string) {
	t.Helper()
	file := filepath.Join(root, "locked", "f")
	if len(rec.errs) != 1 || !strings.Contains(rec.errs[0], root) ||
		!strings.Contains(rec.errs[0], file) || !strings.Contains(rec.errs[0], "permission denied") {
		t.Errorf("Errorf calls %q, want one with the paths %s and %s and %q", rec.errs, root, file, "permission denied")
	}
}

// requireTmpfs stops the test if dir is not on a tmpfs. An error or another
// type fails the test, so a run cannot skip the check.
func requireTmpfs(t testing.TB, dir string) {
	t.Helper()
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		t.Fatalf("cannot read the filesystem type of %s: %v", dir, err)
	}
	if int64(st.Type) != tmpfsMagic {
		t.Fatalf("%s is not a tmpfs; the 250 ms test needs a memory filesystem", dir)
	}
}
