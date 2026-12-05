package tlog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

// injector fails the safefile steps that fail selects. A test sets fail after
// its setup, so the setup runs with no failure.
// The failure is err, or syscall.EIO when err is nil.
type injector struct {
	fail func(step, name string) bool
	err  error
}

func inject(t *testing.T) *injector {
	t.Helper()
	in := &injector{}
	safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
		if in.fail != nil && in.fail(step, name) {
			if in.err != nil {
				return in.err
			}
			return syscall.EIO
		}
		return nil
	}})
	return in
}

// on selects the steps with the name want and a name that match accepts.
func on(want string, match func(name string) bool) func(string, string) bool {
	return func(step, name string) bool { return step == want && match(name) }
}

func anyName(string) bool { return true }

func named(want string) func(string) bool { return func(name string) bool { return name == want } }

// stateDirSync selects the sync of the state directory itself. With after
// false it selects the sync before the fsync of the signer state file. With
// after true it selects the one after it.
func stateDirSync(after bool) func(string, string) bool {
	synced := false
	return func(step, name string) bool {
		if step == "sync" && name == stateName+".tmp" {
			synced = true
		}
		return step == "dirsync" && name == "." && synced == after
	}
}

// counter returns a report function and the number of its calls.
func counter() (report func(), calls *int) {
	n := 0
	return func() { n++ }, &n
}

// T-S-38: a failed fsync of the tree head, a tile or a log directory
// reports one time. A failed write or rename does not.
func TestTS38_LogReportsAFailedSync(t *testing.T) {
	headSynced := false
	for _, c := range []struct {
		name string
		fail func(step, name string) bool
		want int
	}{
		{"tile file", on("sync", func(n string) bool { return n != headName+tmpSuffix }), 1},
		{"head file", on("sync", named(headName+tmpSuffix)), 1},
		{"tile directory", on("dirsync", func(n string) bool { return strings.HasPrefix(n, "tile/") }), 1},
		{"head directory", func(step, name string) bool {
			if step == "sync" && name == headName+tmpSuffix {
				headSynced = true
			}
			return step == "dirsync" && name == "." && headSynced
		}, 1},
		{"write", on("write", anyName), 0},
		{"rename", on("rename", anyName), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			headSynced = false
			state, _ := newLogState(t)
			report, reports := counter()
			l, err := OpenLog(state, "tlog", WithSyncFault(report))
			must(t, err)
			t.Cleanup(func() { l.Close() })
			inject(t).fail = c.fail
			if _, err := l.AppendBatch(batchOf(0, 3)); err == nil {
				t.Fatal("the append did not fail")
			}
			if *reports != c.want {
				t.Errorf("%d reports, want %d", *reports, c.want)
			}
		})
	}
}

// T-S-38: a failed fsync of the log directory in Open reports.
// This is also true for a directory that Open makes.
func TestTS38_OpenReportsAFailedDirectorySync(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(map[bool]string{false: "new directory", true: "existing directory"}[existing], func(t *testing.T) {
			state, _ := newLogState(t)
			if existing {
				must(t, openTestLog(t, state).Close())
			}
			report, reports := counter()
			inject(t).fail = on("dirsync", named("tlog"))
			if _, err := OpenLog(state, "tlog", WithSyncFault(report)); err == nil {
				t.Fatal("the open did not fail")
			}
			if *reports != 1 {
				t.Errorf("%d reports, want 1", *reports)
			}
		})
	}
}

// T-S-38: a failed fsync of a key file, a key directory or the signer
// state reports one time. Another failed step does not.
func TestTS38_SignerReportsAFailedSync(t *testing.T) {
	for _, c := range []struct {
		name string
		fail func(step, name string) bool
		want int
	}{
		{"key file", on("sync", named(keyFile+".tmp")), 1},
		{"public key file", on("sync", named(vkeyFile+".tmp")), 1},
		{"keys directory", on("dirsync", named(keysDir)), 1},
		{"state directory of the keys", stateDirSync(false), 1},
		{"signer state file", on("sync", named(stateName+".tmp")), 1},
		{"signer state directory", stateDirSync(true), 1},
		{"write", on("write", anyName), 0},
		{"link", on("link", anyName), 0},
		{"create", on("create", anyName), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, _ := newState(t)
			report, reports := counter()
			inject(t).fail = c.fail
			_, err := LoadOrCreateSigner(root, nil, testOrigin, false, 0, WithSyncFault(report))
			if err == nil {
				t.Fatal("the first start did not fail")
			}
			if *reports != c.want {
				t.Errorf("%d reports, want %d", *reports, c.want)
			}
		})
	}
}

// lowFiles lowers the soft limit of open files to the lowest free descriptor,
// so that the next open fails with EMFILE. The test cannot run in parallel.
func lowFiles(t *testing.T) {
	t.Helper()
	var old syscall.Rlimit
	must(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old))
	t.Cleanup(func() { syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old) })
	f, err := os.Open(os.DevNull)
	must(t, err)
	low := old
	low.Cur = uint64(f.Fd())
	must(t, f.Close())
	must(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low))
}

// T-S-38: a failed fsync call reports one time, for any error. A failed open
// of a directory, a failed close, a rename and a write do not report. A failed
// sync that comes with a failed removal of the temporary file reports too.
func TestTS38_OnlyAFailedFsyncCallReports(t *testing.T) {
	type failer func(t *testing.T) func(step, name string) bool
	plain := func(f func(step, name string) bool) failer {
		return func(*testing.T) func(string, string) bool { return f }
	}
	// afterLink acts at the removal of the temporary public key file after the
	// link: the second removal. It fails the step when act gives true.
	afterLink := func(act func(t *testing.T) bool, also func(step, name string) bool) failer {
		return func(t *testing.T) func(string, string) bool {
			n := 0
			return func(step, name string) bool {
				if step == "remove" && name == vkeyFile+".tmp" {
					n++
					return n == 2 && act(t)
				}
				return also != nil && also(step, name)
			}
		}
	}
	type tc struct {
		name string
		mode string // "append", "create" (a key) or "rewrite" (the public key)
		fail failer
		err  error // the failure, or EIO
		want int
	}
	var cases []tc
	for _, e := range []error{syscall.ENODATA, syscall.EIO, syscall.ETIMEDOUT} {
		cases = append(cases,
			tc{"head file " + e.Error(), "append", plain(on("sync", named(headName+tmpSuffix))), e, 1},
			tc{"tile file " + e.Error(), "append", plain(on("sync", func(n string) bool { return n != headName+tmpSuffix })), e, 1})
	}
	cases = append(cases,
		tc{"directory sync of a log", "append", plain(on("dirsync", anyName)), syscall.ENODATA, 1},
		tc{"directory sync of keys", "create", plain(on("dirsync", named(keysDir))), syscall.ENODATA, 1},
		tc{"directory does not open", "create", afterLink(func(t *testing.T) bool { lowFiles(t); return false }, nil), nil, 0},
		tc{"rename", "append", plain(on("rename", anyName)), syscall.EIO, 0},
		tc{"write", "append", plain(on("write", anyName)), syscall.ENOSPC, 0},
		tc{"close", "append", plain(on("close", anyName)), syscall.EIO, 0},
		tc{"sync joined with a failed removal", "rewrite",
			afterLink(func(*testing.T) bool { return true }, on("dirsync", named("."))), syscall.EIO, 1},
		tc{"failed removal alone", "rewrite", afterLink(func(*testing.T) bool { return true }, nil), syscall.EIO, 0})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			report, reports := counter()
			in := inject(t)
			var err error
			switch c.mode {
			case "append":
				state, _ := newLogState(t)
				l, e := OpenLog(state, "tlog", WithSyncFault(report))
				must(t, e)
				t.Cleanup(func() { l.Close() })
				in.fail, in.err = c.fail(t), c.err
				_, err = l.AppendBatch(batchOf(0, 3))
			case "create":
				root, _ := newState(t)
				in.fail, in.err = c.fail(t), c.err
				_, err = LoadOrCreateSigner(root, nil, testOrigin, false, 0, WithSyncFault(report))
			case "rewrite":
				root, dir := newState(t)
				_, e := LoadOrCreateSigner(root, nil, testOrigin, false, 0)
				must(t, e)
				must(t, os.Remove(filepath.Join(dir, vkeyName)))
				in.fail, in.err = c.fail(t), c.err
				_, e = LoadOrCreateSigner(root, nil, testOrigin, true, 0, WithSyncFault(report))
				must(t, e)
			}
			if c.mode != "rewrite" && err == nil {
				t.Fatal("the call did not fail")
			}
			if c.name == "directory does not open" && !errors.Is(err, syscall.EMFILE) {
				t.Fatalf("the call gave %v, want EMFILE at the open of a directory", err)
			}
			if *reports != c.want {
				t.Errorf("%d reports, want %d", *reports, c.want)
			}
		})
	}
}

// T-S-38: a missing public key file is written again.
// A failed fsync of that write reports. The start goes on.
func TestTS38_SignerReportsAFailedSyncOfTheRewrittenPublicKey(t *testing.T) {
	for _, c := range []struct {
		name string
		fail func(step, name string) bool
		want int
	}{
		{"file", on("sync", named(vkeyFile+".tmp")), 1},
		{"directory", on("dirsync", named(".")), 1},
		{"write", on("write", anyName), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, dir := newState(t)
			in := inject(t)
			_, err := LoadOrCreateSigner(root, nil, testOrigin, false, 0)
			must(t, err)
			must(t, os.Remove(filepath.Join(dir, vkeyName)))
			report, reports := counter()
			in.fail = c.fail
			if _, err := LoadOrCreateSigner(root, nil, testOrigin, true, 0, WithSyncFault(report)); err != nil {
				t.Fatal(err)
			}
			if *reports != c.want {
				t.Errorf("%d reports, want %d", *reports, c.want)
			}
		})
	}
}

// T-S-38: a failed fsync of the signer state in a tick reports one time.
// Another failed step does not.
func TestTS38_CheckpointerReportsAFailedSync(t *testing.T) {
	for _, c := range []struct {
		name string
		fail func(step, name string) bool
		want int
	}{
		{"file", on("sync", named(stateName+".tmp")), 1},
		{"directory", on("dirsync", named(".")), 1},
		{"write", on("write", anyName), 0},
		{"rename", on("rename", anyName), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			state, dir := newLogState(t)
			report, reports := counter()
			l, err := OpenLog(state, "tlog", WithSyncFault(report))
			must(t, err)
			t.Cleanup(func() { l.Close() })
			appendTo(t, l, 0, 3)
			e := &ckEnv{l, state, dir, &fakeSink{}, nil, nil}
			e.signer, e.verifier = noteKeys(t, testOrigin, 1)
			e.put(t, e.signed(t, 0, emptyRoot))
			ck, err := NewCheckpointer(l, e.signer, e.verifier, e.sink, state, testOrigin, time.Minute, nil)
			must(t, err)
			inject(t).fail = c.fail
			ck.sign()
			if ck.Healthy() {
				t.Fatal("the checkpointer is healthy after the failed write")
			}
			if *reports != c.want {
				t.Errorf("%d reports, want %d", *reports, c.want)
			}
		})
	}
}

// T-S-38: a refusal of the directory rule is not a failed fsync. A link, a
// wrong mode, or a missing directory gives no report.
func TestTS38_RefusedDirectoryDoesNotReport(t *testing.T) {
	t.Run("log directory is a link", func(t *testing.T) {
		state, dir := newLogState(t)
		must(t, os.Mkdir(filepath.Join(dir, "real"), 0o700))
		must(t, os.Symlink("real", filepath.Join(dir, "tlog")))
		report, reports := counter()
		if _, err := OpenLog(state, "tlog", WithSyncFault(report)); err == nil {
			t.Fatal("the open did not fail")
		}
		if *reports != 0 {
			t.Errorf("%d reports, want 0", *reports)
		}
	})
	t.Run("state directory mode", func(t *testing.T) {
		state, dir := newLogState(t)
		must(t, os.Chmod(dir, 0o750))
		report, reports := counter()
		if _, err := OpenLog(state, "tlog", WithSyncFault(report)); err == nil {
			t.Fatal("the open did not fail")
		}
		if *reports != 0 {
			t.Errorf("%d reports, want 0", *reports)
		}
	})
	t.Run("keys directory mode", func(t *testing.T) {
		root, dir := newState(t)
		report, reports := counter()
		// After the last key file, the keys directory gets a mode that the rule
		// refuses. The sync of the keys directory then refuses it.
		inject(t).fail = func(step, name string) bool {
			if step == "sync" && name == vkeyFile+".tmp" {
				must(t, os.Chmod(filepath.Join(dir, keysDir), 0o755))
			}
			return false
		}
		_, err := LoadOrCreateSigner(root, nil, testOrigin, false, 0, WithSyncFault(report))
		if err == nil || !strings.Contains(err.Error(), "cannot sync the directory") {
			t.Fatalf("the first start gave %v, want a refused sync of the directory", err)
		}
		if *reports != 0 {
			t.Errorf("%d reports, want 0", *reports)
		}
	})
}

// T-S-38: Open syncs the directories of the tiles again. A failed fsync
// there reports one time.
func TestTS38_OpenReportsAFailedTileDirectorySync(t *testing.T) {
	state, _ := newLogState(t)
	l := openTestLog(t, state)
	appendTo(t, l, 0, 3)
	must(t, l.Close())
	report, reports := counter()
	inject(t).fail = on("dirsync", func(n string) bool { return strings.HasPrefix(n, "tile/") })
	if _, err := OpenLog(state, "tlog", WithSyncFault(report)); err == nil {
		t.Fatal("the open did not fail")
	}
	if *reports != 1 {
		t.Errorf("%d reports, want 1", *reports)
	}
}

// T-S-38: after a delete of a stale partial tile file, a failed fsync of its
// directory reports one time.
func TestTS38_FailedSyncAfterDeletingStaleTileFileReports(t *testing.T) {
	state, dir := newLogState(t)
	report, reports := counter()
	l, err := OpenLog(state, "tlog", WithSyncFault(report))
	must(t, err)
	t.Cleanup(func() { l.Close() })
	appendTo(t, l, 0, 3)
	partial := filepath.Join(dir, "tlog", tilePath(tlog.Tile{H: TileHeight}, 3))
	// The tile gets full, so the first partial file is stale. The batch
	// deletes it and then syncs the tile directory again.
	inject(t).fail = func(step, name string) bool {
		if step != "dirsync" || !strings.HasPrefix(name, "tile/") {
			return false
		}
		_, err := os.Lstat(partial)
		return errors.Is(err, os.ErrNotExist)
	}
	if _, err := l.AppendBatch(batchOf(3, 300)); err == nil {
		t.Fatal("the append did not fail")
	}
	if *reports != 1 {
		t.Errorf("%d reports, want 1", *reports)
	}
}

// T-S-38: a failed fsync of the spool does not go to the report function.
func TestTS38_SpoolDoesNotReportAFailedSync(t *testing.T) {
	for _, st := range []string{"sync", "dirsync"} {
		t.Run(st, func(t *testing.T) {
			state, _ := newLogState(t)
			report, reports := counter()
			l, err := OpenLog(state, "tlog", WithSyncFault(report))
			must(t, err)
			t.Cleanup(func() { l.Close() })
			signer, verifier := noteKeys(t, testOrigin, 1)
			sp, err := OpenSpool(state, nil, testOrigin, verifier, spoolTargets)
			must(t, err)
			msg, err := SignCheckpoint(signer, 5, testRoot())
			must(t, err)
			inject(t).fail = on(st, anyName)
			if err := sp.Add(5, msg); err == nil {
				t.Fatal("the add did not fail")
			}
			if *reports != 0 {
				t.Errorf("%d reports, want 0", *reports)
			}
		})
	}
}
