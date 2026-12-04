package tlog

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/safefile/safefiletest"
)

// testLog holds every stored hash of a log in memory. It builds the tiles that
// the store gets. Append is not part of the store.
type testLog struct {
	hashes []tlog.Hash
	n      int64
	label  string // text of the records; "record" if empty
}

// fork returns a log with the first n records of l. The records after n have
// the text label.
func (l *testLog) fork(t *testing.T, n int64, label string) *testLog {
	t.Helper()
	f := &testLog{hashes: slices.Clone(l.hashes[:tlog.StoredHashCount(n)]), n: n, label: label}
	return f
}

// tileData returns the data of tile t.
func (l *testLog) tileData(t tlog.Tile) []byte {
	var data []byte
	for j := 0; j < t.W; j++ {
		h := l.hashes[tlog.StoredHashIndex(t.H*t.L, t.N*fullWidth+int64(j))]
		data = append(data, h[:]...)
	}
	return data
}

func (l *testLog) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		out[i] = l.hashes[x]
	}
	return out, nil
}

func (l *testLog) root(t *testing.T, n int64) tlog.Hash {
	t.Helper()
	h, err := tlog.TreeHash(n, l)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// extend adds records until the log has n records.
func (l *testLog) extend(t *testing.T, n int64) {
	t.Helper()
	label := cmp.Or(l.label, "record")
	for ; l.n < n; l.n++ {
		hs, err := tlog.StoredHashes(l.n, []byte(fmt.Sprintf("%s %d", label, l.n)), l)
		if err != nil {
			t.Fatal(err)
		}
		l.hashes = append(l.hashes, hs...)
	}
}

// put writes the tiles for the growth from..to, without the tree head.
func (l *testLog) put(t *testing.T, s *Store, from, to int64) {
	t.Helper()
	l.extend(t, to)
	for _, tile := range tlog.NewTiles(TileHeight, from, to) {
		if err := s.WriteTile(tile, l.tileData(tile)); err != nil {
			t.Fatal(err)
		}
	}
}

// commit writes the tiles, then the tree head.
func (l *testLog) commit(t *testing.T, s *Store, from, to int64) {
	t.Helper()
	l.put(t, s, from, to)
	if err := s.SetHead(to, l.root(t, to)); err != nil {
		t.Fatal(err)
	}
}

func openStore(t *testing.T, state *os.Root) *Store {
	t.Helper()
	s, err := Open(state, "tlog")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// newLogState makes a state directory with mode 0700. The test directory of
// the testing package can have other modes.
func newLogState(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r, dir
}

func TestTU07ReopenGivesSameSizeAndRoot(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	if size, root := s.TreeHead(); size != 0 || root != emptyRoot {
		t.Fatalf("new log: size %d, root %x", size, root)
	}
	var l testLog
	var from int64
	for _, n := range []int64{1, 3, 255, 256, 257, 600} {
		l.commit(t, s, from, n)
		from = n
		s.Close()
		s = openStore(t, state)
		if size, root := s.TreeHead(); size != n || root != l.root(t, n) {
			t.Fatalf("after reopen at %d: size %d, root %x", n, size, root)
		}
	}
}

func TestTU07OpenAfterTilesBeforeHead(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5) // a crash here leaves a wider tile and the old head
	s.Close()
	s = openStore(t, state)
	if size, root := s.TreeHead(); size != 3 || root != l.root(t, 3) {
		t.Fatalf("size %d, root %x", size, root)
	}
}

func TestTU07HeadIsWrittenLast(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.extend(t, 3)
	head := filepath.Join(dir, "tlog", headName)
	empty, err := os.ReadFile(head)
	mustNil(t, err)
	// The Step hook records the renames and the directory syncs, in order.
	var steps []string
	onSteps(t, func(step, name string) error {
		switch step {
		case "rename", "dirsync":
			steps = append(steps, step+" "+name)
		}
		return nil
	})
	if err := s.SetHead(3, l.root(t, 3)); err == nil {
		t.Fatal("tree head accepted with no tiles")
	}
	if now, _ := os.ReadFile(head); !bytes.Equal(now, empty) || len(steps) != 0 {
		t.Fatalf("a refused tree head changed the head file, steps %q", steps)
	}
	l.put(t, s, 0, 3)
	var e *Error
	if err := s.SetHead(3, tlog.Hash{1}); !errors.As(err, &e) || e.Rule != ruleRoot {
		t.Fatalf("wrong root over stored tiles: %v", err)
	}
	if slices.Contains(steps, "rename head.tmp") {
		t.Fatalf("a tree head over the wrong root was written, steps %q", steps)
	}
	mustNil(t, s.SetHead(3, l.root(t, 3)))
	// The tile is renamed. Then each directory of the tile is synced. The head
	// file is renamed last. The last step syncs the log directory.
	want := []string{"rename 3.tmp", "dirsync tile/8/0/000.p", "dirsync tile/8/0", "dirsync tile/8",
		"dirsync tile", "dirsync .", "rename head.tmp", "dirsync ."}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
	if err := s.SetHead(2, l.root(t, 2)); err == nil {
		t.Fatal("tree head got smaller")
	}
}

// recordDurableSteps records the steps of the write of the file name. The file
// is below the log directory log. It uses a Step hook of safefile. The hook
// also checks the state of the files at the steps "sync" and "rename". The test
// removes the hook when it ends.
func recordDurableSteps(t *testing.T, log, name string, data []byte) *[]string {
	t.Helper()
	var steps []string
	tmp := filepath.Join(log, name+tmpSuffix)
	final := filepath.Join(log, name)
	holds := func(file string) bool {
		b, err := os.ReadFile(file)
		return err == nil && bytes.Equal(b, data)
	}
	onSteps(t, func(step, n string) error {
		steps = append(steps, step)
		switch step {
		case "sync":
			if !holds(tmp) || holds(final) {
				t.Error("file sync: the temporary file lacks the data, or the final file has it already")
			}
		case "rename":
			if n != path.Base(name)+tmpSuffix || !holds(tmp) || holds(final) {
				t.Errorf("rename of %s: wrong name or state", n)
			}
		}
		return nil
	})
	return &steps
}

// The real call. A hook of a test calls it when it only records or checks.
var realSync = (*os.File).Sync

// stepFn is one function of the Step hook of safefile. It gets the step and the
// name of the file or directory of the step. The name of a file step is the
// name of the temporary file, with no directory part. The name of a directory
// sync is the directory below the root of the call. A non-nil result fails the
// step. The result safefiletest.Crash stops the write at the step.
type stepFn func(step, name string) error

var (
	stepFns []*stepFn
	stepsOn bool
)

// onSteps adds fn to the Step hook of safefile. Only one set of hooks is active
// at a time. So the first call of a test sets one hook, and each call adds a
// function to it. The functions run in the order of their calls. The first
// error stops the step. The returned function removes fn. The test removes it
// when it ends too. The state is package state. The tests that call onSteps
// are not parallel.
func onSteps(t testing.TB, fn stepFn) (stop func()) {
	t.Helper()
	if !stepsOn {
		safefiletest.Set(t, safefiletest.Hooks{Step: func(step, name string) error {
			for _, f := range slices.Clone(stepFns) {
				if err := (*f)(step, name); err != nil {
					return err
				}
			}
			return nil
		}})
		stepsOn = true
		t.Cleanup(func() { stepsOn, stepFns = false, nil })
	}
	p := &fn
	stepFns = append(stepFns, p)
	stop = func() { stepFns = slices.DeleteFunc(stepFns, func(q *stepFn) bool { return q == p }) }
	t.Cleanup(stop)
	return stop
}

// syncedText is the path and the text of a temporary file at its fsync.
type syncedText struct{ path, text string }

// textAtSync reads the file that a file-sync hook gets. The fsync must come
// after the write. textAtSync does not examine the text. The method check
// reports an empty text and a text that differs from the final file.
func textAtSync(t *testing.T, f *os.File) syncedText {
	t.Helper()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Errorf("file sync: %v", err)
	}
	return syncedText{f.Name(), string(b)}
}

// check compares the text at the fsync with the final file. The final name is
// the path without its temporary suffixes. The text must be complete: the same
// as in the final file, and not empty.
func (s syncedText) check(t *testing.T) {
	t.Helper()
	final := s.path
	for strings.HasSuffix(final, tmpSuffix) {
		final = strings.TrimSuffix(final, tmpSuffix)
	}
	b, err := os.ReadFile(final)
	if err != nil || s.text == "" || string(b) != s.text {
		t.Errorf("%s held %d bytes at its fsync, the final file holds %d bytes (%v); want the same, not empty", filepath.Base(s.path), len(s.text), len(b), err)
	}
}

// namesAtSync lists the directory that a directory-sync hook gets. No name
// of a temporary file can be there: the rename and the link are done.
func namesAtSync(t *testing.T, d *os.File) []string {
	t.Helper()
	entries, err := os.ReadDir(d.Name())
	if err != nil {
		t.Errorf("directory sync: %v", err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), tmpSuffix) {
			t.Errorf("directory sync of %s: %s is still there", filepath.Base(d.Name()), e.Name())
		}
		names = append(names, e.Name())
	}
	return names
}

// hooks holds the calls that setHooks replaces. A nil field keeps the call.
type hooks struct {
	file func(*os.File) error // fsync of a file
	dir  func(*os.File) error // fsync of a directory
}

// Only setHooks sets the hooks. They replace the fsync calls of the key files,
// the signer state and the spool. The tile files and the head file do not use
// them: their steps go through safefile, and onSteps sees them. setHooks sets
// the calls in h and restores the earlier calls when t ends. The returned
// function restores them earlier. The calls are package state. Two parallel
// tests that use them at the same time can race. t.Setenv panics if the test
// or an ancestor is parallel. t.Parallel panics after a call of setHooks. A
// parallel subtest of a test that calls setHooks is not refused. A fuzz test
// can call setHooks too.
func setHooks(t testing.TB, h hooks) (restore func()) {
	t.Helper()
	t.Setenv("TLOG_TEST_HOOKS", "1")
	oldFile, oldDir := syncFile, syncDirFile
	restore = func() { syncFile, syncDirFile = oldFile, oldDir }
	t.Cleanup(restore)
	if h.file != nil {
		syncFile = h.file
	}
	if h.dir != nil {
		syncDirFile = h.dir
	}
	return restore
}

// T-U-07: without setHooks, the durability calls are the functions of the os
// package. A call that does nothing cannot pass.
func TestTU07DurabilityHooksAreTheFunctionsOfTheOsPackage(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want any
	}{
		{"syncFile", syncFile, (*os.File).Sync},
		{"syncDirFile", syncDirFile, (*os.File).Sync},
	} {
		if reflect.ValueOf(c.got).Pointer() != reflect.ValueOf(c.want).Pointer() {
			t.Errorf("%s is not the function of the os package", c.name)
		}
	}
}

// A tile or the tree head is durable in this order. First, the store writes the
// temporary file and calls fsync on it. Then it renames the file. For a tile,
// WriteTile stops here. SetHead then calls fsync on the directory and on each
// parent. This comes before the head file. For the head file, the last step is
// fsync on the log directory.
func TestTU07WriteOrderIsTempFsyncRenameDirectoryFsync(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	log := filepath.Join(dir, "tlog")
	var l testLog
	l.extend(t, 3)

	t.Run("tile", func(t *testing.T) {
		tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
		steps := recordDurableSteps(t, log, tile.Path(), l.tileData(tile))
		mustNil(t, s.WriteTile(tile, l.tileData(tile)))
		want := []string{"remove", "create", "write", "sync", "close", "rename"}
		if !slices.Equal(*steps, want) {
			t.Fatalf("got %q, want %q", *steps, want)
		}
	})
	t.Run("full tile", func(t *testing.T) {
		// A new store: no partial file is there to delete afterwards.
		state, dir := newLogState(t)
		s := openStore(t, state)
		var l testLog
		l.extend(t, fullWidth)
		tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: fullWidth}
		steps := recordDurableSteps(t, filepath.Join(dir, "tlog"), tile.Path(), l.tileData(tile))
		mustNil(t, s.WriteTile(tile, l.tileData(tile)))
		// The full tile and its temporary file are in the level directory.
		want := []string{"remove", "create", "write", "sync", "close", "rename"}
		if !slices.Equal(*steps, want) {
			t.Fatalf("got %q, want %q", *steps, want)
		}
	})
	t.Run("directories and tree head", func(t *testing.T) {
		var steps []string
		onSteps(t, func(step, name string) error {
			switch step {
			case "sync":
				steps = append(steps, "sync file")
			case "rename":
				steps = append(steps, "rename "+strings.TrimSuffix(name, tmpSuffix))
			case "dirsync":
				steps = append(steps, "sync dir "+name)
			}
			return nil
		})
		mustNil(t, s.SetHead(3, l.root(t, 3)))
		want := []string{"sync dir tile/8/0/000.p", "sync dir tile/8/0", "sync dir tile/8",
			"sync dir tile", "sync dir .", "sync file", "rename head", "sync dir ."}
		if !slices.Equal(steps, want) {
			t.Fatalf("got %q, want %q", steps, want)
		}
		if !slices.Equal(partialFiles(t, dir), []string{"3"}) {
			t.Fatalf("files after SetHead: %v", partialFiles(t, dir))
		}
	})
}

// A failed fsync of the temporary file gives an error. The store does not
// rename the file, so no tile file is there.
func TestTU07FailedFileFsyncWritesNoTile(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.extend(t, 3)
	onSteps(t, func(step, _ string) error {
		if step == "sync" {
			return errors.New("injected")
		}
		return nil
	})
	tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	err := s.WriteTile(tile, l.tileData(tile))
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleWrite {
		t.Fatalf("got %v, want the rule %q", err, ruleWrite)
	}
	if _, err := os.Lstat(filepath.Join(dir, "tlog", tile.Path())); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the tile file is there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "tlog", tile.Path()+tmpSuffix)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the temporary file is there: %v", err)
	}
}

// tempNames lists the names below dir that hold "tmp": the temporary files.
func tempNames(t *testing.T, dir string) []string {
	t.Helper()
	var names []string
	mustNil(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.Contains(d.Name(), "tmp") {
			names = append(names, d.Name())
		}
		return err
	}))
	return names
}

// T-S-38: a failed step of a write keeps the old file. It leaves no temporary
// file. The write is of a tile file or the head file. Only the rename error
// can match safefile.ErrMayBeRenamed here.
func TestTS38FailedStepKeepsTheOldFileAndLeavesNoTemporaryFile(t *testing.T) {
	for _, name := range []string{headName, "tile/8/0/000.p/3"} {
		for _, step := range []string{"create", "write", "sync", "close", "rename"} {
			t.Run(name+" "+step, func(t *testing.T) {
				state, dir := newLogState(t)
				s := openStore(t, state)
				log := filepath.Join(dir, "tlog")
				old, next := bytes.Repeat([]byte{1}, 96), bytes.Repeat([]byte{2}, 96)
				mustNil(t, s.writeFile(name, old))
				onSteps(t, func(st, _ string) error {
					if st == step {
						return errors.New("injected")
					}
					return nil
				})
				err := s.writeFile(name, next)
				if err == nil {
					t.Fatal("the write gave no error")
				}
				if got := errors.Is(err, safefile.ErrMayBeRenamed); got != (step == "rename") {
					t.Fatalf("errors.Is(err, ErrMayBeRenamed) = %v for the step %s", got, step)
				}
				if got, err := os.ReadFile(filepath.Join(log, name)); err != nil || !bytes.Equal(got, old) {
					t.Fatalf("the final file holds %d bytes (%v), want the old bytes", len(got), err)
				}
				if names := tempNames(t, log); len(names) != 0 {
					t.Fatalf("temporary files after the failure: %q", names)
				}
			})
		}
	}
}

// T-S-38: take a crash at each step of the write of a tile file or the head
// file. Then the final name holds the old bytes or the new bytes, never a
// part. The next Open or the next write removes the leftover temporary file.
func TestTS38CrashAtEachStepLeavesTheOldOrTheNewFile(t *testing.T) {
	for _, name := range []string{headName, "tile/8/0/000.p/3"} {
		// The write of the head file has the step "dirsync" after the rename.
		steps := []string{"remove", "create", "write", "sync", "close", "rename"}
		if name == headName {
			steps = append(steps, "dirsync")
		}
		for _, step := range steps {
			t.Run(name+" "+step, func(t *testing.T) {
				state, dir := newLogState(t)
				s := openStore(t, state)
				log := filepath.Join(dir, "tlog")
				old, next := bytes.Repeat([]byte{1}, 96), bytes.Repeat([]byte{2}, 96)
				mustNil(t, s.writeFile(name, old))
				stop := onSteps(t, func(st, _ string) error {
					if st == step {
						return safefiletest.Crash
					}
					return nil
				})
				if err := s.writeFile(name, next); !errors.Is(err, safefiletest.Crash) {
					t.Fatalf("got %v, want the crash", err)
				}
				stop()
				want := old
				if step == "dirsync" {
					want = next
				}
				if got, err := os.ReadFile(filepath.Join(log, name)); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("the final file holds %d bytes (%v), want the whole old or new file", len(got), err)
				}
				left := step != "remove" && step != "create" && step != "dirsync"
				if names := tempNames(t, log); (len(names) != 0) != left {
					t.Fatalf("temporary files after the crash: %q, want some: %v", names, left)
				}
				if name != headName {
					// Open tidies the tiles that the head does not cover.
					s.Close()
					s = openStore(t, state)
					if names := tempNames(t, log); len(names) != 0 {
						t.Fatalf("temporary files after Open: %q", names)
					}
				}
				mustNil(t, s.writeFile(name, next))
				if names := tempNames(t, log); len(names) != 0 {
					t.Fatalf("temporary files after the next write: %q", names)
				}
				if got, err := os.ReadFile(filepath.Join(log, name)); err != nil || !bytes.Equal(got, next) {
					t.Fatalf("the next write left %d bytes (%v), want the new file", len(got), err)
				}
			})
		}
	}
}

// A new log has a tree head of size 0 before the first tile is written.
func TestTU07OpenWritesEmptyHead(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var want [headSize]byte
	copy(want[sizeLen:], emptyRoot[:])
	if got, err := os.ReadFile(filepath.Join(dir, "tlog", headName)); err != nil || !bytes.Equal(got, want[:]) {
		t.Fatalf("head file after the first Open: %x, %v", got, err)
	}
	// A crash after the first tile and before the first tree head.
	var l testLog
	l.put(t, s, 0, 3)
	s.Close()
	s = openStore(t, state)
	if size, root := s.TreeHead(); size != 0 || root != emptyRoot {
		t.Fatalf("size %d, root %x", size, root)
	}
	// The log grows with other records over the stale tiles.
	o := l.fork(t, 0, "other")
	o.commit(t, s, 0, 5)
}

func TestTU07OpenWithLeftoverHeadTemporaryFile(t *testing.T) {
	state, dir := newLogState(t)
	mustNil(t, os.Mkdir(filepath.Join(dir, "tlog"), dirMode))
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", headName+tmpSuffix), []byte("x"), fileMode))
	s := openStore(t, state)
	if size, root := s.TreeHead(); size != 0 || root != emptyRoot {
		t.Fatalf("size %d, root %x", size, root)
	}
	if _, err := os.Stat(filepath.Join(dir, "tlog", headName+tmpSuffix)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the temporary file stays: %v", err)
	}
}

// No head and a file that is not the temporary file of the head means loss or
// tampering. Open does not repair it.
func TestTS13OpenRefusesTilesWithoutHead(t *testing.T) {
	state, dir := newLogState(t)
	mustNil(t, os.Mkdir(filepath.Join(dir, "tlog"), dirMode))
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", headName+tmpSuffix), []byte("x"), fileMode))
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", "other"), nil, fileMode))
	snapshot := tree(t, dir)
	_, err := Open(state, "tlog")
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleEmpty || e.Name != headName {
		t.Fatalf("got %v", err)
	}
	if tree(t, dir) != snapshot {
		t.Fatal("Open changed the files")
	}
}

// A size above the limit is an error before any hash is computed. x/mod does
// not end for a size above 2^62.
func TestTS13HugeTreeSizeIsAnError(t *testing.T) {
	for _, size := range []uint64{maxSize + 1, 1 << 62, 1<<63 - 1, 1 << 63, 1<<64 - 1} {
		state, dir := newLogState(t)
		openStore(t, state).Close()
		var b [headSize]byte
		binary.BigEndian.PutUint64(b[:], size)
		mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", headName), b[:], fileMode))
		err := within(t, func() error { _, err := Open(state, "tlog"); return err })
		var e *Error
		if !errors.As(err, &e) || e.Rule != ruleSize || e.Name != headName {
			t.Fatalf("size %d: %v", size, err)
		}
	}
	state, _ := newLogState(t)
	s := openStore(t, state)
	for _, size := range []int64{maxSize + 1, 1 << 62, math.MaxInt64} {
		err := within(t, func() error { return s.SetHead(size, tlog.Hash{}) })
		var e *Error
		if !errors.As(err, &e) || e.Rule != ruleSize {
			t.Fatalf("SetHead(%d): %v", size, err)
		}
	}
	t.Run("limit", func(t *testing.T) {
		state, dir := newLogState(t)
		openStore(t, state).Close()
		var b [headSize]byte
		binary.BigEndian.PutUint64(b[:], maxSize)
		mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", headName), b[:], fileMode))
		// A head of exactly maxSize is valid. Its top tile is missing.
		err := within(t, func() error { _, err := Open(state, "tlog"); return err })
		var e *Error
		if want := "tile/8/6/000.p/1"; !errors.As(err, &e) || e.Rule != ruleMissing || e.Name != want {
			t.Fatalf("got %v, want the rule %q for %s", err, ruleMissing, want)
		}
		// A direct call of verify refuses a size outside the range.
		empty, _ := newLogState(t)
		s := openStore(t, empty)
		for _, n := range []int64{-1, maxSize + 1} {
			_, err := s.verify(tlog.Tree{N: n})
			if !errors.As(err, &e) || e.Rule != ruleSize {
				t.Fatalf("verify(%d): %v", n, err)
			}
		}
	})
}

// within runs f and fails the test if f does not return in a short time.
func within(t *testing.T, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("call did not return")
		return nil
	}
}

func TestTU07FullTileIsNeverWrittenAgain(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 256)
	tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: fullWidth}
	file := filepath.Join(dir, "tlog", tile.Path())
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fiBefore, err := os.Stat(file)
	mustNil(t, err)
	if err := s.WriteTile(tile, before); err != nil {
		t.Fatalf("same bytes: %v", err)
	}
	if fiAfter, err := os.Stat(file); err != nil || !os.SameFile(fiBefore, fiAfter) {
		t.Fatalf("the same bytes made a new file: %v", err)
	}
	other := bytes.Clone(before)
	other[0] ^= 1
	err = s.WriteTile(tile, other)
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleRewrite || e.Name != tile.Path() {
		t.Fatalf("other bytes: %v", err)
	}
	if after, _ := os.ReadFile(file); !bytes.Equal(after, before) {
		t.Fatal("the full tile changed")
	}
}

func TestTU07OnePartialFileForEachTile(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	var from int64
	for _, n := range []int64{1, 2, 5, 256, 300} {
		l.commit(t, s, from, n)
		from = n
		perTile := map[string]int{}
		filepath.WalkDir(filepath.Join(dir, "tlog", "tile"), func(p string, d fs.DirEntry, _ error) error {
			if !d.IsDir() && strings.HasSuffix(filepath.Dir(p), ".p") {
				perTile[filepath.Dir(p)]++
			}
			return nil
		})
		for tile, count := range perTile {
			if count > 1 {
				t.Fatalf("size %d: %d partial files for %s", n, count, tile)
			}
		}
		full := filepath.Join(dir, "tlog", "tile", "8", "0", "000.p")
		if n >= 256 && perTile[full] != 0 {
			t.Fatalf("size %d: the full tile has a partial file", n)
		}
	}
}

func TestTS13OpenRejectsBadFiles(t *testing.T) {
	const size = 600
	// TreeHash at this size reads these two tiles.
	tail := tlog.Tile{H: TileHeight, L: 0, N: 2, W: size - 512}
	upper := tlog.Tile{H: TileHeight, L: 1, N: 0, W: 2}
	cases := []struct {
		name, file, rule string
		change           func(t *testing.T, file string)
	}{
		{"changed tile", upper.Path(), ruleRoot, func(t *testing.T, f string) { flipByte(t, f, 40) }},
		{"changed partial tile", tail.Path(), ruleRoot, func(t *testing.T, f string) { flipByte(t, f, 0) }},
		{"short tile", tail.Path(), ruleLength, func(t *testing.T, f string) { mustNil(t, os.Truncate(f, 64)) }},
		{"missing tile", upper.Path(), ruleMissing, func(t *testing.T, f string) { mustNil(t, os.Remove(f)) }},
		{"other root", headName, ruleRoot, func(t *testing.T, f string) { flipByte(t, f, 20) }},
		{"short head", headName, ruleHead, func(t *testing.T, f string) { mustNil(t, os.Truncate(f, 39)) }},
		{"missing head", headName, ruleEmpty, func(t *testing.T, f string) { mustNil(t, os.Remove(f)) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, dir := newLogState(t)
			s := openStore(t, state)
			var l testLog
			l.commit(t, s, 0, size)
			s.Close()
			// A temporary file of the store stays too.
			mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", tail.Path()+tmpSuffix), []byte("x"), fileMode))
			file := filepath.Join(dir, "tlog", c.file)
			c.change(t, file)
			snapshot := tree(t, dir)
			_, err := Open(state, "tlog")
			if err == nil {
				t.Fatal("open succeeded")
			}
			text := err.Error()
			if !strings.Contains(text, c.rule) || (c.file != headName && !strings.Contains(text, c.file)) {
				t.Fatalf("error does not name the file and the rule: %q", text)
			}
			raw, _ := os.ReadFile(file)
			for _, enc := range []string{
				hex.EncodeToString(raw),
				base64.StdEncoding.EncodeToString(raw),
				base64.URLEncoding.EncodeToString(raw),
				base64.RawStdEncoding.EncodeToString(raw),
			} {
				if len(raw) > 0 && strings.Contains(text, enc) {
					t.Fatalf("error holds file bytes: %q", text)
				}
			}
			if after := tree(t, dir); after != snapshot {
				t.Fatal("open changed the files")
			}
		})
	}
}

func TestTS13StoreNeverChangesModes(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files: %v", err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range []string{"Chmod", "Chown", "Chtimes"} {
			if bytes.Contains(src, []byte(call)) {
				t.Errorf("%s names %s", file, call)
			}
		}
	}
}

// The error names the file that failed, not the narrower file that the reader
// asked for first. The name is never empty.
func TestTS13ErrorNamesTheFileThatFailed(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 600)
	s.Close()
	// The root computation reads the partial tile of width 88. A short file of
	// width 100 replaces it.
	tail := tlog.Tile{H: TileHeight, L: 0, N: 2, W: 88}
	wide := tail
	wide.W = 100
	mustNil(t, os.Remove(filepath.Join(dir, "tlog", tail.Path())))
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", wide.Path()), make([]byte, 64), fileMode))
	_, err := Open(state, "tlog")
	var e *Error
	if !errors.As(err, &e) || e.Name != wide.Path() || e.Rule != ruleLength {
		t.Fatalf("got %v", err)
	}

	state, _ = newLogState(t)
	s = openStore(t, state)
	err = s.SetHead(0, tlog.Hash{1})
	if !errors.As(err, &e) || e.Name != headName || e.Rule != ruleRoot {
		t.Fatalf("wrong root for size 0: %v", err)
	}
}

// crashAfterTiles returns a store with a tree head of size head and the tiles
// up to size more, written by the log l, and the same store after a restart.
func crashAfterTiles(t *testing.T, head, more int64) (*os.Root, string, *testLog, *Store) {
	t.Helper()
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, head)
	l.put(t, s, head, more)
	s.Close()
	return state, dir, &l, openStore(t, state)
}

// Hashes beyond the tree head are not committed. After a crash, the log grows
// with other records over them, in the same partial width and in the full tile.
func TestTU07CrashAfterTilesThenOtherRecords(t *testing.T) {
	for _, to := range []int64{5, 256, 300} {
		_, _, l, s := crashAfterTiles(t, 3, to)
		o := l.fork(t, 3, "other")
		o.commit(t, s, 3, to)
		if size, root := s.TreeHead(); size != to || root != o.root(t, to) {
			t.Fatalf("size %d: head %d, %x", to, size, root)
		}
	}
}

// A stale file is wider than the new write and differs only beyond the tree
// head. The store writes the new file, then deletes the stale file.
func TestTU07NarrowerWriteReplacesStaleWiderFile(t *testing.T) {
	for _, stale := range []int64{5, 256} {
		state, dir, l, s := crashAfterTiles(t, 3, stale)
		o := l.fork(t, 3, "other")
		o.commit(t, s, 3, 4)
		if names := partialFiles(t, dir); !slices.Equal(names, []string{"4"}) {
			t.Fatalf("stale %d: files after the write: %v", stale, names)
		}
		full := tlog.Tile{H: TileHeight, L: 0, N: 0, W: fullWidth}
		if _, err := os.Stat(filepath.Join(dir, "tlog", full.Path())); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("stale %d: the stale full tile stays: %v", stale, err)
		}
		s.Close()
		s = openStore(t, state)
		if size, root := s.TreeHead(); size != 4 || root != o.root(t, 4) {
			t.Fatalf("stale %d: size %d, root %x", stale, size, root)
		}
		if names := partialFiles(t, dir); !slices.Equal(names, []string{"4"}) {
			t.Fatalf("stale %d: files after Open: %v", stale, names)
		}
	}
}

// A write that changes a covered hash is an error, at every width.
func TestTU07CoveredHashesNeverChange(t *testing.T) {
	cases := []struct {
		name         string
		head, stored int64
		width        int
	}{
		{"same width", 5, 5, 5},
		{"narrower than head", 5, 5, 3},
		{"wider than head", 5, 5, 7},
		{"wider than the stored file", 3, 3, 5},
		{"narrower than a wider stored file", 3, 5, 4},
		{"narrower after the full tile", 256, 256, 3},
		{"full tile", 256, 256, 256},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, dir := newLogState(t)
			s := openStore(t, state)
			var l testLog
			l.commit(t, s, 0, c.head)
			l.put(t, s, c.head, c.stored)
			// The first 3 records are other records: they differ in covered hashes.
			o := l.fork(t, 0, "other")
			o.extend(t, 300)
			tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: c.width}
			before := tree(t, dir)
			err := s.WriteTile(tile, o.tileData(tile))
			var e *Error
			if !errors.As(err, &e) || e.Rule != ruleRewrite || !strings.HasPrefix(e.Name, "tile/8/0/000") {
				t.Fatalf("got %v", err)
			}
			if tree(t, dir) != before {
				t.Fatal("the failed write changed a file")
			}
		})
	}
}

// A narrower write that matches the stored hashes is accepted and makes no file.
func TestTU07NarrowerMatchingWriteMakesNoFile(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 5)
	before := tree(t, dir)
	tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	mustNil(t, s.WriteTile(tile, l.tileData(tile)))
	if tree(t, dir) != before {
		t.Fatal("the write changed a file")
	}
}

// SetHead refuses a new head if the tiles no longer give the stored head.
func TestTU07SetHeadChecksTheStoredHead(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	// A wider file with correct hashes. It is not a write through the store.
	l.extend(t, 5)
	wide := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", wide.Path()), l.tileData(wide), fileMode))
	root := l.root(t, 5)
	// The file of the stored head changes in a covered hash.
	flipByte(t, filepath.Join(dir, "tlog", tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}.Path()), 0)
	err := s.SetHead(5, root)
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleRoot {
		t.Fatalf("got %v", err)
	}
	if size, _ := s.TreeHead(); size != 3 {
		t.Fatalf("size %d", size)
	}
}

// SetHead refuses a tree head if a stored file of a tile that the new root
// computation reads has other hashes in the range that the new head covers. The
// next Open would refuse that head. A refused call changes no file.
func TestTU07SetHeadRefusesFilesThatDisagree(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, s *Store, dir string, l *testLog) (size int64, other *testLog)
	}{
		{"planted wider file with other records", func(t *testing.T, s *Store, dir string, l *testLog) (int64, *testLog) {
			l.commit(t, s, 0, 3)
			o := l.fork(t, 0, "forged")
			o.extend(t, 5)
			wide := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
			mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", wide.Path()), o.tileData(wide), fileMode))
			return 5, o
		}},
		{"stored file of the lost batch next to a file with other records", func(t *testing.T, s *Store, dir string, l *testLog) (int64, *testLog) {
			l.commit(t, s, 0, 3)
			l.put(t, s, 3, 9)
			o := l.fork(t, 3, "other")
			o.extend(t, 5)
			w5 := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
			mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", w5.Path()), o.tileData(w5), fileMode))
			return 5, o
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, dir := newLogState(t)
			s := openStore(t, state)
			var l testLog
			size, other := c.setup(t, s, dir, &l)
			before := tree(t, dir)
			err := s.SetHead(size, other.root(t, size))
			var e *Error
			if !errors.As(err, &e) || e.Rule != ruleRewrite {
				t.Fatalf("got %v", err)
			}
			if n, _ := s.TreeHead(); n != 3 || tree(t, dir) != before {
				t.Fatalf("a refused SetHead changed the head (%d) or a file", n)
			}
		})
	}
}

// After a crash, the hashes of a lost batch are in a tile file, but this Store
// did not write them. SetHead refuses them until WriteTile accepts the same
// hashes.
func TestTU07SetHeadRefusesHashesThatThisStoreDidNotWrite(t *testing.T) {
	_, dir, l, s := crashAfterTiles(t, 3, 5)
	headFile := filepath.Join(dir, "tlog", headName)
	before, err := os.ReadFile(headFile)
	mustNil(t, err)
	err = s.SetHead(4, l.root(t, 4))
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleUnwritten {
		t.Fatalf("got %v", err)
	}
	if after, _ := os.ReadFile(headFile); !bytes.Equal(after, before) {
		t.Fatal("a refused SetHead changed the head file")
	}
	// The same records again: WriteTile finds the hashes in the wider file and
	// makes no file.
	tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 4}
	files := tree(t, dir)
	mustNil(t, s.WriteTile(tile, l.tileData(tile)))
	if tree(t, dir) != files {
		t.Fatal("the write changed a file")
	}
	mustNil(t, s.SetHead(4, l.root(t, 4)))
	if len(s.written) != 0 {
		t.Fatalf("written tiles stay after SetHead: %v", s.written)
	}
}

func TestTU07WriteTileCountsTilesOfOneBatch(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.extend(t, 300)
	for i := range maxBatchTiles {
		s.written[tlog.Tile{H: TileHeight, L: 0, N: int64(i) + 1000}] = 1
	}
	before := tree(t, dir)
	tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	var e *Error
	if err := s.WriteTile(tile, l.tileData(tile)); !errors.As(err, &e) || e.Rule != ruleBatch || tree(t, dir) != before {
		t.Fatalf("got %v", err)
	}
	// A tile of the batch can be written again.
	tile.N = 1000
	s.written[tileKey(tile)] = 1
	mustNil(t, s.WriteTile(tile, make([]byte, 3*tlog.HashSize)))
}

// WriteTile does not count a tile that the tree head covers in full as a tile
// of the batch.
func TestTU07WriteOfCoveredTileIsNotCounted(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	for i := range maxBatchTiles - 1 {
		s.written[tlog.Tile{H: TileHeight, L: 0, N: int64(i) + 1000}] = 1
	}
	old := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	next := tlog.Tile{H: TileHeight, L: 0, N: 1, W: 1}
	for _, c := range []struct {
		tile tlog.Tile
		data []byte
	}{{old, l.tileData(old)}, {next, make([]byte, tlog.HashSize)}, {old, l.tileData(old)}} {
		mustNil(t, s.WriteTile(c.tile, c.data))
	}
}

// dirNames returns the names in the directory dir.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	mustNil(t, err)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

// After a crash, a tile beyond the tree head can have two partial files. Open
// tidies the tiles from the first tile beyond the head up to maxBatchTiles
// tiles above it. It does not read a tile outside this range.
func TestTS13OpenTidiesTilesBeyondTheHeadOnlyInRange(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var a testLog
	a.commit(t, s, 0, 256) // the first tile beyond the head is tile 1
	s.Close()
	plant := func(l int, n int64) string {
		var partial string
		for _, w := range []int{3, 5} {
			file := filepath.Join(dir, "tlog", tlog.Tile{H: TileHeight, L: l, N: n, W: w}.Path())
			partial = filepath.Dir(file)
			mustNil(t, os.MkdirAll(partial, dirMode))
			mustNil(t, os.WriteFile(file, make([]byte, w*tlog.HashSize), fileMode))
		}
		return partial
	}
	first, last := plant(0, 1), plant(0, 1+maxBatchTiles)
	top := plant(maxLevel, 0) // the highest level is in the range too
	outside := plant(0, 2+maxBatchTiles)
	openStore(t, state)
	for _, p := range []string{first, last, top} {
		if got := dirNames(t, p); !slices.Equal(got, []string{"5"}) {
			t.Fatalf("files of %s after Open: %v", p, got)
		}
	}
	if got := dirNames(t, outside); !slices.Equal(got, []string{"3", "5"}) {
		t.Fatalf("Open changed the tile outside the range: %v", got)
	}
	t.Run("not read", openSkipsATileOutsideTheRange)
}

// openSkipsATileOutsideTheRange shows that Open refuses a tile file with a
// wrong length in the range beyond the tree head. The same file outside it
// stays, because Open does not read it.
func openSkipsATileOutsideTheRange(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var a testLog
	a.commit(t, s, 0, 256) // the first tile beyond the head is tile 1
	s.Close()
	// plant makes a good file of width 3 and a file of width 5 that holds four
	// hashes. A read of the second file gives a length error.
	plant := func(n int64) (string, []byte) {
		var bad string
		for _, w := range []int{3, 5} {
			file := filepath.Join(dir, "tlog", tlog.Tile{H: TileHeight, L: 0, N: n, W: w}.Path())
			size := w * tlog.HashSize
			if w == 5 {
				size = 4 * tlog.HashSize
			}
			mustNil(t, os.MkdirAll(filepath.Dir(file), dirMode))
			mustNil(t, os.WriteFile(file, make([]byte, size), fileMode))
			bad = file
		}
		b, err := os.ReadFile(bad)
		mustNil(t, err)
		return bad, b
	}
	outside, content := plant(2 + maxBatchTiles)
	before := tree(t, dir)
	openStore(t, state).Close()
	if tree(t, dir) != before {
		t.Fatal("Open changed a file outside the range")
	}
	if got, err := os.ReadFile(outside); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("the file outside the range changed: %v", err)
	}
	// Control: the same file in the range gives an error.
	plant(1 + maxBatchTiles)
	s, err := Open(state, "tlog")
	if err == nil {
		s.Close()
		t.Fatal("Open accepted a wrong length file in the range")
	}
	bad := tlog.Tile{H: TileHeight, L: 0, N: 1 + maxBatchTiles, W: 5}.Path()
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleLength || e.Name != bad {
		t.Fatalf("got %v, want the rule %q for %s", err, ruleLength, bad)
	}
}

// subtreeLog makes a log of the given number of subtrees of 256 leaves. It
// builds the tiles of level 1 and above from arbitrary hashes of the subtrees.
// With level0, it links one file for all tiles of level 0. Open does not read
// the tiles of level 0, because the size is a multiple of 256.
func subtreeLog(t *testing.T, tiles int, level0 bool) (*os.Root, string, int64, tlog.Hash) {
	t.Helper()
	state, dir := newLogState(t)
	openStore(t, state).Close()
	var m testLog // the tree over the hashes of the subtrees of 256 leaves
	for j := range int64(tiles) {
		h := tlog.Hash(sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(j))))
		hs, err := tlog.StoredHashesForRecordHash(j, h, &m)
		mustNil(t, err)
		m.hashes = append(m.hashes, hs...)
	}
	size := int64(tiles) * fullWidth
	log := filepath.Join(dir, "tlog")
	base := filepath.Join(log, "base")
	mustNil(t, os.WriteFile(base, make([]byte, fullWidth*tlog.HashSize), fileMode))
	for _, tile := range tlog.NewTiles(TileHeight, 0, size) {
		file := filepath.Join(log, tile.Path())
		if tile.L == 0 && !level0 {
			continue
		}
		mustNil(t, os.MkdirAll(filepath.Dir(file), dirMode))
		if tile.L == 0 {
			mustNil(t, os.Link(base, file))
			continue
		}
		up := tlog.Tile{H: TileHeight, L: tile.L - 1, N: tile.N, W: tile.W}
		mustNil(t, os.WriteFile(file, m.tileData(up), fileMode))
	}
	mustNil(t, os.Remove(base))
	head := binary.BigEndian.AppendUint64(nil, uint64(size))
	root := m.root(t, int64(tiles))
	mustNil(t, os.WriteFile(filepath.Join(log, headName), append(head, root[:]...), fileMode))
	return state, dir, size, root
}

// Open skips a group directory that is not there. It then goes on at the first
// tile of the next group. Here the group of tile 1005 is not there, and tile
// 2000 is in the next group.
func TestTS13OpenJumpsToTheNextGroupAfterAMissingGroup(t *testing.T) {
	state, dir, size, root := subtreeLog(t, groupTiles+5, false)
	partial := filepath.Join(dir, "tlog", "tile", "8", "0", "x002", "000.p")
	for _, w := range []int{3, 5} {
		file := filepath.Join(partial, strconv.Itoa(w))
		mustNil(t, os.MkdirAll(partial, dirMode))
		mustNil(t, os.WriteFile(file, make([]byte, w*tlog.HashSize), fileMode))
	}
	if n, got := openStore(t, state).TreeHead(); n != size || got != root {
		t.Fatalf("Open gave %d, %x", n, got)
	}
	if got := dirNames(t, partial); !slices.Equal(got, []string{"5"}) {
		t.Fatalf("files of tile 2000 after Open: %v", got)
	}
}

// A log that Open accepts can have more than 8 million leaves. Its level 0
// tiles are then in more than 32 group directories. Open must succeed. The
// names that it reads depend on the bound for the tiles beyond the head. They
// do not depend on the size of the log.
func TestTS13OpenSucceedsWhenTilesSpanManyGroupDirectories(t *testing.T) {
	const tiles = 33*groupTiles + 1
	state, dir, size, root := subtreeLog(t, tiles, true)
	log := filepath.Join(dir, "tlog")
	groups := 0
	for _, name := range dirNames(t, filepath.Join(log, "tile", "8", "0")) {
		if strings.HasPrefix(name, "x") {
			groups++
		}
	}
	if groups <= 32 {
		t.Fatalf("only %d group directories", groups)
	}
	if n, got := openStore(t, state).TreeHead(); n != size || got != root {
		t.Fatalf("Open gave %d, %x", n, got)
	}
}

// At most one partial file stays for a tile. This holds after a write of the
// tile and the tree head. It holds after an Open that reads the tile too.
// WriteTile alone deletes no file: SetHead deletes the narrower file.
func TestTU07OnePartialFileStaysAfterWriteAndAfterOpenThatReadsTheTile(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5)
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"3", "5"}) {
		t.Fatalf("files after WriteTile: %v", names)
	}
	mustNil(t, s.SetHead(5, l.root(t, 5)))
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"5"}) {
		t.Fatalf("files after the write: %v", names)
	}
	s.Close()
	// A crash between the rename of width 5 and the delete of width 3.
	narrow := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", narrow.Path()), l.tileData(narrow), fileMode))
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"3", "5"}) {
		t.Fatalf("files after the crash: %v", names)
	}
	openStore(t, state)
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"5"}) {
		t.Fatalf("files after Open: %v", names)
	}
}

func TestTU07DirectoryWithTooManyNamesIsAnError(t *testing.T) {
	fill := func(t *testing.T, dir string, from, n int) {
		for i := from; i < from+n; i++ {
			mustNil(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("junk%d", i)), nil, fileMode))
		}
	}
	const rel = "tile/8/0/000.p"
	state, dir := committedLog(t, 3)
	names, err := os.ReadDir(filepath.Join(dir, "tlog", rel))
	mustNil(t, err)
	fill(t, filepath.Join(dir, "tlog", rel), 0, maxPartialNames-len(names))
	openStore(t, state) // the limit is allowed
	fill(t, filepath.Join(dir, "tlog", rel), maxPartialNames, 1)
	if e := openErr(t, state, ruleTooMany); e.Name != rel {
		t.Fatalf("name %q", e.Name)
	}
}

// Open and SetHead delete the temporary file of a full tile, which is in the
// level directory.
func TestTU07TidyDeletesTemporaryFileOfFullTile(t *testing.T) {
	state, dir := committedLog(t, 3) // Open reads tile 0
	full := filepath.Join(dir, "tlog", tlog.Tile{H: TileHeight, L: 0, N: 0, W: fullWidth}.Path()+tmpSuffix)
	mustNil(t, os.WriteFile(full, []byte("x"), fileMode))
	s := openStore(t, state)
	if _, err := os.Lstat(full); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("open: the temporary file stays: %v", err)
	}
	var l testLog
	l.extend(t, 258)
	tmp := filepath.Join(dir, "tlog", tlog.Tile{H: TileHeight, L: 0, N: 1, W: fullWidth}.Path()+tmpSuffix)
	mustNil(t, os.WriteFile(tmp, []byte("x"), fileMode))
	l.commit(t, s, 3, 258)
	if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("write: the temporary file stays: %v", err)
	}
}

func TestTU07TileCoordinateBound(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	one := make([]byte, tlog.HashSize)
	for _, c := range []struct {
		l    int
		n    int64
		fail bool
	}{{0, 1 << 40, true}, {0, 1<<40 - 1, false}, {6, 0, false}, {6, 1, true}, {7, 0, true}} {
		err := s.WriteTile(tlog.Tile{H: TileHeight, L: c.l, N: c.n, W: 1}, one)
		var e *Error
		if bad := errors.As(err, &e) && e.Rule == ruleTile; bad != c.fail {
			t.Errorf("level %d, tile %d: %v", c.l, c.n, err)
		}
	}
	for _, tile := range []tlog.Tile{{H: TileHeight - 1, W: 1}, {H: TileHeight, L: -1, W: 1}} {
		var e *Error
		if err := s.WriteTile(tile, one); !errors.As(err, &e) || e.Rule != ruleTile {
			t.Errorf("height %d, level %d: %v", tile.H, tile.L, err)
		}
	}
}

// Open checks all files before it deletes one. A failed check deletes nothing,
// not even a temporary file.
func TestTU07OpenFailureDeletesNothing(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5)
	s.Close()
	t3 := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	t5 := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", t3.Path()), l.tileData(t3), fileMode))
	flipByte(t, filepath.Join(dir, "tlog", t5.Path()), 0)
	for _, tmp := range []string{t5.Path(), tlog.Tile{H: TileHeight, L: 0, N: 0, W: fullWidth}.Path()} {
		mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", tmp+tmpSuffix), []byte("x"), fileMode))
	}
	before := tree(t, dir)
	openErr(t, state, ruleRewrite)
	if tree(t, dir) != before {
		t.Fatal("a failed open changed a file")
	}
}

// The file that a rename replaces must agree in the covered hashes too.
func TestTU07WriteRefusesToReplaceAFileWithOtherCoveredHashes(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 9)
	o := l.fork(t, 0, "other")
	o.extend(t, 4)
	w4 := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 4}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", w4.Path()), o.tileData(w4), fileMode))
	// The new data has the covered hashes of the widest file.
	f := l.fork(t, 3, "x")
	f.extend(t, 4)
	before := tree(t, dir)
	err := s.WriteTile(w4, f.tileData(w4))
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleRewrite || e.Name != w4.Path() || tree(t, dir) != before {
		t.Fatalf("got %v", err)
	}
}

// partialFiles returns the names in the partial directory of tile 0 at level 0.
func partialFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dir, "tlog", "tile", "8", "0", "000.p"))
	mustNil(t, err)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestTU07OpenDeletesNarrowerPartialFile(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5)
	s.Close()
	// A crash between the rename of width 5 and the delete of width 3.
	narrow := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", narrow.Path()), l.tileData(narrow), fileMode))
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", narrow.Path()+tmpSuffix), []byte("x"), fileMode))
	openStore(t, state)
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"5"}) {
		t.Fatalf("files after Open: %v", names)
	}
}

// staleNarrowLog makes a log with a narrower partial file that Open deletes.
// The head covers 3 hashes. The files of tile 0 have widths 3 and 5.
func staleNarrowLog(t *testing.T) (*os.Root, string) {
	t.Helper()
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5)
	s.Close()
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"3", "5"}) {
		t.Fatalf("files before Open: %v", names)
	}
	return state, dir
}

// T-U-07: Open deletes a stale file, and then calls fsync on its directory.
// The fsync of that directory before the delete does not count.
func TestTU07OpenSyncsTheDirectoryAfterTheDelete(t *testing.T) {
	state, dir := staleNarrowLog(t)
	stale := filepath.Join(dir, "tlog", "tile/8/0/000.p/3")
	var steps []string
	onSteps(t, func(step, name string) error {
		if step == "dirsync" && name == "tile/8/0/000.p" {
			state := "gone"
			if _, err := os.Lstat(stale); err == nil {
				state = "there"
			}
			steps = append(steps, "sync tile directory, stale file "+state)
		}
		return nil
	})
	openStore(t, state)
	want := []string{"sync tile directory, stale file there", "sync tile directory, stale file gone"}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
}

// T-U-07: a failed delete in Open gives an error. The files stay.
func TestTU07OpenFailedDeleteIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can delete a file in a directory with no write bit")
	}
	state, dir := staleNarrowLog(t)
	partial := filepath.Join(dir, "tlog", "tile/8/0/000.p")
	mustNil(t, os.Chmod(partial, 0o500))
	t.Cleanup(func() { os.Chmod(partial, dirMode) })
	_, err := Open(state, "tlog")
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleWrite || e.Name != "tile/8/0/000.p/3" {
		t.Fatalf("got %v, want the rule %q for the stale file", err, ruleWrite)
	}
	mustNil(t, os.Chmod(partial, dirMode))
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"3", "5"}) {
		t.Fatalf("files after the failed Open: %v", names)
	}
}

// Open tidies the tiles beyond the head in two partial directories that share
// their parents. It calls fsync on each of these directories one time.
func TestTU07OpenSyncsSharedParentsOnce(t *testing.T) {
	state, dir := newLogState(t)
	openStore(t, state).Close()
	for n := int64(1); n <= 2; n++ {
		file := filepath.Join(dir, "tlog", tlog.Tile{H: TileHeight, L: 0, N: n, W: 1}.Path())
		mustNil(t, os.MkdirAll(filepath.Dir(file), dirMode))
		mustNil(t, os.WriteFile(file, make([]byte, tlog.HashSize), fileMode))
	}
	counts := map[string]int{}
	onSteps(t, func(step, name string) error {
		if step == "dirsync" {
			counts[name]++
		}
		return nil
	})
	openStore(t, state)
	// The first two calls of Open have names below the state directory. The
	// tidy has names below the log directory. Open syncs the log directory
	// two times. One is for the tree head ("tlog"). One is for the tidy (".").
	// It syncs the state directory (".") one time. So "." has two calls.
	for name, n := range counts {
		want := 1
		if name == "." {
			want = 2
		}
		if n != want {
			t.Errorf("fsync of %s: %d calls, want %d", name, n, want)
		}
	}
	if len(counts) < 3 {
		t.Fatalf("fsync calls: %v, want the shared parents and the partial directories", counts)
	}
}

func TestTU07WriteDeletesLeftoverFilesOfTheTile(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 600)
	// The root computation does not read tile 0. Open does not clean it.
	narrow := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 2}
	mustNil(t, os.MkdirAll(filepath.Join(dir, "tlog", filepath.Dir(narrow.Path())), dirMode))
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", narrow.Path()), l.tileData(narrow), fileMode))
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", narrow.Path()+tmpSuffix), []byte("x"), fileMode))
	full := tlog.Tile{H: TileHeight, L: 0, N: 0, W: fullWidth}
	mustNil(t, s.WriteTile(full, l.tileData(full)))
	mustNil(t, s.SetHead(600, l.root(t, 600))) // SetHead deletes the files
	if names := partialFiles(t, dir); len(names) != 0 {
		t.Fatalf("files after the write: %v", names)
	}
}

// The store deletes a narrower file only if a wider file has the same covered
// hashes. If not, the narrower file can be the only copy of them.
func TestTU07NeverDeletesTheOnlyCopyOfCoveredHashes(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	s.Close()
	o := l.fork(t, 0, "other")
	o.extend(t, 5)
	wide := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", wide.Path()), o.tileData(wide), fileMode))
	_, err := Open(state, "tlog")
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleRewrite {
		t.Fatalf("got %v", err)
	}
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"3", "5"}) {
		t.Fatalf("files after Open: %v", names)
	}
}

// The store accepts a partial width only if the name is the width in decimal.
func TestTU07PartialNameMustBeTheWidth(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5)
	s.Close()
	narrow := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	for _, name := range []string{"03", "+3", "3x", "0", "256"} {
		mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", filepath.Dir(narrow.Path()), name), l.tileData(narrow), fileMode))
	}
	openStore(t, state)
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"+3", "0", "03", "256", "3x", "5"}) {
		t.Fatalf("files after Open: %v", names)
	}
}

func flipByte(t *testing.T, file string, at int) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	b[at] ^= 1
	mustNil(t, os.WriteFile(file, b, 0o600))
}

func mustNil(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// tree returns the path and the contents (in hex) of all files below dir.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var sb strings.Builder
	mustNil(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		fmt.Fprintf(&sb, "%s %x\n", p, b)
		return err
	}))
	return sb.String()
}

// A move of the tree head from 3 to 600 covers the full tiles 0 and 1 for the
// first time. The new root computation does not read them. SetHead checks them
// too.
func TestTU07SetHeadChecksEveryNewlyCoveredTile(t *testing.T) {
	const to = 600
	cases := []struct {
		name  string
		setup func(t *testing.T, l *testLog) (other *testLog, skip func(tlog.Tile) bool, rule string)
		plant bool // plant a partial file with other records after the writes
	}{
		{"tiles of a lost batch that the caller did not write", func(t *testing.T, l *testLog) (*testLog, func(tlog.Tile) bool, string) {
			// The caller writes only the tiles that the root computation reads.
			return l, func(x tlog.Tile) bool { return x.L == 0 && x.W == fullWidth }, ruleUnwritten
		}, false},
		{"full tile of a lost batch next to other records", func(t *testing.T, l *testLog) (*testLog, func(tlog.Tile) bool, string) {
			o := l.fork(t, 3, "other")
			o.extend(t, to)
			return o, func(x tlog.Tile) bool { return x.L == 0 && x.N == 1 }, ruleUnwritten
		}, false},
		{"partial file with other records next to a full tile", func(t *testing.T, l *testLog) (*testLog, func(tlog.Tile) bool, string) {
			return l, func(tlog.Tile) bool { return false }, ruleRewrite
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, dir, l, s := crashAfterTiles(t, 3, to)
			other, skip, rule := c.setup(t, l)
			for _, tile := range tlog.NewTiles(TileHeight, 3, to) {
				if !skip(tile) {
					mustNil(t, s.WriteTile(tile, other.tileData(tile)))
				}
			}
			if c.plant {
				o := l.fork(t, 3, "forged")
				o.extend(t, to)
				p := tlog.Tile{H: TileHeight, L: 0, N: 1, W: 5}
				mustNil(t, os.MkdirAll(filepath.Join(dir, "tlog", filepath.Dir(p.Path())), dirMode))
				mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", p.Path()), o.tileData(p), fileMode))
			}
			before := tree(t, dir)
			err := s.SetHead(to, other.root(t, to))
			var e *Error
			if !errors.As(err, &e) || e.Rule != rule {
				t.Fatalf("want rule %q, got %v", rule, err)
			}
			if n, _ := s.TreeHead(); n != 3 || tree(t, dir) != before {
				t.Fatalf("a refused SetHead changed the head (%d) or a file", n)
			}
			s.Close()
			if n, root := openStore(t, state).TreeHead(); n != 3 || root != l.root(t, 3) {
				t.Fatalf("next Open: head %d, %x", n, root)
			}
		})
	}
}

// A write of a narrower width that makes no file does not lower the recorded
// width of the tile.
func TestTU07NarrowerWriteKeepsTheRecordedWidth(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.extend(t, 5)
	for _, w := range []int{5, 4} {
		tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: w}
		mustNil(t, s.WriteTile(tile, l.tileData(tile)))
	}
	mustNil(t, s.SetHead(5, l.root(t, 5)))
}

// A stored file of the tile with other covered hashes makes WriteTile refuse
// the call. This happens before it writes the new file. No file changes.
func TestTS13WriteTileChecksOtherFilesBeforeTheWrite(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.extend(t, 5)
	forged := l.fork(t, 0, "forged")
	forged.extend(t, 2)
	bad := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 2}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", bad.Path()), forged.tileData(bad), fileMode))
	before := tree(t, dir)
	wide := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
	err := s.WriteTile(wide, l.tileData(wide))
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleRewrite || e.Name != bad.Path() {
		t.Fatalf("got %v, want the rule %q for %s", err, ruleRewrite, bad.Path())
	}
	if tree(t, dir) != before {
		t.Fatal("a refused WriteTile changed a file")
	}
}

// A newly covered full tile that the root computation does not read must agree
// with the tile one level up. The tile must give the hash for it there. Here a
// stored byte of tile 1 of level 0 changed after the write.
func TestTS13SetHeadChecksNewTileAgainstTheLevelAbove(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.put(t, s, 0, 2*fullWidth)
	full := tlog.Tile{H: TileHeight, L: 0, N: 1, W: fullWidth}
	flipByte(t, filepath.Join(dir, "tlog", full.Path()), 5)
	before := tree(t, dir)
	err := s.SetHead(2*fullWidth, l.root(t, 2*fullWidth))
	above := tlog.Tile{H: TileHeight, L: 1, N: 0, W: 2}
	want := full.Path() + "," + above.Path()
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleRoot || e.Name != want {
		t.Fatalf("got %v, want the rule %q for %s", err, ruleRoot, want)
	}
	if n, _ := s.TreeHead(); n != 0 || tree(t, dir) != before {
		t.Fatalf("a refused SetHead changed the head (%d) or a file", n)
	}
}

// checkAbove checks a full tile of the level below maxLevel against the tile
// of level maxLevel. Here the hash in the upper tile does not match the lower
// tile.
func TestTS13CheckAboveReachesTheHighestLevel(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	for name, hashes := range map[string]int{"tile/8/5/000": fullWidth, "tile/8/6/000.p/1": 1} {
		file := filepath.Join(dir, "tlog", name)
		mustNil(t, os.MkdirAll(filepath.Dir(file), dirMode))
		mustNil(t, os.WriteFile(file, make([]byte, hashes*tlog.HashSize), fileMode))
	}
	err := s.checkAbove(tlog.Tile{H: TileHeight, L: maxLevel - 1, W: fullWidth}, maxSize)
	var e *Error
	if want := "tile/8/5/000,tile/8/6/000.p/1"; !errors.As(err, &e) || e.Rule != ruleRoot || e.Name != want {
		t.Fatalf("got %v, want the rule %q for %s", err, ruleRoot, want)
	}
}

// SetHead, WriteTile, and Log.AppendBatch use one bound: at most maxBatchTiles
// tiles get new hashes between two tree heads.
func TestTU07BatchBoundEdge(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	// 4079 full tiles of level 0, 16 of level 1, and 1 of level 2.
	const edge = 4079 * fullWidth
	if batchTiles(0, edge) != maxBatchTiles || batchTiles(0, edge+1) != maxBatchTiles+1 {
		t.Fatalf("batchTiles: %d and %d", batchTiles(0, edge), batchTiles(0, edge+1))
	}
	if n := len(tlog.NewTiles(TileHeight, 0, edge+1)); int64(n) != batchTiles(0, edge+1) {
		t.Fatalf("batchTiles differs from NewTiles: %d", n)
	}
	// The last leaf changes one tile on each level up to maxLevel.
	top := len(tlog.NewTiles(TileHeight, maxSize-1, maxSize))
	if n := batchTiles(maxSize-1, maxSize); n != 7 || n != int64(top) {
		t.Fatalf("batchTiles at the largest size: %d, NewTiles: %d", n, top)
	}
	rule := func(err error) string {
		var e *Error
		if !errors.As(err, &e) {
			t.Fatalf("got %v", err)
		}
		return e.Rule
	}
	// The tiles are missing, so the call stops at the first check after the
	// bound.
	if got := rule(s.SetHead(edge, tlog.Hash{})); got == ruleBatch {
		t.Fatal("SetHead refused the largest batch")
	}
	if got := rule(s.SetHead(edge+1, tlog.Hash{})); got != ruleBatch {
		t.Fatalf("SetHead gave the rule %q for one tile over the bound", got)
	}
	var l testLog
	l.extend(t, 3)
	tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	for i := range maxBatchTiles - 1 {
		s.written[tlog.Tile{H: TileHeight, L: 0, N: int64(i) + 1000}] = 1
	}
	mustNil(t, s.WriteTile(tile, l.tileData(tile)))
	tile.N = 1
	if got := rule(s.WriteTile(tile, make([]byte, 3*tlog.HashSize))); got != ruleBatch {
		t.Fatalf("WriteTile gave the rule %q for one tile over the bound", got)
	}
}

// The rename of the head file can take effect and still return an error. Each
// error of that rename has the mark. So has each error of a later step: the
// fsync of the log directory. A Step hook cannot run a rename and then fail it.
// So the first case fails the step after the rename. The head file on disk
// then has the new tree head. The second case fails the rename itself. A tile
// rename error and a tile directory sync error have no mark. The orphan-leaf
// count of a marked error is the test
// TestTU18AppendErrorWithTheMarkCountsOrphanLeaves in internal/store.
func TestTS13HeadRenameErrorAfterRenameIsMarked(t *testing.T) {
	t.Run("store head, directory sync after the rename", func(t *testing.T) {
		state, dir := newLogState(t)
		s := openStore(t, state)
		var l testLog
		l.put(t, s, 0, 3)
		failDirSyncAfterRename(t, headName)
		err := s.SetHead(3, l.root(t, 3))
		var e *Error
		if !errors.Is(err, ErrHeadOnDisk) || !errors.As(err, &e) || e.Rule != ruleWrite {
			t.Fatalf("got %v, want the rule %q with the mark", err, ruleWrite)
		}
		if n, _ := s.TreeHead(); n != 0 {
			t.Fatalf("head in memory changed to %d", n)
		}
		if n, root := diskHead(t, dir); n != 3 || root != l.root(t, 3) {
			t.Fatalf("head on disk is %d, %x", n, root)
		}
	})
	t.Run("store head, rename error", func(t *testing.T) {
		state, dir := newLogState(t)
		s := openStore(t, state)
		var l testLog
		l.put(t, s, 0, 3)
		failRename(t, headName)
		err := s.SetHead(3, l.root(t, 3))
		var e *Error
		if !errors.Is(err, ErrHeadOnDisk) || !errors.As(err, &e) || e.Rule != ruleWrite {
			t.Fatalf("got %v, want the rule %q with the mark", err, ruleWrite)
		}
		if n, _ := diskHead(t, dir); n != 0 {
			t.Fatalf("head on disk has size %d, want 0", n)
		}
	})
	t.Run("store head, file sync error", func(t *testing.T) {
		state, dir := newLogState(t)
		s := openStore(t, state)
		var l testLog
		l.put(t, s, 0, 3)
		onSteps(t, func(step, name string) error {
			if step == "sync" && name == headName+tmpSuffix {
				return errors.New("injected")
			}
			return nil
		})
		err := s.SetHead(3, l.root(t, 3))
		var e *Error
		if err == nil || errors.Is(err, ErrHeadOnDisk) || !errors.As(err, &e) || e.Rule != ruleWrite {
			t.Fatalf("got %v, want the rule %q with no mark", err, ruleWrite)
		}
		if n, _ := diskHead(t, dir); n != 0 {
			t.Fatalf("head on disk has size %d, want 0", n)
		}
	})
	t.Run("log append", func(t *testing.T) {
		state, dir := newLogState(t)
		l := openTestLog(t, state)
		stop := failDirSyncAfterRename(t, headName)
		_, err := l.Append(testEvent(0))
		stop()
		if !errors.Is(err, ErrHeadOnDisk) {
			t.Fatalf("got %v, want the mark", err)
		}
		if n, _ := diskHead(t, dir); n != 1 {
			t.Fatalf("head on disk has size %d, want 1", n)
		}
	})
	t.Run("tile rename", func(t *testing.T) {
		state, _ := newLogState(t)
		s := openStore(t, state)
		var l testLog
		l.extend(t, 3)
		failRename(t, "tile/8/0/000.p/3")
		tile := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
		err := s.WriteTile(tile, l.tileData(tile))
		var e *Error
		if err == nil || errors.Is(err, ErrHeadOnDisk) || !errors.As(err, &e) || e.Rule != ruleWrite {
			t.Fatalf("got %v, want the rule %q with no mark", err, ruleWrite)
		}
	})
	t.Run("tile directory sync", func(t *testing.T) {
		state, dir := newLogState(t)
		s := openStore(t, state)
		var l testLog
		l.put(t, s, 0, 3)
		onSteps(t, func(step, name string) error {
			if step == "dirsync" && name == "tile/8/0/000.p" {
				return errors.New("injected")
			}
			return nil
		})
		err := s.SetHead(3, l.root(t, 3))
		var e *Error
		if err == nil || errors.Is(err, ErrHeadOnDisk) || !errors.As(err, &e) || e.Rule != ruleWrite {
			t.Fatalf("got %v, want the rule %q with no mark", err, ruleWrite)
		}
		if n, _ := diskHead(t, dir); n != 0 {
			t.Fatalf("head on disk has size %d, want 0", n)
		}
	})
}

// T-U-07: the fsync of a tile directory fails. Then SetHead returns an error
// that does not match ErrHeadOnDisk. It writes no head file. The store forgets
// the directories that it synced. So the next SetHead syncs the tile directory
// and each parent again.
func TestTU07FailedTileDirectorySyncForgetsTheSyncedDirectories(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	if len(s.synced) == 0 {
		t.Fatal("the store keeps no synced directory after a batch")
	}
	l.put(t, s, 3, 4)
	fail, syncs := true, 0
	onSteps(t, func(step, _ string) error {
		if step != "dirsync" {
			return nil
		}
		syncs++
		if fail {
			return errors.New("injected")
		}
		return nil
	})
	err := s.SetHead(4, l.root(t, 4))
	if err == nil || errors.Is(err, ErrHeadOnDisk) {
		t.Fatalf("got %v, want an error that is not marked", err)
	}
	if size, _ := diskHead(t, dir); size != 3 {
		t.Fatalf("head on disk has size %d, want 3", size)
	}
	if len(s.synced) != 0 {
		t.Fatalf("the store keeps %d synced directories after the failed fsync", len(s.synced))
	}
	fail, syncs = false, 0
	mustNil(t, s.SetHead(4, l.root(t, 4)))
	// The tile directory, its 4 parents, and the log directory for the head.
	if syncs != 6 {
		t.Fatalf("the retry synced directories %d times, want 6", syncs)
	}
}

// T-U-07: a stale file of width 5 is in drop after a write of width 6. A second
// write of the same tile has width 5 and other hashes beyond the head. It
// renames a new file over that name. SetHead must keep the new file.
func TestTU07SecondWriteOfATileOverAFileInDropKeepsTheNewFile(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5) // a crash leaves a file of width 5 beyond the head
	s.Close()
	s = openStore(t, state)
	second, third := l.fork(t, 3, "second"), l.fork(t, 3, "third")
	second.extend(t, 6)
	third.extend(t, 5)
	wide := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 6}
	narrow := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
	mustNil(t, s.WriteTile(wide, second.tileData(wide)))
	mustNil(t, s.WriteTile(narrow, third.tileData(narrow)))
	mustNil(t, s.SetHead(5, third.root(t, 5)))
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"5"}) {
		t.Fatalf("files after SetHead: %v, want only the new file of width 5", names)
	}
	s.Close()
	s = openStore(t, state)
	if size, root := s.TreeHead(); size != 5 || root != third.root(t, 5) {
		t.Fatalf("after reopen: size %d, root %x", size, root)
	}
}

// T-U-07: a SetHead that a check refuses keeps the recorded directories and
// files. The next SetHead that works acts on them, and the result is the same
// as with no refused call.
func TestTU07RefusedSetHeadLeavesTheBatchForTheNextCall(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 5)
	var e *Error
	if err := s.SetHead(5, tlog.Hash{1}); !errors.As(err, &e) || e.Rule != ruleRoot {
		t.Fatalf("got %v, want the rule %q", err, ruleRoot)
	}
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"3", "5"}) {
		t.Fatalf("files after the refused call: %v", names)
	}
	mustNil(t, s.SetHead(5, l.root(t, 5)))
	if names := partialFiles(t, dir); !slices.Equal(names, []string{"5"}) {
		t.Fatalf("files after the next call: %v", names)
	}
	if len(s.drop)+len(s.dirty) != 0 {
		t.Fatalf("the batch stays: %v %v", s.drop, s.dirty)
	}
}

// recordDeleteSteps records each fsync of a directory in dirs. Each record has
// the files in files that are still there. It records the head rename too. A
// name in dirs is a path below the log directory. The test removes the hook
// when it ends.
func recordDeleteSteps(t *testing.T, log string, dirs, files []string) *[]string {
	t.Helper()
	var steps []string
	onSteps(t, func(step, name string) error {
		switch {
		case step == "dirsync" && slices.Contains(dirs, name):
			state := ""
			for _, file := range files {
				if _, err := os.Lstat(filepath.Join(log, file)); err == nil {
					state += " " + file
				}
			}
			steps = append(steps, "sync "+name+":"+state)
		case step == "rename" && name == headName+tmpSuffix:
			steps = append(steps, "head")
		}
		return nil
	})
	return &steps
}

// checkDeletesDurable checks the last fsync of each directory in dirs before
// the head rename. It must come after the deletes, so no file is there.
func checkDeletesDurable(t *testing.T, steps []string, dirs []string) {
	t.Helper()
	head := slices.Index(steps, "head")
	if head < 0 {
		t.Fatalf("steps %q: no head rename", steps)
	}
	for _, d := range dirs {
		last := ""
		for _, s := range steps[:head] {
			if strings.HasPrefix(s, "sync "+d+":") {
				last = s
			}
		}
		if last != "sync "+d+":" {
			t.Errorf("steps %q: want an fsync of %s after the deletes, before the head", steps, d)
		}
	}
}

// T-U-07: a later WriteTile of a tile makes another file the kept file. A file
// that an earlier call put in drop can differ from it. Its delete must be
// durable before the head file. The first sequence has a wider partial file and
// a full tile. The second has a leftover partial file, and the kept file
// replaces a full tile.
func TestTU07LaterWriteOfATileMakesTheEarlierDeletesDurable(t *testing.T) {
	const partial, level = "tile/8/0/000.p", "tile/8/0"
	tile := func(w int) tlog.Tile { return tlog.Tile{H: TileHeight, L: 0, N: 0, W: w} }
	t.Run("wider partial and full tile", func(t *testing.T) {
		state, dir := newLogState(t)
		log := filepath.Join(dir, "tlog")
		s := openStore(t, state)
		var base testLog
		base.commit(t, s, 0, 3)
		base.extend(t, 9)
		other := base.fork(t, 3, "other")
		other.extend(t, 256)
		mustNil(t, os.WriteFile(filepath.Join(log, tile(9).Path()), base.tileData(tile(9)), fileMode))
		mustNil(t, os.WriteFile(filepath.Join(log, tile(fullWidth).Path()), other.tileData(tile(fullWidth)), fileMode))
		third := base.fork(t, 5, "third")
		third.extend(t, 7)
		mustNil(t, s.WriteTile(tile(5), base.tileData(tile(5))))
		mustNil(t, s.WriteTile(tile(7), third.tileData(tile(7))))
		steps := recordDeleteSteps(t, log, []string{partial, level},
			[]string{partial + "/3", partial + "/9", tile(fullWidth).Path()})
		mustNil(t, s.SetHead(7, third.root(t, 7)))
		checkDeletesDurable(t, *steps, []string{partial, level})
	})
	t.Run("leftover partial file and full tile", func(t *testing.T) {
		state, dir := newLogState(t)
		log := filepath.Join(dir, "tlog")
		s := openStore(t, state)
		var base testLog
		base.commit(t, s, 0, 3)
		base.extend(t, 256)
		other := base.fork(t, 3, "other")
		other.extend(t, 4)
		mustNil(t, os.WriteFile(filepath.Join(log, tile(5).Path()), base.tileData(tile(5)), fileMode))
		mustNil(t, s.WriteTile(tile(fullWidth), base.tileData(tile(fullWidth))))
		mustNil(t, s.WriteTile(tile(4), other.tileData(tile(4))))
		steps := recordDeleteSteps(t, log, []string{partial, level},
			[]string{partial + "/3", partial + "/5", tile(fullWidth).Path()})
		mustNil(t, s.SetHead(4, other.root(t, 4)))
		checkDeletesDurable(t, *steps, []string{partial, level})
	})
}

// T-U-07: a batch fills a tile. The partial file of the tile is deleted, and
// then the fsync of its directory comes before the head file. Open does not
// read or tidy a full tile, so a partial file that came back would stay.
func TestTU07FilledTileDeletesThePartialFileDurably(t *testing.T) {
	const partial = "tile/8/0/000.p"
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 255)
	l.put(t, s, 255, 257)
	steps := recordDeleteSteps(t, filepath.Join(dir, "tlog"), []string{partial}, []string{partial + "/255"})
	mustNil(t, s.SetHead(257, l.root(t, 257)))
	checkDeletesDurable(t, *steps, []string{partial})
}

// T-U-07: drop holds each name one time. A write of a tile that the head covers
// adds no name. Many writes of one tile keep drop at the same size.
func TestTU07RepeatedAndCoveredWritesKeepDropAtTheBound(t *testing.T) {
	withoutSync(t)
	state, _ := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.extend(t, 5)
	covered := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	for range 10000 {
		mustNil(t, s.WriteTile(covered, l.tileData(covered)))
	}
	if len(s.drop) != 0 {
		t.Fatalf("covered writes put %d names in drop", len(s.drop))
	}
	wide := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 5}
	mustNil(t, s.WriteTile(wide, l.tileData(wide)))
	first := len(s.drop)
	for range 2000 {
		mustNil(t, s.WriteTile(wide, l.tileData(wide)))
	}
	if first == 0 || len(s.drop) != first || len(s.drop) > maxPartialNames+2 {
		t.Fatalf("drop holds %d names after the first write and %d after 2000", first, len(s.drop))
	}
}

// T-U-07: a WriteTile of a tile that the head covers deletes a stale file and
// calls fsync on its directory. That fsync fails. Then the store forgets its
// synced directories.
func TestTU07FailedSyncOfACoveredWriteForgetsTheSyncedDirectories(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.commit(t, s, 3, 5)
	if len(s.synced) == 0 {
		t.Fatal("the store keeps no synced directory after a batch")
	}
	narrow := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 3}
	mustNil(t, os.WriteFile(filepath.Join(dir, "tlog", narrow.Path()), l.tileData(narrow), fileMode))
	failDirSync(t, "")
	covered := tlog.Tile{H: TileHeight, L: 0, N: 0, W: 4}
	if err := s.WriteTile(covered, l.tileData(covered)); err == nil {
		t.Fatal("WriteTile returned nil after the failed fsync")
	}
	if len(s.synced) != 0 {
		t.Fatalf("the store keeps %d synced directories", len(s.synced))
	}
}

// T-U-07: the rename of the head file fails. The store forgets its synced
// directories, so the next batch syncs the tile directory and each parent.
func TestTU07FailedHeadWriteForgetsTheSyncedDirectories(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 4)
	stop := failRename(t, headName)
	if err := s.SetHead(4, l.root(t, 4)); !errors.Is(err, ErrHeadOnDisk) {
		t.Fatalf("got %v, want a marked error", err)
	}
	stop()
	if len(s.synced) != 0 {
		t.Fatalf("the store keeps %d synced directories", len(s.synced))
	}
	syncs := 0
	onSteps(t, func(step, _ string) error {
		if step == "dirsync" {
			syncs++
		}
		return nil
	})
	l.put(t, s, 4, 5)
	mustNil(t, s.SetHead(5, l.root(t, 5)))
	// The tile directory, its 4 parents, and the log directory for the head.
	if syncs != 6 {
		t.Fatalf("the next batch synced directories %d times, want 6", syncs)
	}
}

// T-U-07: the store keeps only the directories of the last batch and their
// parents. A later batch in other directories drops the earlier ones, so the
// set does not grow with the log.
func TestTU07SyncedDirectoriesAreOnlyThoseOfTheLastBatch(t *testing.T) {
	state, _ := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	want := []string{".", "tile", "tile/8", "tile/8/0", "tile/8/0/000.p"}
	if got := slices.Sorted(maps.Keys(s.synced)); !slices.Equal(got, want) {
		t.Fatalf("after the first batch: %q, want %q", got, want)
	}
	// This batch fills tile 0 and starts tile 1 and the first tile of level 1.
	l.commit(t, s, 3, 300)
	if !s.synced["tile/8/1/000.p"] || s.synced["tile/8/0/000.p"] {
		t.Fatalf("after the second batch: %q", slices.Sorted(maps.Keys(s.synced)))
	}
	// One more leaf changes only the partial tile 1.
	l.commit(t, s, 300, 301)
	want = []string{".", "tile", "tile/8", "tile/8/0", "tile/8/0/001.p"}
	if got := slices.Sorted(maps.Keys(s.synced)); !slices.Equal(got, want) {
		t.Fatalf("after the third batch: %q, want %q", got, want)
	}
}
