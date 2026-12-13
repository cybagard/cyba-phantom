//go:build unix

package tlog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A group bit on the log directory after Open gives the mode rule. The name is
// the log directory itself. The error has no mark. The head file on disk does
// not change.
func TestTS13GroupBitOnLogDirectoryAfterOpenIsRefusedWithoutMark(t *testing.T) {
	t.Run("SetHead", func(t *testing.T) {
		state, dir := newLogState(t)
		s := openStore(t, state)
		var l testLog
		l.commit(t, s, 0, 3)
		l.put(t, s, 3, 9)
		logDir := filepath.Join(dir, "tlog")
		before, err := os.ReadFile(filepath.Join(logDir, headName))
		mustNil(t, err)
		mustNil(t, os.Chmod(logDir, 0o750))
		t.Cleanup(func() { os.Chmod(logDir, dirMode) })
		err = s.SetHead(9, l.root(t, 9))
		wantModeRuleForLogDirectory(t, err)
		after, err := os.ReadFile(filepath.Join(logDir, headName))
		mustNil(t, err)
		if string(after) != string(before) {
			t.Fatal("a refused SetHead changed the head file")
		}
	})
	t.Run("Append", func(t *testing.T) {
		state, dir := newLogState(t)
		l := openTestLog(t, state)
		appendTo(t, l, 0, 3)
		size, root := l.Head()
		logDir := filepath.Join(dir, "tlog")
		mustNil(t, os.Chmod(logDir, 0o750))
		t.Cleanup(func() { os.Chmod(logDir, dirMode) })
		_, err := l.Append(testEvent(3))
		wantModeRuleForLogDirectory(t, err)
		checkHead(t, "head in memory", l.Head, size, root)
		checkHead(t, "head on disk", onDisk(t, dir), size, root)
	})
}

func wantModeRuleForLogDirectory(t *testing.T, err error) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleMode || e.Name != "." || errors.Is(err, ErrHeadOnDisk) {
		t.Fatalf("got %v, want the rule %q for %q with no mark", err, ruleMode, ".")
	}
}

// The log directory is a link to a directory with a group bit. Open checks the
// mode of the directory that it opened, before the check of the path that
// refuses the link. So the error has the mode rule and not the link rule.
func TestTS13OpenChecksModeOfLogDirectoryBeforeLinkRule(t *testing.T) {
	state, dir := newLogState(t)
	openStore(t, state).Close()
	mustNil(t, os.Rename(filepath.Join(dir, "tlog"), filepath.Join(dir, "real")))
	mustNil(t, os.Symlink("real", filepath.Join(dir, "tlog")))
	mustNil(t, os.Chmod(filepath.Join(dir, "real"), 0o750))
	if e := openErr(t, state, ruleMode); e.Name != "tlog directory" {
		t.Fatalf("name %q", e.Name)
	}
}

// Open lists a group directory of a few hundred names to the end. A directory
// entry with a group bit gives the mode rule. This holds when the listing
// reads the entry after its first batch. The entry does not have to be a
// tile.
func TestTS13OpenListsGroupDirectoryBeyondItsFirstBatch(t *testing.T) {
	state, dir := newLogState(t)
	openStore(t, state).Close()
	group := filepath.Join(dir, "tlog", "tile", "8", "0")
	for i := range 300 {
		mustNil(t, os.MkdirAll(filepath.Join(group, fmt.Sprintf("z%03d", i)), dirMode))
	}
	f, err := os.Open(group)
	mustNil(t, err)
	listed, err := f.Readdirnames(-1)
	f.Close()
	mustNil(t, err)
	// The store reads the directory in the same order. Take the last name.
	last := listed[len(listed)-1]
	mustNil(t, os.Chmod(filepath.Join(group, last), 0o750))
	if e := openErr(t, state, ruleMode); e.Name != "tile/8/0/"+last {
		t.Fatalf("name %q, want the entry %q", e.Name, last)
	}
}

// A group bit can appear on the log directory after the sync of the tile
// directories. Then the write of the head file stops before the rename. The
// error has no mark. The head file does not change. This needs the directory
// rule in the write rule of the store.
func TestTS13GroupBitOnLogDirectoryBeforeHeadWriteIsRefusedWithoutMark(t *testing.T) {
	state, dir := newLogState(t)
	s := openStore(t, state)
	var l testLog
	l.commit(t, s, 0, 3)
	l.put(t, s, 3, 9)
	logDir := filepath.Join(dir, "tlog")
	before, err := os.ReadFile(filepath.Join(logDir, headName))
	mustNil(t, err)
	t.Cleanup(func() { os.Chmod(logDir, dirMode) })
	onSteps(t, func(step, name string) error {
		// The only directory that SetHead syncs before the head file is the
		// partial-tile directory of tile 0.
		if step == "dirsync" && name == "tile/8/0/000.p" {
			return os.Chmod(logDir, 0o750)
		}
		return nil
	})
	err = s.SetHead(9, l.root(t, 9))
	var e *Error
	if !errors.As(err, &e) || e.Rule != ruleWrite || e.Name != headName || errors.Is(err, ErrHeadOnDisk) {
		t.Fatalf("got %v, want the rule %q for %q with no mark", err, ruleWrite, headName)
	}
	after, err := os.ReadFile(filepath.Join(logDir, headName))
	mustNil(t, err)
	if string(after) != string(before) {
		t.Fatal("a refused SetHead changed the head file")
	}
}
