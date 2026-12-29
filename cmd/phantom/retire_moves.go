package main

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/safefile/move"
	"github.com/cybagard/cyba-phantom/internal/tlog"
)

// The fixed lines of the moves. Each leaves retired/pending in place.
const (
	retireTypeLine = "phantom: key retire: an entry to move is a link or has" +
		" the wrong type; retired/pending stays"
	retireBothLine = "phantom: key retire: an entry is in the state directory" +
		" and in retired/pending; retired/pending stays"
	retireExdevLine = "phantom: key retire: an entry would move to another" +
		" file system; retired/pending stays"
	retireBusyLine = "phantom: key retire: an entry is busy; retired/pending stays"
	retireMoveLine = "phantom: key retire: an entry cannot be moved;" +
		" retired/pending stays"
	retireKeyLine = "phantom: key retire: keys/checkpoint.key cannot be" +
		" removed; retired/pending stays"
	retireKeysSyncLine = "phantom: key retire: keys/ cannot be synced;" +
		" retired/pending stays"
	retireSyncLine = "phantom: key retire: a directory of a done move cannot be" +
		" synced; retired/pending stays"
	retirePubLine = "phantom: key retire: the public key cannot be written to" +
		" retired/pending; the key and retired/pending stay"
)

// entryKind is the type rule of an entry.
type entryKind int

const (
	entryFile entryKind = iota // a regular file that moves
	entryDir                   // a directory that moves
	entryKey                   // the checkpoint key: a regular file, removed
)

// retireEntry is one entry of the move list. The source is a name below the
// state directory. The target is a name below retired/pending.
type retireEntry struct {
	src, dst string
	kind     entryKind
}

// retireList gives the move list. It comes from the paths of the config and
// from fixed names only. The command never reads it from retire.txt. The
// order is the order of the moves and of the printed lines.
func retireList(p config.Paths) []retireEntry {
	// Both paths are absolute, so Rel has no error here.
	rel := func(abs string) string {
		r, _ := filepath.Rel(stateDir, abs)
		return filepath.ToSlash(r)
	}
	db := rel(p.StorePath)
	var l []retireEntry
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		l = append(l, retireEntry{db + suffix, "store/" + path.Base(db) + suffix, entryFile})
	}
	return append(l,
		retireEntry{rel(p.TLogDir), "tlog", entryDir},
		retireEntry{"checkpoints", "checkpoints", entryDir},
		retireEntry{"checkpoint.state", "checkpoint.state", entryFile},
		retireEntry{"checkpoint.state.tmp", "checkpoint.state.tmp", entryFile},
		retireEntry{"keys/checkpoint.vkey", "keys/checkpoint.vkey", entryFile},
		retireEntry{"keys/checkpoint.key", "keys/checkpoint.key", entryKey},
		retireEntry{"writer.stop", "writer.stop", entryFile},
	)
}

// moveEntries does the moves of the list from the state directory root into
// the open retired/pending, and the key removal. It returns one line for each
// entry: "moved: <name>", "absent: <name>" or "removed: <name>". A refusal
// gives its fixed line instead. It leaves the earlier moves done. Before the
// key removal, it keeps the public key of the key in retired/pending (pub).
func moveEntries(root, pd *os.Root, list []retireEntry, pub tlog.KeyPart) ([]string, string) {
	var out []string
	for _, e := range list {
		if e.kind == entryKey {
			if line := savePublicKey(root, pd, e, pub); line != "" {
				return nil, line
			}
		}
		verb, line := moveEntry(root, pd, e)
		if line != "" {
			return nil, line
		}
		out = append(out, verb+": "+e.dst)
	}
	return out, ""
}

// typeOK reports whether fi, from Lstat, has the type of the entry. That is a
// directory for a directory entry, else a regular file. A link has neither.
func typeOK(e retireEntry, fi fs.FileInfo) bool {
	if e.kind == entryDir {
		return fi.IsDir()
	}
	return fi.Mode().IsRegular()
}

// savePublicKey writes the public key text of the key to
// retired/pending/keys/checkpoint.vkey before the key is removed. It writes
// only when the key is a regular file, pub is present and the target is
// absent. A file that an earlier move put there stays as it is. The text
// names the origin of the key, so a resume after the removal can check the
// origin. A failure gives a fixed line, and the key stays.
func savePublicKey(root, pd *os.Root, e retireEntry, pub tlog.KeyPart) string {
	fi, err := root.Lstat(e.src)
	if err != nil || !typeOK(e, fi) || !pub.Present {
		return "" // moveEntry gives the line of an absent key or a wrong type
	}
	const name = "keys/checkpoint.vkey"
	_, err = pd.Lstat(name)
	if err == nil {
		return ""
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return retirePubLine
	}
	keys, err := openOrMake(pd, "keys", retiredDirRule)
	if err != nil {
		return retirePubLine
	}
	defer keys.Close()
	err = safefile.CreateNew(keys, "checkpoint.vkey", []byte(pub.VKey+"\n"), retireWrite)
	if err != nil && !errors.Is(err, safefile.ErrExist) {
		return retirePubLine
	}
	return ""
}

// syncDone syncs the two parents of a done move. They are the target parent
// below retired/pending and the source parent below the state directory. It
// syncs each one only when it exists. An earlier run can have failed at the
// sync after the rename. Nothing else syncs these parents later. The state
// directory has the rule of its own sync, as in openOrMake.
func syncDone(root *os.Root, e retireEntry) string {
	for _, d := range []string{path.Join("retired/pending", path.Dir(e.dst)), path.Dir(e.src)} {
		if _, err := root.Lstat(d); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return retireMoveLine
		}
		rule := retiredDirRule
		if d == "." {
			rule = stateSyncRule
		}
		if safefile.SyncDir(root, d, rule) != nil {
			return retireSyncLine
		}
	}
	return ""
}

// moveEntry does one entry. The source is checked with Lstat first, so a link
// or a wrong type is refused and never followed. An absent source with a
// target of the right type is a move that is done already. It syncs the two
// parents again. An absent key syncs keys/, so a resume after a failed sync
// makes the removal durable.
func moveEntry(root, pd *os.Root, e retireEntry) (verb, line string) {
	fi, err := root.Lstat(e.src)
	if errors.Is(err, fs.ErrNotExist) {
		if e.kind == entryKey {
			return syncKeys(root, "absent")
		}
		ti, err := pd.Lstat(e.dst)
		switch {
		case err == nil && typeOK(e, ti):
			if line := syncDone(root, e); line != "" {
				return "", line
			}
			return "moved", ""
		case err == nil:
			return "", retireTypeLine
		case errors.Is(err, fs.ErrNotExist):
			return "absent", ""
		}
		return "", retireMoveLine
	}
	if err != nil {
		return "", retireMoveLine
	}
	if !typeOK(e, fi) {
		return "", retireTypeLine
	}
	if e.kind == entryKey {
		return removeKey(root, e)
	}
	if d := path.Dir(e.dst); d != "." {
		sub, err := openOrMake(pd, d, retiredDirRule)
		if err != nil {
			return "", retireDirLine
		}
		sub.Close()
	}
	err = move.Move(root, e.src, "retired/pending/"+e.dst, retiredDirRule)
	if err == nil {
		return "moved", ""
	}
	for _, m := range []struct {
		err  error
		line string
	}{{move.ErrExist, retireBothLine}, {move.ErrExdev, retireExdevLine}, {move.ErrBusy, retireBusyLine}} {
		if errors.Is(err, m.err) {
			return "", m.line
		}
	}
	return "", retireMoveLine
}

// removeKey removes keys/checkpoint.key and syncs keys/ through the safe-file
// package. keys/install.key and keys/install.pub stay.
func removeKey(root *os.Root, e retireEntry) (string, string) {
	keys, err := safefile.OpenRoot(root, "keys", retiredDirRule)
	if err == nil {
		err = keys.Remove(path.Base(e.src))
		keys.Close()
	}
	if err != nil {
		return "", retireKeyLine
	}
	return syncKeys(root, "removed")
}

// syncKeys syncs keys/ when it exists and returns the verb. A failed sync
// gives the fixed line of the sync.
func syncKeys(root *os.Root, verb string) (string, string) {
	if _, err := root.Lstat("keys"); errors.Is(err, fs.ErrNotExist) {
		return verb, ""
	} else if err != nil {
		return "", retireMoveLine
	}
	if err := safefile.SyncDir(root, "keys", retiredDirRule); err != nil {
		return "", retireKeysSyncLine
	}
	return verb, ""
}
