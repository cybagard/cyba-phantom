// Package tlog is the tiled Merkle log of the sensor (FR-07, SEC-16). It uses
// golang.org/x/mod/sumdb/tlog for the tile and hash types.
//
// This file is the tile store. It keeps tiles and the tree head (size and
// root) in one directory below the state directory. The store never changes
// or deletes a hash that the tree head covers. It deletes narrower partial
// files, stale files of a tile (files that differ from a durable new file only
// beyond the tree head), and its own temporary files. It never repairs,
// truncates, or rebuilds any other file. If a file is wrong, Open returns an
// error, and the caller stops the log.
package tlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/tlog/verifier"
	"golang.org/x/mod/sumdb/tlog"
)

const (
	// TileHeight is the height of a tile. A full tile holds 256 hashes.
	TileHeight = verifier.TileHeight

	fullWidth = 1 << TileHeight

	// maxLevel is the highest tile level, and maxSize is the largest tree. The
	// verifier package holds both, because the inclusion check uses maxSize.
	maxLevel = verifier.MaxLevel
	maxSize  = verifier.MaxSize

	// A partial-tile directory holds at most 255 widths and 255 temporary
	// files. A longer listing is an error. names reads 256 names in each
	// batch. It stops after the first batch that takes the total above this
	// bound. So one partial-tile listing reads and keeps at most 1280 names.
	maxPartialNames = 1024

	// maxBatchTiles is the number of different tiles with new hashes that one
	// tree head can add. WriteTile accepts at most this number of tiles between
	// two calls of SetHead. SetHead and Log.AppendBatch refuse a growth that
	// needs more tiles. Open also uses it. For each level, Open tidies the
	// tiles beyond the tree head. The range starts at the first tile that the
	// head does not cover. It ends this many tiles above that tile.
	maxBatchTiles = 4096

	// groupTiles is the number of tile files in one group directory.
	groupTiles = 1000

	headName  = "head"
	tmpSuffix = ".tmp"
	sizeLen   = 8                       // the size field of the head file, big endian
	headSize  = sizeLen + tlog.HashSize // the head file: size, then root
	dirMode   = 0o700
	fileMode  = 0o600
	otherBits = 0o077 // group and other permission bits
)

// The rules in the text of an Error. The text is fixed. It never holds tile
// bytes.
const (
	ruleHead     = "tree head is not valid"
	ruleSize     = "tree size is above the limit"
	ruleShrink   = "tree head must not get smaller"
	ruleEmpty    = "tree head is missing but the directory is not empty"
	ruleRoot     = "tiles do not give the root of the tree head"
	ruleTile     = "tile coordinate is not valid"
	ruleMissing  = "tile is missing"
	ruleLength   = "tile length does not match its width"
	ruleType     = "file is not a regular file"
	ruleMode     = "file or directory allows access for group or other"
	ruleRead     = "file cannot be read below the state directory"
	ruleWrite    = "file cannot be written below the state directory"
	ruleRewrite  = "a stored hash of the tree head never changes"
	ruleOpenRoot = "directory cannot be opened below the state directory"
	ruleTooMany  = "directory has too many names"
	ruleBatch    = "too many tiles since the last tree head"
	ruleLink     = "directory is a link"
	ruleNotDir   = "path part is not a directory"
	ruleOwner    = "file is not owned by the user that runs the sensor"
	ruleChanged  = "file changed while it was read"
	ruleFileLink = "file is a link"

	ruleUnwritten = "tile of the new tree head was not written by this store"
)

var (
	errTooMany = errors.New("too many names")
	errLength  = errors.New("length")
	errNotDir  = errors.New("not a directory")
	errMode    = errors.New("mode")
	errLink    = errors.New("link")

	emptyRoot = tlog.Hash(sha256.Sum256(nil))

	// writeRule is the rule of safefile for a tile file and the head file. The
	// temporary name is name + tmpSuffix. A directory sync is not part of the
	// write. SetHead syncs the tile directories before the head file. writeFile
	// syncs the directories of the head file itself.
	writeRule = safefile.WriteRule{
		Mode: fileMode, Temp: safefile.TempFixed, NoDirSync: true, Dir: dirRule,
	}
)

// ErrHeadOnDisk is the mark of an append error after which the tree head file
// on disk can cover the batch. It marks each error of the rename of the head
// file. A rename can take effect and still return an error. It also marks each
// error of a later step: the open or the fsync of a directory. The store finds
// these errors with safefile.ErrMayBeRenamed. The returned error does not
// match safefile.ErrMayBeRenamed. Test for the mark with errors.Is. Only
// Store.SetHead, Log.Append and Log.AppendBatch return an error that matches
// it. Each other error of these functions does not match it. A failed
// directory sync of a tile file does not match it. Open and OpenLog never
// return the mark.
var ErrHeadOnDisk = errors.New("tree head on disk can cover the batch")

// headError is the Error of a head write that failed at the rename of the head
// file or after it. It has the text of that Error. It matches ErrHeadOnDisk.
// errors.As to *Error gives that Error. A type assertion err.(*Error) does not
// match it.
type headError struct{ err *Error }

func (e *headError) Error() string        { return e.err.Error() }
func (e *headError) Unwrap() error        { return e.err }
func (e *headError) Is(target error) bool { return target == ErrHeadOnDisk }

// unmark returns the Error of a headError in err, or else err.
func unmark(err error) error {
	var h *headError
	if errors.As(err, &h) {
		return h.err
	}
	return err
}

// Error names the file that failed and the rule that failed. The type is in
// the verifier package, so that the inclusion check returns the same type.
type Error = verifier.Error

// newError returns the Error of a name and a rule.
func newError(name, rule string) *Error { return &Error{Name: name, Rule: rule} }

// Store keeps the tiles and the tree head of one log. A Store is not safe for
// use by more than one goroutine. The caller must hold a lock for each call.
// The Log holds that lock.
type Store struct {
	dir  *os.Root
	head tlog.Tree

	// written holds the width of each tile that WriteTile accepted since the
	// last SetHead. The key has width 0.
	written map[tlog.Tile]int

	// dirty holds the directories of the tile files that WriteTile renamed or
	// kept since the last SetHead. SetHead calls fsync on each of them.
	dirty map[string]bool

	// drop holds the stale files that WriteTile found since the last SetHead.
	// SetHead deletes them after the fsync of dirty. Each name is there one
	// time. A value of true means that the file must be gone, durably, before
	// the head file. SetHead then calls fsync on its directory. WriteTile adds
	// names only for a tile with hashes beyond the head. So drop holds at most
	// maxBatchTiles tiles, and at most maxPartialNames+2 names for each tile.
	// A write of a tile that the head covers adds no name.
	drop map[string]bool

	// synced holds the directories that this Store synced since Open. Each one
	// has all its parents up to the log directory synced too. The set holds
	// only the directories of the last batch that wrote a tile file, and their
	// parents. So it does not grow with the log. Each failed directory fsync of
	// the Store clears it. This includes syncBatch, unlinkDropped, and the
	// delete of a tile that the head covers. A failed head write clears it too.
	synced map[string]bool

	// report is the function of WithSyncFault, or nil. Only Open sets it.
	report func()
}

// Open opens the log directory dir below the state directory. The path dir is
// relative to state. A root refuses a link out of itself. For Open, the root is
// state, so state.OpenRoot refuses a log directory that links out of it. For
// the tile paths, the root is the log directory. Open also refuses a log
// directory that is a link inside the state directory. This is because openDir
// refuses a link when Open calls fsync on the log directory. Open refuses a
// tile file or the head file that is a link. This includes a link inside the
// log directory and a link to another tile file. It refuses a tile file or the
// head file that has another owner than the user that runs the sensor. It
// refuses a file with a group or other bit. It refuses a file that is not of
// the exact size of its width. It refuses a file that changes in size while
// Open reads it. Open does these checks for the files of the tidy range
// beyond the tree head too. It also refuses a link at a temporary name that
// the tidy deletes with no read. A later tile read in a proof or in a root
// read gives the same errors. Then the log stops. Open makes the directory
// (mode 0700) if it does not exist. The directory must have no group or other
// permission bits. So must each directory that Open lists. So must each entry
// of such a listing that is a directory and not a link. Open lists the group
// directories in the bounded range that is named below. It also lists the .p
// directories of the tiles that it reads or tidies. It checks only the entries
// that a listing reads before it returns. It does not list a group directory
// outside the range. Open reads the tree head and the tiles that the root
// computation reads. It checks that these tiles give the root of the tree head.
// Open does not read the other tiles that the tree head covers. Log.RootAt,
// Log.ProveInclusion and Log.ProveConsistency check each tile that they read
// against the tree head. Open tidies the tiles that it reads. After a crash, at
// most one partial file then stays for each of them. Open also tidies the tiles
// beyond the tree head in a bounded range. For each level, the range starts at
// the first tile that the tree head does not cover. It ends maxBatchTiles tiles
// above that tile. A crash can leave such tiles. The number of names that Open
// reads depends on this bound and not on the size of the log. Open does not
// list or tidy any other tile. A directory with no tree head must be empty, or
// hold only the temporary file of the tree head. Open writes a tree head of
// size 0 for it, before any tile can be written. Open makes the loaded tree
// head durable. It calls fsync on the log directory and on its parents up to
// the state directory. It does this before it reads, writes, or deletes any
// file there. Then it calls fsync on the directories of the tiles that it
// tidies. It deletes files only after all checks pass and these fsync calls
// pass. If a check or one of these fsync calls fails, Open returns an error
// and deletes no file. A delete can fail, or the fsync after the deletes can
// fail. Then Open returns an error, and some files can be deleted.
//
// The options set optional parts. WithSyncFault gets each failed fsync of the
// log directory, of a tile directory, of the tree head and of a tile.
func Open(state *os.Root, dir string, opts ...Option) (*Store, error) {
	report := reportOf(opts)
	sub, err := state.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err = state.MkdirAll(dir, dirMode); err != nil {
			return nil, newError("tlog directory", ruleWrite)
		}
		if err = syncDirs(state, dir, report); err != nil {
			return nil, newError(syncName(err, dir), syncRule(err))
		}
		sub, err = state.OpenRoot(dir)
	}
	if err != nil {
		return nil, newError("tlog directory", ruleOpenRoot)
	}
	fi, err := sub.Stat(".")
	if err == nil && fi.Mode().Perm()&otherBits != 0 {
		err = errMode
	}
	if err != nil {
		sub.Close()
		return nil, newError("tlog directory", fileRule(err))
	}
	// A write before a crash can rename the tree head and then fail the fsync of
	// the directory. Make the tree head durable now. Do it before load, so that
	// a refusal or a failed fsync here deletes and writes nothing.
	if err := syncDirs(state, dir, report); err != nil {
		sub.Close()
		return nil, newError(syncName(err, dir), syncRule(err))
	}
	s := &Store{dir: sub, head: tlog.Tree{Hash: emptyRoot}, written: map[tlog.Tile]int{}, report: report}
	if err := s.load(); err != nil {
		sub.Close()
		return nil, err
	}
	return s, nil
}

// syncName returns the name of the directory whose check failed in a call of
// syncDirs for the log directory dir. It is "tlog directory" for dir itself,
// "state directory" for the state directory, and else the path below it.
func syncName(err error, dir string) string {
	switch n := dirName(err, dir); n {
	case dir:
		return "tlog directory"
	case ".":
		return "state directory"
	default:
		return n
	}
}

// Close closes the log directory.
func (s *Store) Close() error { return s.dir.Close() }

// TreeHead returns the size and the root of the stored tree head.
func (s *Store) TreeHead() (int64, tlog.Hash) { return s.head.N, s.head.Hash }

func (s *Store) load() error {
	b, err := s.readFile(headName, headSize)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s.initHead()
	case errors.Is(err, errLength):
		return newError(headName, ruleHead)
	case err != nil:
		return newError(headName, fileRule(err))
	}
	size := binary.BigEndian.Uint64(b)
	if size > maxSize {
		return newError(headName, ruleSize)
	}
	s.head.N = int64(size)
	copy(s.head.Hash[:], b[sizeLen:])
	read, err := s.verify(s.head)
	if err != nil {
		return err
	}
	var rm []string
	seen := map[tlog.Tile]bool{}
	var dirs []string
	for _, t := range read {
		// readTile can read the tile from a partial file or from the full file.
		// Sync the directories of both.
		dirs = append(dirs, path.Dir(tilePath(t, t.W)), path.Dir(tilePath(t, fullWidth)))
		if seen[tileKey(t)] {
			continue
		}
		seen[tileKey(t)] = true
		names, _, err := s.stale(t, 0, s.committed(t))
		if err != nil {
			return err
		}
		rm = append(rm, names...)
	}
	more, moreDirs, err := s.beyondHead()
	if err != nil {
		return err
	}
	rm, dirs = append(rm, more...), append(dirs, moreDirs...)
	// Sync before the delete. A failed fsync leaves the stale files in place.
	if err := s.syncExisting(dirs); err != nil {
		return err
	}
	return s.remove(rm)
}

// beyondHead checks the tiles beyond the tree head in the range that the Open
// doc names. It returns the files to delete and the directories to sync. It
// deletes nothing. It skips a group directory that is not there as a whole. It
// lists each other group directory one time. So the work depends on the bound
// and not on the size of the log.
func (s *Store) beyondHead() (rm, dirs []string, err error) {
	for l := 0; l <= maxLevel; l++ {
		first := (s.head.N>>(TileHeight*l) + fullWidth - 1) / fullWidth
		last := min(first+maxBatchTiles, maxTileN(l))
		var group string
		var groupOK bool
		var present map[string]bool // the names in the group directory
		has := func(name string) bool {
			if present == nil { // no usable listing: ask for each name
				return s.exists(name)
			}
			return present[path.Base(name)]
		}
		for n := first; n <= last; n++ {
			t := tlog.Tile{H: TileHeight, L: l, N: n}
			if g := path.Dir(path.Dir(tilePath(t, 1))); g != group {
				group, groupOK, present = g, s.exists(g), nil
				if groupOK {
					if present, err = s.groupNames(g); err != nil {
						return nil, nil, err
					}
				}
			}
			if !groupOK {
				n += groupTiles - n%groupTiles - 1 // the last tile of the group
				continue
			}
			partial, full := path.Dir(tilePath(t, 1)), tilePath(t, fullWidth)
			if !has(partial) && !has(full) && !has(full+tmpSuffix) {
				continue
			}
			if err := s.checkDirs(t); err != nil {
				return nil, nil, err
			}
			names, _, err := s.stale(t, 0, 0)
			if err != nil {
				return nil, nil, err
			}
			rm, dirs = append(rm, names...), append(dirs, partial, path.Dir(full))
		}
	}
	return rm, dirs, nil
}

// groupNames lists the group directory g one time. It returns nil if the
// listing fails. It also returns nil if the directory has no owner search bit
// or too many names. Then the caller asks for each name with exists. With no
// owner search bit, the Lstat of a name below the directory can fail. Then
// exists counts the name as there. A group or other bit is not a failed
// listing. The bit can be on g, on a parent of g, or on a directory entry that
// the listing reads. groupNames returns an *Error with the mode rule for it.
// It checks only the entries that the listing reads before it returns.
func (s *Store) groupNames(g string) (map[string]bool, error) {
	fi, err := s.dir.Lstat(g)
	if err != nil || fi.Mode()&0o100 == 0 {
		return nil, nil
	}
	names, err := s.names(g, 4*groupTiles)
	if err != nil {
		var e *Error
		switch {
		case errors.As(err, &e):
			return nil, e
		case errors.Is(err, errMode):
			return nil, newError(dirName(err, g), ruleMode)
		}
		return nil, nil
	}
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set, nil
}

// exists returns false only if name is not there. Another error counts as
// there, so that the next read of the name returns it.
func (s *Store) exists(name string) bool {
	_, err := s.dir.Lstat(name)
	return !errors.Is(err, fs.ErrNotExist)
}

// batchTiles returns the number of tiles that get new hashes when the tree
// grows from old to n leaves. It is the length of tlog.NewTiles, but it does
// not make the list.
func batchTiles(old, n int64) int64 {
	var c int64
	for l := 0; l <= maxLevel; l++ {
		o, m := old>>(TileHeight*l), n>>(TileHeight*l)
		if o == m {
			break
		}
		c += (m+fullWidth-1)/fullWidth - o/fullWidth
	}
	return c
}

// syncExisting calls fsync on each directory in dirs that exists, and on its
// parents up to the log directory. Open uses it. At that time the store does
// not know which directories are durable, so it syncs each one.
func (s *Store) syncExisting(dirs []string) error {
	return s.syncAll(slices.DeleteFunc(dirs, func(dir string) bool {
		_, err := s.dir.Lstat(dir)
		return errors.Is(err, fs.ErrNotExist)
	}))
}

// syncAll calls fsync on each distinct directory in dirs, and on its parents
// up to the log directory. It calls fsync on a shared parent only one time.
// For each directory, it goes up the path and stops at the first directory
// that it synced before.
func (s *Store) syncAll(dirs []string) error {
	slices.Sort(dirs)
	done := map[string]bool{}
	for _, dir := range slices.Compact(dirs) {
		for d := dir; !done[d]; d = path.Dir(d) {
			if err := syncOneDir(s.dir, d, s.report); err != nil {
				return newError(dirName(err, d), syncRule(err))
			}
			done[d] = true
		}
	}
	return nil
}

// initHead writes the tree head of an empty log. The directory must be empty
// or hold only the temporary file of the tree head. A directory with other
// files and no tree head means loss or tampering: the store does not repair it.
func (s *Store) initHead() error {
	d, err := openDir(s.dir, ".")
	if err != nil {
		return newError(headName, ruleRead)
	}
	entries, err := d.ReadDir(2)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return newError(headName, ruleRead)
	}
	for _, e := range entries {
		if e.Name() != headName+tmpSuffix {
			return newError(headName, ruleEmpty)
		}
	}
	// Open never returns the mark. It returns the plain error.
	return unmark(s.writeHead(tlog.Tree{Hash: emptyRoot}))
}

func (s *Store) writeHead(tree tlog.Tree) error {
	var b [headSize]byte
	binary.BigEndian.PutUint64(b[:], uint64(tree.N))
	copy(b[sizeLen:], tree.Hash[:])
	if err := s.writeFile(headName, b[:]); err != nil {
		e := newError(headName, ruleWrite)
		if errors.Is(err, safefile.ErrMayBeRenamed) {
			return &headError{e}
		}
		return e
	}
	s.head = tree
	return nil
}

// verify checks that the tiles give the tree head. The size must not be above
// maxSize. The tile reader checks each tile that it reads against the tree
// head. verify does not read the other tiles. It returns the tiles that it
// read.
func (s *Store) verify(tree tlog.Tree) ([]tlog.Tile, error) {
	if tree.N < 0 || tree.N > maxSize {
		return nil, newError(headName, ruleSize)
	}
	r := &tileReader{s: s}
	got, err := tlog.TreeHash(tree.N, tlog.TileHashReader(tree, r))
	var e *Error
	switch {
	case errors.As(err, &e):
		return nil, e
	case err != nil || got != tree.Hash:
		return nil, newError(readNames(r.read, headName), ruleRoot)
	}
	return r.read, nil
}

// readNames names the tiles that a check read, as a list that the commas
// separate. The check does not say which tile is wrong. If the check read no tile,
// readNames returns empty.
func readNames(read []tlog.Tile, empty string) string {
	if len(read) == 0 {
		return empty
	}
	names := make([]string, len(read))
	for i, t := range read {
		names[i] = t.Path()
	}
	return strings.Join(names, ",")
}

// SetHead writes the tree head. The caller must first call WriteTile for each
// new tile of the tree. The caller must call SetHead only after each WriteTile
// returned nil. SetHead refuses a size that is smaller than the stored size
// and a size above maxSize. It refuses the call if the tiles no longer give
// the stored tree head. It also refuses the call if the tiles do not give the
// new one. It checks each tile that the new root computation reads. It also
// checks each tile that the new tree head covers for the first time. For each
// such tile, SetHead refuses a link in the tile path, like WriteTile. The
// stored files of the tile must agree in the hashes that the new tree head
// covers. If not, the next Open would refuse the tree head. A newly covered
// hash must be one that WriteTile accepted since the last SetHead. The root
// computation does not read some newly covered full tiles. Each of them must
// give its hash in the tile one level up. SetHead refuses a size that gives
// new hashes to more than maxBatchTiles tiles. A call that a check refuses
// changes no file. After the checks, SetHead calls fsync on each directory that
// WriteTile recorded, one time for each directory. A directory that the Store
// did not sync before also gets fsync on its parents. This goes up to the first
// parent that the Store synced before. All this comes before the head file.
// If an fsync fails, SetHead returns an error and writes no head file. The
// error does not match ErrHeadOnDisk, and the Store forgets the directories
// that it synced. Then SetHead deletes the stale files that WriteTile found.
// A deleted file can differ from the final kept file, for example a wider one.
// A deleted partial file can be beside a full tile that the batch filled. For
// each of these, SetHead calls fsync on the directory. A failed fsync there has
// the same result. It calls no fsync on the other directories. Then it writes
// the head file: fsync of the file, rename, and fsync of the log directory. The
// write can fail at the rename of the head file or after it. Then the head file
// on disk can hold the new size and root. The Store keeps the old tree head in
// memory. The error matches ErrHeadOnDisk, and Log stops on it. The caller must
// close the Store and open it again.
func (s *Store) SetHead(size int64, root tlog.Hash) error {
	next := tlog.Tree{N: size, Hash: root}
	switch {
	case size < 0 || size > maxSize:
		return newError(headName, ruleSize)
	case size < s.head.N:
		return newError(headName, ruleShrink)
	case batchTiles(s.head.N, size) > maxBatchTiles:
		return newError(headName, ruleBatch)
	}
	if _, err := s.verify(s.head); err != nil {
		return err
	}
	read, err := s.verify(next)
	if err != nil {
		return err
	}
	newTiles := tlog.NewTiles(TileHeight, s.head.N, next.N)
	seen := map[tlog.Tile]bool{}
	for _, t := range slices.Concat(read, newTiles) {
		if seen[tileKey(t)] {
			continue
		}
		seen[tileKey(t)] = true
		if err := s.checkDirs(t); err != nil {
			return err
		}
		c := covered(next.N, t)
		if _, _, err := s.stale(t, 0, c); err != nil {
			return err
		}
		if c > s.committed(t) && s.written[tileKey(t)] < c {
			return newError(tilePath(t, c), ruleUnwritten)
		}
	}
	for _, t := range newTiles {
		// The root computation checks the tiles that it reads. Check the rest.
		if t.W == fullWidth && !slices.ContainsFunc(read, func(r tlog.Tile) bool {
			return tileKey(r) == tileKey(t)
		}) {
			if err := s.checkAbove(t, next.N); err != nil {
				return err
			}
		}
	}
	if err := s.syncBatch(); err != nil {
		return err
	}
	// The new files are durable, so the files that they replace are not the
	// only copy. Delete them now. Some deletes get an fsync before the head
	// file: see unlinkDropped. Open deletes the other files if a crash brings
	// them back.
	if err := s.unlinkDropped(); err != nil {
		return err
	}
	if err := s.writeHead(next); err != nil {
		// The head file can be on disk. Do not trust a directory as synced.
		s.synced = nil
		return err
	}
	clear(s.written)
	return nil
}

// syncBatch calls fsync on each directory in dirty, one time for each
// directory. A directory that is not in synced can be new. So syncBatch also
// calls fsync on its parents. It stops after the first parent that is in
// synced, because that parent can have a new entry. A directory that is in
// synced needs no fsync on its parents. If a call fails, syncBatch clears
// synced and returns the error. After success, synced holds the directories of
// this batch and their parents, and dirty is empty. If dirty is empty,
// syncBatch does nothing.
func (s *Store) syncBatch() error {
	if len(s.dirty) == 0 {
		return nil
	}
	done := map[string]bool{}
	for _, dir := range slices.Sorted(maps.Keys(s.dirty)) {
		for d := dir; !done[d]; d = path.Dir(d) {
			if err := syncOneDir(s.dir, d, s.report); err != nil {
				s.synced = nil
				return newError(dirName(err, d), syncRule(err))
			}
			done[d] = true
			if s.synced[d] || d == "." {
				break
			}
		}
	}
	// The parents above the first synced directory are in the old set. Each
	// one has all its own parents synced.
	next := make(map[string]bool, len(done))
	for d := range done {
		for ; !next[d]; d = path.Dir(d) {
			next[d] = true
		}
	}
	s.synced = next
	clear(s.dirty)
	return nil
}

// unlinkDropped deletes the files in drop. After the deletes, it calls fsync on
// the directory of each name with the value true. Two kinds of file need it.
// The first kind differs from the final kept file of its tile. The second kind
// is a partial file of a tile that the batch filled. A returned file of the
// first kind can make Open refuse the log. A returned file of the second kind
// stays for good, because Open does not read or tidy a full tile. markDurable
// also gives the value true to the temporary names of a tile. Such a name can
// be not on disk. Then the fsync of its directory comes with no delete. If a
// call fails, unlinkDropped clears synced and returns the error. It calls no
// fsync on the other directories. A narrower partial file of a tile that is
// not full can come back after a crash. It has the same hashes as the kept
// file. Load deletes it. Verify reads the last tile of each level. Load calls
// stale for each tile that verify read.
func (s *Store) unlinkDropped() error {
	if _, err := s.unlink(slices.Sorted(maps.Keys(s.drop))); err != nil {
		return err
	}
	var dirs []string
	for name, durable := range s.drop {
		if durable {
			dirs = append(dirs, path.Dir(name))
		}
	}
	slices.Sort(dirs)
	for _, dir := range slices.Compact(dirs) {
		if err := syncOneDir(s.dir, dir, s.report); err != nil {
			s.synced = nil
			return newError(dirName(err, dir), syncRule(err))
		}
	}
	clear(s.drop)
	return nil
}

// checkAbove checks the full tile t against the tile one level up. The hashes
// of t must give the hash for t in that tile. n is the size of the new tree
// head, which covers both tiles. The hash for t is the root of the 256 hashes
// of t.
func (s *Store) checkAbove(t tlog.Tile, n int64) error {
	up := tlog.Tile{H: TileHeight, L: t.L + 1, N: t.N / fullWidth}
	if up.L > maxLevel {
		return nil
	}
	up.W = covered(n, up)
	data, err := s.readTile(t)
	if err != nil {
		return err
	}
	above, err := s.readTile(up)
	if err != nil {
		return err
	}
	hashes := make([]tlog.Hash, fullWidth)
	for i := range hashes {
		copy(hashes[i][:], data[i*tlog.HashSize:])
	}
	for w := fullWidth; w > 1; w /= 2 {
		for i := range w / 2 {
			hashes[i] = tlog.NodeHash(hashes[2*i], hashes[2*i+1])
		}
	}
	at := int(t.N%fullWidth) * tlog.HashSize
	if !bytes.Equal(hashes[0][:], above[at:at+tlog.HashSize]) {
		// The check does not say which of the two tiles is wrong. Name both.
		return newError(readNames([]tlog.Tile{t, up}, ""), ruleRoot)
	}
	return nil
}

// covered returns how many hashes of tile t a tree of n leaves covers.
func covered(n int64, t tlog.Tile) int {
	c := n>>(TileHeight*t.L) - t.N*fullWidth
	return int(max(0, min(c, fullWidth)))
}

// committed returns how many hashes of tile t the stored tree head covers.
func (s *Store) committed(t tlog.Tile) int { return covered(s.head.N, t) }

// tileKey returns the key of tile t in the set of written tiles.
func tileKey(t tlog.Tile) tlog.Tile {
	t.W = 0
	return t
}

// WriteTile writes one tile. The data is the t.W hashes of the tile. A hash
// that the tree head covers never changes: if data differs from a stored file
// in a covered hash, the call returns an error. A tile that the tree head
// covers in full is never written again. WriteTile replaces hashes beyond the
// tree head with a temporary file and an atomic rename. It writes nothing if
// the tree head covers all of data. WriteTile calls no fsync on a directory.
// It records the directory of each file that it renames. A stored file can
// have the data already. If the data has hashes beyond the tree head,
// WriteTile records the directory of that file too. An earlier call can have
// failed after the rename. Then the fsync of SetHead makes the rename durable.
// A stored file can be wider than the data and differ beyond the tree head.
// Such a file is stale. WriteTile writes the new file first. It does not
// delete a file. It records the stale files and the narrower partial files.
// SetHead deletes them after the fsync, so that at most one partial file
// stays. If the head covers the tile, WriteTile deletes the stale files at
// once, as Open does. WriteTile accepts at most maxBatchTiles different tiles
// with hashes beyond the tree head between two calls of SetHead. WriteTile
// first checks each directory of the tile path. Each must be a real directory
// and not a link. This check comes before any write, rename, or delete.
// WriteTile also lists the .p directory of the tile. A directory entry there
// with a group or other bit gives the mode rule. WriteTile also checks the
// other files of the tile before it writes. Each must agree with the stored
// file in the hashes that the tree head covers. A bad file gives an error and
// no file changes.
func (s *Store) WriteTile(t tlog.Tile, data []byte) error {
	if t.H != TileHeight || t.L < 0 || t.L > maxLevel || t.N < 0 ||
		t.N > maxTileN(t.L) || t.W < 1 ||
		t.W > fullWidth || len(data) != t.W*tlog.HashSize {
		return newError("tile", ruleTile)
	}
	c := s.committed(t)
	if _, ok := s.written[tileKey(t)]; !ok && t.W > c && len(s.written) >= maxBatchTiles {
		return newError("tile", ruleBatch)
	}
	if err := s.checkDirs(t); err != nil {
		return err
	}
	widths, tmps, err := s.partials(t)
	if err != nil {
		return err
	}
	top, err := s.widest(t, widths)
	if err != nil {
		return err
	}
	w, old, name := top.w, top.data, top.name
	if w < c {
		return newError(tilePath(t, c), ruleMissing)
	}
	n := min(c, t.W) * tlog.HashSize
	if !bytes.Equal(data[:n], old[:n]) {
		return newError(name, ruleRewrite)
	}
	keep := 0
	switch {
	case t.W <= c:
	case t.W < w && bytes.Equal(data, old[:len(data)]), t.W == w && bytes.Equal(data, old):
		// The stored file has the data and this call writes nothing. An earlier
		// call can have renamed the file and then failed to sync its directory.
		// SetHead syncs the directory of the file. The head must not cover the
		// hashes before that sync works.
		s.markDirty(path.Dir(name))
	default:
		// Each other file of the tile must agree in the covered hashes. This
		// includes the file that the rename replaces. Check before the write,
		// so that a bad file gives an error and no file changes.
		if _, _, err := s.staleFrom(t, 0, c, tileFiles{widths, tmps, w, old, true}); err != nil {
			return err
		}
		if err := s.writeFile(t.Path(), data); err != nil {
			return newError(t.Path(), ruleWrite)
		}
		// The kept file of the tile is now another file. An earlier call can
		// have put files of the tile in drop. Each one can differ from the new
		// file. The new file can also have the name of one of them. It must
		// stay.
		s.markDurable(t)
		delete(s.drop, t.Path())
		if t.W < w {
			// The wider files differ beyond the tree head: they are stale.
			keep = t.W
		}
	}
	if t.W <= c {
		// The head covers the tile. Delete as Open does, with no list.
		rm, _, err := s.stale(t, 0, c)
		if err != nil {
			return err
		}
		if err := s.remove(rm); err != nil {
			s.synced = nil
			return err
		}
		return nil
	}
	if err := s.queueStale(t, keep); err != nil {
		return err
	}
	s.written[tileKey(t)] = max(s.written[tileKey(t)], t.W)
	return nil
}

// maxTileN returns the largest tile number of level l. A level has
// ceil(hashes / fullWidth) tiles at the largest tree size.
func maxTileN(l int) int64 {
	return (maxSize>>(TileHeight*l)+fullWidth-1)/fullWidth - 1
}

func tilePath(t tlog.Tile, w int) string {
	t.W = w
	return t.Path()
}

// partials lists the partial files and the temporary files of tile t. A name
// counts only if it is a width in decimal with no extra characters. A file in
// drop is not in the list: an earlier WriteTile checked it, and SetHead deletes
// it. widest skips it too.
func (s *Store) partials(t tlog.Tile) (widths []int, tmps []string, err error) {
	dir := path.Dir(tilePath(t, 1))
	entries, err := s.names(dir, maxPartialNames)
	if err != nil {
		var e *Error
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil
		} else if errors.As(err, &e) {
			return nil, nil, e
		}
		return nil, nil, newError(dirName(err, dir), fileRule(err))
	}
	for _, name := range entries {
		base, isTmp := strings.CutSuffix(name, tmpSuffix)
		w, err := strconv.Atoi(base)
		if err != nil || w < 1 || w >= fullWidth || strconv.Itoa(w) != base {
			continue
		}
		switch {
		case isTmp:
			tmps = append(tmps, name)
		case !s.dropped(tilePath(t, w)):
			widths = append(widths, w)
		}
	}
	return widths, tmps, nil
}

// tileFile is a stored file of a tile: its width, its data, and its name.
type tileFile struct {
	w    int
	data []byte
	name string
}

// widest reads the widest stored file of tile t: the full file, or else the
// widest of the partial files. It returns width 0 if there is no file.
func (s *Store) widest(t tlog.Tile, widths []int) (tileFile, error) {
	w := fullWidth
	b, err := s.readFile(tilePath(t, w), w*tlog.HashSize)
	if s.dropped(tilePath(t, w)) {
		err = fs.ErrNotExist
	}
	if errors.Is(err, fs.ErrNotExist) {
		if len(widths) == 0 {
			return tileFile{}, nil
		}
		w = slices.Max(widths)
		b, err = s.readFile(tilePath(t, w), w*tlog.HashSize)
	}
	if err != nil {
		return tileFile{}, newError(dirName(err, tilePath(t, w)), fileRule(err))
	}
	return tileFile{w, b, tilePath(t, w)}, nil
}

// queueStale adds the files that stale returns for tile t to drop. SetHead
// deletes them after the fsync of the directories of the batch. A file that
// must be gone before the head file gets the value true.
func (s *Store) queueStale(t tlog.Tile, keep int) error {
	rm, durable, err := s.stale(t, keep, s.committed(t))
	if err != nil {
		return err
	}
	if s.drop == nil {
		s.drop = map[string]bool{}
	}
	for _, name := range rm {
		s.drop[name] = s.drop[name] || slices.Contains(durable, name)
	}
	return nil
}

// dropped returns true if name is in drop.
func (s *Store) dropped(name string) bool {
	_, ok := s.drop[name]
	return ok
}

// markDurable sets the value true for each file of tile t in drop. A later
// WriteTile of the tile has made another file the kept file. A file that an
// earlier call checked can differ from it.
func (s *Store) markDurable(t tlog.Tile) {
	dir := path.Dir(tilePath(t, 1)) + "/"
	full := tilePath(t, fullWidth)
	for name := range s.drop {
		if strings.HasPrefix(name, dir) || name == full || name == full+tmpSuffix {
			s.drop[name] = true
		}
	}
}

// markDirty records that SetHead must call fsync on the directory dir.
func (s *Store) markDirty(dir string) {
	if s.dirty == nil {
		s.dirty = map[string]bool{}
	}
	s.dirty[dir] = true
}

// stale checks the files of tile t against c, the number of hashes that the
// tree head covers. It returns the temporary files of the tile and every stored
// file of the tile except the file of width keep. If keep is 0, it keeps the
// widest file, so it returns only narrower files. A file of tile t that is
// wider than keep is stale: the caller has written the file of width keep, and
// the files differ only beyond the tree head. The kept file must hold all c
// covered hashes. A file in the result must have the same covered hashes. If
// not, stale returns an error, because the file can be the only copy of covered
// hashes. stale refuses a link in the result. It deletes nothing. The second
// result holds some files of the first. Each one differs from the kept file in
// a hash of their common width. If the kept file is a full tile, it holds each
// partial file.
func (s *Store) stale(t tlog.Tile, keep, c int) (rm, differ []string, err error) {
	widths, tmps, err := s.partials(t)
	if err != nil {
		return nil, nil, err
	}
	top, err := s.widest(t, widths)
	if err != nil {
		return nil, nil, err
	}
	return s.staleFrom(t, keep, c, tileFiles{widths, tmps, top.w, top.data, false})
}

// tileFiles is what partials and widest return for one tile. It holds the
// widths, the temporary files, the width w of the widest file, and its data.
// WriteTile has these values. It gives them to staleFrom, which then does not
// list the directory again. If writing is true, the caller writes the file of
// t next. A link at the temporary name of that file is then no error, because
// writeFile replaces it.
type tileFiles struct {
	widths  []int
	tmps    []string
	w       int
	top     []byte
	writing bool
}

// staleFrom is stale for a tile that the caller has listed and read. It
// refuses a link in the result, because remove deletes the files with no read.
func (s *Store) staleFrom(t tlog.Tile, keep, c int, l tileFiles) (rm, differ []string, err error) {
	widths, tmps, w, top := l.widths, l.tmps, l.w, l.top
	if w == fullWidth {
		widths = append(widths, w)
	}
	if keep > 0 && keep != w {
		if top, err = s.readFile(tilePath(t, keep), keep*tlog.HashSize); err != nil {
			return nil, nil, newError(dirName(err, tilePath(t, keep)), fileRule(err))
		}
		w = keep
	}
	if w < c {
		return nil, nil, newError(tilePath(t, c), ruleMissing)
	}
	dir := path.Dir(tilePath(t, 1))
	for _, name := range tmps {
		rm = append(rm, path.Join(dir, name))
	}
	// The temporary file of a full tile is in the level directory.
	rm = append(rm, tilePath(t, fullWidth)+tmpSuffix)
	for _, p := range widths {
		if p == w {
			continue
		}
		file := tilePath(t, p)
		b, err := s.readFile(file, p*tlog.HashSize)
		if err != nil {
			return nil, nil, newError(dirName(err, file), fileRule(err))
		}
		n := min(p, c) * tlog.HashSize
		if !bytes.Equal(b[:n], top[:n]) {
			return nil, nil, newError(file, ruleRewrite)
		}
		rm = append(rm, file)
		// A file can differ from the kept file in a hash of the common width.
		// Then it can disagree with the new head, and its delete needs fsync.
		// A partial file beside a full tile needs it too: see unlinkDropped.
		if m := min(p, w) * tlog.HashSize; w == fullWidth || !bytes.Equal(b[:m], top[:m]) {
			differ = append(differ, file)
		}
	}
	// remove deletes these files with no read. A link is not a stale file.
	for _, name := range rm {
		if l.writing && name == t.Path()+tmpSuffix {
			continue
		}
		if fi, err := s.dir.Lstat(name); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return nil, nil, newError(name, ruleFileLink)
		}
	}
	return rm, differ, nil
}

// remove deletes the files in names, in order, and then calls fsync on their
// directories. A name that is not there is skipped.
func (s *Store) remove(names []string) error {
	dirs, err := s.unlink(names)
	if err != nil {
		return err
	}
	return s.syncAll(dirs)
}

// unlink deletes the files in names, in order, and returns their directories.
// It calls no fsync. A name that is not there is skipped.
func (s *Store) unlink(names []string) (dirs []string, err error) {
	for _, name := range names {
		if err := s.dir.Remove(name); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, newError(name, ruleWrite)
		}
		dirs = append(dirs, path.Dir(name))
	}
	return dirs, nil
}

// names lists the directory dir in batches. It returns errTooMany if the
// directory has more than limit names. openDir checks the mode of dir and of
// its parents. names also checks each entry for which IsDir is true. It uses
// the information that the listing read, with no other Lstat. A group or other
// bit gives an *Error with the mode rule. names does not check a link entry.
// It checks only the entries that it reads before it returns.
func (s *Store) names(dir string, limit int) ([]string, error) {
	d, err := openDir(s.dir, dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	var names []string
	for {
		entries, err := d.ReadDir(256)
		for _, e := range entries {
			if e.IsDir() {
				fi, ierr := e.Info()
				if ierr == nil && fi.Mode().Perm()&otherBits != 0 {
					return nil, newError(path.Join(dir, e.Name()), ruleMode)
				}
			}
			names = append(names, e.Name())
		}
		switch {
		case len(names) > limit:
			return nil, errTooMany
		case errors.Is(err, io.EOF):
			return names, nil
		case err != nil:
			return nil, err
		}
	}
}

// checkDirs checks the directories on the path of tile t below the log
// directory. Each must be a real directory and not a link: tile, tile/8, the
// level directory, the group directories, and the partial-tile directory. A
// directory that is not there yet is not an error, and none below it can
// exist. checkDirs does not follow a link, so it makes no change through one.
func (s *Store) checkDirs(t tlog.Tile) error {
	p := ""
	for _, part := range strings.Split(path.Dir(tilePath(t, 1)), "/") {
		p = path.Join(p, part)
		fi, err := s.dir.Lstat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil
		case err != nil:
			return newError(p, fileRule(err))
		case fi.Mode()&fs.ModeSymlink != 0:
			return newError(p, ruleLink)
		case !fi.IsDir():
			return newError(p, ruleNotDir)
		}
	}
	return nil
}

// readTile returns the hashes of tile t. If the file of that exact width is
// not there, it uses the first wider partial file or the full file. A stored
// hash that the tree head covers never changes, so a prefix of a wider tile is
// correct. This is the case when a crash comes after a wider tile and before
// the tree head. readTile refuses a link in a directory of the tile path.
func (s *Store) readTile(t tlog.Tile) ([]byte, error) {
	if err := s.checkDirs(t); err != nil {
		return nil, err
	}
	want := t.W
	for w := want; w <= fullWidth; w++ {
		file := tilePath(t, w)
		b, err := s.readFile(file, w*tlog.HashSize)
		switch {
		case err == nil:
			return b[:want*tlog.HashSize], nil
		case !errors.Is(err, fs.ErrNotExist):
			return nil, newError(dirName(err, file), fileRule(err))
		}
	}
	return nil, newError(tilePath(t, want), ruleMissing)
}

// dirRule is the rule of safefile for a directory. A directory has no owner
// rule and no group or other bit.
var dirRule = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerAny, Forbid: otherBits}

// fileSafeRule is the rule of safefile for a tile file or the head file. It is
// a regular file that the user owns, with no group or other bit. The size is
// the exact size n.
func fileSafeRule(n int) safefile.Rule {
	return safefile.Rule{Type: safefile.Regular, Owner: safefile.OwnerSelf, Forbid: otherBits, MaxSize: int64(n)}
}

// openDir opens the directory name below the root r. safefile checks each part
// of name: it refuses a link, and the part must have no group or other bit.
// The root r itself must have no group or other bit. The caller gives the state
// directory or the log directory as r.
func openDir(r *os.Root, name string) (*os.File, error) {
	d, err := r.Open(".")
	if err == nil {
		var fi fs.FileInfo
		if fi, err = d.Stat(); err == nil && fi.Mode().Perm()&otherBits != 0 {
			err = errMode
		}
		if err != nil {
			d.Close()
		}
	}
	if err != nil {
		return nil, &dirError{".", err}
	}
	if name == "." {
		return d, nil
	}
	d.Close()
	sub, err := safefile.OpenRoot(r, name, dirRule)
	if err != nil {
		return nil, dirFailure(r, name, err)
	}
	defer sub.Close()
	// Return the directory that safefile checked. A second open of name could
	// give another directory.
	f, err := sub.Open(".")
	if err != nil {
		return nil, &dirError{name, err}
	}
	return f, nil
}

// dirReason gives the error that syncRule knows for the refusal of a directory
// check. A changed directory counts as a link. Another error stays as it is.
func dirReason(err error) error {
	switch {
	case errors.Is(err, safefile.ErrMode):
		return errMode
	case errors.Is(err, safefile.ErrSymlink), errors.Is(err, safefile.ErrChanged):
		return errLink
	case errors.Is(err, safefile.ErrType):
		return errNotDir
	}
	return err
}

// dirError is the error of a directory check. It holds the name of the
// directory whose check failed. This can be a parent of the directory that
// the caller opened.
type dirError struct {
	dir string
	err error
}

func (e *dirError) Error() string { return e.err.Error() }
func (e *dirError) Unwrap() error { return e.err }

// dirName returns the name that err holds, or def if err holds none.
func dirName(err error, def string) string {
	var d *dirError
	if errors.As(err, &d) {
		return d.dir
	}
	return def
}

// dirFailure explains the failed open of the directory name. It opens each
// part of name from the root with the rule. The first part that fails gives
// the name and the error. A missing directory keeps the full name. Else it
// keeps err for name.
func dirFailure(r *os.Root, name string, err error) error {
	p := ""
	for _, part := range strings.Split(name, "/") {
		p = path.Join(p, part)
		sub, perr := safefile.OpenRoot(r, p, dirRule)
		if errors.Is(perr, fs.ErrNotExist) {
			break
		}
		if perr != nil {
			return &dirError{p, dirReason(perr)}
		}
		sub.Close()
	}
	return &dirError{name, dirReason(err)}
}

// readFile reads the regular file name, which must have exactly n bytes. It
// opens the directory with safefile and reads the file below it. A later swap
// of a directory name has no effect. A missing directory gives its error at
// once. A directory that safefile refuses gives an error that holds the name
// of the failed part. safefile refuses a link at the name, and a file with
// another owner or with a group or other bit. It refuses a file that changes
// in size while it is read. The head file is in the log directory itself.
func (s *Store) readFile(name string, n int) ([]byte, error) {
	r := s.dir
	if d := path.Dir(name); d != "." {
		sub, err := safefile.OpenRoot(s.dir, d, dirRule)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if err != nil {
			return nil, dirFailure(s.dir, d, err)
		}
		defer sub.Close()
		r = sub
	}
	b, err := safefile.ReadFile(r, path.Base(name), fileSafeRule(n))
	switch {
	case errors.Is(err, safefile.ErrSize), err == nil && len(b) != n:
		return nil, errLength
	case err != nil:
		return nil, err
	}
	return b, nil
}

// syncRule returns the rule of an error of the fsync of a directory. A check
// of the directory gives its own rule. Each other error is a write error.
func syncRule(err error) string {
	switch {
	case errors.Is(err, errMode):
		return ruleMode
	case errors.Is(err, errLink):
		return ruleLink
	case errors.Is(err, errNotDir):
		return ruleNotDir
	}
	return ruleWrite
}

func fileRule(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return ruleMissing
	case errors.Is(err, errLength):
		return ruleLength
	case errors.Is(err, safefile.ErrType):
		return ruleType
	case errors.Is(err, errMode), errors.Is(err, safefile.ErrMode):
		return ruleMode
	case errors.Is(err, safefile.ErrOwner):
		return ruleOwner
	case errors.Is(err, safefile.ErrChanged):
		return ruleChanged
	case errors.Is(err, errTooMany):
		return ruleTooMany
	case errors.Is(err, errLink):
		return ruleLink
	case errors.Is(err, safefile.ErrSymlink):
		return ruleFileLink
	}
	return ruleRead
}

// writeFile writes name with safefile.Replace and writeRule. The temporary file
// is name + tmpSuffix, in the same directory. Replace deletes an old temporary
// file first, and makes the new one with O_EXCL and mode 0600. It calls fsync
// on the file and renames it. For the head file, the last step is fsync on the
// log directory. For a tile file, writeFile calls no fsync on a directory. It
// records the directory, and SetHead syncs it before the head file. For the
// head file, each error of the rename and each error after it matches
// safefile.ErrMayBeRenamed. This includes the open or the fsync of a directory.
func (s *Store) writeFile(name string, data []byte) error {
	dir := path.Dir(name)
	if err := s.dir.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	if err := safefile.Replace(s.dir, name, data, writeRule); err != nil {
		reportSync(s.report, err)
		return err
	}
	if name != headName {
		// SetHead syncs the directory one time for the batch.
		s.markDirty(dir)
		return nil
	}
	return syncDirs(s.dir, dir, s.report)
}

// syncDirs calls fsync on dir and on each parent of dir up to the root r.
func syncDirs(r *os.Root, dir string, report func()) error {
	for {
		if err := syncOneDir(r, dir, report); err != nil || dir == "." {
			return err
		}
		dir = path.Dir(dir)
	}
}

// syncOneDir calls fsync on dir only, with safefile.SyncDir. Each error
// matches safefile.ErrMayBeRenamed. A refusal of a directory part has the name
// of that part and the reason that syncRule knows. An error of EIO, ENOSPC,
// EDQUOT or EROFS goes to report. No other error does (SEC-44).
func syncOneDir(r *os.Root, dir string, report func()) error {
	err := safefile.SyncDir(r, dir, dirRule)
	if err == nil {
		return nil
	}
	reportSync(report, err)
	if !errors.As(err, new(*safefile.Error)) {
		return err // a sync or close error: the caller names the directory
	}
	name := dir
	var de *dirError
	if errors.As(dirFailure(r, dir, err), &de) {
		name = de.dir
	}
	return &dirError{name, errors.Join(dirReason(err), err)}
}

// tileReader gives tiles to tlog.TileHashReader. SaveTiles does nothing:
// the tiles are on disk already.
type tileReader struct {
	s    *Store
	read []tlog.Tile // the tiles that the reader gave
}

func (r *tileReader) Height() int { return TileHeight }

func (r *tileReader) ReadTiles(ts []tlog.Tile) ([][]byte, error) {
	out := make([][]byte, len(ts))
	for i, t := range ts {
		r.read = append(r.read, t)
		b, err := r.s.readTile(t)
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

func (r *tileReader) SaveTiles([]tlog.Tile, [][]byte) {}
