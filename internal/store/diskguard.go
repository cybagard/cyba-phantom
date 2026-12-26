package store

import (
	"errors"
	"math"
	"os"
	"path"
	"syscall"
)

const (
	// pauseAt and resumeAt are the use limits of the disk guard (SEC-40). The
	// writer pauses at pauseAt or more. It writes again below resumeAt. A use
	// between the two keeps the state.
	pauseAt  = 0.90
	resumeAt = 0.85

	// A pause run calculates its need with pauseTarget: the bytes that make the
	// block use pauseTarget percent or less. It is 1 less than resumeAt in
	// percent (85).
	pauseTarget = 84
)

// errNeedRange is the error of a need that does not fit in 63 bits.
var errNeedRange = errors.New("store: the need of a pause run is out of range")

// DiskGuard measures the use of the file systems of three directories (SEC-40).
// They are the state directory, the directory of the database file and the log
// directory. It holds one open descriptor for each directory. A database file
// in the state directory has no descriptor of its own. A measure calls Fstatfs
// on these descriptors and does no path lookup. OpenDiskGuard sets all fields.
// After that, only tests change measure or fsRead. So Use and the reads are
// safe for concurrent use, until Close. dbName is the directory part of the
// database name.
type DiskGuard struct {
	dirs    []*os.File                      // state directory, log directory
	dbDir   *os.File                        // nil: use dirs[0]
	dbName  string                          // "." for the state directory
	measure func(*os.File) (float64, error) // fdUse; a test sets another
	fsRead  func(*os.File) (statfs, error)  // fdStatfs; a test sets another
}

// OpenDiskGuard opens the state directory, the directory tlogDir and the
// directory of the file dbRel through root. tlogDir and dbRel are relative to
// root. A dbRel with no directory part opens no new descriptor. The caller
// closes the guard with Close.
func OpenDiskGuard(root *os.Root, tlogDir, dbRel string) (*DiskGuard, error) {
	g := &DiskGuard{measure: fdUse, fsRead: fdStatfs, dbName: path.Dir(dbRel)}
	for _, name := range []string{".", tlogDir} {
		f, err := root.Open(name)
		if err != nil {
			g.Close()
			return nil, err
		}
		g.dirs = append(g.dirs, f)
	}
	if g.dbName != "." {
		f, err := root.Open(g.dbName)
		if err != nil {
			g.Close()
			return nil, err
		}
		g.dbDir = f
	}
	return g, nil
}

// Close closes the descriptors. A measure after Close gives an error.
func (g *DiskGuard) Close() error {
	var errs []error
	if g.dbDir != nil {
		errs = append(errs, g.dbDir.Close())
	}
	for _, f := range g.dirs {
		errs = append(errs, f.Close())
	}
	return errors.Join(errs...)
}

// Use returns the highest value, between 0 and 1, of the block use and the
// inode use. It reads the state directory, the directory of the database file
// and the log directory. The block use is the used blocks over the used blocks
// plus the blocks that a normal user can take. The inode use counts only when
// the file system has inodes.
func (g *DiskGuard) Use() (float64, error) {
	files := g.dirs
	if g.dbDir != nil {
		files = append([]*os.File{g.dbDir}, files...)
	}
	var top float64
	for _, f := range files {
		u, err := g.measure(f)
		if err != nil {
			return 0, err
		}
		top = max(top, u)
	}
	return top, nil
}

// fdUse reads the use of the file system of f. It uses only fields that Linux
// and macOS have.
func fdUse(f *os.File) (use float64, err error) {
	st, err := fdStatfs(f)
	if err != nil {
		return 0, err
	}
	return fsUse(st.blocks, st.bfree, st.bavail, st.files, st.ffree), nil
}

// A statfs holds the fields of one Fstatfs result. The unit is the size in
// bytes of one block count. It depends on the system: see fsUnit.
type statfs struct{ blocks, bfree, bavail, files, ffree, unit uint64 }

// fdStatfs calls Fstatfs on f through its descriptor, with no path lookup.
func fdStatfs(f *os.File) (statfs, error) {
	c, err := f.SyscallConn()
	if err != nil {
		return statfs{}, err
	}
	var st syscall.Statfs_t
	var serr error
	if err := c.Control(func(fd uintptr) { serr = syscall.Fstatfs(int(fd), &st) }); err != nil {
		return statfs{}, err
	}
	if serr != nil {
		return statfs{}, serr
	}
	return statfsOf(&st), nil
}

// statfsOf copies the fields of st that the guard uses.
func statfsOf(st *syscall.Statfs_t) statfs {
	return statfs{uint64(st.Blocks), uint64(st.Bfree), uint64(st.Bavail), uint64(st.Files), uint64(st.Ffree), fsUnit(st)}
}

// A blockUse is the block use of a file system, in blocks of unit bytes. used
// is the used blocks. avail is the blocks that a normal user can take.
type blockUse struct{ used, avail, unit uint64 }

// block returns the block use of s. A Bfree above Blocks gives 0 used blocks,
// so all blocks count as free.
func (s statfs) block() blockUse {
	return blockUse{s.blocks - min(s.bfree, s.blocks), s.bavail, s.unit}
}

// use returns used over used plus avail. It is 0 when both are 0.
func (b blockUse) use() float64 {
	if b.used+b.avail > 0 {
		return float64(b.used) / float64(b.used+b.avail)
	}
	return 0
}

// need returns the bytes to free so that the use is at most percent. It
// calculates the used blocks above the floor of percent of used plus avail. A
// use at or below percent gives 0. A unit of 0, or a sum or a product that
// does not fit, gives an error.
func (b blockUse) need(percent uint64) (int64, error) {
	total := b.used + b.avail
	if total < b.used || b.unit == 0 {
		return 0, errNeedRange
	}
	keep := total/100*percent + total%100*percent/100
	if b.used <= keep {
		return 0, nil
	}
	if blocks := b.used - keep; blocks <= math.MaxInt64/b.unit {
		return int64(blocks * b.unit), nil
	}
	return 0, errNeedRange
}

// inDBDir tells if the directory of rel is the directory that the guard opened
// for the database file. rel is relative to the state directory.
func (g *DiskGuard) inDBDir(rel string) bool { return path.Dir(rel) == g.dbName }

// dbFS returns the descriptor of the directory of the database file. It is the
// state directory when the name has no directory part.
func (g *DiskGuard) dbFS() *os.File {
	if g.dbDir != nil {
		return g.dbDir
	}
	return g.dirs[0]
}

// dbStatfs reads the file system of the database file one time, through the
// descriptor of its directory.
func (g *DiskGuard) dbStatfs() (statfs, error) { return g.fsRead(g.dbFS()) }

// dbNeed returns the bytes to free in the file system of the database file.
// After that, its block use is at most pauseTarget percent. It reads the file
// system one time. A failed read gives its error. A need that is out of range
// gives errNeedRange.
func (g *DiskGuard) dbNeed() (int64, error) {
	st, err := g.dbStatfs()
	if err != nil {
		return 0, err
	}
	return st.block().need(pauseTarget)
}

// fsUse is the higher of the block use and the inode use. A file system with
// no blocks, or with no inode count, adds no value for that part.
func fsUse(blocks, bfree, bavail, files, ffree uint64) float64 {
	top := (statfs{blocks: blocks, bfree: bfree, bavail: bavail}).block().use()
	if files > 0 {
		top = max(top, float64(files-min(ffree, files))/float64(files))
	}
	return top
}

// SetDiskGuard makes the writer pause at 90 % use and write again below 85 %.
// While paused, the writer writes no event row and calls no appender. It
// drops the events of both lanes with a count. The pause is not a stop.
// Healthy and Err do not change, and no stop marker is made. A retention run
// still runs. In a pause, a full disk is no stop for four writes. These are a
// checkpoint row, a retention run, a Snapshot key write and the key write
// after a clock check. A request (a checkpoint row or a retention run) gets
// the error "store: writer database is full". The key write of a run ends the
// run with that error. The hourly, the shutdown and the clock check key writes
// have no request. A failed key write logs one Warn line when a due state
// starts. The writer stays healthy. The caller calls
// SetDiskGuard one time, before Run. It calls it before SetMaxBytes. If not,
// SetMaxBytes does not check the directory of the database name. Then a guard
// for another directory starts no pause run. One line shows it at the first
// pause. A guard for the same directory starts the pause run. A writer with no
// guard never pauses.
func (w *Writer) SetDiskGuard(g *DiskGuard) {
	if g != nil {
		w.disk, w.guard = g.Use, g
	}
}

// Paused tells if the writer is in the pause of the disk guard. It is safe to
// call from any goroutine.
func (w *Writer) Paused() bool { return w.paused.Load() }

// DiskCheckErrors returns the number of disk use checks that failed. It is safe
// to call from any goroutine.
func (w *Writer) DiskCheckErrors() uint64 { return w.diskErrors.Load() }

// diskPaused measures the use and gives the pause state. A failed measure keeps
// the last state, counts the error, and logs the first one with a fixed text.
func (w *Writer) diskPaused() bool {
	if w.disk == nil {
		return false
	}
	use, err := w.disk()
	if err != nil {
		w.diskErrors.Add(1)
		if w.diskErrLogged.CompareAndSwap(false, true) {
			w.log.Error("store writer disk check failed")
		}
		return w.paused.Load()
	}
	switch paused := w.paused.Load(); {
	case !paused && use >= pauseAt:
		w.pauseStarts.Add(1) // before the store, so paused has its count
		w.paused.Store(true)
		w.log.Warn("store writer paused: disk use is high")
	case paused && use < resumeAt:
		w.paused.Store(false)
		w.log.Info("store writer resumed: disk use is low")
	}
	return w.paused.Load()
}
