// Package store holds the event store of the sensor: a SQLite database below
// the state directory (SEC-20, ADR-022). This file has the open step only.
package store

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	_ "modernc.org/sqlite" // the CGO-free driver
)

// softHeapLimit is the SQLite heap limit for the process: 16 MiB (C2, ADR-022).
const softHeapLimit = 16777216

// The fixed error classes. An Error holds one of them and never the text of the
// driver, a row value, or the connection string.
const (
	rulePathForm   = "must be a clean relative path with no empty, . or .. part"
	ruleChars      = "may have only the characters A-Z a-z 0-9 . _ - in each part"
	ruleReserved   = "must not be a reserved state path"
	ruleStateChars = "must not have a question mark or a hash sign in its path"
	ruleParent     = "parent must be a real directory and not a symlink"
	ruleType       = "must be a regular file and not a symlink"
	ruleLinks      = "must have one hard link"
	ruleOwner      = "must be owned by the user that runs the sensor"
	ruleMode       = "must have no group or other permission bits"
	ruleExamine    = "cannot be examined"
	ruleCreate     = "cannot be made"
	ruleChanged    = "changed between the check and the open"
	ruleOpen       = "cannot be opened as a database"
	ruleSetting    = "does not use the required connection settings"
	ruleLocation   = "opened at a path other than the checked path"
	ruleOrphan     = "exists without the database file"
	ruleRemove     = "cannot be removed"
	ruleData       = "may hold store data"
)

// Error is a refused store operation. Name is the file, the config key, or the
// directory. It can also be a store part such as the writer, "reserved
// directory" or "database schema". Rule is one of the fixed classes. The error
// never wraps another error, so no driver text can reach its string.
type Error struct{ Name, Rule string }

func (e *Error) Error() string { return "store: " + e.Name + " " + e.Rule }

func fail(name, rule string) error { return &Error{Name: name, Rule: rule} }

// Options holds the paths that the caller knows from the config.
type Options struct {
	// Reserved lists the directories that the database must not be in:
	// tlog.dir, acme.cache_dir, and the directory of bundle.path. Each entry is a
	// clean path relative to the state directory; "." is the state directory
	// itself. An entry may have only the bytes A-Z a-z 0-9 . _ - and "/"
	// between its parts. Open refuses any other byte as "reserved directory",
	// also when store.path does not match the entry. The store adds the fixed
	// directories keys, checkpoints and retired itself. It also adds the fixed
	// names checkpoint.state, checkpoint.state.tmp, writer.stop and
	// store.lock (ADR-020, ADR-022). The match changes A-Z to a-z in the path
	// and in each reserved path. No other byte changes. The store does not
	// import internal/config.
	Reserved []string
}

// forbidden are the mode bits that a directory or a file must not have. They
// are all group and other bits, and the setuid, setgid and sticky bits.
const forbidden = 0o077 | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// The rules of the shared file checks (SEC-27). The owner is the effective
// user.
var (
	dirRule  = safefile.Rule{Type: safefile.Dir, Owner: safefile.OwnerSelf, Forbid: forbidden}
	fileRule = safefile.Rule{Type: safefile.Regular, Owner: safefile.OwnerSelf, Forbid: forbidden, OneLink: true}
)

var (
	fixedDirs  = []string{"keys", "checkpoints", "retired"}
	fixedNames = []string{"checkpoint.state", "checkpoint.state.tmp", "writer.stop", "store.lock"}
)

// busyTimeout is the busy_timeout of a pool connection, in milliseconds. A
// retention checkpoint sets it again after its run.
const busyTimeout = "5000"

// walHeldBound is the WAL size in bytes above which a pass that leaves frames
// to a reader ends the run. It is 64 MiB. It is the value of journal_size_limit
// in pragmas, and a test fails when the two differ.
const walHeldBound = 64 << 20

// pragmas are the 03 pragmas, with secure_delete(ON) at the end (SEC-39). Each
// is in the connection string, so SQLite applies it to each new connection.
var pragmas = []string{
	"journal_mode(WAL)", "synchronous(NORMAL)", "cache_size(-8000)",
	"temp_store(MEMORY)", "mmap_size(0)", "foreign_keys(OFF)",
	"busy_timeout(" + busyTimeout + ")", "journal_size_limit(67108864)", "trusted_schema(OFF)",
	"secure_delete(ON)",
}

// afterChecks is a test hook. Production code leaves it nil. A test sets it to
// change the file system between the file checks and the open of SQLite. The
// side-file check of a made file at the real name comes after the hook.
var afterChecks func()

// afterVerify is a test hook. Production code leaves it nil. A test sets it to
// change the file system between the open of SQLite and the second checks.
var afterVerify func()

// onHeld is a test hook. Production code leaves it nil. A test sets it to get
// the descriptor that Open holds open for the pool.
var onHeld func(*os.File)

// editDSN is a test hook. Production code leaves it nil. A test sets it to
// change the connection string before the connector reads it.
var editDSN func(string) string

// changeDSN returns s, or the result of the hook editDSN when a test sets it.
func changeDSN(s string) string {
	if editDSN != nil {
		return editDSN(s)
	}
	return s
}

// beforeCreate is a test hook. Production code leaves it nil. A test sets it to
// change the file system after Open opens the parent directory. This is before
// Open makes a new database file.
var beforeCreate func()

// beforeRefuse is a test hook. Production code leaves it nil. A test sets it to
// change the file system before refuse looks at the name in the checked
// directory.
var beforeRefuse func()

// afterStatCreated is a test hook. Production code leaves it nil. A test sets
// it to replace the result of each Stat of the create descriptor.
var afterStatCreated func(fs.FileInfo, error) (fs.FileInfo, error)

// statCreated returns the Stat of the create descriptor f. A failed Stat gives
// a nil FileInfo.
func statCreated(f *os.File) (fs.FileInfo, error) {
	fi, err := f.Stat()
	if afterStatCreated != nil {
		fi, err = afterStatCreated(fi, err)
	}
	if err != nil {
		return nil, err
	}
	return fi, nil
}

// heap guards soft_heap_limit, which is a setting of the process.
var heap struct {
	sync.Mutex
	set bool
}

// Open opens the database at rel below root, the state directory that the
// caller opened one time. rel is the store.path relative to root.
//
// SQLite opens a file by path and not through root. So Open checks these:
//   - Before the open: the path text, the directories, and the database, -wal,
//     -shm and -journal files. A directory is real, owned by the sensor user,
//     with no group or other bits. A file is absent or safe. A new database
//     file is made through the checked parent directory with mode 0600. Then
//     Open opens it again read-only. It checks that both descriptors point to
//     the same file, and closes the one that can write.
//   - After the open, and on each new connection: database_list, the
//     directories and the four files. It also checks the identity of the
//     database file. The file is the same file as before.
//     The path that SQLite opens leads to it.
//     Open keeps the database file open, read-only, until the pool closes, so
//     that it stays the same file.
//
// A failed check gives a fixed error and closes the database or connection.
// A change that is made and undone between two checks is not found.
//
// The caller must end each use of the pool before it calls DB.Close: each
// query, transaction and Rows. DB.Close closes only the free connections. Then
// it closes the held descriptor. That close drops the locks of the process on
// the database file.
//
// The returned pool has one connection. An error is an *Error with a fixed rule.
//
// A new database is made under a temporary name and renamed after its first
// write (see newDatabase). Open then opens it as it opens an existing file.
// Open removes a leftover <store.path>.new file and its -wal, -shm and -journal
// files. It does this also next to an existing database. If one of them fails
// the file rules, Open refuses and removes nothing. Open also refuses a
// leftover file that is larger than its limit in leftoverMax. Such a file can
// hold store data. The limit is for each file. The -shm file has no limit.
// Open also refuses when the real name has a -wal, -shm or -journal file and
// no database file.
func Open(root *os.Root, rel string, opt Options) (*sql.DB, error) {
	if err := checkPath(rel, opt); err != nil {
		return nil, err
	}
	if err := checkPath(rel+tempSuffix, opt); err != nil {
		return nil, err
	}
	if err := checkParents(root, rel); err != nil {
		return nil, err
	}
	dir, last, err := openDir(root, rel)
	if err != nil {
		return nil, err
	}
	defer closeDir(root, dir)
	made, guard, err := newDatabase(root, dir, rel, last, opt)
	if err != nil {
		return nil, err
	}
	if guard != nil {
		// The guard holds the inode of the made file. open closes it after the
		// identity check of held, before SQLite opens the file. The deferred
		// close is for the failures before that point.
		defer guard.Close()
	}
	db, err := open(root, rel, opt, &made, false, guard)
	if err != nil && guard != nil {
		// A failure before the guard close can also remove the made file in
		// open (refuse). Then removeIfMade finds nothing. The guard holds the
		// inode, so the Lstat below cannot find a new file. A later failure is
		// cleaned up in open, while a descriptor holds the inode.
		if _, serr := guard.Stat(); serr == nil {
			removeIfMade(dir, made, last)
		}
	}
	return db, err
}

// open opens the database at rel. kept points to the identity of a file that
// this call must find at rel, or to nil. create is true only for the temporary
// name. Then rel must be absent. open makes it and sets kept to the identity
// of the new file. For any other call, an absent file is an error. guard is
// nil, or a descriptor that holds the inode of kept. open closes it when its
// own read-only descriptor of the file is open and its identity check is done.
// This is before SQLite opens the file. A later failure, also of the
// side-file check, removes the made file in open. A failure before the close
// leaves the guard open. That failure can also remove the made file in open.
// Then the caller finds nothing to remove.
func open(root *os.Root, rel string, opt Options, kept *fs.FileInfo, create bool, guard *os.File) (*sql.DB, error) {
	base, err := stateBase(root)
	if err != nil {
		return nil, err
	}
	if err := checkParents(root, rel); err != nil {
		return nil, err
	}
	dir, last, err := openDir(root, rel)
	if err != nil {
		return nil, err
	}
	defer closeDir(root, dir)
	checked, err := checkFiles(dir, last, rel)
	if err != nil {
		return nil, err
	}
	absent := checked == nil
	// made is the identity of the file that this call makes. On the open of the
	// real name it is the file that the caller made, in kept. It is nil for a
	// file that no call made, which this call must not remove.
	made := *kept
	var held, created *os.File
	var hfi fs.FileInfo
	// Each failed step after the held descriptor or the create descriptor is
	// open calls refuse. It calls refuse before it closes the held descriptor,
	// the create descriptor or the pool. While one of them is open, the inode
	// of the made file is not free. Thus a file that someone makes in that
	// time cannot have the same inode. refuse removes the entry in dir when
	// the Lstat shows the file that this call made. open keeps the identity of
	// the made file from the Stat of the create descriptor. The held Stat does
	// not change it. The refuse call can find made nil when the first Stat of
	// the create descriptor failed. That descriptor is still open. Then refuse
	// makes one more Stat of it. If that Stat fails too, refuse removes
	// nothing. refuse does not find a change of the entry between the Lstat
	// and the Remove. If someone puts another file there in that window,
	// refuse removes it.
	refuse := func(err error) error {
		if beforeRefuse != nil {
			beforeRefuse()
		}
		if made == nil && absent {
			made, _ = statCreated(created)
		}
		if made != nil {
			removeIfMade(dir, made, last)
		}
		return err
	}
	if absent != create {
		return nil, refuse(fail(rel, ruleChanged))
	}
	// The descriptor stays open until the pool closes. While it is open, the
	// inode of the file cannot be given to a new file. The open of an existing
	// file does not block on a FIFO. open makes a new file through dir. Then a
	// second call of safefile.Open opens it read-only. If the open of that call
	// gets a permission error, the rule is "cannot be made". Any other error of
	// that call gives the rule "changed between the check and the open". A
	// change by another process can also cause a permission error. The change
	// can be to the file, its mode, or the mode of its directory. The rule does
	// not change refuse. refuse removes the made file only if an Lstat of the
	// name shows that file. open checks that the second open gets the made
	// file. Then open closes the create descriptor, which can write. So the
	// held descriptor cannot write, for a new file as for an existing file.
	if absent {
		if beforeCreate != nil {
			beforeCreate()
		}
		created, err = dir.OpenFile(last, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				return nil, fail(rel, ruleChanged)
			}
			return nil, fail(rel, ruleCreate)
		}
		var statErr error
		made, statErr = statCreated(created)
		*kept = made
		if _, err = identityOf(rel, made, statErr); err == nil {
			if held, hfi, err = safefile.Open(dir, last, fileRule); err != nil {
				if errors.Is(err, safefile.ErrOpen) && errors.Is(err, fs.ErrPermission) {
					err = fail(rel, ruleCreate)
				} else {
					err = fail(rel, ruleChanged)
				}
			} else if !os.SameFile(made, hfi) {
				err = fail(rel, ruleChanged)
			}
		}
		if err != nil {
			err = refuse(err)
			if held != nil {
				held.Close()
			}
		}
		created.Close()
		if err != nil {
			return nil, err
		}
	} else if held, hfi, err = safefile.Open(dir, last, fileRule); err != nil {
		return nil, fail(rel, ruleChanged)
	} else if *kept != nil && !os.SameFile(*kept, hfi) {
		held.Close()
		return nil, fail(rel, ruleChanged)
	}
	if onHeld != nil {
		onHeld(held)
	}
	fi, statErr := held.Stat()
	// refuseHeld calls refuse first and then closes held. SQLite has not
	// opened the file, so it has made no side file.
	refuseHeld := func(err error) error {
		err = refuse(err)
		held.Close()
		return err
	}
	// refuseClose is for a failure after SQLite opened the file. It calls
	// refuse first and then closes c. SQLite can leave its -wal and -shm files
	// when the database file is gone. So refuseClose removes the entries that
	// are there just before the pool closes, if this call made the database
	// file. It removes them by identity. An entry that another process puts
	// there after the side-file check and before the close is removed too. It
	// never removes a -journal file, which a WAL database does not make.
	refuseClose := func(err error, c io.Closer) error {
		var side [2]fs.FileInfo
		for i, s := range suffixes[1:3] {
			side[i], _ = dir.Lstat(last + s)
		}
		err = refuse(err)
		c.Close()
		for i, s := range suffixes[1:3] {
			if made != nil && side[i] != nil {
				removeIfMade(dir, side[i], last+s)
			}
		}
		return err
	}
	id, err := identityOf(rel, fi, statErr)
	if err == nil && !absent {
		if cid, _ := identityOf(rel, checked, nil); cid != id {
			err = fail(rel, ruleChanged)
		}
	}
	if err != nil {
		return nil, refuseHeld(err)
	}
	if guard != nil {
		// held keeps the inode now. A close after SQLite opens drops the locks
		// of the process.
		guard.Close()
	}
	if afterChecks != nil {
		afterChecks()
	}
	if *kept != nil && !create {
		// SQLite has not opened these names yet. A file here is not from this
		// call.
		for _, s := range suffixes[1:] {
			if _, err := dir.Lstat(last + s); !errors.Is(err, fs.ErrNotExist) {
				return nil, refuseHeld(fail(rel+s, ruleOrphan))
			}
		}
	}
	path := filepath.Join(base, filepath.FromSlash(rel))
	conn, err := newConnector(root, rel, path, changeDSN(dsn(path, absent)), held, id)
	if err != nil {
		return nil, refuseHeld(err)
	}
	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(1)
	if err := verify(db, rel); err != nil {
		return nil, refuseClose(err, db)
	}
	if afterVerify != nil {
		afterVerify()
	}
	if err := conn.check(); err != nil {
		return nil, refuseClose(err, db)
	}
	return db, nil
}

// checkPath applies the path rules to the text of rel. The error names the
// config key and never the value, which can have any character.
func checkPath(rel string, opt Options) error {
	const key = "store.path"
	if !fs.ValidPath(rel) || rel == "." {
		return fail(key, rulePathForm)
	}
	if !pathChars(rel) {
		return fail(key, ruleChars)
	}
	for _, d := range opt.Reserved {
		if !fs.ValidPath(d) {
			return fail("reserved directory", rulePathForm)
		}
		if !pathChars(d) {
			return fail("reserved directory", ruleChars)
		}
	}
	low := foldASCII(rel)
	for _, n := range fixedNames {
		if low == n || strings.HasPrefix(low, n+"/") {
			return fail(key, ruleReserved)
		}
	}
	for _, d := range append(append([]string{}, fixedDirs...), opt.Reserved...) {
		d = foldASCII(d)
		if d == "." || low == d || strings.HasPrefix(low, d+"/") {
			return fail(key, ruleReserved)
		}
	}
	return nil
}

// pathChars reports whether s has only the bytes A-Z a-z 0-9 . _ - and the
// separator "/".
func pathChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '/' && c != '.' && c != '_' && c != '-' &&
			(c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// foldASCII changes the letters A-Z in s to a-z. No other byte changes, so a
// non-ASCII letter never matches an ASCII letter.
func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// stateBase returns the absolute state directory with its symlinks resolved.
// SQLite resolves the symlinks of the whole path, so the expected path must
// have the same form. Only this prefix is resolved: the parts below it are
// checked to be real directories.
func stateBase(root *os.Root) (string, error) {
	const name = "state directory"
	base, err := filepath.Abs(root.Name())
	if err == nil {
		base, err = filepath.EvalSymlinks(base)
	}
	if err != nil {
		return "", fail(name, ruleExamine)
	}
	if strings.ContainsAny(base, "?#") { // the driver reads ? as the start of parameters
		return "", fail(name, ruleStateChars)
	}
	return base, nil
}

// refusal maps an error of package safefile to a fixed store rule for name. A
// directory that is a link, is not a directory, or is absent breaks ruleParent.
// A link that replaces a part while the root opens is a change, so it gives
// ruleChanged. If that link leads out of the root, it gives ruleExamine. A file
// that is a link or is not a regular file breaks ruleType.
func refusal(name string, err error, dir bool) error {
	switch {
	case errors.Is(err, safefile.ErrOwner):
		return fail(name, ruleOwner)
	case errors.Is(err, safefile.ErrMode):
		return fail(name, ruleMode)
	case errors.Is(err, safefile.ErrLinks):
		return fail(name, ruleLinks)
	case errors.Is(err, safefile.ErrChanged):
		return fail(name, ruleChanged)
	case !dir && (errors.Is(err, safefile.ErrSymlink) || errors.Is(err, safefile.ErrType)):
		return fail(name, ruleType)
	case dir && (errors.Is(err, safefile.ErrSymlink) || errors.Is(err, safefile.ErrType) ||
		errors.Is(err, fs.ErrNotExist)):
		return fail(name, ruleParent)
	}
	// This also covers a system that the package does not support.
	return fail(name, ruleExamine)
}

// checkParents checks the state directory and each directory above rel with
// the rule dirRule. The package does not say which directory failed. So on an
// error the check runs again for each prefix of rel, to find the first one. If
// no prefix fails at the second check, the directories changed between the two
// checks. Then the error names the state directory.
func checkParents(root *os.Root, rel string) error {
	err := safefile.CheckParents(root, rel, dirRule)
	if err == nil {
		return nil
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		name := "state directory"
		if i > 0 {
			name = strings.Join(parts[:i], "/")
		}
		if err := safefile.CheckParents(root, strings.Join(parts[:i+1], "/"), dirRule); err != nil {
			return refusal(name, err, true)
		}
	}
	return refusal("state directory", err, true)
}

// openDir opens the directory that holds rel and returns it with the last part
// of rel. For a path with one part, it returns root itself. It opens no
// descriptor of the database file.
func openDir(root *os.Root, rel string) (dir *os.Root, base string, err error) {
	i := strings.LastIndexByte(rel, '/')
	if i < 0 {
		return root, rel, nil
	}
	if dir, err = safefile.OpenRoot(root, rel[:i], dirRule); err != nil {
		return nil, "", refusal(rel[:i], err, true)
	}
	return dir, rel[i+1:], nil
}

// closeDir closes a directory that openDir opened. It keeps root open.
func closeDir(root, dir *os.Root) {
	if dir != root {
		dir.Close()
	}
}

// checkFiles checks the database file and its -wal, -shm and -journal files in
// dir with the rule fileRule. base is the last part of rel. Each file is absent
// or a safe file. It returns the FileInfo of the database file that it checked,
// or nil when that file is absent. It opens no file.
func checkFiles(dir *os.Root, base, rel string) (db fs.FileInfo, err error) {
	for _, suffix := range suffixes {
		fi, err := safefile.Check(dir, base+suffix, fileRule)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, refusal(rel+suffix, err, false)
		case suffix == "":
			db = fi
		}
	}
	return db, nil
}

// dsn makes the connection string from fixed text and the checked path. The
// path has no ? or #: checkPath and stateBase refuse them. For a file that Open
// made, auto_vacuum comes first: journal_mode(WAL) writes page 1 when the
// connection opens, and after that auto_vacuum cannot change.
func dsn(path string, created bool) string {
	var b strings.Builder
	b.WriteString(path)
	b.WriteString("?_defensive=1&_txlock=immediate")
	if created {
		b.WriteString("&_pragma=auto_vacuum(INCREMENTAL)")
	}
	for _, p := range pragmas {
		b.WriteString("&_pragma=")
		b.WriteString(p)
	}
	return b.String()
}

// verify reads back the journal mode and secure_delete of the first connection
// and sets the process settings. The connector checks the location. It returns
// the *Error of the connector as it is, or a fixed error for rel.
func verify(db *sql.DB, rel string) error {
	ctx := context.Background()
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		var e *Error // the connector refused the first connection
		if errors.As(err, &e) {
			return e
		}
		return fail(rel, ruleOpen)
	}
	if mode != "wal" {
		return fail(rel, ruleSetting)
	}
	// secure_delete must be 1 (SEC-39). After a TRUNCATE checkpoint that is not
	// busy, no old bytes stay in the database file or the WAL.
	var secure int
	if err := db.QueryRowContext(ctx, "PRAGMA secure_delete").Scan(&secure); err != nil {
		return fail(rel, ruleOpen)
	}
	if secure != 1 {
		return fail(rel, ruleSetting)
	}
	heap.Lock()
	defer heap.Unlock()
	if !heap.set {
		if _, err := db.ExecContext(ctx, "PRAGMA soft_heap_limit="+strconv.Itoa(softHeapLimit)); err != nil {
			return fail(rel, ruleSetting)
		}
		heap.set = true
	}
	return nil
}
