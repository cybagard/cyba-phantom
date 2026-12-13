package store

import (
	"context"
	"database/sql/driver"
	"io/fs"
	"os"
	"sync/atomic"

	"github.com/cybagard/cyba-phantom/internal/safefile"
	"modernc.org/sqlite"
)

// onConnect is a test hook. Production code leaves it nil. A test sets it to
// count the connections that the pool opens.
var onConnect func()

// beforeDriverOpen is a test hook. Production code leaves it nil. A test sets
// it to change the file system between the checks and the open of the driver.
var beforeDriverOpen func()

// afterDriverOpen is a test hook. Production code leaves it nil. A test sets
// it to run right after the driver opens a connection without an error.
var afterDriverOpen func()

// beforeRunPragma is a test hook. Production code leaves it nil. A test sets it
// to run before the pragma of a new connection in a run. An error from it is a
// failed pragma.
var beforeRunPragma func() error

// connector opens each connection of the pool. Each new connection is checked.
// The checks run before the driver opens it, except for the first connection,
// which Open has just checked. They run again on the new connection, with the
// database_list check, before the pool uses it. So they also run after the
// pool drops a connection, for example after a cancelled query.
type connector struct {
	driver.Connector
	root *os.Root
	rel  string
	want string          // the absolute path that database_list must give
	id   safefile.FileID // the identity of the database file that Open checked
	held *os.File        // the database file, open for the life of the pool

	// checked is true until the first Connect: Open has just run the checks.
	checked atomic.Bool

	// inRun is true while a retention run is on. A new connection then gets
	// wal_autocheckpoint 0, the same value that the run set on its connection.
	inRun atomic.Bool

	// opened counts the connections that Connect gave to the pool. The page
	// write count of a connection restarts at 0, so the run reads this count
	// to find a new connection (see passDue).
	opened atomic.Int64

	// recorded is the value of opened at the last restart of the frame count.
	// Only the writer goroutine sets it.
	recorded atomic.Int64
}

// poolDriver is the driver of the pool. It gives the writer the connector of
// its *sql.DB, because database/sql has no other way to reach it.
type poolDriver struct {
	driver.Driver
	c *connector
}

// Driver returns the driver of the pool, with the connector inside.
func (c *connector) Driver() driver.Driver { return poolDriver{c.Connector.Driver(), c} }

func newConnector(root *os.Root, rel, path, dsn string, held *os.File, id safefile.FileID) (*connector, error) {
	base, err := sqlite.NewConnector(dsn)
	if err != nil {
		return nil, fail(rel, ruleOpen)
	}
	c := &connector{Connector: base, root: root, rel: rel, want: path, id: id, held: held}
	c.checked.Store(true)
	return c, nil
}

// Close closes the held descriptor. database/sql calls it from DB.Close, after
// it has closed the free connections. A connection that is in use stays open,
// so the caller must end each use first (see Open). After Open returns the
// pool, only this method closes the descriptor. SQLite holds POSIX record
// locks on the file. The close of any descriptor of the file drops all locks
// of the process on it.
func (c *connector) Close() error { return c.held.Close() }

// identityOf returns the device and the inode of a file from an Lstat result.
func identityOf(rel string, fi fs.FileInfo, err error) (safefile.FileID, error) {
	if err != nil {
		return safefile.FileID{}, fail(rel, ruleExamine)
	}
	id, ok := safefile.Identity(fi)
	if !ok {
		return safefile.FileID{}, fail(rel, ruleExamine) // fail closed
	}
	return id, nil
}

// check runs the parent checks and the file checks. It opens no descriptor of
// the database file. The close of any descriptor of it would drop the locks of
// SQLite. The database file must exist. If it is gone, the driver would make a
// new file, so this is a refusal. The file must be the one that Open holds
// open. The path that SQLite opens must lead to the same file as the path
// through the root.
func (c *connector) check() error {
	if err := checkParents(c.root, c.rel); err != nil {
		return err
	}
	dir, base, err := openDir(c.root, c.rel)
	if err != nil {
		return err
	}
	defer closeDir(c.root, dir)
	fi, err := checkFiles(dir, base, c.rel)
	if err != nil {
		return err
	}
	if fi == nil {
		return fail(c.rel, ruleChanged)
	}
	id, err := identityOf(c.rel, fi, nil)
	if err != nil {
		return err
	}
	if id != c.id {
		return fail(c.rel, ruleChanged)
	}
	fi, err = os.Lstat(c.want)
	pid, err := identityOf(c.rel, fi, err)
	if err != nil || pid != id {
		return fail(c.rel, ruleLocation)
	}
	return nil
}

// Connect opens one connection. While a retention run is on, it also sets
// wal_autocheckpoint to 0 on the connection, after the checks. A failed check
// or a failed pragma closes it. The error is fixed: no driver text and no
// connection string.
func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	if onConnect != nil {
		onConnect()
	}
	if !c.checked.Swap(false) {
		if err := c.check(); err != nil {
			return nil, err
		}
	}
	if beforeDriverOpen != nil {
		beforeDriverOpen()
	}
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, fail(c.rel, ruleOpen)
	}
	if afterDriverOpen != nil {
		afterDriverOpen()
	}
	err = c.location(ctx, conn)
	if err == nil {
		err = c.check()
	}
	if err == nil && c.inRun.Load() {
		err = c.runPragma(ctx, conn)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	c.opened.Add(1)
	return conn, nil
}

// runPragma sets wal_autocheckpoint to 0 on the new connection of a run. A
// failed statement is an open error, as for the other statements of Connect.
// The statement uses the ctx of the caller. A reader that has a deadline is
// not held past it by this statement.
func (c *connector) runPragma(ctx context.Context, conn driver.Conn) error {
	if beforeRunPragma != nil && beforeRunPragma() != nil {
		return fail(c.rel, ruleOpen)
	}
	e, ok := conn.(driver.ExecerContext)
	if !ok {
		return fail(c.rel, ruleOpen)
	}
	if _, err := e.ExecContext(ctx, autoCheckpointOff, nil); err != nil {
		return fail(c.rel, ruleOpen)
	}
	return nil
}

// location checks, on the new connection itself, that the file which SQLite
// opened for the main database is the checked path.
func (c *connector) location(ctx context.Context, conn driver.Conn) error {
	q, ok := conn.(driver.QueryerContext)
	if !ok {
		return fail(c.rel, ruleOpen)
	}
	rows, err := q.QueryContext(ctx, "PRAGMA database_list", nil)
	if err != nil {
		return fail(c.rel, ruleOpen)
	}
	defer rows.Close()
	dest := make([]driver.Value, len(rows.Columns()))
	for rows.Next(dest) == nil && len(dest) >= 3 {
		if name, _ := dest[1].(string); name == "main" {
			if file, _ := dest[2].(string); file != c.want {
				return fail(c.rel, ruleLocation)
			}
			return nil
		}
	}
	return fail(c.rel, ruleOpen)
}
