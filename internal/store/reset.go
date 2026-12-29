package store

import (
	"context"
	"database/sql"
	"io/fs"
	"math"
	"os"
	"syscall"

	"github.com/cybagard/cyba-phantom/internal/sensortime"
)

const (
	ruleOldSchema = "is not the newest schema version"
	ruleNoKey     = "has no stored value"
)

// beforeResetPragma runs before each PRAGMA of ResetClock. An error from it is
// the error of that statement. beforeResetCommit runs after the key write and
// before the COMMIT. A test sets them. They are nil in production.
var (
	beforeResetPragma func(stmt string) error
	beforeResetCommit func()
)

// CheckOwner runs the checks of Open that need no file and make none. The user
// euid must own the state directory. Each directory of rel below it, and the
// database file with its -wal, -shm and -journal files when present, must pass
// the rules of Open. Only the state directory uses euid. The other checks use
// the effective user of the process. The result tells if the database file
// exists. An error is an *Error with a fixed rule.
func CheckOwner(root *os.Root, rel string, euid int) (exists bool, err error) {
	fi, err := root.Stat(".")
	if err != nil {
		return false, fail("state directory", ruleExamine)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || uint64(st.Uid) != uint64(euid) {
		return false, fail("state directory", ruleOwner)
	}
	if err := checkParents(root, rel); err != nil {
		return false, err
	}
	dir, last, err := openDir(root, rel)
	if err != nil {
		return false, err
	}
	defer closeDir(root, dir)
	db, err := checkFiles(dir, last, rel)
	return db != nil, err
}

// ClockView is what ResetClock reads in its transaction. The largest ids are 0
// for an empty table. The two counts are 0 when State has no jump.
type ClockView struct {
	State                         sensortime.State
	MaxEvent, MaxSession, MaxJump int64
	// JumpEvents and JumpSessions count the event rows with an id, and the
	// session rows with a rowid, at or above the first rowid of State.Jump.
	JumpEvents, JumpSessions int64
}

// readView reads the view in tx. The database must have the newest schema
// version and a stored sensor time that decodes. It runs no migration.
func readView(ctx context.Context, tx *sql.Tx) (v ClockView, err error) {
	scripts, err := readScripts(migrationSet())
	if err != nil {
		return v, err
	}
	switch have, _, rule := currentVersion(ctx, tx); {
	case rule != "":
		return v, fail(schemaName, rule)
	case have != len(scripts):
		return v, fail(schemaName, ruleOldSchema)
	}
	var text string
	switch err := tx.QueryRowContext(ctx, readSensorTime).Scan(&text); {
	case err == sql.ErrNoRows:
		return v, fail(clockName, ruleNoKey)
	case err != nil:
		return v, dbFail(err)
	}
	if v.State, err = sensortime.Decode(text); err != nil {
		return v, fail(clockName, ruleStoredClock)
	}
	for _, q := range []struct {
		sql string
		to  *int64
	}{{maxEventSQL, &v.MaxEvent}, {maxSessionSQL, &v.MaxSession}, {maxJumpSQL, &v.MaxJump}} {
		if err := tx.QueryRowContext(ctx, q.sql).Scan(q.to); err != nil {
			return v, dbFail(err)
		}
	}
	if v.MaxEvent == math.MaxInt64 || v.MaxSession == math.MaxInt64 {
		return v, fail(clockName, ruleStoredClock)
	}
	if v.State.Jump.ID == 0 {
		return v, nil
	}
	j := v.State.Jump
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM event WHERE id >= ?", j.FirstEvent).Scan(&v.JumpEvents); err != nil {
		return v, dbFail(err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM session WHERE rowid >= ?", j.FirstSession).Scan(&v.JumpSessions); err != nil {
		return v, dbFail(err)
	}
	return v, nil
}

// migrationSet returns the embedded migrations. The sub tree name is fixed.
func migrationSet() fs.FS {
	set, _ := fs.Sub(migrationFiles, "migrations")
	return set
}

// ResetClock writes a new sensor time key in one transaction, for the offline
// reset. The caller holds the store lock. It sets synchronous=FULL on the
// connection before BEGIN, and NORMAL after the transaction. A failed FULL
// pragma changes nothing. The pool takes the write lock at BEGIN, so the read
// and the write see the same rows. It reads the view, calls step with it, and
// writes the state that step returns. An error of step is returned as it is,
// and nothing is written. A state with a jump id of lastJumpID or more, or that
// does not encode, is refused. The write changes the meta key only: no
// clock_jump row and no row time. A COMMIT that worked and a NORMAL pragma that
// failed give an error, and the database keeps the key.
func ResetClock(ctx context.Context, db *sql.DB, step func(ClockView) (sensortime.State, error)) (err error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return dbFail(err)
	}
	defer conn.Close()
	if err := resetPragma(ctx, conn, "PRAGMA synchronous=FULL"); err != nil {
		return dbFail(err)
	}
	defer func() {
		if e := resetPragma(ctx, conn, "PRAGMA synchronous=NORMAL"); e != nil && err == nil {
			err = dbFail(e)
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return dbFail(err)
	}
	defer tx.Rollback() // no effect after COMMIT
	v, err := readView(ctx, tx)
	if err != nil {
		return err
	}
	st, err := step(v)
	if err != nil {
		return err
	}
	text, encErr := st.Encode()
	if encErr != nil || st.Jump.ID >= lastJumpID {
		return fail(clockName, ruleClock)
	}
	if _, err := tx.ExecContext(ctx, metaSetSQL, sensorTimeKey, text); err != nil {
		return dbFail(err)
	}
	if beforeResetCommit != nil {
		beforeResetCommit()
	}
	if err := tx.Commit(); err != nil {
		return dbFail(err)
	}
	return nil
}

// resetPragma runs one PRAGMA statement of ResetClock on conn.
func resetPragma(ctx context.Context, conn *sql.Conn, stmt string) error {
	if beforeResetPragma != nil {
		if err := beforeResetPragma(stmt); err != nil {
			return err
		}
	}
	_, err := conn.ExecContext(ctx, stmt)
	return err
}
