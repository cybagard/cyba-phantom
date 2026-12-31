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
// the error of that statement. beforeResetBegin runs before the BEGIN.
// beforeResetCommit runs after the key write and before the COMMIT. It gets the
// transaction. A test sets them. They are nil in production.
var (
	beforeResetPragma func(stmt string) error
	beforeResetBegin  func()
	beforeResetCommit func(tx *sql.Tx)
)

// SetResetPragmaHook sets the function that runs before each PRAGMA of
// ResetClock, and returns the old one. Only tests call it.
func SetResetPragmaHook(f func(stmt string) error) (old func(stmt string) error) {
	old, beforeResetPragma = beforeResetPragma, f
	return old
}

// CheckOwner runs the checks of Open that need no file and make none. The user
// euid must own the state directory. Each directory of rel below it must pass
// the rules of Open. So must the database file, and its -wal, -shm and -journal
// files when present. Only the state directory uses euid. The other checks use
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

// ClockView is what ResetClock reads in its transaction. A largest id is 0
// for an empty table. The two counts are 0 when State has no jump.
type ClockView struct {
	State                         sensortime.State
	MaxEvent, MaxSession, MaxJump int64
	// JumpEvents and JumpSessions count the rows at or above the first rowids
	// of State.Jump: event ids and session rowids.
	JumpEvents, JumpSessions int64
}

// readView reads the view in tx. The database must have the newest schema
// version and a stored sensor time that decodes. It runs no migration.
func readView(ctx context.Context, tx *sql.Tx) (v ClockView, err error) {
	set, _ := fs.Sub(migrationFiles, "migrations") // the name is valid
	scripts, err := readScripts(set)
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
	if err := tx.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM event WHERE id >= ?), (SELECT count(*) FROM session WHERE rowid >= ?)",
		j.FirstEvent, j.FirstSession).Scan(&v.JumpEvents, &v.JumpSessions); err != nil {
		return v, dbFail(err)
	}
	return v, nil
}

// ResetRow is the clock_jump row of a reset. Its `at` is the fixed reset value.
type ResetRow struct {
	ID                     int64
	EventFrom, EventTo     int64
	SessionFrom, SessionTo int64
	J                      int64
}

// ResetClock writes a new sensor time key in one transaction, for the offline
// reset. The caller holds the store lock. It sets synchronous=FULL on the
// connection before BEGIN, and NORMAL after the COMMIT or the rollback. The
// pool takes the write lock at BEGIN, so the read and the write see the same
// rows. It calls step with the view and writes the state that step returns. An
// error of step is returned as it is. A state that does not encode is refused.
// So is a state with a jump id of lastJumpID or more. So is a highest id of
// lastJumpID or more.
//
// Step can also return a reset row. ResetClock inserts the row before the
// key, with no row cap. The row id must be above the largest clock_jump id.
// It must be above the jump id and the highest id of the old state. It must
// be below lastJumpID, and equal to the highest id of the new state. Else
// ResetClock refuses the call. A refused state or row changes nothing. A
// COMMIT that worked and a failed NORMAL pragma give an error. The database
// keeps the key and the row.
func ResetClock(ctx context.Context, db *sql.DB, step func(ClockView) (sensortime.State, *ResetRow, error)) (err error) {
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
	if beforeResetBegin != nil {
		beforeResetBegin()
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return dbFail(err)
	}
	defer tx.Rollback() // no effect after COMMIT
	v, err := readView(ctx, tx)
	if err != nil {
		return err
	}
	st, row, err := step(v)
	if err != nil {
		return err
	}
	text, encErr := st.Encode()
	if encErr != nil || st.Jump.ID >= lastJumpID || st.MaxJumpID >= lastJumpID {
		return fail(clockName, ruleClock)
	}
	if row != nil {
		old := v.State
		if row.ID <= max(v.MaxJump, old.Jump.ID, old.MaxJumpID) || row.ID >= lastJumpID || st.MaxJumpID != row.ID {
			return fail(clockName, ruleClock)
		}
		// The reset runs offline under the store lock. Its row id is above
		// each id. So the row check of the grace insert of the writer never
		// finds a reset row.
		if _, err := tx.ExecContext(ctx, insertJumpSQL, row.ID, row.EventFrom, row.EventTo,
			row.SessionFrom, row.SessionTo, row.J, int64(resetAt)); err != nil {
			return dbFail(err)
		}
	}
	if _, err := tx.ExecContext(ctx, metaSetSQL, sensorTimeKey, text); err != nil {
		return dbFail(err)
	}
	if beforeResetCommit != nil {
		beforeResetCommit(tx)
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
