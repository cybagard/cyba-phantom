package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"sync/atomic"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/sensortime"
)

const (
	clockName       = "sensor time"
	ruleClock       = "clock check failed"
	ruleStoredClock = "stored value is not valid"

	// sensorTimeKey is the meta key of the stored sensor time state.
	sensorTimeKey = "sensor_time"

	// checkEvery is the least boot clock time between two clock checks.
	// keyEvery is the most boot clock time between two key writes.
	checkEvery = time.Minute
	keyEvery   = time.Hour

	// lastJumpID is the largest clock_jump id that sensortime accepts. A stored
	// id of this value leaves no next id.
	lastJumpID = 9223372036854

	// maxJumpRows is the row cap of clock_jump (SEC-40). A grace jump adds its
	// row only while clock_jump has fewer rows than this. The count has all
	// rows, also reset rows. One step call reads every row, so the cap bounds
	// its time and its memory.
	maxJumpRows = 4096

	maxEventSQL    = "SELECT coalesce(max(id), 0) FROM event"
	maxSessionSQL  = "SELECT coalesce(max(rowid), 0) FROM session"
	maxJumpSQL     = "SELECT coalesce(max(id), 0) FROM clock_jump"
	countJumpSQL   = "SELECT count(*) FROM clock_jump"
	hasJumpSQL     = "SELECT EXISTS (SELECT 1 FROM clock_jump WHERE id = ?)"
	insertJumpSQL  = "INSERT INTO clock_jump (id, event_from, event_to, session_from, session_to, j, at) VALUES (?, ?, ?, ?, ?, ?, ?)"
	readSensorTime = "SELECT value FROM meta WHERE key = '" + sensorTimeKey + "'"
)

// StartClock starts the sensor time (ADR-043). The caller calls it one time,
// before Run, and refuses the start on an error. It reads the stored state,
// the next rowids of event and session, and the largest clock_jump id. It
// calls sensortime.Start with them, and writes the key of the result before it
// returns. A start jump has no clock_jump row: only the key holds it.
//
// It refuses a writer with no state directory handle. Then it checks the stop
// marker, as the start check of Run does. With a marker it returns that error,
// and it reads and writes nothing. It does not stop the writer. It keeps the
// marker in memory. A later start check then fails with the marker error.
// This holds also when the operator removes the marker before the check.
//
// A stored value that does not decode gives an *Error with a fixed rule. A
// largest event or session rowid with no next rowid does the same. So does a
// largest clock_jump id with no next id, and a stored jump id with no next id.
// A read error is an *Error with the rule of a failed read. A Start error is
// returned as it is. A failed write is an *Error.
// In each case except one, the database keeps its old rows. The writer has no
// clock and does not stop. The one case is a COMMIT that worked and a NORMAL
// pragma that then failed. The write used FULL, so the database keeps the key.
// StartClock returns the error. The writer has no clock, and a later start
// reads that key. Without a StartClock call, the writer has no clock and writes
// no key.
func (w *Writer) StartClock(src sensortime.Source) error {
	if w.rec.State == nil {
		return fail(writerName, ruleNoRecover)
	}
	if err := checkMarker(w.rec.State); err != nil {
		if errors.Is(err, ErrStopMarker) {
			w.markerSeen.Store(true)
		}
		return err
	}
	ctx := context.Background()
	in := sensortime.StartInput{Log: w.log}
	var v string
	switch ok, err := scanOne(w.db.QueryRowContext(ctx, readSensorTime), &v); {
	case err != nil:
		return fail(writerName, ruleDBRead)
	case ok:
		st, err := sensortime.Decode(v)
		if err != nil {
			return fail(clockName, ruleStoredClock)
		}
		in.Stored = &st
	}
	for _, q := range []struct {
		sql string
		to  *int64
	}{{maxEventSQL, &in.NextEvent}, {maxSessionSQL, &in.NextSession}, {maxJumpSQL, &in.KnownJumpID}} {
		if err := w.db.QueryRowContext(ctx, q.sql).Scan(q.to); err != nil {
			return fail(writerName, ruleDBRead)
		}
	}
	if in.NextEvent == math.MaxInt64 || in.NextSession == math.MaxInt64 || in.KnownJumpID >= lastJumpID ||
		in.Stored != nil && (in.Stored.Jump.ID >= lastJumpID || in.Stored.MaxJumpID >= lastJumpID) {
		return fail(clockName, ruleStoredClock)
	}
	in.NextEvent++
	in.NextSession++
	clk, res, err := sensortime.Start(src, in)
	if err != nil {
		return err
	}
	w.clk, w.src = clk, src
	w.knownJump = in.KnownJumpID
	if err := w.writeKey(res.State, res.Jump); err != nil {
		w.clk = nil
		return err
	}
	w.lastCheck = res.State.BootClock
	w.startS = res.State.S
	return nil
}

// EventClock returns the clock for the time of an event: S (ADR-043). Call it
// after StartClock. It gives nil when the writer has no clock. A stop marker
// stopped it, or StartClock failed and the start refuses. NewEvent then reads
// the wall clock.
func (w *Writer) EventClock() event.Clock {
	if w.clk == nil {
		return nil
	}
	return EventClock(w.clk, w.startS)
}

// EventClock returns the function that gives the time of an event: S as a
// time. Many goroutines can call it. A call starts no goroutine. It never reads
// the wall clock.
//
// When Now returns an error, the function gives the last S that it gave. If
// it gave none, it gives the seed. The seed is the S of the start key. So the
// time never moves back and is never a wall time. On an error, the S can lag
// by the time since the last good read, or since the start.
func EventClock(c *sensortime.Clock, seed int64) event.Clock {
	var last atomic.Int64
	last.Store(seed)
	return func() time.Time {
		ms, err := c.Now()
		if err != nil {
			return time.UnixMilli(last.Load())
		}
		for {
			old := last.Load()
			if ms <= old {
				return time.UnixMilli(old)
			}
			if last.CompareAndSwap(old, ms) {
				return time.UnixMilli(ms)
			}
		}
	}
}

// StartCheck runs the start check of the writer one time and returns its error.
// A stop marker or a failed check stops the writer, as Run does. Run then does
// not run the check again. The caller must call StartCheck before Run, and not
// at the same time as Run. A caller that wants a settled state when it reads
// Healthy calls StartCheck after StartClock and before it starts Run.
func (w *Writer) StartCheck() error {
	err := w.runStart()
	if err != nil {
		w.stop(err)
	}
	w.startChecked.Store(true)
	return err
}

// runStart is the start check. A marker that StartClock saw gives the marker
// error also when the marker file is gone.
func (w *Writer) runStart() error {
	if w.markerSeen.Load() {
		return ErrStopMarker
	}
	return w.start()
}

// writeKey writes the key of st in one transaction. A grace jump adds its
// clock_jump row in the same transaction, unless the table is at its row cap.
// The rowid floor of the key is the largest of four values. One is the floor
// that the writer wrote last. One is the next rowid of event and of session in
// memory. One is the floor of st. One is the largest rowid plus 1. A largest
// rowid of math.MaxInt64 has no next rowid. The write then returns a fixed
// error and changes nothing.
//
// The write sets synchronous=FULL on the connection before BEGIN, and NORMAL
// again after the transaction has ended, as storeRow does. A failure to set
// either value is a database error. Committed runs only when the COMMIT worked.
// A write that fails before or at the COMMIT changes nothing and does not call
// Committed. Suppose the COMMIT worked and the NORMAL pragma failed. Then the
// key is stored and Committed has run. The write returns the error. The caller
// decides on a stop. A full-disk driver error gives the rule ruleFull, as
// dbFail does.
func (w *Writer) writeKey(st sensortime.State, jump *sensortime.JumpResult) (err error) {
	ctx := context.Background()
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return dbFail(err)
	}
	defer conn.Close()
	if err := w.pragma(ctx, conn, "PRAGMA synchronous=FULL"); err != nil {
		return dbFail(err)
	}
	defer func() {
		if e := w.pragma(ctx, conn, "PRAGMA synchronous=NORMAL"); e != nil && err == nil {
			err = dbFail(e)
		}
	}()
	var tx *sql.Tx
	if w.beforeBegin != nil {
		err = w.beforeBegin()
	}
	if err == nil {
		tx, err = conn.BeginTx(ctx, nil)
	}
	if err != nil {
		return dbFail(err)
	}
	defer tx.Rollback() // no effect after COMMIT
	var ev, ses int64
	if err := tx.QueryRowContext(ctx, maxEventSQL).Scan(&ev); err != nil {
		return dbFail(err)
	}
	if err := tx.QueryRowContext(ctx, maxSessionSQL).Scan(&ses); err != nil {
		return dbFail(err)
	}
	if ev == math.MaxInt64 || ses == math.MaxInt64 {
		return fail(clockName, ruleStoredClock)
	}
	st.NextEvent = max(w.floorEvent, w.nextEvent, st.NextEvent, ev+1)
	st.NextSession = max(w.floorSession, w.nextSession, st.NextSession, ses+1)
	capped, err := insertGrace(ctx, tx, st, jump)
	if err != nil {
		return err
	}
	if isGrace(jump) {
		st.Jump.Capped = capped
	}
	v, err := st.Encode()
	if err != nil {
		return fail(clockName, ruleClock)
	}
	if _, err := tx.ExecContext(ctx, metaSetSQL, sensorTimeKey, v); err != nil {
		return dbFail(err)
	}
	err = nil
	if w.beforeCommit != nil {
		err = w.beforeCommit(tx)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return dbFail(err)
	}
	if isGrace(jump) {
		w.graceAt = max(w.graceAt, st.Jump.At)
	}
	w.keyStored(st)
	if capped {
		w.cappedJump()
	}
	return nil
}

// isGrace tells if j is a grace jump. A grace jump has a clock_jump row, unless
// the table was at its row cap (see insertGrace).
func isGrace(j *sensortime.JumpResult) bool {
	return j != nil && j.Kind == sensortime.KindGrace
}

// insertGrace inserts the clock_jump row of jump in tx. It reads the jump from
// st. A nil jump and a jump of another kind add no row. The row ends are the
// rowids before the floor of st. The function adds no row when clock_jump has a
// row with the id of the jump. A key write that is tried again after a COMMIT
// finds that row. The function leaves the row out when clock_jump has
// maxJumpRows rows or more. Then it returns capped = true. In all other cases,
// it returns capped = false (ADR-043).
func insertGrace(ctx context.Context, tx *sql.Tx, st sensortime.State, jump *sensortime.JumpResult) (capped bool, err error) {
	if !isGrace(jump) {
		return false, nil
	}
	var has bool
	if err := tx.QueryRowContext(ctx, hasJumpSQL, st.Jump.ID).Scan(&has); err != nil {
		return false, dbFail(err)
	}
	if has {
		return false, nil
	}
	var rows int64
	if err := tx.QueryRowContext(ctx, countJumpSQL).Scan(&rows); err != nil {
		return false, dbFail(err)
	}
	if rows >= maxJumpRows {
		return true, nil
	}
	j := st.Jump
	if _, err := tx.ExecContext(ctx, insertJumpSQL, j.ID, j.FirstEvent,
		st.NextEvent-1, j.FirstSession, st.NextSession-1, j.Size, j.At); err != nil {
		return false, dbFail(err)
	}
	return false, nil
}

// cappedJump records a grace jump that has no clock_jump row. Call it only
// after the COMMIT of the transaction that wrote the key of that jump. It adds
// 1 to the counter and writes one Warn line with fixed text.
func (w *Writer) cappedJump() {
	w.cappedJumps.Add(1)
	w.log.Warn("store writer: the clock_jump table is at its row cap and a grace jump has no row")
}

// CappedJumps returns the count of committed key writes of a grace jump with
// no clock_jump row (SEC-40). The table was at its row cap for each of them.
// Each of these jumps still moved S, and the stored key holds it. In a disk
// pause, writeKey can commit and then fail its sync pragma with a full disk.
// The key is then written again. The jump counts again only when the first try
// added no row. 04 §2 names this count phantom_clock_jump_capped_total.
func (w *Writer) CappedJumps() uint64 { return w.cappedJumps.Load() }

// keyStored sets the state in memory. Call it only after a COMMIT that stored
// the key of st. The floor is not below the values in memory. After a grace
// jump, a new row must not get a rowid in the range of the jump. It ends the
// due state and forgets the kept jump (see keyDue). Then it calls Committed.
// The clock flag follows the stored key, set or clear, for its later
// Snapshots. The clock never gets a flag from a try that did not commit.
func (w *Writer) keyStored(st sensortime.State) {
	w.floorEvent, w.floorSession = st.NextEvent, st.NextSession
	w.nextEvent, w.nextSession = st.NextEvent, st.NextSession
	w.lastKey = st.BootClock
	w.keyDue, w.keyJump = false, nil
	w.clk.Committed()
	w.clk.SetCapped(st.Jump.ID, st.Jump.Capped)
}

// moveKey writes the key in the transaction of a batch that moves a range end
// (ADR-043). The state is the Snapshot of the clock. The rowid floor is the
// largest of three values. The first is the floor that the writer wrote last.
// The second is the floor of the Snapshot. The third is the next rowid of event
// and of session after the batch. While a grace jump waits for its key write
// (see keyDue), the Snapshot holds that jump. Then the transaction also holds
// its clock_jump row, as writeKey does, unless the table is at its row cap.
// The caller calls keyStored after the COMMIT. Between moveKey and keyStored,
// the writer calls no Check. The second result is true when the table is at
// its row cap. Then the transaction has no row for the jump. After the COMMIT,
// the caller calls cappedJump.
func (w *Writer) moveKey(ctx context.Context, tx *sql.Tx, nextEv, nextSes int64) (sensortime.State, bool, error) {
	st, err := w.clk.Snapshot()
	if err != nil {
		return st, false, fail(clockName, ruleClock)
	}
	st.NextEvent = max(w.floorEvent, st.NextEvent, nextEv)
	st.NextSession = max(w.floorSession, st.NextSession, nextSes)
	capped, err := insertGrace(ctx, tx, st, w.keyJump)
	if err != nil {
		return st, false, fail(writerName, ruleDatabase)
	}
	if isGrace(w.keyJump) {
		st.Jump.Capped = capped
	}
	v, err := st.Encode()
	if err != nil {
		return st, false, fail(clockName, ruleClock)
	}
	if _, err := tx.ExecContext(ctx, metaSetSQL, sensorTimeKey, v); err != nil {
		return st, false, fail(writerName, ruleDatabase)
	}
	return st, capped, nil
}

// moveEndSQL makes the statement that moves the end of the ranges of the grace
// rows of this process. The statement takes five values in this order. The
// first and the second are the first and the last rowid of the batch. The third
// is the largest id of an earlier process. The fourth is the smallest time of
// the batch. The fifth is the reset `at`. For each grace row, the subquery
// finds the largest rowid of the batch with a time before `at`. The `+` before
// the time column keeps the planner off the time index. The update moves an end
// only up. The statement uses the primary key of clock_jump and a rowid range
// of the table.
func moveEndSQL(table, idCol, timeCol string, k rowKind) string {
	return "UPDATE clock_jump SET " + k.to + " = m.hi FROM (SELECT c.id AS cid, " +
		"(SELECT max(" + idCol + ") FROM " + table + " WHERE " + idCol + " BETWEEN ? AND ? AND +" + timeCol + " < c.at) AS hi " +
		"FROM clock_jump AS c WHERE c.id > ? AND c.at > ? AND c.at < ?) AS m " +
		"WHERE clock_jump.id = m.cid AND m.hi > clock_jump." + k.to
}

var (
	moveEventEndSQL   = moveEndSQL("event", "id", "ts", eventRows)
	moveSessionEndSQL = moveEndSQL("session", "rowid", "first_seen", sessionRows)
)

// moveEnds moves the end of the ranges of each grace row of this process. It
// runs in the transaction of a batch (ADR-043). The batch has the event rowids
// firstEv to lastEv and the new session rowids firstSes to lastSes. A grace row
// takes the largest of these rowids with a time before its `at`. For a session,
// the time is first_seen. A session that the batch only updates keeps its old
// rowid. That rowid is not in the range, so it does not count. A grace row with
// no such rowid keeps its end. minTS is the smallest time of the batch. The
// statement leaves out the grace rows that no row of the batch can match. The
// caller runs moveEnds only when minTS is before the largest `at` of this
// process. The call keeps no memory for each row.
func (w *Writer) moveEnds(ctx context.Context, tx *sql.Tx, firstEv, lastEv, firstSes, lastSes, minTS int64) error {
	if w.beforeMove != nil {
		w.beforeMove()
	}
	for _, m := range []struct {
		q           string
		first, last int64
	}{{moveEventEndSQL, firstEv, lastEv}, {moveSessionEndSQL, firstSes, lastSes}} {
		if m.first > m.last {
			continue
		}
		if _, err := tx.ExecContext(ctx, m.q, m.first, m.last, w.knownJump, minTS, int64(resetAt)); err != nil {
			return fail(writerName, ruleDatabase)
		}
	}
	return nil
}

// writeSnapshot writes the key of the state that Snapshot gives. A writer with
// no clock writes nothing. An error stops the writer and is returned. One
// error is no stop: the full-disk error in a pause. Then the key is due (see
// keyDue). The first such failure of a due state logs one fixed Warn line. A
// key write that commits ends the due state. While a jump waits for its key
// write, the write carries the kept jump (see keyDue). So a grace jump gets its
// clock_jump row in the same transaction, also in a run and at shutdown. At
// the row cap, the transaction has no row for the jump (see insertGrace).
func (w *Writer) writeSnapshot() error {
	if w.clk == nil {
		return nil
	}
	st, err := w.clk.Snapshot()
	if err == nil {
		err = w.writeKey(st, w.keyJump)
	} else {
		err = fail(clockName, ruleClock)
	}
	if err != nil {
		w.holdKey(err, st.BootClock, w.keyJump)
	}
	return err
}

// holdKey handles the error of a failed key write. The full-disk error in a
// pause is no stop. Then the key is due, and keyTry becomes bc, the boot clock
// of this try. Only the start of a due state keeps jump (see keyDue) and logs
// the Warn line. Any other error stops the writer.
func (w *Writer) holdKey(err error, bc time.Duration, jump *sensortime.JumpResult) {
	if !w.held(err) {
		w.stop(err)
		return
	}
	w.keyTry = bc
	if !w.keyDue {
		w.keyDue, w.keyJump = true, jump
		w.log.Warn("store writer: the sensor time key is due and the disk is full")
	}
}

// serveClock is for a tick of the flush. It runs in a pause too. It calls
// Check at most one time for each minute of boot clock. It writes the key when
// Check says so. Else it writes the key when 1 h of boot clock has passed
// since the last key write. A stopped writer does nothing. An error stops the
// writer, with one exception. The exception is the full-disk error in a pause.
// It holds for a Snapshot key write and for the key write after a Check with
// Write. Then the key is due and the writer keeps the jump of that Check. While
// a key write is due (see keyDue), it calls no Check. It then tries the key
// write again, at most one time for each minute of boot clock.
func (w *Writer) serveClock() {
	if w.clk == nil || !w.Healthy() {
		return
	}
	bc, err := w.src.BootClock()
	if err != nil {
		w.stop(fail(clockName, ruleClock))
		return
	}
	if w.keyDue {
		if bc-w.keyTry >= checkEvery {
			w.writeSnapshot()
		}
		return
	}
	if bc-w.lastCheck >= checkEvery {
		w.lastCheck = bc
		res, err := w.clk.Check()
		if err != nil {
			w.stop(fail(clockName, ruleClock))
			return
		}
		if res.Write {
			if err := w.writeKey(res.State, res.Jump); err != nil {
				w.holdKey(err, bc, res.Jump)
			}
			return
		}
	}
	if bc-w.lastKey >= keyEvery {
		w.writeSnapshot()
	}
}
