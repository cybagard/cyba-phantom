package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"modernc.org/sqlite"
)

const (
	// chunkRows and chunkBudget are the limits of one retention chunk (SEC-39).
	// A chunk changes at most 1 000 rows. It ends after the first statement
	// that reaches 100 ms of statement time, or when no row is left. BEGIN and
	// COMMIT are not in the statement time.
	chunkRows   = 1000
	chunkBudget = 100 * time.Millisecond

	// The checkpoint waits for no reader. The writer counts a busy result, and
	// the next run tries again. After the checkpoint, busy_timeout gets the
	// pool value of the pragma list in open.go.
	checkpointSQL = "PRAGMA wal_checkpoint(TRUNCATE)"
	busyOff       = "PRAGMA busy_timeout=0"
	busyPool      = "PRAGMA busy_timeout=" + busyTimeout

	// A run turns the automatic checkpoint off, so no COMMIT copies WAL pages.
	// Each end of the run sets it to the SQLite default again. The pass between
	// two chunks copies the pages. It has no deadline, because an interrupted
	// checkpoint keeps no progress.
	autoCheckpointOff = "PRAGMA wal_autocheckpoint=0"
	autoCheckpointOn  = "PRAGMA wal_autocheckpoint=1000"
	passiveSQL        = "PRAGMA wal_checkpoint(PASSIVE)"

	// passFrames is the line of the pass. Between two chunks, the writer runs
	// the pass only at this many page writes since the last pass, or more. With
	// no cache spill, these are WAL frames. A pass after each chunk made too
	// many checkpoints in a long run.
	passFrames = 1000

	ruleRetention = "retention run ended early"
	ruleWALHeld   = "retention run ended early: a reader holds the WAL above its bound"

	// A WAL frame is its 24-byte header and one page. The WAL has a 32-byte
	// header (sqlite.org/fileformat2.html).
	walHeaderBytes, frameHeaderBytes = 32, 24
)

// walBytes is the size of a WAL with frames frames of pageSize bytes.
func walBytes(frames, pageSize int64) int64 {
	return walHeaderBytes + frames*(frameHeaderBytes+pageSize)
}

// walOverBound tells if the WAL is above walHeldBound. A WAL at the bound is
// not above it.
func walOverBound(frames, pageSize int64) bool {
	return walBytes(frames, pageSize) > walHeldBound
}

// A retentionStep runs its statements in the transaction of a chunk. It changes
// at most limit rows. It returns a count that is an upper bound of the rows
// that it changed, and at most limit. A count below limit means that the step
// has no row left. A count above limit, or below 0, is a database error of the
// chunk.
type retentionStep func(ctx context.Context, tx *sql.Tx, limit int) (int, error)

// retentionSteps are the steps of a run that RunRetention starts, in order. The
// list is empty. The schedule does not use this list. It sends its own list
// for each run. A test sets its own list and restores this one.
var retentionSteps []retentionStep

// A member is one count of the retention event. A step adds the rows that its
// statements changed to a member, never the cost that it returns.
type member uint8

const (
	memIP member = iota
	memFields
	memRolled
	memDeleted
	memEvicted
	memVacuumed
	numMembers // the number of members, not a member
)

// tally holds the rows that the steps of one chunk changed.
type tally [numMembers]int64

type tallyKey struct{}

// chunkStartKey is the key of the start time of the chunk, a time.Time. A step
// reads it to know how much of the chunk budget the earlier steps used. A
// context with no start means that no earlier work is in the chunk.
type chunkStartKey struct{}

// tallyRows adds n rows to a member of the tally of the chunk. A chunk with no
// run record has no tally, and the call does nothing.
func tallyRows(ctx context.Context, m member, n int) {
	if t, ok := ctx.Value(tallyKey{}).(*tally); ok {
		t[m] += int64(n)
	}
}

// execCount is execN, and it counts the rows that the statement changed.
func execCount(ctx context.Context, tx *sql.Tx, m member, q string, args ...any) (int, error) {
	n, err := execN(ctx, tx, q, args...)
	tallyRows(ctx, m, n)
	return n, err
}

// retentionRun is the record of one schedule run: the counts of the chunks that
// committed, and the two cutoffs. The schedule goroutine sets the cutoffs
// before it sends the request. After that, only the writer goroutine uses it.
type retentionRun struct {
	counts event.RetentionCounts

	// capAt is 1 plus the index of the first cap step. 0 means no cap step.
	// Before that step, the run ends its chunk and settles the WAL, once.
	capAt   int
	settled bool
}

// settleDue tells if the run must settle the WAL before the step at index i.
func (r *retentionRun) settleDue(i int) bool {
	return r != nil && r.capAt == i+1 && !r.settled
}

type runKey struct{}

// withRun gives ctx a run record. runSteps reads it from the context, so the
// signature of the run function of the schedule does not change.
func withRun(ctx context.Context, run *retentionRun) context.Context {
	return context.WithValue(ctx, runKey{}, run)
}

// add puts the rows of a committed chunk in the run total.
func (r *retentionRun) add(t *tally) {
	r.counts.IP += t[memIP]
	r.counts.Fields += t[memFields]
	r.counts.Rolled += t[memRolled]
	r.counts.Deleted += t[memDeleted]
	r.counts.Evicted += t[memEvicted]
	r.counts.Vacuumed += t[memVacuumed]
}

// retentionRequest asks the writer goroutine for one retention run. The reply
// channel has room for one value, so the writer never waits for the caller.
// The gone channel is the done channel of the context of the caller.
type retentionRequest struct {
	reply chan error
	gone  <-chan struct{}
	steps []retentionStep // nil means the package list retentionSteps
	run   *retentionRun   // nil means that the run makes no event
}

// left tells if the caller has left. The writer then skips the run.
func (rq retentionRequest) left() bool {
	select {
	case <-rq.gone:
		return true
	default:
		return false
	}
}

// RunRetention asks the writer to run the retention steps and waits for the
// end of the run or of ctx. The reply is nil when the run ended with its
// checkpoint. It is an error when the run ended early or the writer stopped.
// A stopped writer, or a ctx that has ended, gives its error at once and sends
// no request. A call that returns on its ctx can leave a request. When the
// writer takes a request whose caller has left, the writer replies with an
// error and runs nothing. A call also waits until its ctx ends when Run is not
// running. Run can be not started, or it can return after Close or a cancel.
// The request then stays in the buffer, or the call waits to send it. The same
// holds when the writer stops while the request waits. Any goroutine can make
// the call.
func (w *Writer) RunRetention(ctx context.Context) error {
	return w.runSteps(ctx, nil)
}

// runSteps is RunRetention with its own step list. The schedule builds a list
// for each run, because the cutoffs come from the time of the run. A nil list
// means the package list retentionSteps.
func (w *Writer) runSteps(ctx context.Context, steps []retentionStep) error {
	if err := w.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	run, _ := ctx.Value(runKey{}).(*retentionRun)
	rq := retentionRequest{reply: make(chan error, 1), gone: ctx.Done(), steps: steps, run: run}
	select {
	case w.retention <- rq:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-rq.reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RetentionCheckpointBusy returns the number of runs whose TRUNCATE checkpoint
// found a reader and so did not finish. It is for the metric
// phantom_retention_checkpoint_busy_total. A busy result is not an error. It is
// safe to call from any goroutine.
func (w *Writer) RetentionCheckpointBusy() uint64 { return w.checkpointBusy.Load() }

// serveRetention runs one retention run and sends the result to rq. It runs one
// chunk for each pass. Between two chunks the writer serves what waits (see
// betweenChunks). An ended ctx, a stopped writer, or a caller that has left
// gets no chunk and no checkpoint. The run also ends early, with an error, in
// four cases. These are: ctx has ended, the caller has left, the queue is
// closed, or the writer has stopped. Each chunk is a transaction, so no partial
// chunk stays. A database error stops the writer. In a disk pause, the
// full-disk error is no stop: the run ends early and replies with that error.
// The run ends with the checkpoint. Before its first chunk, the run writes the
// sensor time key. That write is not a chunk and makes no retention event. A
// key write that fails with a full disk in a pause ends the run early too.
func (w *Writer) serveRetention(ctx context.Context, tick <-chan time.Time, batch []*event.Event, rq retentionRequest) []*event.Event {
	if !w.Healthy() || ctx.Err() != nil || rq.left() {
		rq.reply <- fail(writerName, ruleRetention)
		return batch
	}
	steps := rq.steps
	if steps == nil {
		steps = retentionSteps
	}
	// The key write is not a run: it makes no retention event.
	if err := w.writeSnapshot(); err != nil {
		rq.reply <- err
		return batch
	}
	batch, err := w.runChunks(ctx, tick, batch, rq, steps)
	rq.reply <- err
	return batch
}

// setInRun sets the flag of the connector of the pool. While it is set, each
// new connection gets wal_autocheckpoint 0 (see Connect). A pool that has no
// such connector has no flag, and nothing changes. The order of the flag and
// the statements is safe, because the pool has one connection (open.go sets
// SetMaxOpenConns(1)).
func (w *Writer) setInRun(on bool) {
	if d, ok := w.db.Driver().(poolDriver); ok {
		d.c.inRun.Store(on)
	}
}

// runChunks is the body of serveRetention. It sets the flag of the connector,
// then turns the automatic checkpoint off. So each new pool connection in the
// run also gets wal_autocheckpoint 0. One deferred call clears the flag, then
// sets 1 000 again, at each end, before the reply. A failed set is a database
// error. A failed set-back does not replace an earlier error of the run. After
// each chunk, the run serves what waits and reads the count of page writes (see
// frames). At passFrames or more, or after a new pool connection, it runs the
// pass and serves again. Then it checks the end conditions. The pass comes
// before the check, so a caller that leaves in the pass gets no next chunk.
// The frame count restarts at the start of the run, after each pass and after
// the settle. Each restart also records the connection count. A failed read or
// restart is a database error. At each error, the run stops the writer, except
// for the full-disk error in a pause. Then the run ends early with that error.
// A run that starts after a held end runs one pass before its first chunk. If
// a reader still holds the WAL above its bound, the run ends at once with the
// held rule. Each end of a run sets the held state. It is true for a held end,
// and false for each other end. A new writer starts with false.
func (w *Writer) runChunks(ctx context.Context, tick <-chan time.Time, batch []*event.Event, rq retentionRequest, steps []retentionStep) (_ []*event.Event, err error) {
	w.setInRun(true)
	prevHeld, heldEnd := w.heldEnd, false
	defer func() {
		w.heldEnd = heldEnd
		w.setInRun(false)
		if e := w.setAutoCheckpoint(autoCheckpointOn); e != nil {
			w.stopUnlessHeld(e)
			if err == nil {
				err = e
			}
		}
	}()
	if err := w.setAutoCheckpoint(autoCheckpointOff); err != nil {
		w.stopUnlessHeld(err)
		return batch, err
	}
	if err := w.resetFrames(); err != nil {
		w.stopUnlessHeld(err)
		return batch, err
	}
	if prevHeld {
		held, err := w.passiveCheckpoint()
		if err != nil {
			w.stopUnlessHeld(err)
			return batch, err
		}
		if held {
			heldEnd = true
			return batch, w.endRun(rq.run, fail(writerName, ruleWALHeld))
		}
	}
	ended := func() bool { return ctx.Err() != nil || rq.left() || w.q.Closed() || !w.Healthy() }
	for cur := 0; cur < len(steps); {
		if rq.run.settleDue(cur) {
			rq.run.settled = true
			err := w.truncateWAL(false)
			if err == nil {
				err = w.resetFrames()
			}
			if err != nil {
				w.stopUnlessHeld(err)
				return batch, err
			}
			if ended() {
				return batch, w.endRun(rq.run, fail(writerName, ruleRetention))
			}
		}
		if _, err := w.chunkRun(steps, &cur, rq.run); err != nil {
			w.stopUnlessHeld(err)
			return batch, err
		}
		if cur == len(steps) {
			break
		}
		batch = w.betweenChunks(tick, batch)
		due, err := w.passDue()
		held := false
		if err == nil && due {
			held, err = w.passiveCheckpoint()
		}
		if err != nil {
			w.stopUnlessHeld(err)
			return batch, err
		}
		if due {
			batch = w.betweenChunks(tick, batch)
		}
		if held {
			heldEnd = true
			return batch, w.endRun(rq.run, fail(writerName, ruleWALHeld))
		}
		if ended() {
			return batch, w.endRun(rq.run, fail(writerName, ruleRetention))
		}
	}
	err = w.checkpoint()
	if err != nil {
		w.stopUnlessHeld(err)
		return batch, err
	}
	return batch, w.endRun(rq.run, nil)
}

// endRun writes the retention event of a run that has a run record. The caller
// calls it after a chunk has committed. The event goes to flush as a batch of
// its own. It does not use the queue, so a full evidence lane cannot drop it. A
// paused writer drops it with a count, as flush does. A stopped writer makes no
// event and counts no drop. The event time is S. A clock error stops the
// writer, and endRun returns that error. endRun reads the clock before flush,
// so this is also true in a disk pause. An event that cannot be made stops the
// writer, and endRun returns the record error. Else endRun returns err. If the
// write stops the writer, it returns the error of the stop.
func (w *Writer) endRun(run *retentionRun, err error) error {
	if run == nil || !w.Healthy() {
		return err
	}
	at, eerr := w.stored()
	if eerr != nil {
		w.stop(eerr)
		return eerr
	}
	e, eerr := event.NewRetentionEvent(func() time.Time { return at }, run.counts)
	if eerr != nil {
		eerr = fail(writerName, ruleRecord)
		w.stop(eerr)
		return eerr
	}
	w.flush([]*event.Event{e})
	if !w.Healthy() {
		return w.Err()
	}
	return err
}

// chunk runs the steps from *cur in one transaction on one pool connection. The
// transaction does not use the context of Run, as write does not. The statement
// limit is 1 000 minus the rows that the chunk changed. The chunk ends at the
// first of three conditions. These are 1 000 rows, the first statement that
// reaches the budget, and the end of the last step. BEGIN and COMMIT are not in
// the budget. A step with no row left lets the chunk go on with the next step.
// The time comes from w.now. It returns the rows that the chunk changed. Any
// failure is a database error, also a step count above the limit or below 0.
// Then the transaction rolls back.
func (w *Writer) chunk(steps []retentionStep, cur *int) (rows int, err error) {
	return w.chunkRun(steps, cur, nil)
}

// chunkRun is chunk for a run with a run record. The steps count the rows that
// they change in a tally of the chunk. The tally goes into the run total after
// the COMMIT, so a chunk that rolls back adds nothing.
func (w *Writer) chunkRun(steps []retentionStep, cur *int, run *retentionRun) (rows int, err error) {
	var t tally
	ctx := context.WithValue(context.Background(), tallyKey{}, &t)
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return 0, dbFail(err)
	}
	defer conn.Close()
	var tx *sql.Tx
	if w.beforeBegin != nil {
		err = w.beforeBegin()
	}
	if err == nil {
		tx, err = conn.BeginTx(ctx, nil)
	}
	if err != nil {
		return 0, dbFail(err)
	}
	defer tx.Rollback() // no effect after COMMIT
	start := w.now()
	ctx = context.WithValue(ctx, chunkStartKey{}, start)
	for *cur < len(steps) && rows < chunkRows && !run.settleDue(*cur) {
		limit := chunkRows - rows
		n, err := steps[*cur](ctx, tx, limit)
		if err != nil || n < 0 || n > limit {
			return 0, dbFail(err)
		}
		rows += n
		if n < limit {
			*cur++
		}
		if w.now().Sub(start) >= chunkBudget {
			break
		}
	}
	err = nil
	if w.beforeCommit != nil {
		err = w.beforeCommit(tx)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return 0, dbFail(err)
	}
	if run != nil {
		run.add(&t)
	}
	return rows, nil
}

// betweenChunks serves what waits between two chunks, never blocking. The order
// is: one row request. Then the events in the lanes, at most one batch of 500.
// The writer writes the batch when the batch is not empty. Then one tick. The
// take has a bound, so a flood cannot hold the run. A stopped writer drops the
// batch, as flush does.
func (w *Writer) betweenChunks(tick <-chan time.Time, batch []*event.Event) []*event.Event {
	select {
	case rq := <-w.rows:
		w.serveRow(rq)
	default:
	}
	for len(batch) < maxBatch {
		e, ok := w.q.TryTake()
		if !ok {
			break
		}
		batch = append(batch, e)
	}
	if len(batch) > 0 {
		batch = w.flush(batch)
	}
	select {
	case <-tick:
		batch = w.flush(batch)
		w.serveClock()
	default:
	}
	return batch
}

// checkpoint runs the TRUNCATE checkpoint on the pool connection with
// busy_timeout 0. Then it sets busy_timeout to the pool value again. A busy
// result adds 1 to the busy count and is not an error. A failed pragma or
// checkpoint statement is a database error.
func (w *Writer) checkpoint() (err error) { return w.truncateWAL(true) }

// truncateWAL is checkpoint. The settle before the cap step calls it with count
// false. Its busy result is not in the busy count. That count has one value for
// each run.
func (w *Writer) truncateWAL(count bool) (err error) {
	ctx := context.Background()
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return dbFail(err)
	}
	defer conn.Close()
	if err := w.pragma(ctx, conn, busyOff); err != nil {
		return dbFail(err)
	}
	defer func() {
		if e := w.pragma(ctx, conn, busyPool); e != nil && err == nil {
			err = dbFail(e)
		}
	}()
	busy, _, _, err := w.walCheckpoint(ctx, conn, checkpointSQL)
	if err != nil {
		return err
	}
	if busy && count {
		w.checkpointBusy.Add(1)
	}
	return nil
}

// walCheckpoint runs one checkpoint statement on conn. It calls beforePragma
// first. It tells if the result was busy. It also gives the frames in the WAL
// and the frames that the statement moved. A failed statement is a database
// error.
func (w *Writer) walCheckpoint(ctx context.Context, conn *sql.Conn, stmt string) (busy bool, frames, moved int64, err error) {
	if w.beforePragma != nil {
		if err := w.beforePragma(stmt); err != nil {
			return false, 0, 0, dbFail(err)
		}
	}
	var b int
	if err := conn.QueryRowContext(ctx, stmt).Scan(&b, &frames, &moved); err != nil {
		return false, 0, 0, dbFail(err)
	}
	return b == 1, frames, moved, nil
}

// passiveCheckpoint is the pass between two chunks: one PASSIVE checkpoint on
// the pool connection. It has no deadline and no busy_timeout change. A busy
// result is not an error and is not in the busy count. After the pass, the
// frame count restarts. It tells if a reader holds frames and the WAL is above
// walHeldBound. A reader holds frames when the pass moved fewer frames than the
// WAL has. A busy result means that another connection holds the checkpoint
// lock. SQLite then gives -1 for both counts, so the pass cannot tell if a
// reader holds frames. It then tells that no reader holds frames. Only when a
// reader holds frames does it read the page size. A failed statement is
// a database error. A failed read of the page size is one too.
func (w *Writer) passiveCheckpoint() (held bool, err error) {
	ctx := context.Background()
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return false, dbFail(err)
	}
	defer conn.Close()
	_, frames, moved, err := w.walCheckpoint(ctx, conn, passiveSQL)
	if err != nil {
		return false, err
	}
	if moved < frames {
		const pageSizeSQL = "PRAGMA page_size"
		if w.beforePragma != nil {
			if err := w.beforePragma(pageSizeSQL); err != nil {
				return false, dbFail(err)
			}
		}
		var page int64
		if err := conn.QueryRowContext(ctx, pageSizeSQL).Scan(&page); err != nil {
			return false, dbFail(err)
		}
		held = walOverBound(frames, page)
	}
	return held, w.restartFrames(conn)
}

// newConn tells if the pool opened a connection since the last restart of the
// frame count. A pool that has no connector has no count: it gives false.
func (w *Writer) newConn() bool {
	d, ok := w.db.Driver().(poolDriver)
	return ok && d.c.opened.Load() != d.c.recorded.Load()
}

// restartFrames sets the frame count of conn to 0. It records the count of
// connections that the pool opened, so passDue can find a newer connection.
func (w *Writer) restartFrames(conn *sql.Conn) error {
	_, err := w.frames(conn, true)
	if d, ok := w.db.Driver().(poolDriver); ok {
		d.c.recorded.Store(d.c.opened.Load())
	}
	return err
}

// passDue tells if a pass is due. It is due when the count of page writes since
// the last pass is passFrames or more. It is also due when the pool opened a
// connection since then. A new connection counts from 0, so the count of the
// old one is lost. A failed read of the count is a database error.
func (w *Writer) passDue() (bool, error) {
	conn, err := w.db.Conn(context.Background())
	if err != nil {
		return false, dbFail(err)
	}
	defer conn.Close()
	n, err := w.frames(conn, false)
	if err == nil && w.frameCheck != nil {
		if e := w.frameCheck(n); e != nil {
			err = dbFail(e)
		}
	}
	return n >= passFrames || w.newConn(), err
}

// resetFrames sets the frame count of the pool connection to 0 and records the
// count of opened connections. A failed reset is a database error.
func (w *Writer) resetFrames() error {
	conn, err := w.db.Conn(context.Background())
	if err != nil {
		return dbFail(err)
	}
	defer conn.Close()
	return w.restartFrames(conn)
}

// frames returns the page writes of conn since the last reset. It counts each
// write of a page to the WAL. With no cache spill, this equals the WAL frames.
// After a spill, SQLite can write a page again, so the count is higher and a
// pass can come earlier. A checkpoint writes no page of the cache. With reset,
// the count goes back to 0. The driver gives the call on its connection, so the
// call needs no read of the -shm file. A failed call is a database error.
func (w *Writer) frames(conn *sql.Conn, reset bool) (n int, err error) {
	err = conn.Raw(func(dc any) error {
		if w.statusFault != nil {
			if e := w.statusFault(reset); e != nil {
				return e
			}
		}
		s, ok := dc.(interface {
			Status(sqlite.DBStatusOp, bool) (int, int, error)
		})
		if !ok {
			return errors.New("the driver has no status call")
		}
		var e error
		n, _, e = s.Status(sqlite.DBStatusCacheWrite, reset)
		return e
	})
	if err != nil {
		return 0, dbFail(err)
	}
	return n, nil
}

// setAutoCheckpoint runs one wal_autocheckpoint statement on the pool
// connection. A failed statement is a database error.
func (w *Writer) setAutoCheckpoint(stmt string) error {
	ctx := context.Background()
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return dbFail(err)
	}
	defer conn.Close()
	if err := w.pragma(ctx, conn, stmt); err != nil {
		return dbFail(err)
	}
	return nil
}
