package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"math"
	"sync/atomic"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/sensortime"
	"github.com/cybagard/cyba-phantom/internal/session"
	"github.com/cybagard/cyba-phantom/internal/tlog"
	"modernc.org/sqlite"
)

const (
	// dayLayout is the layout of the UTC date that keys ip_counter.day.
	dayLayout = "2006-01-02"

	// overflowHMAC is the ip_hmac value of the overflow bucket of the counters.
	overflowHMAC = "overflow"

	// maxBatch and flushEvery are the batch limits (SEC-15, NFR-02): the writer
	// commits at 500 events or after 250 ms. A batch with an evidence event
	// also commits when the lanes are empty.
	maxBatch   = 500
	flushEvery = 250 * time.Millisecond

	// sqliteFull is the primary result code SQLITE_FULL.
	sqliteFull = 13

	writerName   = "writer"
	ruleDatabase = "database write failed"
	ruleFull     = "database is full"
	ruleAppend   = "log append failed"
	ruleRecord   = "evidence record cannot be made"
	ruleFork     = "checkpoint fork signal"
)

// Writer is the one writer of the event table. It uses the database pool from
// Open and Migrate, the queue, and the log. The caller closes them after
// Run returns. It also adds the drop counts of the queue to ip_counter. A
// paused writer keeps them in memory until the resume or shutdown. A stopped
// writer does not write them. The day key comes from one session.DayKey,
// shared with the request path when the caller gives it to
// NewWriterWithDayKey.
//
// The writer stops for one of five causes (see Run):
//   - an append error.
//   - a database error. One case is no stop: a full disk in a pause. It is
//     no stop for a checkpoint row, a retention run or a key write.
//   - a record error: the kind, the event hash or the record bytes of an event
//     cannot be made.
//   - a failed start check.
//   - a fork signal of the checkpoint row.
//
// A retention run (RunRetention) is a request to the writer goroutine, as a
// checkpoint row is. An error of a retention chunk is a database error.
//
// With a disk guard (SetDiskGuard) the writer can also pause. A pause is not a
// stop (see Paused). In a pause, SQLite can answer SQLITE_FULL. The writer
// then gives the error "store: writer database is full", with no driver text.
// A request (a checkpoint row or a retention run) gets this error. The hourly
// and the shutdown key writes have no request. They do not stop the writer. A
// key write logs one Warn line only when a due state starts (see below). The
// writer stays healthy. Out of a pause, the same error is a stop.
//
// After StartClock, the writer also keeps the meta key sensor_time (ADR-043,
// T-U-30). It writes the key at each hour of boot clock. It also writes it at
// each retention run before its first chunk and at a clean stop. A clock move
// that needs it also gives a write. A jump, its clock_jump row and the key are
// one transaction. At the row cap of clock_jump, a grace jump has no row (see
// insertGrace). A failed key write is a database error: the writer stops.
// The one exception is a key write with a full disk, in a pause. It is no stop.
// This holds for a Snapshot key write and for the key write after a Check with
// Write. The key stays due, and the writer keeps the Jump of that Check. Then
// the writer calls no Check until a key write commits. It tries again at most
// one time for each minute of boot clock. It logs one Warn line when the key
// becomes due. While a grace jump waits, each key write holds its clock_jump
// row, unless the table is at its row cap. This holds for the write of a run,
// of a batch and of a shutdown. The key write also runs in a disk pause. A
// writer with no clock writes no key.
//
// Healthy, Err, Paused, DiskCheckErrors and Stats are safe to call from any
// goroutine.
type Writer struct {
	db         *sql.DB
	q          *event.Queue
	rec        Recovery
	counters   *event.Counters
	bodyPrefix bool // privacy.store_body_prefix
	// dk is the one holder of the day key. It is the holder that the caller
	// gave to NewWriterWithDayKey, so the request path can share it. Else it
	// is a holder that the writer made. It is never nil.
	dk  *session.DayKey
	log *slog.Logger

	stopErr              atomic.Pointer[error] // the first error; nil while the writer runs
	writeFailed, orphans atomic.Uint64
	mintDups             atomic.Uint64 // mint rows that the table already had
	cappedJumps          atomic.Uint64 // grace jumps with no row, at the cap
	drops                DropCount
	markerMade           atomic.Bool // writer.stop exists
	markerLogged         atomic.Bool // the failed create has a log line
	// markerSeen is true when StartClock found the stop marker. The start check
	// then fails, also when the marker is gone. startChecked is true when
	// StartCheck has run: Run does not run the start check again.
	markerSeen, startChecked atomic.Bool

	// unlinked counts the callbacks with no token row, for each reason. See
	// UnlinkedCallbacks.
	unlinkedNone, unlinkedAmbiguous atomic.Uint64

	tick     <-chan time.Time // a test sets it; nil means a ticker of flushEvery
	onCommit func(rows int)   // a test sets it; nil in production
	clock    func() time.Time // a test sets it; nil means time.Now
	// timing gets the time of a batch and of its commit. A transaction with only
	// drop counts and no event does not call it. A test sets it; nil in
	// production.
	timing func(batch, commit time.Duration)
	// beforeCommit runs on the transaction before COMMIT, also in a retention
	// chunk. An error from it is a failed COMMIT. A test sets it; nil in
	// production.
	beforeCommit func(tx *sql.Tx) error
	// beforeAppend runs in the transaction before AppendBatch. A test sets it;
	// nil in production.
	beforeAppend func()
	// canonicalEvidence makes the record bytes and the hash of an evidence
	// event, before AppendBatch. A test sets it. Nil in production: the writer
	// then calls event.CanonicalEvidence.
	canonicalEvidence func(event.Record) ([]byte, [32]byte, error)
	// beforePragma runs before each PRAGMA statement of write, of storeRow, of
	// a key write and of a retention checkpoint. It gets the text of the
	// statement. An error from it is the error of that statement. A test sets
	// it. It is nil in production.
	beforePragma func(stmt string) error
	// beforeBegin runs before BEGIN in transact and in a retention chunk. An
	// error from it is a failed BEGIN. A test sets it; nil in production.
	beforeBegin func() error
	// frameCheck runs in a retention run after the frame count read between two
	// chunks. It gets the count. An error from it is a failed read of the
	// count. A test sets it; nil in production.
	frameCheck func(frames int) error
	// statusFault runs inside the status call of the frame count, on each read
	// and each restart. It gets the restart flag. An error from it is a failed
	// call. A test sets it; nil in production.
	statusFault func(reset bool) error

	// beforeRowCommit runs on the transaction of a checkpoint row before COMMIT.
	// An error from it is a failed COMMIT. A test sets it; nil in production.
	beforeRowCommit func(tx *sql.Tx) error

	// rows takes the requests of the checkpoint sink. Only Run reads it.
	rows chan rowRequest

	// retention takes the retention requests, as rows takes the row requests.
	// It has room for one request. Only Run reads it.
	retention chan retentionRequest
	// checkpointBusy counts the runs whose TRUNCATE checkpoint was busy.
	checkpointBusy atomic.Uint64
	// heldEnd tells if the last run ended because a reader held the WAL.
	// Only the writer goroutine reads or sets it. A new process starts false.
	heldEnd bool

	// disk gives the disk use of the guard, from 0 to 1. SetDiskGuard sets it.
	// A test can set another; nil means no guard.
	disk          func() (float64, error)
	paused        atomic.Bool   // the pause of the disk guard; not a stop
	diskErrors    atomic.Uint64 // the failed measures
	diskErrLogged atomic.Bool   // the first failed measure has a log line
	pauseStarts   atomic.Uint64 // the pauses that have started
	guard         *DiskGuard    // set before Run; the schedule reads it

	// sessions holds the sessions of the batch in progress. The writer
	// empties it at the start of each transaction.
	sessions sessionBatch

	// beacons holds the sessions of the beacon rows of the batch in progress.
	beacons beaconSet

	// clk and src are the sensor time clock and its source. StartClock sets
	// them. A writer with no StartClock call has no clock and writes no key.
	// After StartClock, only the writer goroutine writes the fields below.
	clk *sensortime.Clock
	src sensortime.Source
	// startS is the S of the start key. EventClock also reads it and clk.
	startS int64
	// floorEvent and floorSession are the rowid floor that the writer wrote
	// last. A key write never gives a lower floor.
	floorEvent, floorSession int64
	// nextEvent and nextSession are the next rowids that the writer gives. A
	// new row gets the larger of this value and the largest rowid plus 1.
	// StartClock sets them to the floor of the start.
	nextEvent, nextSession int64
	// lastCheck and lastKey are the boot clock of the last clock check and of
	// the last key write.
	lastCheck, lastKey time.Duration
	// knownJump is the largest clock_jump id at StartClock. A row with a larger
	// id is a row of this process. graceAt is the largest `at` of the grace
	// rows that this process wrote, or 0 with none. A batch moves no range end
	// when each of its rows has a time at or after graceAt (see moveEnds).
	knownJump, graceAt int64
	// beforeMove runs at the start of each moveEnds call. A test sets it; nil
	// in production.
	beforeMove func()
	// keyDue is true after a key write failed with a full disk in a pause. The
	// write was a Snapshot key write or the key write after a Check with Write.
	// It stays true until a key write commits. keyTry is the boot clock of the
	// last failed try. keyJump is the Jump of that Check, or nil. While the
	// clock keeps a grace jump that waits, each key write carries keyJump. Then
	// its transaction holds the clock_jump row, unless the table is at its row
	// cap. keyStored clears keyDue and keyJump. All three are for the writer
	// goroutine.
	keyDue  bool
	keyTry  time.Duration
	keyJump *sensortime.JumpResult
}

// NewWriter returns a writer for db, taking events from q and putting evidence
// hashes in rec.Log. The writer adds the drop counts of q to ip_counter. It
// stores the body prefix of an event only when bodyPrefix is true. It writes
// one line to log when it stops; a nil log writes nothing. rec gives the state
// directory, the origin, and the log for the appends, the start check and the
// stop marker. rec.State and rec.Log must not be nil: a nil one stops the
// writer at the start of Run. The other pointer arguments must not be nil.
// q must come from event.NewQueue. A zero-value Queue has no counters.
func NewWriter(db *sql.DB, q *event.Queue, bodyPrefix bool, log *slog.Logger, rec Recovery) *Writer {
	return NewWriterWithDayKey(db, q, bodyPrefix, log, rec, session.NewDayKey())
}

// NewWriterWithDayKey is NewWriter with the day key holder as the last
// argument. The writer takes its key from dk. The writer and the request path
// can share dk. Then both compute the same session id and ip_hmac for one UTC
// date. A nil dk makes the writer use a new holder of its own, as NewWriter
// does.
func NewWriterWithDayKey(db *sql.DB, q *event.Queue, bodyPrefix bool, log *slog.Logger, rec Recovery, dk *session.DayKey) *Writer {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if dk == nil {
		dk = session.NewDayKey()
	}
	return &Writer{db: db, q: q, rec: rec, counters: q.Counters(), bodyPrefix: bodyPrefix, dk: dk, log: log,
		rows: make(chan rowRequest, 1), retention: make(chan retentionRequest, 1)}
}

// Run is the one writer goroutine. The caller starts it with go and starts no
// other writer. Run takes events with TryTake, evidence lane first, into one
// batch. It writes the batch in one transaction when the batch has 500 events.
// The take loop can empty both lanes while the batch holds an evidence event.
// Then Run writes the batch at once, with no tick wait (T-U-25). A batch with
// bulk events only waits for the tick. Run also writes the batch at each tick
// when the batch is not empty. It holds one batch at a time and starts no
// goroutine for an event. While the lanes stay non-empty, Run writes at 500
// events. After each such write it serves three things, with no wait. These
// are a waiting row request, a waiting tick and a waiting retention request,
// in this order. Thus a flood does not hold them. A stopped writer starts no
// retention run.
//
// A retention request makes Run run the retention steps in chunks (see
// serveRetention). Between two chunks, Run serves a waiting row request. Then
// it writes at most one batch from the lanes. Then it serves a waiting tick.
//
// At each tick, also in a disk pause, Run serves the clock (see serveClock).
// The two other places that take the tick do the same. A shutdown writes the
// key after its last batch, when the writer has not stopped.
//
// Before the first write, Run does the start check (see StartCheck). A stop
// marker or a failed check stops the writer, and Run goes to the stopped state
// at once.
// When StartCheck has run before Run, Run does not run the check again. It goes
// to the stopped state if StartCheck stopped the writer.
//
// Normal shutdown: the caller stops the producers and calls Close on the queue.
// Run then writes its batch and takes the events that are left with Drain. It
// writes them in batches of at most 500 and returns nil. The caller does not
// cancel ctx until Run returns. If the queue is closed when ctx ends, Run does
// the same shutdown.
//
// If ctx ends and the queue is not closed, Run writes the batch that it already
// has and returns ctx.Err(). The events that Run did not take stay in the lanes.
// Thus a cancel without Close can leave events in the lanes.
//
// Each of these stops the writer:
//   - an append error.
//   - a database error. In a disk pause, the error "store: writer database is
//     full" is not a stop (see SetDiskGuard).
//   - a record error: the kind, the event hash or the record bytes of an event
//     cannot be made.
//   - a failed start check.
//   - a fork signal of the checkpoint row.
//
// A failed BEGIN starts no transaction. A later database error rolls the
// transaction back. The events of a batch that ends with an error and no COMMIT
// count as drops. The lane of each of these drops is the lane of the kind in
// the record copy that write made. After an assignment to a queued event, that
// lane can differ from the queue lane.
//
// The writer keeps the first error (Err) and is not healthy (Healthy). It
// writes one log line with the fixed class of the error. It does not open the
// log or the database again, and it does not end the process.
//
// Run does not return the error. It continues in the stopped state. In this
// state it writes no row and calls no appender. It runs the Discard loop, so
// that the lanes do not stay full. It returns nil after Close and ctx.Err()
// after a cancel, as it does when it has not stopped.
//
// At each tick, also when the batch is empty, the writer checks the drop counts
// of the queue. If there are any, it adds them to ip_counter (see write). While
// the writer is paused, the counts stay in memory. They go to ip_counter at the
// resume or at shutdown, under the day of that write.
func (w *Writer) Run(ctx context.Context) error {
	tick := w.tick
	if tick == nil {
		t := time.NewTicker(flushEvery)
		defer t.Stop()
		tick = t.C
	}
	failed := false
	if w.startChecked.Load() {
		failed = w.Err() != nil
	} else if err := w.runStart(); err != nil {
		w.stop(err)
		failed = true
	}
	if failed {
		return discardLoop(ctx, w.q, &w.drops, tick, w.ensureMarker)
	}
	batch := make([]*event.Event, 0, maxBatch)
	// evidence is true while the batch holds an evidence event. The take loop
	// ends the mark with each write of the batch, so it is false at the select.
	evidence := false
	for {
		select {
		case <-ctx.Done():
			if w.q.Closed() {
				w.shutdown(batch)
				return nil
			}
			w.flush(batch)
			return ctx.Err()
		case <-tick:
			batch = w.flush(batch)
			w.serveClock()
		case rq := <-w.rows:
			w.serveRow(rq)
		case rq := <-w.retention:
			batch = w.serveRetention(ctx, tick, batch, rq)
		case <-w.q.Ready():
			// Take events until the lanes are empty. Then examine Closed.
			// After a flush at 500 events, serve three things in this order.
			// These are a waiting row request, a waiting tick and a waiting
			// retention request. Thus a flood does not hold them. Then leave
			// the loop if ctx has ended or the writer has stopped, so that
			// the select can take ctx.Done. Only an empty take ends the loop
			// with the lanes empty. Then the writer writes a batch with
			// evidence at once.
			for {
				e, ok := w.q.TryTake()
				if !ok {
					if evidence {
						batch, evidence = w.flush(batch), false
					}
					break
				}
				if ev, err := e.Kind().IsEvidence(); err == nil && ev {
					evidence = true
				}
				if batch = append(batch, e); len(batch) == maxBatch {
					batch, evidence = w.flush(batch), false
					batch = w.serveWaiting(tick, batch)
					// A stopped writer, or a ctx that has ended, starts no run.
					if w.Healthy() && ctx.Err() == nil {
						select {
						case rq := <-w.retention:
							batch = w.serveRetention(ctx, tick, batch, rq)
						default:
						}
					}
					if ctx.Err() != nil || !w.Healthy() {
						break
					}
				}
			}
			if w.q.Closed() {
				w.shutdown(batch)
				return nil
			}
		}
		if !w.Healthy() {
			// A row request can stop the writer while the batch holds events that
			// Run took. Flush drops and counts them, as discardLoop does for the lanes.
			w.flush(batch)
			return discardLoop(ctx, w.q, &w.drops, tick, w.ensureMarker)
		}
	}
}

// serveWaiting serves a row request and a tick that wait now. Each select has a
// default case, so it never blocks. A tick goes through flush, as in the select
// of Run. A stopped writer serves nothing: the flush before can have stopped it,
// and a stopped writer writes no row. It does not serve a retention request:
// Run does that after serveWaiting, because the run needs ctx. Between two
// retention chunks, betweenChunks serves a row request, a batch and a tick, in
// order.
func (w *Writer) serveWaiting(tick <-chan time.Time, batch []*event.Event) []*event.Event {
	if !w.Healthy() {
		return batch
	}
	select {
	case rq := <-w.rows:
		w.serveRow(rq)
	default:
	}
	select {
	case <-tick:
		batch = w.flush(batch)
		w.serveClock()
	default:
	}
	return batch
}

// shutdown writes the last batch and the events that Drain returns. If the
// writer has stopped, flush drops the events that are left, and counts them.
// If it has paused, flush drops them in the same way. It ends with one write of
// an empty batch. This write sends the drop counts that are still in memory to
// ip_counter. It is also made while paused: it has no event row and calls no
// appender. Thus a writer that has not stopped keeps no count in memory after
// shutdown. Then it writes the sensor time key, when the writer has not stopped
// (see writeSnapshot). A stopped writer writes nothing: this holds for the key
// too. In a pause, a key write that fails with a full disk is no stop. The
// shutdown then ends with the key not written.
func (w *Writer) shutdown(batch []*event.Event) {
	w.flush(batch)
	for rest := w.q.Drain(); len(rest) > 0; {
		n := min(len(rest), maxBatch)
		w.flush(rest[:n])
		rest = rest[n:]
	}
	if w.Healthy() {
		if err := w.write(nil); err != nil {
			w.stop(err)
		}
	}
	// The last key write. A stopped writer writes none.
	if w.Healthy() {
		w.writeSnapshot()
	}
}

// flush writes the batch and returns it empty. It clears the pointers, so the
// events of the written batch can be freed. An error stops the writer. A stopped
// writer writes nothing: flush drops the events and counts the drops. The lane
// of each of these drops is the lane of e.Kind(). A paused writer (see
// SetDiskGuard) does the same, and also drops the events that are in the lanes.
// It makes no stop. A batch that ends with an error and no COMMIT is lost.
// write counts each of its events as a drop. The lane of that drop is the lane
// of the kind of the record copy. flush does not count a batch whose COMMIT
// succeeded.
func (w *Writer) flush(batch []*event.Event) []*event.Event {
	if !w.Healthy() {
		for _, e := range batch {
			w.drops.add(e.Kind())
		}
	} else if w.diskPaused() {
		for _, e := range batch {
			w.drops.add(e.Kind())
		}
		discardAll(w.q, &w.drops)
	} else if err := w.write(batch); err != nil {
		w.stop(err)
	}
	clear(batch)
	return batch[:0]
}

// write stores one batch in one transaction. It makes the record bytes and the
// hash of each evidence event first, with one encode. For a batch with
// evidence, it takes the one pool connection and sets synchronous=FULL on it
// before BEGIN. A batch that moves a range end and writes the key does the
// same. It sets NORMAL again when the transaction has ended, after a commit and
// after a rollback. A failure to set either value is a database
// error. Suppose write returns an error and the COMMIT did not succeed. Then
// write counts each event of the batch as a drop. The lane of each drop is the
// lane of the kind of the record copy of that event. A failed NORMAL after a
// good COMMIT counts none, because the rows exist.
//
// In the transaction, the evidence hashes go to the appender in one call before
// COMMIT. Row i of the evidence events gets leaf_index first+i. The insert loop
// binds the bytes that were hashed. Thus the stored record is the hashed value.
// The writer holds the record bytes of the batch until the transaction ends, at
// most maxBatch records of MaxRecordBytes. The transaction does not use the
// context of Run: the last write must work after ctx ends.
//
// If AppendBatch fails, the transaction stores only the bulk rows of the batch.
// It stores no evidence row. Each evidence event of the batch counts as a failed
// log write, and write returns the append error after the commit. Suppose the
// error matches tlog.ErrHeadOnDisk. Then the head of the log on disk can cover
// the batch, and each leaf of the batch also counts as an orphan leaf. This
// count is made when the append fails, so a later COMMIT, good or not, does not
// change it.
//
// Suppose AppendBatch works and the transaction then ends without a COMMIT.
// Then the leaves of the batch are in the log and have no row. Each of them
// counts as an orphan leaf. This holds for each error after the append: an
// insert, the drop counts and the COMMIT. An error before the append counts
// none, because no leaf reached the log. Examples are an error of the record
// bytes and an error of the prepare.
//
// At its start the batch reads the clock one time and takes the UTC date and
// the day key for it. The ip_counter rows of the batch use them, also when the
// batch ends after midnight.
//
// An empty batch writes nothing if the queue has no drop count. If it has, write
// runs the transaction with no row and no AppendBatch call, and no evidence, so
// synchronous stays NORMAL. The transaction adds the counts to ip_counter and
// takes the date and the day key at its start, as for a batch.
func (w *Writer) write(batch []*event.Event) (err error) {
	if len(batch) == 0 && !w.counters.Pending() {
		return nil
	}
	// The writer makes one record copy of each event. The evidence decision,
	// the hash, the row and the drop lane use it. The address for the session
	// id of a refused row and the body prefix still come from the event.
	recs := make([]event.Record, len(batch))
	for j, e := range batch {
		recs[j] = e.Record()
	}
	committed := false
	defer func() {
		if err != nil && !committed {
			for _, rec := range recs {
				w.drops.add(rec.Kind)
			}
		}
	}()
	var begin time.Time
	if w.timing != nil {
		begin = time.Now()
	}
	// The batch uses one date and one key for all its rows, also when it ends
	// after midnight.
	now, err := w.stored()
	if err != nil {
		return err
	}
	key := w.dk.At(now)
	day := now.UTC().Format(dayLayout)
	// One encode of each evidence record gives the bytes and the hash. The
	// row stores these bytes. An error comes before AppendBatch, so it gives
	// no leaf and no orphan leaf.
	canon := event.CanonicalEvidence
	if w.canonicalEvidence != nil {
		canon = w.canonicalEvidence
	}
	hs := make([]tlog.EventHash, 0, len(batch))
	evidence := make([]bool, len(batch))
	bs := make([][]byte, len(batch))
	for j, rec := range recs {
		ok, err := rec.Kind.IsEvidence()
		if err != nil {
			return fail(writerName, ruleRecord)
		}
		if !ok {
			continue
		}
		b, h, err := canon(rec)
		if err != nil {
			return fail(writerName, ruleRecord)
		}
		evidence[j] = true
		bs[j] = b
		hs = append(hs, tlog.EventHash(h))
	}

	ctx := context.Background()
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return fail(writerName, ruleDatabase)
	}
	defer conn.Close()
	if len(hs) > 0 || w.movesEnd(recs) {
		if err := w.pragma(ctx, conn, "PRAGMA synchronous=FULL"); err != nil {
			return fail(writerName, ruleDatabase)
		}
		defer func() {
			if e := w.pragma(ctx, conn, "PRAGMA synchronous=NORMAL"); e != nil && err == nil {
				err = fail(writerName, ruleDatabase)
			}
		}()
	}
	committed, err = w.transact(ctx, conn, batch, recs, bs, hs, evidence, day, key, begin)
	return err
}

// movesEnd tells if a batch of recs can move a range end. Then the transaction
// can write the key, so the pragma is FULL before the BEGIN (see transact). A
// batch whose evidence rows are not stored can set FULL with no key write.
func (w *Writer) movesEnd(recs []event.Record) bool {
	if w.clk == nil {
		return false
	}
	for _, rec := range recs {
		if rec.TS < w.graceAt {
			return true
		}
	}
	return false
}

// now reads w.clock, or time.Now when a test sets no clock.
func (w *Writer) now() time.Time {
	if w.clock != nil {
		return w.clock()
	}
	return time.Now()
}

// stored gives the time of a stored value. It is for a batch date, a day key
// and a checkpoint time. A writer with a clock gives S (ADR-043). A clock error
// is a fixed error. A writer with no clock gives w.now. The chunk budgets do
// not use it. They measure elapsed time with w.now.
func (w *Writer) stored() (time.Time, error) {
	if w.clk == nil {
		return w.now(), nil
	}
	ms, err := w.clk.Now()
	if err != nil {
		return time.Time{}, fail(clockName, ruleClock)
	}
	return time.UnixMilli(ms), nil
}

// reserveIDs gives the next rowids of event and session for one transaction.
// Each is the larger of the value in memory and the largest stored rowid plus
// 1. A largest rowid with no next rowid is a fixed error.
func (w *Writer) reserveIDs(ctx context.Context, tx *sql.Tx) (ev, ses int64, err error) {
	var me, ms int64
	if tx.QueryRowContext(ctx, maxEventSQL).Scan(&me) != nil ||
		tx.QueryRowContext(ctx, maxSessionSQL).Scan(&ms) != nil {
		return 0, 0, fail(writerName, ruleDatabase)
	}
	if me == math.MaxInt64 || ms == math.MaxInt64 {
		return 0, 0, fail(clockName, ruleStoredClock)
	}
	return max(w.nextEvent, me+1), max(w.nextSession, ms+1), nil
}

// pragma runs one PRAGMA statement of write, of storeRow, of a key write or of
// a retention checkpoint on conn. It calls beforePragma first.
func (w *Writer) pragma(ctx context.Context, conn *sql.Conn, stmt string) error {
	if w.beforePragma != nil {
		if err := w.beforePragma(stmt); err != nil {
			return err
		}
	}
	_, err := conn.ExecContext(ctx, stmt)
	return err
}

// transact is the transaction of write. It returns true when the COMMIT worked.
// Suppose AppendBatch returned nil and the transaction ends without a COMMIT.
// Then the deferred function counts each leaf of the batch as an orphan leaf,
// one time. After the insert loop, it upserts one session row for each session
// of the request and refused rows. A known session keeps its first address and
// JA4. The insert loop also stores the mint rows of each request row that has
// a range, in the same transaction. After countDrops, tokenWriter writes the
// token rows of the callback rows that have a link. After the upserts, it sets
// beacon_seen of each session of the beacon rows (markBeacons). The duplicate
// count of the mint rows grows only after a good COMMIT. The counts of
// unlinked callbacks do the same. onCommit gets the count of event rows, not
// of session rows.
func (w *Writer) transact(ctx context.Context, conn *sql.Conn, batch []*event.Event, recs []event.Record, bs [][]byte, hs []tlog.EventHash, evidence []bool, day string, key session.Key, begin time.Time) (committed bool, err error) {
	appended := false
	defer func() {
		if appended && !committed {
			w.orphans.Add(uint64(len(hs)))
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
		return false, fail(writerName, ruleDatabase)
	}
	defer tx.Rollback() // no effect after COMMIT
	stmt, err := tx.PrepareContext(ctx, insertEvent)
	if err != nil {
		return false, fail(writerName, ruleDatabase)
	}
	defer stmt.Close()
	mints := mintWriter{tx: tx}
	defer mints.close()
	tokens := tokenWriter{tx: tx}
	defer tokens.close()

	// A writer with a clock gives each new row an explicit rowid. The value in
	// memory moves after the COMMIT, so a batch that rolls back gives no rowid.
	var nextEv, nextSes int64
	if w.clk != nil {
		if nextEv, nextSes, err = w.reserveIDs(ctx, tx); err != nil {
			return false, err
		}
	}
	// firstEv and firstSes are the first rowids of this batch. minTS is the
	// smallest time of its rows.
	firstEv, firstSes, minTS := nextEv, nextSes, int64(math.MaxInt64)
	var first int64
	var appendErr error
	if len(hs) > 0 {
		if w.beforeAppend != nil {
			w.beforeAppend()
		}
		if first, err = w.rec.Log.AppendBatch(hs); err != nil {
			appendErr = fail(writerName, ruleAppend)
			w.writeFailed.Add(uint64(len(hs)))
			if errors.Is(err, tlog.ErrHeadOnDisk) {
				w.orphans.Add(uint64(len(hs)))
			}
		} else {
			appended = true
		}
	}
	i, rows := 0, 0
	w.sessions.reset()
	w.beacons.reset()
	for j, e := range batch {
		var hash, leaf, record any // nil is NULL
		if evidence[j] && appendErr != nil {
			continue
		}
		rec := recs[j] // the copy that write made
		if rec.Kind == event.KindRefused {
			// The row of a refused event gets a session id from the batch day
			// key. The address and the JA4 text go to the session row only.
			var ja4 string
			if rec.FP != nil && rec.FP.JA4 != nil {
				ja4 = *rec.FP.JA4
			}
			rec.Session = key.SessionID(e.IP(), ja4)
		}
		if evidence[j] {
			hash, leaf, record = hs[i][:], first+int64(i), bs[j]
			i++
		}
		var id any // nil is the next rowid of SQLite
		if w.clk != nil {
			if nextEv == math.MaxInt64 {
				return false, fail(clockName, ruleStoredClock)
			}
			id = nextEv
			nextEv++
		}
		if err := w.insertRow(ctx, stmt, e, rec, id, hash, leaf, record); err != nil {
			return false, err
		}
		if err := mints.add(ctx, e, rec); err != nil {
			return false, err
		}
		tokens.note(e, rec)
		rows++
		minTS = min(minTS, rec.TS)
		w.sessions.add(rec, e.IP())
		w.beacons.add(rec)
	}
	if err := w.upsertSessions(ctx, tx, key, &nextSes); err != nil {
		return false, err
	}
	// A row in flight can have a time before the `at` of a grace row of this
	// process. The move of the ranges and the key with the rowid floor are in
	// this transaction. A batch that moves no end writes no key.
	var ck sensortime.State
	var capped bool
	moved := w.clk != nil && minTS < w.graceAt
	if moved {
		if err := w.moveEnds(ctx, tx, firstEv, nextEv-1, firstSes, nextSes-1, minTS); err != nil {
			return false, err
		}
		if ck, capped, err = w.moveKey(ctx, tx, nextEv, nextSes); err != nil {
			return false, err
		}
	}
	// The beacon updates come after the session upserts, so a session of the
	// same batch has its row.
	if err := w.markBeacons(ctx, tx); err != nil {
		return false, err
	}
	if err := w.countDrops(ctx, tx, day, key); err != nil {
		return false, err
	}
	// The token rows come after all other rows of the batch, so after its mint
	// rows.
	if err := tokens.run(ctx); err != nil {
		return false, err
	}
	var commitAt time.Time
	if w.timing != nil {
		commitAt = time.Now()
	}
	err = nil
	if w.beforeCommit != nil {
		err = w.beforeCommit(tx)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		if appendErr != nil {
			return false, appendErr
		}
		return false, fail(writerName, ruleDatabase)
	}
	if w.clk != nil {
		w.nextEvent, w.nextSession = nextEv, nextSes
	}
	if moved {
		if isGrace(w.keyJump) {
			w.graceAt = max(w.graceAt, ck.Jump.At)
		}
		w.keyStored(ck)
		if capped {
			w.cappedJump()
		}
	}
	// A rolled-back batch counts no duplicate and no unlinked callback.
	w.mintDups.Add(mints.dups)
	w.unlinkedNone.Add(tokens.none)
	w.unlinkedAmbiguous.Add(tokens.ambiguous)
	if w.timing != nil && len(batch) > 0 {
		w.timing(time.Since(begin), time.Since(commitAt))
	}
	if w.onCommit != nil {
		w.onCommit(rows)
	}
	return true, appendErr
}

// setBeaconSeen marks a session that has a beacon. It is an update, never an
// insert: a session with no row changes no row and gives no error.
const setBeaconSeen = "UPDATE session SET beacon_seen = 1 WHERE id = ? AND beacon_seen = 0"

// beaconSet holds the distinct sessions of the beacon rows of the batch in
// progress. Only the writer goroutine uses it.
type beaconSet struct {
	m map[string]struct{}
	// onExec runs before each update statement. A test sets it; nil in
	// production.
	onExec func()
}

// reset empties the set and keeps its memory for the next batch.
func (b *beaconSet) reset() {
	if b.m == nil {
		b.m = make(map[string]struct{}, maxBatch)
	}
	clear(b.m)
}

// add notes a stored row. Only a beacon row with a session id adds an entry.
func (b *beaconSet) add(rec event.Record) {
	if rec.Kind == event.KindBeacon && rec.Session != nil {
		b.m[*rec.Session] = struct{}{}
	}
}

// markBeacons runs one update for each session of the set, in the transaction
// tx. It prepares the statement one time. A failure is a database error.
func (w *Writer) markBeacons(ctx context.Context, tx *sql.Tx) error {
	if len(w.beacons.m) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, setBeaconSeen)
	if err != nil {
		return fail(writerName, ruleDatabase)
	}
	defer stmt.Close()
	for id := range w.beacons.m {
		if w.beacons.onExec != nil {
			w.beacons.onExec()
		}
		if _, err := stmt.ExecContext(ctx, id); err != nil {
			return fail(writerName, ruleDatabase)
		}
	}
	return nil
}

// rowRequest asks the writer goroutine to store one checkpoint row. The reply
// channel has room for one value, so the writer never waits for the sink.
type rowRequest struct {
	size  uint64
	root  [32]byte
	msg   []byte
	reply chan error
}

// serveRow answers a request of the checkpoint sink. storeRow returns a
// database error, a fork signal or a clock error. Each such error stops the
// writer, as the other stop causes do, before the reply goes to the sink. The
// reply is the same error. One error is no stop: the full-disk error in a
// pause. The writer then stays healthy and replies with that error.
func (w *Writer) serveRow(rq rowRequest) {
	err := w.storeRow(rq)
	if err != nil {
		w.stopUnlessHeld(err)
	}
	rq.reply <- err
}

// dbFail is the database error for a driver error. A driver error with the
// primary code SQLITE_FULL gives the fixed rule ruleFull. Any other error gives
// ruleDatabase. The result holds no driver text and no path.
func dbFail(err error) error {
	var se *sqlite.Error
	if errors.As(err, &se) && se.Code()&0xff == sqliteFull {
		return fail(writerName, ruleFull)
	}
	return fail(writerName, ruleDatabase)
}

// isFull tells if err is the full-disk error of dbFail.
func isFull(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Name == writerName && e.Rule == ruleFull
}

// held tells if err is the full-disk error while the writer is in a disk pause.
// Such an error is not a stop.
func (w *Writer) held(err error) bool { return w.paused.Load() && isFull(err) }

// stopUnlessHeld stops the writer on err, except for an error that held tells
// is not a stop.
func (w *Writer) stopUnlessHeld(err error) {
	if !w.held(err) {
		w.stop(err)
	}
}

// storeRow stores the row in its own transaction, with synchronous=FULL set
// before BEGIN and NORMAL again after the transaction has ended. A row for the
// size with the same note is a success and changes nothing. A row with another
// note is a fork signal. The transaction does not use the context of Run.
func (w *Writer) storeRow(rq rowRequest) (err error) {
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
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return dbFail(err)
	}
	defer tx.Rollback() // no effect after COMMIT
	var have string
	switch err := tx.QueryRowContext(ctx, "SELECT signed_note FROM checkpoint WHERE tree_size = ?", rq.size).Scan(&have); {
	case err == nil:
		if have != string(rq.msg) {
			return fail(writerName, ruleFork)
		}
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return dbFail(err)
	}
	at, err := w.stored()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO checkpoint (tree_size, root_hash, signed_note, created_at) VALUES (?, ?, ?, ?)",
		rq.size, rq.root[:], string(rq.msg), at.UnixMilli()); err != nil {
		return dbFail(err)
	}
	err = nil
	if w.beforeRowCommit != nil {
		err = w.beforeRowCommit(tx)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return dbFail(err)
	}
	return nil
}
