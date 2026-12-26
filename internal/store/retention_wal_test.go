package store

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
)

// tracedRig is a retention rig whose hooks feed a holdTrace, as the benchmark
// does. The trace counts the pages of each chunk COMMIT, batch COMMIT and pass.
func tracedRig(t *testing.T, rows int, steps ...retentionStep) (*rig, *holdTrace) {
	t.Helper()
	var tr *holdTrace
	wrapped := make([]retentionStep, len(steps))
	for i, step := range steps {
		wrapped[i] = func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
			tr.chunk = true
			return step(ctx, tx, limit)
		}
	}
	r := retentionRig(t, rows, wrapped...)
	tr = newHoldTrace(&loadStats{}, r.q, r.state)
	t.Cleanup(tr.close)
	r.w.beforeBegin, r.w.beforeCommit, r.w.beforePragma = tr.beforeBegin, tr.beforeCommit, tr.beforePragma
	return r, tr
}

// autoCheckpoint reads wal_autocheckpoint on the pool connection.
func (r *rig) autoCheckpoint() (v int) {
	r.t.Helper()
	if err := r.db.QueryRow("PRAGMA wal_autocheckpoint").Scan(&v); err != nil {
		r.t.Fatal(err)
	}
	return v
}

// T-U-26: a run has 20 chunks or more, with batches between them. No chunk
// COMMIT and no batch COMMIT moves nBackfill. At least 2 passes copy pages.
// Inside a chunk, wal_autocheckpoint is 0.
func TestTU26RunMovesNoPageInACommit(t *testing.T) {
	var r *rig
	var inside []int
	var addErr error
	step := onCall(deleteRange(seedTS, math.MaxInt64), func(i int, tx *sql.Tx) {
		var v int
		if err := tx.QueryRow("PRAGMA wal_autocheckpoint").Scan(&v); err != nil {
			t.Error(err)
		}
		inside = append(inside, v)
		for j := 0; i%3 == 1 && j < 25 && addErr == nil; j++ {
			addErr = r.tryAdd(event.KindRequest, int64(j))
		}
	})
	var tr *holdTrace
	r, tr = tracedRig(t, 25_000, heavy(step, 1200))
	if err := r.retain(); err != nil || addErr != nil {
		t.Fatal(err, addErr)
	}
	tr.finish()
	chunk, batch, pass := tr.pages[kindChunk], tr.pages[kindBatch], tr.pages[kindPass]
	if chunk.n < 20 || batch.n < 5 || chunk.moved != 0 || batch.moved != 0 || pass.n < 2 || pass.total == 0 {
		t.Fatalf("chunk COMMITs %+v, batch COMMITs %+v, passes %+v", chunk, batch, pass)
	}
	for _, v := range inside {
		if v != 0 {
			t.Fatalf("wal_autocheckpoint %v inside the chunks, want 0 in each", inside)
		}
	}
}

// T-U-26: after each end of a run, wal_autocheckpoint is 1 000. The ends are
// the checkpoint, a ctx that ends, a caller that left, a closed queue, and a
// chunk error. The reply comes after the set-back. A new connection after the
// end also gets 1 000.
func TestTU26EachEndOfARunSetsTheAutoCheckpointBack(t *testing.T) {
	boom := errors.New("refused")
	cases := []struct {
		name    string
		trigger func(cancel context.CancelFunc, gone chan struct{}, q *event.Queue) error
		rule    string
	}{
		{"checkpoint", nil, ""},
		{"ctx ends", func(cancel context.CancelFunc, _ chan struct{}, _ *event.Queue) error { cancel(); return nil }, ruleRetention},
		{"caller left", func(_ context.CancelFunc, gone chan struct{}, _ *event.Queue) error { close(gone); return nil }, ruleRetention},
		{"queue closes", func(_ context.CancelFunc, _ chan struct{}, q *event.Queue) error { q.Close(); return nil }, ruleRetention},
		{"chunk error", func(context.CancelFunc, chan struct{}, *event.Queue) error { return boom }, ruleDatabase},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var r *rig
			var cancel context.CancelFunc
			var connects atomic.Int32
			gone, calls := make(chan struct{}), 0
			all := deleteRange(seedTS, math.MaxInt64)
			setHook(t, &onConnect, func() { connects.Add(1) })
			r = retentionRig(t, 3000, func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
				if calls++; calls == 2 && c.trigger != nil {
					if err := c.trigger(cancel, gone, r.q); err != nil {
						return 0, err
					}
				}
				return all(ctx, tx, limit)
			})
			_, cancel = r.launchCancelable(context.Background())
			rq := retentionRequest{reply: make(chan error, 1), gone: gone}
			r.w.retention <- rq
			err := r.reply(rq)
			if c.rule == "" && err != nil {
				t.Fatal(err)
			}
			if c.rule != "" {
				wantRule(t, err, writerName, c.rule)
			}
			if v := r.autoCheckpoint(); v != 1000 {
				t.Fatalf("wal_autocheckpoint is %d after the end, want 1000", v)
			}
			// A new connection after the end gets the default. So the flag of
			// the run is clear.
			n := connects.Load()
			r.reconnect()
			if v := r.autoCheckpoint(); v != 1000 || connects.Load() == n {
				t.Fatalf("wal_autocheckpoint is %d on a new connection (%d opened), want 1000 and 1", v, connects.Load()-n)
			}
		})
	}
}

// T-U-26: a failed statement of the run is a database error and stops the
// writer. The statements are the set to 0, the pass and the set-back. A failed
// pass still ends with the set-back. A failed set-back does not replace the
// error of the run.
func TestTU26FailedPragmaOfARunStopsTheWriter(t *testing.T) {
	cases := []struct {
		stmt     string
		rows     int    // the rows left
		rule     string // the rule of the reply
		setBack  bool   // the value after the run is 1 000
		earlyEnd bool   // the queue closes in the first chunk
	}{
		{"PRAGMA wal_autocheckpoint=0", 3000, ruleDatabase, true, false},
		{"PRAGMA wal_checkpoint(PASSIVE)", 2000, ruleDatabase, true, false},
		{"PRAGMA wal_autocheckpoint=1000", 0, ruleDatabase, false, false},
		{"PRAGMA wal_autocheckpoint=1000", 2000, ruleRetention, false, true},
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.stmt, " early end ", c.earlyEnd), func(t *testing.T) {
			var r *rig
			r = retentionRig(t, 3000, heavy(onCall(deleteRange(seedTS, math.MaxInt64), func(i int, _ *sql.Tx) {
				if i == 0 && c.earlyEnd {
					r.q.Close()
				}
			}), frameKiB))
			r.w.beforePragma = func(s string) error {
				if s == c.stmt {
					return errors.New("refused")
				}
				return nil
			}
			wantRule(t, r.retain(), writerName, c.rule)
			wantRule(t, r.w.Err(), writerName, ruleDatabase)
			if r.events() != c.rows || (r.autoCheckpoint() == 1000) != c.setBack {
				t.Fatalf("%d rows left, wal_autocheckpoint %d", r.events(), r.autoCheckpoint())
			}
		})
	}
}

// reconnect drops the connection of the pool. The next use opens a new one.
func (r *rig) reconnect() {
	r.t.Helper()
	c, err := r.db.Conn(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	c.Raw(func(any) error { return driver.ErrBadConn })
	c.Close()
}

// interruptLimit is the deadline of the pool read that the driver interrupts.
const interruptLimit = 50 * time.Millisecond

// interruptedRead runs a pool read that has no end of its own, with a deadline
// of limit. The deadline has not passed before the driver starts the statement,
// so the driver interrupts the running statement. The call returns the time of
// the read and its error.
func interruptedRead(db *sql.DB, limit time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var n int
	begin := time.Now()
	err := db.QueryRowContext(ctx, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 1000000000000)
		SELECT count(*) FROM c`).Scan(&n)
	return time.Since(begin), err
}

// interrupt is the record of a run in which a pool read is interrupted.
type interrupt struct {
	connects atomic.Int32 // the connections that the pool opened
	before   int32        // connects before the read
	took     time.Duration
	err      error
	reads    int
	inside   []int // wal_autocheckpoint in each chunk
	addErr   error
	// afterRead runs on the writer goroutine, right after the read.
	afterRead func()
}

// interruptRig makes a traced run of 3 chunks. After the first chunk, the
// writer has a batch. The disk hook runs before that batch, when the writer
// holds no connection. It makes the interrupted pool read once. The pool then
// opens a new connection for the batch. The first chunk has more than 1 000
// frames, so a COMMIT with the default setting moves pages.
func interruptRig(t *testing.T) (*rig, *holdTrace, *interrupt) {
	t.Helper()
	var r *rig
	in := new(interrupt)
	step := onCall(deleteRange(seedTS, math.MaxInt64), func(i int, tx *sql.Tx) {
		var v int
		if err := tx.QueryRow("PRAGMA wal_autocheckpoint").Scan(&v); err != nil {
			t.Error(err)
		}
		in.inside = append(in.inside, v)
		if i == 0 {
			in.addErr = r.tryAdd(event.KindRequest, 1)
		}
	})
	r, tr := tracedRig(t, 3000, heavy(step, frameKiB))
	setHook(t, &onConnect, func() { in.connects.Add(1) })
	r.w.disk = func() (float64, error) {
		if in.reads++; in.reads == 1 {
			in.before = in.connects.Load()
			in.took, in.err = interruptedRead(r.db, interruptLimit)
			if in.afterRead != nil {
				in.afterRead()
			}
		}
		return 0, nil
	}
	return r, tr, in
}

// T-U-26: the driver interrupts a pool read inside its statement. The pool then
// opens a new connection in the run. It has wal_autocheckpoint 0. No chunk
// COMMIT and no batch COMMIT moves nBackfill. This includes the batch right
// after the new connection.
func TestTU26ReconnectAfterAnInterruptedReadKeepsTheCheckpointOff(t *testing.T) {
	r, tr, in := interruptRig(t)
	if err := r.retain(); err != nil || in.addErr != nil {
		t.Fatal(err, in.addErr)
	}
	tr.finish()
	if opened := in.connects.Load() - in.before; in.reads == 0 || opened < 1 {
		t.Fatalf("%d reads, %d connections opened after the read: no reconnect", in.reads, opened)
	}
	if in.err == nil || in.took < interruptLimit {
		t.Fatalf("the read took %v with error %v, want an error after at least %v", in.took, in.err, interruptLimit)
	}
	chunk, batch := tr.pages[kindChunk], tr.pages[kindBatch]
	if chunk.n < 2 || batch.n < 1 || chunk.moved != 0 || batch.moved != 0 {
		t.Fatalf("chunk COMMITs %+v, batch COMMITs %+v", chunk, batch)
	}
	for _, v := range in.inside {
		if v != 0 {
			t.Fatalf("wal_autocheckpoint %v inside the chunks, want 0 in each", in.inside)
		}
	}
}

// T-U-26: a failed pragma on a new connection in a run is a database error.
// The new connection comes from an interrupted read. The next use of the pool
// by the writer gets the error and stops the writer. The run ends with that
// error. After the run, the flag is clear: a new connection runs no pragma.
func TestTU26FailedPragmaOnANewConnectionStopsTheWriter(t *testing.T) {
	r, _, in := interruptRig(t)
	var armed atomic.Bool
	hits := 0
	setHook(t, &beforeRunPragma, func() error {
		hits++
		if armed.Load() {
			return errors.New("refused")
		}
		return nil
	})
	in.afterRead = func() { armed.Store(true) }
	err := r.retain()
	wantRule(t, err, writerName, ruleDatabase)
	wantRule(t, r.w.Err(), writerName, ruleDatabase)
	inRun, opened := hits, in.connects.Load()
	r.reconnect()
	v := r.autoCheckpoint()
	if r.w.Healthy() || in.reads == 0 || in.err == nil || v != 1000 || in.connects.Load() == opened || hits != inRun {
		t.Fatalf("healthy %v, %d reads, read error %v, wal_autocheckpoint %d, %d pragma calls (%d in the run), %d connections opened after the run",
			r.w.Healthy(), in.reads, in.err, v, hits, inRun, in.connects.Load()-opened)
	}
}

// T-U-26: the run sets the flag before the set to 0, and clears it before the
// set-back. With the other order, a new connection between the two statements
// gets the wrong value. The flag is clear before and after the run.
func TestTU26FlagIsSetBeforeTheSetToZeroAndClearBeforeTheSetBack(t *testing.T) {
	r := retentionRig(t, 3000, deleteRange(seedTS, math.MaxInt64))
	flag := func() bool { return r.w.db.Driver().(poolDriver).c.inRun.Load() }
	seen := map[string]bool{}
	r.w.beforePragma = func(s string) error {
		if s == autoCheckpointOff || s == autoCheckpointOn {
			seen[s] = flag()
		}
		return nil
	}
	before := flag()
	if err := r.retain(); err != nil {
		t.Fatal(err)
	}
	if on, ok := seen[autoCheckpointOff]; before || flag() || !on || !ok {
		t.Fatalf("flag before the run %v, at the set to 0 %v, after the run %v", before, seen, flag())
	}
	if on, ok := seen[autoCheckpointOn]; on || !ok {
		t.Fatalf("flag at the set-back %v, want clear", seen)
	}
}

// T-U-26: a writer on a pool that sql.Open made has no flag to set. The call
// does nothing and does not panic.
func TestTU26PlainPoolHasNoFlag(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "plain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := &Writer{db: db}
	w.setInRun(true)
	w.setInRun(false)
	if w.newConn() {
		t.Fatal("a pool with no connector has a count of connections")
	}
}

// reconnectStats is the result of a run with a second idle connection open.
type reconnectStats struct {
	chunks, reconnects, passes int
	maxWAL                     int64
	chunkMoved, batchMoved     int
}

// reconnectRun makes a run of 20 chunks or more, of about 300 frames each. A
// second idle connection is open. With reconnect, the pool drops its connection
// before each batch. It samples the WAL file size at each batch and each pass.
func reconnectRun(t *testing.T, reconnect bool) reconnectStats {
	t.Helper()
	var r *rig
	var st reconnectStats
	var addErr error
	step := onCall(deleteRange(seedTS, math.MaxInt64), func(i int, _ *sql.Tx) {
		st.chunks++
		if addErr == nil {
			addErr = r.tryAdd(event.KindRequest, int64(i))
		}
	})
	r, tr := tracedRig(t, 30_000, heavy(step, 1200))
	wal := func() {
		if fi, err := os.Stat(filepath.Join(r.state, "events.db-wal")); err == nil && fi.Size() > st.maxWAL {
			st.maxWAL = fi.Size()
		}
	}
	trace := r.w.beforePragma
	r.w.beforePragma = func(s string) error {
		if s == passiveSQL {
			wal()
		}
		return trace(s)
	}
	other, err := sql.Open("sqlite", filepath.Join(r.state, "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.QueryRow("SELECT count(*) FROM meta").Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	r.w.disk = func() (float64, error) {
		wal()
		if reconnect {
			st.reconnects++
			r.reconnect()
		}
		return 0, nil
	}
	if err := r.retain(); err != nil || addErr != nil {
		t.Fatal(err, addErr)
	}
	tr.finish()
	st.passes = tr.pages[kindPass].n
	st.chunkMoved, st.batchMoved = tr.pages[kindChunk].moved, tr.pages[kindBatch].moved
	return st
}

// T-U-26: the page write count belongs to one connection, so a new connection
// restarts it at 0. A run that reconnects before each batch, with a second idle
// connection open, still runs a pass after each reconnect. No chunk COMMIT and
// no batch COMMIT moves nBackfill. The WAL stays below 2 passFrames frames plus
// one chunk. A run with no reconnect runs a pass only at the frame line.
func TestTU26ReconnectInEachChunkStillRunsThePass(t *testing.T) {
	const frame = 4096 + 24
	const chunk = 1300 * 1024
	limit := int64(2*passFrames*frame + chunk)
	t.Run("reconnect before each batch", func(t *testing.T) {
		st := reconnectRun(t, true)
		t.Logf("%+v, limit %d", st, limit)
		if st.chunks < 20 || st.reconnects < 20 || st.passes < st.reconnects {
			t.Fatalf("%+v: want at least 20 chunks and 1 pass after each reconnect", st)
		}
		if st.chunkMoved != 0 || st.batchMoved != 0 || st.maxWAL >= limit {
			t.Fatalf("%+v: want no page moved in a COMMIT and a WAL below %d bytes", st, limit)
		}
	})
	t.Run("no reconnect", func(t *testing.T) {
		st := reconnectRun(t, false)
		if st.chunks < 20 || st.passes == 0 || st.passes >= st.chunks/2 {
			t.Fatalf("%+v: want a pass only at the frame line", st)
		}
	})
}

// T-U-26: a reader on a second connection holds a snapshot for 101 chunks. The
// run ends and the writer is healthy. After the reader ends, the next run moves
// the held-back frames in a pass or in the end checkpoint. No COMMIT moves
// them.
func TestTU26ReaderHoldsBackFramesAndAPassMovesThem(t *testing.T) {
	var hi atomic.Int64
	hi.Store(seedTS + 100_500)
	step := func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		return deleteRange(seedTS, hi.Load())(ctx, tx, limit)
	}
	r, tr := tracedRig(t, 103_000, step)
	rdb := mustOpen(t, r.root, "events.db")
	defer rdb.Close()
	// The pool of the store begins each transaction with a write lock, so the
	// reader begins its own.
	rc, err := rdb.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := rc.ExecContext(context.Background(), "BEGIN DEFERRED"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := rc.QueryRowContext(context.Background(), "SELECT count(*) FROM event").Scan(&n); err != nil || n != 103_000 {
		t.Fatalf("reader sees %d rows: %v", n, err)
	}
	if err := r.retain(); err != nil || !r.w.Healthy() || tr.pages[kindChunk].n < 100 {
		t.Fatalf("run: %v, healthy %v, %d chunks", err, r.w.Healthy(), tr.pages[kindChunk].n)
	}
	held := tr.readWAL()
	var pageSize int64
	if err := r.db.QueryRow("PRAGMA page_size").Scan(&pageSize); err != nil {
		t.Fatal(err)
	}
	backlog := (held.bytes-32)/(pageSize+24) - int64(held.backfill)
	if _, err := rc.ExecContext(context.Background(), "COMMIT"); err != nil {
		t.Fatal(err)
	}
	tr.pages = [numKinds]pageStat{}
	hi.Store(math.MaxInt64)
	if err := r.w.RunRetention(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr.finish()
	// The backlog moves in a pass or in the end TRUNCATE checkpoint. So the
	// WAL file has 0 bytes after the run.
	fi, err := os.Stat(filepath.Join(r.state, "events.db-wal"))
	if got := tr.pages; got[kindChunk].moved != 0 || got[kindBatch].moved != 0 || backlog < 1000 || err != nil || fi.Size() != 0 {
		t.Fatalf("backlog %d pages; chunk COMMITs %+v, batch COMMITs %+v, WAL %v (%v)", backlog, got[kindChunk], got[kindBatch], fi, err)
	}
}

// T-U-26: a pass that finds the checkpoint lock taken gets a busy result. That
// is no error and not in the busy count. A TRUNCATE checkpoint on a second
// connection waits for a reader and holds the lock. The hook of the pass starts
// it, then it ends the run, so the writer needs no write lock. The hook waits
// until a probe finds the write lock taken. When the blocker does not take the
// lock before the bound, the test fails.
func TestTU26BusyPassIsNotAnErrorAndNotCounted(t *testing.T) {
	r := retentionRig(t, 3000, heavy(deleteRange(seedTS, math.MaxInt64), frameKiB))
	ctx := context.Background()
	conn := func() *sql.Conn {
		db := mustOpen(t, r.root, "events.db")
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(); db.Close() })
		return c
	}
	reader, blocker, probe := conn(), conn(), conn()
	var n int
	if _, err := reader.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
		t.Fatal(err)
	}
	if err := reader.QueryRowContext(ctx, "SELECT count(*) FROM event").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if _, err := probe.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		t.Fatal(err)
	}
	_, cancel := r.launchCancelable(ctx)
	done, started := make(chan error, 1), false
	r.w.beforePragma = func(s string) error {
		if s != "PRAGMA wal_checkpoint(PASSIVE)" || started {
			return nil
		}
		started = true
		go func() {
			_, err := blocker.ExecContext(ctx, "PRAGMA busy_timeout=60000")
			if err == nil {
				_, err = blocker.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
			}
			done <- err
		}()
		// The probe gets no write lock while the TRUNCATE checkpoint waits. The
		// wait has a bound. If a probe gets the lock, or the blocker ends, the
		// pass does not find the lock taken.
		locked := false
		for stop := time.Now().Add(waitFor); !locked && time.Now().Before(stop); time.Sleep(10 * time.Millisecond) {
			if _, err := probe.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				locked = strings.Contains(err.Error(), "SQLITE_BUSY")
				break
			}
			probe.ExecContext(ctx, "ROLLBACK")
		}
		if !locked || len(done) != 0 {
			t.Errorf("the blocker did not hold the lock before the pass: locked %v, blocker ended %v", locked, len(done) != 0)
		}
		cancel()
		return nil
	}
	rq := retentionRequest{reply: make(chan error, 1)}
	r.w.retention <- rq
	wantRule(t, r.reply(rq), writerName, ruleRetention)
	if _, err := reader.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil || r.w.RetentionCheckpointBusy() != 0 || !r.w.Healthy() {
			t.Fatalf("blocker %v, busy count %d, healthy %v", err, r.w.RetentionCheckpointBusy(), r.w.Healthy())
		}
	case <-time.After(waitFor):
		t.Fatal("the blocker did not end after the reader")
	}
}

// settleRig makes a run with a cap step at index 1. Its first step ends after
// 500 rows, so the settle comes next. hold runs on the TRUNCATE statement of
// the settle. It returns the rig and the calls of the cap step.
func settleRig(t *testing.T, hold func(r *rig, cancel context.CancelFunc)) (r *rig, capCalls *int) {
	t.Helper()
	capCalls = new(int)
	r = retentionRig(t, 3000, deleteRange(seedTS, seedTS+500),
		onCall(deleteRange(seedTS+500, math.MaxInt64), func(int, *sql.Tx) { *capCalls++ }))
	_, cancel := r.launchCancelable(context.Background())
	held := false
	r.w.beforePragma = func(s string) error {
		if s == "PRAGMA wal_checkpoint(TRUNCATE)" && !held {
			held = true
			hold(r, cancel)
		}
		return nil
	}
	return r, capCalls
}

// T-U-26: the settle before the cap step is a hold. A ctx that ends, or a queue
// that closes, in the hold ends the run. The cap step does not run.
func TestTU26RunEndsDuringTheSettleBeforeTheCapStep(t *testing.T) {
	holds := map[string]func(r *rig, cancel context.CancelFunc){
		"ctx ends":     func(_ *rig, cancel context.CancelFunc) { cancel() },
		"queue closes": func(r *rig, _ context.CancelFunc) { r.q.Close() },
	}
	for name, hold := range holds {
		t.Run(name, func(t *testing.T) {
			r, capCalls := settleRig(t, hold)
			ctx, stop := context.WithTimeout(withRun(context.Background(), &retentionRun{capAt: 2}), hangBound)
			defer stop()
			wantRule(t, r.w.RunRetention(ctx), writerName, ruleRetention)
			if *capCalls != 0 || r.events() != 2501 || !r.w.Healthy() || r.autoCheckpoint() != 1000 {
				t.Fatalf("%d cap calls, %d rows (want 0, 2501: 2 500 rows and the run event), healthy %v", *capCalls, r.events(), r.w.Healthy())
			}
		})
	}
}

// T-U-26: a ctx that ends inside the pass ends the run before the next chunk.
// The pass comes before the end check.
func TestTU26RunEndsAfterAPassThatEndedTheContext(t *testing.T) {
	var cancel context.CancelFunc
	calls := 0
	r := retentionRig(t, 3000, heavy(onCall(deleteRange(seedTS, math.MaxInt64), func(int, *sql.Tx) { calls++ }), frameKiB))
	_, cancel = r.launchCancelable(context.Background())
	r.w.beforePragma = func(s string) error {
		if s == "PRAGMA wal_checkpoint(PASSIVE)" {
			cancel()
		}
		return nil
	}
	rq := retentionRequest{reply: make(chan error, 1)}
	r.w.retention <- rq
	wantRule(t, r.reply(rq), writerName, ruleRetention)
	if calls != 1 || r.events() != 2000 || !r.w.Healthy() {
		t.Fatalf("%d chunks, %d rows left (want 1, 2000)", calls, r.events())
	}
}

// T-U-26: a pass runs only when the WAL has 1 000 frames or more since the
// last pass. At each check between two chunks, it then always runs. No reader
// holds a snapshot, so a pass copies the frames since the last pass. No
// statement of the writer runs between the read of the count and the pass.
// So the pages of a pass equal the count at its check. The run has 3 passes
// or more, and 3 checks or more below the line. The WAL starts empty. The run
// writes no sensor time key.
func TestTU26PassRunsOnlyAtTheFrameLine(t *testing.T) {
	type check struct {
		frames int
		passed bool
	}
	var checks []check
	var pages []int64
	r, tr := tracedRig(t, 12_000, heavy(deleteRange(seedTS, math.MaxInt64), 1200))
	if _, err := r.db.Exec(checkpointSQL); err != nil {
		t.Fatal(err)
	}
	inner := r.w.beforePragma
	r.w.beforePragma = func(s string) error {
		if s == passiveSQL && len(checks) > 0 {
			checks[len(checks)-1].passed = true
		}
		return inner(s)
	}
	r.w.frameCheck = func(n int) error { checks = append(checks, check{frames: n}); return nil }
	tr.passPages = func(n int64) { pages = append(pages, n) }
	if err := r.retain(); err != nil {
		t.Fatal(err)
	}
	tr.finish()
	var passed, below int
	for _, c := range checks {
		if c.passed != (c.frames >= 1000) {
			t.Fatalf("a check with %d frames: pass %v, want %v; checks %+v", c.frames, c.passed, c.frames >= 1000, checks)
		}
		if c.passed {
			if passed < len(pages) && pages[passed] != int64(c.frames) {
				t.Fatalf("pass %d copied %d pages, the count was %d; pages %v, checks %+v", passed, pages[passed], c.frames, pages, checks)
			}
			passed++
		} else {
			below++
		}
	}
	if passed < 3 || below < 3 || passed != len(pages) {
		t.Fatalf("%d passes, %d checks below the line, %d pass records; checks %+v", passed, below, len(pages), checks)
	}
}

// T-U-26: the frame count starts at 0 after the settle before the cap step. The
// frames of the chunks before the settle are not in the count. The first check
// after the settle is below the line, so no pass runs. Both chunks together are
// at the line or above it. A count that is not reset would run a pass.
func TestTU26FrameCountStartsAtZeroAfterTheSettle(t *testing.T) {
	var checks []int
	passes := 0
	r := retentionRig(t, 2000, heavy(deleteRange(seedTS, seedTS+500), 2400),
		heavy(deleteRange(seedTS+500, math.MaxInt64), 2400))
	r.w.beforePragma = func(s string) error {
		if s == passiveSQL {
			passes++
		}
		return nil
	}
	r.w.frameCheck = func(n int) error { checks = append(checks, n); return nil }
	r.launchCancelable(context.Background())
	ctx, stop := context.WithTimeout(withRun(context.Background(), &retentionRun{capAt: 2}), hangBound)
	defer stop()
	if err := r.w.RunRetention(ctx); err != nil {
		t.Fatal(err)
	}
	if len(checks) != 2 || checks[0] >= 1000 || checks[1] >= 1000 || checks[0]+checks[1] < 1000 {
		t.Fatalf("checks %v: want 2, each below 1 000, with a sum of 1 000 or more", checks)
	}
	if passes != 0 {
		t.Fatalf("%d passes, want 0; checks %v", passes, checks)
	}
}

// T-U-26: a check with exactly 1 000 frames runs the pass. A check with 999
// frames runs no pass. The blob of the step gives each count with the 4 KiB
// pages of the store. The step changes no row. It returns its limit once, so
// one check follows the chunk.
func TestTU26PassRunsAtExactlyTheFrameLine(t *testing.T) {
	cases := []struct {
		kib, frames, passes int
	}{
		{3976, 999, 0},
		{3980, 1000, 1},
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.frames), func(t *testing.T) {
			var checks []int
			passes, calls := 0, 0
			step := func(_ context.Context, _ *sql.Tx, limit int) (int, error) {
				calls++
				if calls == 1 {
					return limit, nil
				}
				return 0, nil
			}
			r := retentionRig(t, 100, heavy(step, c.kib))
			r.w.beforePragma = func(s string) error {
				if s == passiveSQL {
					passes++
				}
				return nil
			}
			r.w.frameCheck = func(n int) error { checks = append(checks, n); return nil }
			if err := r.retain(); err != nil {
				t.Fatal(err)
			}
			if len(checks) != 1 || checks[0] != c.frames || passes != c.passes {
				t.Fatalf("checks %v, %d passes, want one check of %d and %d passes", checks, passes, c.frames, c.passes)
			}
		})
	}
}

// spillStep wraps step. Before the step, the chunk writes rows rows of 3 000
// bytes to a scratch table and writes them again. With many rows, this spills
// the page cache, and SQLite writes some pages to the WAL again.
func spillStep(step retentionStep, rows int) retentionStep {
	return func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		for _, q := range []string{"CREATE TABLE IF NOT EXISTS scratch (b BLOB)", "DELETE FROM scratch"} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return 0, err
			}
		}
		if _, err := tx.ExecContext(ctx, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < ?)
			INSERT INTO scratch SELECT zeroblob(3000) FROM c`, rows); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE scratch SET b = zeroblob(3000)"); err != nil {
			return 0, err
		}
		return step(ctx, tx, limit)
	}
}

// spillRows is the rows of a chunk that spill the cache of the pool connection.
const spillRows = 2600

// T-U-26: a chunk that spills the page cache writes some pages to the WAL
// again. The count of page writes is then above the frames. No COMMIT moves
// nBackfill. Each pass copies at most the count at its check. At least one pass
// copies fewer pages than its count, so the spill happened.
func TestTU26SpilledChunkCountsMoreWritesThanFrames(t *testing.T) {
	type check struct {
		writes int
		passed bool
	}
	var checks []check
	var pages []int64
	r, tr := tracedRig(t, 3000, spillStep(deleteRange(seedTS, math.MaxInt64), spillRows))
	if _, err := r.db.Exec(checkpointSQL); err != nil {
		t.Fatal(err)
	}
	inner := r.w.beforePragma
	r.w.beforePragma = func(s string) error {
		if s == passiveSQL && len(checks) > 0 {
			checks[len(checks)-1].passed = true
		}
		return inner(s)
	}
	r.w.frameCheck = func(n int) error { checks = append(checks, check{writes: n}); return nil }
	tr.passPages = func(n int64) { pages = append(pages, n) }
	if err := r.retain(); err != nil {
		t.Fatal(err)
	}
	tr.finish()
	chunk, batch := tr.pages[kindChunk], tr.pages[kindBatch]
	if chunk.moved != 0 || batch.moved != 0 {
		t.Fatalf("chunk COMMITs %+v, batch COMMITs %+v: a COMMIT moved pages", chunk, batch)
	}
	var passed, fewer int
	for _, c := range checks {
		if !c.passed {
			continue
		}
		if passed >= len(pages) || pages[passed] > int64(c.writes) {
			t.Fatalf("pass %d: pages %v, count %d; checks %+v", passed, pages, c.writes, checks)
		}
		if pages[passed] < int64(c.writes) {
			fewer++
		}
		passed++
	}
	if passed < 2 || passed != len(pages) || fewer < 1 {
		t.Fatalf("%d passes, %d pass records, %d with fewer pages than the count; pages %v, checks %+v", passed, len(pages), fewer, pages, checks)
	}
}

// T-U-26: a failed status call is a database error at each of its four places.
// The places are the restart at the start of the run and the read between two
// chunks. They are also the restart after a pass and the restart after the
// settle. The writer stops, and wal_autocheckpoint is 1 000 after the run.
func TestTU26FailedStatusCallStopsTheWriter(t *testing.T) {
	cases := []struct {
		name string
		hit  func(reset, passed, settled bool) bool
	}{
		{"restart at the start", func(reset, passed, settled bool) bool { return reset && !passed && !settled }},
		{"read between chunks", func(reset, _, _ bool) bool { return !reset }},
		{"restart after a pass", func(reset, passed, _ bool) bool { return reset && passed }},
		{"restart after the settle", func(reset, _, settled bool) bool { return reset && settled }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := retentionRig(t, 3000, heavy(deleteRange(seedTS, seedTS+500), frameKiB),
				heavy(deleteRange(seedTS+500, math.MaxInt64), frameKiB))
			var passed, settled, fired bool
			r.w.beforePragma = func(s string) error {
				passed = passed || s == passiveSQL
				settled = settled || s == checkpointSQL
				return nil
			}
			r.w.statusFault = func(reset bool) error {
				if fired || !c.hit(reset, passed, settled) {
					return nil
				}
				fired = true
				return errors.New("refused")
			}
			r.launchCancelable(context.Background())
			ctx, stop := context.WithTimeout(withRun(context.Background(), &retentionRun{capAt: 2}), hangBound)
			defer stop()
			wantRule(t, r.w.RunRetention(ctx), writerName, ruleDatabase)
			wantRule(t, r.w.Err(), writerName, ruleDatabase)
			if !fired || r.autoCheckpoint() != 1000 {
				t.Fatalf("fault fired %v, wal_autocheckpoint %d, want true and 1000", fired, r.autoCheckpoint())
			}
		})
	}
}

// T-U-26: a failed read of the frame count is a database error. It stops the
// writer, and wal_autocheckpoint is 1 000 after it.
func TestTU26FailedFrameCountStopsTheWriter(t *testing.T) {
	r := retentionRig(t, 3000, deleteRange(seedTS, math.MaxInt64))
	r.w.frameCheck = func(int) error { return errors.New("refused") }
	wantRule(t, r.retain(), writerName, ruleDatabase)
	wantRule(t, r.w.Err(), writerName, ruleDatabase)
	if r.events() != 2000 || r.autoCheckpoint() != 1000 {
		t.Fatalf("%d rows left (want 2000), wal_autocheckpoint %d", r.events(), r.autoCheckpoint())
	}
}

// T-P-13: the host gate is on when the fsync p99 is over 50 ms. It is also on
// when a COMMIT with no page took more than 250 ms. It is off at the line.
func TestTP13HostGateAndP999(t *testing.T) {
	cases := []struct {
		p99    time.Duration
		stalls int
		on     bool
		line   string
	}{
		{20 * time.Millisecond, 0, false, "ret-gate fsync-p99=20.0ms host-stalls=0 state=off"},
		{50 * time.Millisecond, 0, false, "ret-gate fsync-p99=50.0ms host-stalls=0 state=off"},
		{60 * time.Millisecond, 0, true, "ret-gate fsync-p99=60.0ms host-stalls=0 state=on"},
		{20 * time.Millisecond, 2, true, "ret-gate fsync-p99=20.0ms host-stalls=2 state=on"},
	}
	for _, c := range cases {
		if on, line := hostGate(c.p99, c.stalls); on != c.on || line != c.line {
			t.Errorf("gate for p99 %v and %d stalls: %v %q, want %v %q", c.p99, c.stalls, on, line, c.on, c.line)
		}
	}
	rules := []struct {
		on   bool
		d    time.Duration
		want string
	}{
		{false, 250 * time.Millisecond, "ret-rule PASS: longest pass 250.0 ms <= 250 ms"},
		{false, 251 * time.Millisecond, "ret-rule FAIL: longest pass 251.0 ms <= 250 ms"},
		{true, 900 * time.Millisecond, "ret-rule SKIP(host): longest pass 900.0 ms <= 250 ms"},
	}
	for _, c := range rules {
		if got := longestRule(c.on, "pass", c.d); got != c.want {
			t.Errorf("rule line %q, want %q", got, c.want)
		}
	}
	// 1 000 times: 999 of 1 ms and 1 of 40 ms. The p99.9 is the bucket of the
	// 999th time. A bucket gives its upper end.
	var h hist
	for range 999 {
		h.add(time.Millisecond + 400*time.Microsecond)
	}
	h.add(40 * time.Millisecond)
	if got := h.p999(); got != 2*time.Millisecond || h.max != 40*time.Millisecond {
		t.Errorf("p99.9 %v, max %v; want 2ms, 40ms", got, h.max)
	}
	// All times are 7.4 ms. The bucket ends at 8 ms, but the p99.9 is not above
	// the largest time.
	var g hist
	for range 1000 {
		g.add(7*time.Millisecond + 400*time.Microsecond)
	}
	if got := g.p999(); got != 7400*time.Microsecond {
		t.Errorf("p99.9 %v, want 7.4ms, the largest time", got)
	}
}

// T-U-26: a chunk hold ends where a pass starts. The pass is its own hold. The
// hook of the PASSIVE statement waits 300 ms after the trace sees the pass. No
// chunk hold takes that time, and the pass does.
func TestTU26ChunkHoldDoesNotHoldThePass(t *testing.T) {
	r, tr := tracedRig(t, 3000, heavy(deleteRange(seedTS, math.MaxInt64), frameKiB))
	inner := r.w.beforePragma
	r.w.beforePragma = func(s string) error {
		err := inner(s)
		if s == passiveSQL {
			time.Sleep(300 * time.Millisecond)
		}
		return err
	}
	if err := r.retain(); err != nil {
		t.Fatal(err)
	}
	tr.finish()
	if tr.passes.n != 3 || tr.passes.max < 300*time.Millisecond || tr.holds.max >= 300*time.Millisecond {
		t.Fatalf("%d passes, longest pass %v, longest chunk hold %v (want 3, at least 300 ms, below 300 ms)", tr.passes.n, tr.passes.max, tr.holds.max)
	}
}

// T-U-26: the byte count of a WAL has the 32-byte WAL header. Each frame adds a
// 24-byte header and one page. A WAL at the bound is not above it. One byte
// more is above it.
func TestTU26WALBoundCountsHeadersAndIsAboveOnly(t *testing.T) {
	cases := []struct {
		name         string
		frames, page int64
		want         bool
	}{
		{"exactly the bound", 1, walHeldBound - 56, false},
		{"one byte above", 1, walHeldBound - 55, true},
		{"4 KiB pages, last frame below", 16288, 4096, false},
		{"4 KiB pages, first frame above", 16289, 4096, true},
	}
	for _, c := range cases {
		if got := walOverBound(c.frames, c.page); got != c.want {
			t.Errorf("%s: %d frames of %d bytes: %v, want %v", c.name, c.frames, c.page, got, c.want)
		}
	}
}

// T-U-26: the bound of a held reader is the journal_size_limit of the open.
func TestTU26WALBoundEqualsJournalSizeLimit(t *testing.T) {
	r := newRig(t, 4)
	var got int64
	if err := r.db.QueryRow("PRAGMA journal_size_limit").Scan(&got); err != nil || got != walHeldBound || walHeldBound != 64<<20 {
		t.Fatalf("journal_size_limit %d (%v), bound %d; want both 67108864", got, err, int64(walHeldBound))
	}
}

// holdReader starts a read transaction on a second connection. The snapshot
// stays until the returned function ends it.
func holdReader(t *testing.T, r *rig) (release func()) {
	t.Helper()
	ctx := context.Background()
	db := mustOpen(t, r.root, "events.db")
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if _, err := c.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
		t.Fatal(err)
	}
	if err := c.QueryRowContext(ctx, "SELECT count(*) FROM event").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return func() {
		if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
			t.Error(err)
		}
		c.Close()
		db.Close()
	}
}

// T-U-26: a pass that leaves frames to a held reader, with the WAL above
// 64 MiB, ends the run. The end adds 1 to the early-end count and writes the
// run event. It writes one fixed line with no value, and not the generic line.
// After the reader ends, the next run moves the frames, so the
// WAL has only the run event. With no reader, or with a WAL below the bound,
// the run goes on.
func TestTU26HeldReaderEndsTheRunAboveTheWALBound(t *testing.T) {
	cases := []struct {
		name   string
		reader bool
		kib    int
		ends   bool
	}{
		{"reader, WAL above the bound", true, 66 << 10, true},
		{"no reader, WAL above the bound", false, 66 << 10, false},
		{"reader, WAL below the bound", true, frameKiB, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			step := heavy(deleteRange(seedTS, math.MaxInt64), c.kib)
			r := retentionRig(t, 2000, step)
			var buf bytes.Buffer
			s, _ := fakeSchedule(t, r, time.UTC, time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC), slog.New(slog.NewTextHandler(&buf, nil)))
			r.launchCancelable(context.Background())
			release := func() {}
			if c.reader {
				release = holdReader(t, r)
			}
			exec := func() error {
				ctx, cancel := context.WithTimeout(context.Background(), hangBound)
				defer cancel()
				return s.exec(ctx, &retentionRun{}, []retentionStep{step})
			}
			err := exec()
			if !c.ends {
				release()
				if err != nil || s.EarlyEnds() != 0 || buf.Len() != 0 || r.events() != 1 {
					t.Fatalf("run %v, %d early ends, log %q, %d events; want nil, 0, none, 1 (the run event)", err, s.EarlyEnds(), buf.String(), r.events())
				}
				return
			}
			wantRule(t, err, writerName, ruleWALHeld)
			if s.EarlyEnds() != 1 || strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), `msg="retention run ended early: a reader holds the WAL"`) || r.events() != 1001 {
				t.Fatalf("%d early ends, log %q, %d events; want 1, one held-reader line, 1001 (1000 rows and the run event)",
					s.EarlyEnds(), buf.String(), r.events())
			}
			release()
			if err := exec(); err != nil || s.EarlyEnds() != 1 || strings.Count(buf.String(), "\n") != 1 || r.events() != 1 {
				t.Fatalf("next run %v, %d early ends, log %q, %d events; want nil, 1, one line, 1 (the run event; the step deleted the first one)", err, s.EarlyEnds(), buf.String(), r.events())
			}
			if fi, err := os.Stat(filepath.Join(r.state, "events.db-wal")); err != nil || fi.Size() > 1<<20 {
				t.Fatalf("WAL after the next run: %v (%v), want at most 1 MiB (the run event only)", fi, err)
			}
		})
	}
}

// heldRun is a rig whose step writes a 66 MiB blob in each chunk while big is
// true. One chunk then puts the WAL above the bound. The step deletes only the
// seeded rows. log notes each chunk and each PASSIVE pass. onChunk runs in each
// chunk, on the writer goroutine.
type heldRun struct {
	*rig
	big     bool
	log     []string
	onChunk func()
}

func newHeldRun(t *testing.T, rows int) *heldRun {
	t.Helper()
	h := &heldRun{big: true}
	del := deleteRange(seedTS, seedTS+int64(rows))
	blob := heavy(del, 66<<10)
	h.rig = retentionRig(t, rows, func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
		h.log = append(h.log, "chunk")
		if h.onChunk != nil {
			h.onChunk()
		}
		if h.big {
			return blob(ctx, tx, limit)
		}
		return del(ctx, tx, limit)
	})
	h.w.beforePragma = func(s string) error {
		if s == passiveSQL {
			h.log = append(h.log, "pass")
		}
		return nil
	}
	return h
}

// run makes one run with no run record and returns its result.
func (h *heldRun) run() error {
	ctx, cancel := context.WithTimeout(context.Background(), hangBound)
	defer cancel()
	return h.w.RunRetention(ctx)
}

func (h *heldRun) walSize() int64 {
	h.t.Helper()
	fi, err := os.Stat(filepath.Join(h.state, "events.db-wal"))
	if err != nil {
		h.t.Fatal(err)
	}
	return fi.Size()
}

// heldLine is the fixed log line of a run that a held reader ended.
const heldLine = `msg="retention run ended early: a reader holds the WAL"`

// T-U-26: three runs end while the reader holds the WAL. Each run adds 1 to the
// early-end count and writes its own held line. No run writes the generic line.
// The second and the third run start with a pass, end at once and make no
// chunk. They delete no row. They add the pages of their run events only to the
// WAL.
func TestTU26EachHeldEndWritesItsOwnLineAndLaterRunsMakeNoChunk(t *testing.T) {
	h := newHeldRun(t, 3000)
	var buf bytes.Buffer
	s, _ := fakeSchedule(t, h.rig, time.UTC, time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC), slog.New(slog.NewTextHandler(&buf, nil)))
	h.launchCancelable(context.Background())
	release := holdReader(t, h.rig)
	exec := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), hangBound)
		defer cancel()
		return s.exec(ctx, &retentionRun{}, nil)
	}
	wantRule(t, exec(), writerName, ruleWALHeld)
	wal1, rows1 := h.walSize(), h.events()
	wantRule(t, exec(), writerName, ruleWALHeld)
	rows2 := h.events()
	wantRule(t, exec(), writerName, ruleWALHeld)
	wal3, rows3 := h.walSize(), h.events()
	release()
	if s.EarlyEnds() != 3 || strings.Count(buf.String(), heldLine) != 3 || strings.Count(buf.String(), "\n") != 3 {
		t.Fatalf("%d early ends, log %q; want 3 and three held lines only", s.EarlyEnds(), buf.String())
	}
	if want := []string{"chunk", "pass", "pass", "pass"}; !slices.Equal(h.log, want) {
		t.Fatalf("steps %v, want %v: runs 2 and 3 start with a pass and make no chunk", h.log, want)
	}
	if rows2 != rows1+1 || rows3 != rows2+1 || wal3-wal1 > 1<<20 {
		t.Fatalf("rows %d, %d, %d, WAL %d then %d bytes; want 1 more row (the run event) for each run and at most 1 MiB more WAL after run 3", rows1, rows2, rows3, wal1, wal3)
	}
}

// T-U-26: a run that starts after a held end runs one pass before its first
// chunk. A run that starts after any other end runs none. After the reader
// ends, the start pass is not held and the run goes on to its checkpoint.
func TestTU26RunAfterAHeldEndRunsOnePassBeforeItsFirstChunk(t *testing.T) {
	h := newHeldRun(t, 3000)
	h.launchCancelable(context.Background())
	release := holdReader(t, h.rig)
	wantRule(t, h.run(), writerName, ruleWALHeld)
	release()
	h.big, h.log = false, nil
	if err := h.run(); err != nil || len(h.log) < 2 || h.log[0] != "pass" || h.log[1] != "chunk" {
		t.Fatalf("run after the held end: %v, steps %v; want nil and a pass before the first chunk", err, h.log)
	}
	h.log = nil
	if err := h.run(); err != nil || len(h.log) == 0 || h.log[0] != "chunk" {
		t.Fatalf("run after a normal end: %v, steps %v; want nil and the first chunk with no pass before it", err, h.log)
	}
}

// T-U-26: the schedule starts a run at its time after each held end. The
// reader holds the WAL for two runs. Each ends with the held rule, and the
// second makes no chunk. No lock stops the run of the next day. After the
// reader ends, that run ends with no error. The WAL after it has at most 1 MiB.
func TestTU26ScheduleStartsTheNextRunAfterAHeldEnd(t *testing.T) {
	h := newHeldRun(t, 3000)
	var buf bytes.Buffer
	start := time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC)
	setMark(t, h.db, start.Add(-time.Hour))
	s, f := fakeSchedule(t, h.rig, time.UTC, start, slog.New(slog.NewTextHandler(&buf, nil)))
	var errs []error
	s.run = func(ctx context.Context, _ []retentionStep) error {
		err := h.w.runSteps(ctx, nil)
		errs = append(errs, err)
		return err
	}
	h.launchCancelable(context.Background())
	release := holdReader(t, h.rig)
	ctx := context.Background()
	check := func(day, hour, minute, runs int) {
		t.Helper()
		f.advance(time.Date(2026, 6, day, hour, minute, 0, 0, time.UTC).Sub(f.wall()))
		s.check(ctx)
		if len(errs) != runs {
			t.Fatalf("%d runs at 2026-06-%02d %02d:%02d, want %d", len(errs), day, hour, minute, runs)
		}
	}
	s.begin(ctx)
	check(11, 3, 14, 0)
	check(11, 3, 15, 1)
	check(12, 3, 14, 1)
	check(12, 3, 15, 2)
	held := slices.Clone(h.log)
	release()
	h.big = false
	check(13, 3, 15, 3)
	wantRule(t, errs[0], writerName, ruleWALHeld)
	wantRule(t, errs[1], writerName, ruleWALHeld)
	if !slices.Equal(held, []string{"chunk", "pass", "pass"}) || errs[2] != nil || s.EarlyEnds() != 2 || strings.Count(buf.String(), heldLine) != 2 || h.walSize() > 1<<20 {
		t.Fatalf("steps %v, third run %v, %d early ends, log %q, WAL %d bytes", h.log, errs[2], s.EarlyEnds(), buf.String(), h.walSize())
	}
}

// T-U-26: a pass that finds a held reader above the bound ends the run with the
// held rule. This is also true when the same step finds an end condition. The
// held end comes first. Here the queue closes in the chunk.
func TestTU26HeldEndComesBeforeTheEndConditions(t *testing.T) {
	h := newHeldRun(t, 3000)
	var buf bytes.Buffer
	s, _ := fakeSchedule(t, h.rig, time.UTC, time.Date(2026, 6, 10, 10, 0, 0, 0, time.UTC), slog.New(slog.NewTextHandler(&buf, nil)))
	h.onChunk = h.q.Close
	h.launchCancelable(context.Background())
	release := holdReader(t, h.rig)
	ctx, cancel := context.WithTimeout(context.Background(), hangBound)
	defer cancel()
	err := s.exec(ctx, &retentionRun{}, nil)
	release()
	wantRule(t, err, writerName, ruleWALHeld)
	if s.EarlyEnds() != 1 || strings.Count(buf.String(), heldLine) != 1 || strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("%d early ends, log %q; want 1 and one held line", s.EarlyEnds(), buf.String())
	}
}

// T-U-26: a failed start pass is a database error. It stops the writer. The run
// makes no chunk.
func TestTU26FailedStartPassStopsTheWriter(t *testing.T) {
	h := newHeldRun(t, 3000)
	h.launchCancelable(context.Background())
	release := holdReader(t, h.rig)
	defer release()
	wantRule(t, h.run(), writerName, ruleWALHeld)
	h.log = nil
	h.w.beforePragma = func(s string) error {
		if s == passiveSQL {
			h.log = append(h.log, "pass")
			return errors.New("refused")
		}
		return nil
	}
	wantRule(t, h.run(), writerName, ruleDatabase)
	wantRule(t, h.w.Err(), writerName, ruleDatabase)
	if h.w.Healthy() || !slices.Equal(h.log, []string{"pass"}) {
		t.Fatalf("healthy %v, steps %v; want false and one pass with no chunk", h.w.Healthy(), h.log)
	}
}

// T-U-26: a failed set of wal_autocheckpoint to 0 ends the run with the held
// state false, also after a held end. The error stops the writer.
func TestTU26FailedSetToZeroClearsTheHeldState(t *testing.T) {
	h := newHeldRun(t, 3000)
	h.launchCancelable(context.Background())
	release := holdReader(t, h.rig)
	defer release()
	wantRule(t, h.run(), writerName, ruleWALHeld)
	if !h.w.heldEnd {
		t.Fatal("held state false after a held end, want true")
	}
	h.log = nil
	h.w.beforePragma = func(s string) error {
		if s == "PRAGMA wal_autocheckpoint=0" {
			return errors.New("refused")
		}
		return nil
	}
	wantRule(t, h.run(), writerName, ruleDatabase)
	if h.w.heldEnd || h.w.Healthy() || len(h.log) != 0 {
		t.Fatalf("held state %v, healthy %v, steps %v; want false, false and none", h.w.heldEnd, h.w.Healthy(), h.log)
	}
}

// T-U-26: a failed read of the page size is a database error. It stops the
// writer. The read comes after a pass that leaves frames to a held reader.
func TestTU26FailedPageSizeReadStopsTheWriter(t *testing.T) {
	h := newHeldRun(t, 3000)
	reads := 0
	h.w.beforePragma = func(s string) error {
		if s == "PRAGMA page_size" {
			reads++
			return errors.New("refused")
		}
		return nil
	}
	h.launchCancelable(context.Background())
	release := holdReader(t, h.rig)
	err := h.run()
	release()
	wantRule(t, err, writerName, ruleDatabase)
	wantRule(t, h.w.Err(), writerName, ruleDatabase)
	if h.w.Healthy() || reads != 1 {
		t.Fatalf("healthy %v, %d page size reads; want false and 1", h.w.Healthy(), reads)
	}
}
