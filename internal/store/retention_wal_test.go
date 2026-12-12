package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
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
// COMMIT and no batch COMMIT moves nBackfill. A pass copies at most 1 000
// pages. The passes copy pages. Inside a chunk, wal_autocheckpoint is 0.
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
	r, tr = tracedRig(t, 25_000, step)
	if err := r.retain(); err != nil || addErr != nil {
		t.Fatal(err, addErr)
	}
	tr.finish()
	chunk, batch, pass := tr.pages[kindChunk], tr.pages[kindBatch], tr.pages[kindPass]
	if chunk.n < 20 || batch.n < 5 || chunk.moved != 0 || batch.moved != 0 || pass.total == 0 || pass.most > 1000 {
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
// chunk error. The reply comes after the set-back.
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
			gone, calls := make(chan struct{}), 0
			all := deleteRange(seedTS, math.MaxInt64)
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
			r = retentionRig(t, 3000, onCall(deleteRange(seedTS, math.MaxInt64), func(i int, _ *sql.Tx) {
				if i == 0 && c.earlyEnd {
					r.q.Close()
				}
			}))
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

// T-U-26: a reader on a second connection holds a snapshot for 101 chunks. The
// run ends and the writer is healthy. After the reader ends, the next run moves
// the held-back frames in a pass, not in a COMMIT.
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
	if got := tr.pages; got[kindChunk].moved != 0 || got[kindBatch].moved != 0 || got[kindPass].most < backlog || backlog < 1000 {
		t.Fatalf("backlog %d pages; chunk COMMITs %+v, batch COMMITs %+v, passes %+v", backlog, got[kindChunk], got[kindBatch], got[kindPass])
	}
}

// T-U-26: a pass that finds the checkpoint lock taken gets a busy result. That
// is no error and not in the busy count. A TRUNCATE checkpoint on a second
// connection waits for a reader and holds the lock. The hook of the pass starts
// it, then it ends the run, so the writer needs no write lock.
func TestTU26BusyPassIsNotAnErrorAndNotCounted(t *testing.T) {
	r := retentionRig(t, 3000, deleteRange(seedTS, math.MaxInt64))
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
		// The probe gets no write lock while the TRUNCATE checkpoint waits.
		for i := 0; i < 3000; i++ {
			if _, err := probe.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				break
			}
			probe.ExecContext(ctx, "ROLLBACK")
			time.Sleep(10 * time.Millisecond)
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
	if err := <-done; err != nil || r.w.RetentionCheckpointBusy() != 0 || !r.w.Healthy() {
		t.Fatalf("blocker %v, busy count %d, healthy %v", err, r.w.RetentionCheckpointBusy(), r.w.Healthy())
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
	r := retentionRig(t, 3000, onCall(deleteRange(seedTS, math.MaxInt64), func(int, *sql.Tx) { calls++ }))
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
