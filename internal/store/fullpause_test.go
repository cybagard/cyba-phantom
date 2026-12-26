package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	fullText = "store: writer database is full"
	dueLine  = `level=WARN msg="store writer: the sensor time key is due and the disk is full"` + "\n"
)

// realFull returns a driver error with the code SQLITE_FULL. A scratch database
// has its page limit set to its page count. Then a large insert fails.
func realFull(t *testing.T) error {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "full.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	mustExec(t, db, "CREATE TABLE t (b BLOB)")
	var pages int
	if err := db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, fmt.Sprintf("PRAGMA max_page_count=%d", pages))
	_, err = db.Exec("INSERT INTO t VALUES (zeroblob(1000000))")
	if sqliteCode(err) != sqlite3.SQLITE_FULL {
		t.Fatalf("code %d, error %v; want SQLITE_FULL", sqliteCode(err), err)
	}
	return err
}

// fullHook gives the real full-disk error from a commit hook while on is true.
type fullHook struct {
	on  atomic.Bool
	n   atomic.Int64 // the failed commits
	err error
}

func newFullHook(t *testing.T) *fullHook {
	h := &fullHook{err: realFull(t)}
	h.on.Store(true)
	return h
}

func (h *fullHook) commit(*sql.Tx) error {
	if h.on.Load() {
		h.n.Add(1)
		return h.err
	}
	return nil
}

// lockedBuf is a log sink that the writer goroutine and the test share.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// askRow sends one row request to the running writer and returns the reply.
func (r *rig) askRow(size uint64) error {
	r.t.Helper()
	rq := rowRequest{size: size, msg: []byte("note"), reply: make(chan error, 1)}
	r.w.rows <- rq
	return r.reply(retentionRequest{reply: rq.reply})
}

// askRun starts the run in a goroutine of the test and returns its result.
func (r *rig) askRun() error {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), hangBound)
	defer cancel()
	return r.w.RunRetention(ctx)
}

func (r *rig) noMarker() {
	r.t.Helper()
	if _, err := r.root.Lstat(markerName); !errors.Is(err, os.ErrNotExist) {
		r.t.Fatalf("stop marker: %v", err)
	}
}

// T-I-16: the classifier gives the fixed full-disk rule for a real SQLITE_FULL
// error. Any other error gives the rule of a failed write. Neither text has
// driver text.
func TestTI16_ClassifierMapsOnlyFull(t *testing.T) {
	if sqliteFull != sqlite3.SQLITE_FULL {
		t.Fatalf("sqliteFull is %d, the driver has %d", sqliteFull, sqlite3.SQLITE_FULL)
	}
	full := realFull(t)
	if got := dbFail(full); !isFull(got) || got.Error() != fullText {
		t.Fatalf("full error gives %v", got)
	}
	if got := dbFail(fmt.Errorf("wrapped: %w", full)); !isFull(got) {
		t.Fatalf("wrapped full error gives %v", got)
	}
	db, _ := opened(t)
	mustExec(t, db, "CREATE TABLE u (a INTEGER PRIMARY KEY)")
	mustExec(t, db, "INSERT INTO u VALUES (1)")
	_, other := db.Exec("INSERT INTO u VALUES (1)")
	if sqliteCode(other) == 0 || sqliteCode(other) == sqlite3.SQLITE_FULL {
		t.Fatalf("code %d of the other error", sqliteCode(other))
	}
	for _, e := range []error{other, errors.New("no space"), nil} {
		got := dbFail(e)
		if isFull(got) || got.Error() != "store: writer database write failed" {
			t.Fatalf("error %v gives %v", e, got)
		}
	}
}

// T-I-16: in a pause, a checkpoint row request that meets a full disk gets the
// full-disk error. The writer stays healthy and makes no stop marker. The test
// raises the limit. Then the next request works.
func TestTI16_PausedRowRequestIsNoStopOnFull(t *testing.T) {
	r := newRig(t, 8)
	h := newFullHook(t)
	r.w.beforeRowCommit = h.commit
	r.w.paused.Store(true)
	r.start()
	if err := r.askRow(7); err == nil || err.Error() != fullText {
		t.Fatalf("reply %v; want %q", err, fullText)
	}
	if !r.w.Healthy() || r.w.Err() != nil || !r.w.Paused() {
		t.Fatalf("healthy %v, err %v, paused %v", r.w.Healthy(), r.w.Err(), r.w.Paused())
	}
	r.noMarker()
	h.on.Store(false)
	if err := r.askRow(7); err != nil {
		t.Fatalf("reply %v after the limit was raised", err)
	}
	if n := count(t, r.db, "SELECT count(*) FROM checkpoint"); n != 1 || !r.w.Healthy() {
		t.Fatalf("%d rows, healthy %v", n, r.w.Healthy())
	}
}

// T-I-16: out of a pause, the same error stops the writer. In a pause, another
// error stops it too.
func TestTI16_RowRequestStopsOutOfAPauseAndOnOtherErrors(t *testing.T) {
	for _, c := range []struct {
		name   string
		paused bool
		err    func(*testing.T) error
	}{
		{"not paused, full", false, realFull},
		{"paused, other", true, func(*testing.T) error { return errors.New("other") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 8)
			err := c.err(t)
			r.w.beforeRowCommit = func(*sql.Tx) error { return err }
			r.w.paused.Store(c.paused)
			r.start()
			if got := r.askRow(7); got == nil {
				t.Fatal("no error")
			}
			if r.w.Healthy() {
				t.Fatal("the writer did not stop")
			}
		})
	}
}

// T-I-16: in a pause, a retention run that meets a full disk ends early with
// the full-disk error. The writer stays healthy and makes no stop marker. The
// test raises the limit. Then the next run works. Out of a pause, the error
// stops the writer.
func TestTI16_PausedRunIsNoStopOnFull(t *testing.T) {
	r := retentionRig(t, 10, deleteRange(seedTS, math.MaxInt64))
	h := newFullHook(t)
	r.w.beforeCommit = h.commit
	r.w.paused.Store(true)
	r.start()
	if err := r.askRun(); !isFull(err) {
		t.Fatalf("run gave %v", err)
	}
	if !r.w.Healthy() || r.events() != 10 {
		t.Fatalf("healthy %v, %d rows", r.w.Healthy(), r.events())
	}
	r.noMarker()
	h.on.Store(false)
	if err := r.askRun(); err != nil || r.events() != 0 || !r.w.Healthy() {
		t.Fatalf("next run %v, %d rows, healthy %v", err, r.events(), r.w.Healthy())
	}

	o := retentionRig(t, 10, deleteRange(seedTS, math.MaxInt64))
	o.w.beforeCommit = newFullHook(t).commit
	o.start()
	if err := o.askRun(); !isFull(err) || o.w.Healthy() {
		t.Fatalf("not paused: run gave %v, healthy %v", err, o.w.Healthy())
	}
}

// T-I-16: a checkpoint of a run is a producer too. A full disk at the final
// checkpoint, in a pause, ends the run with no stop.
func TestTI16_PausedCheckpointIsNoStopOnFull(t *testing.T) {
	r := retentionRig(t, 10, deleteRange(seedTS, math.MaxInt64))
	full := realFull(t)
	r.w.beforePragma = func(stmt string) error {
		if stmt == checkpointSQL {
			return full
		}
		return nil
	}
	r.w.paused.Store(true)
	r.start()
	if err := r.askRun(); !isFull(err) || !r.w.Healthy() {
		t.Fatalf("run gave %v, healthy %v", err, r.w.Healthy())
	}
	r.noMarker()
}

// fullClock makes a clock rig with a paused writer, a commit hook that gives
// the full-disk error, and a log. A test calls r.start itself.
func fullClock(t *testing.T) (*rig, *fakeSrc, *fullHook, *lockedBuf) {
	r, f := clockRig(t)
	h, buf := newFullHook(t), &lockedBuf{}
	h.on.Store(false)
	r.w.beforeCommit = h.commit
	r.w.log = slog.New(slog.NewTextHandler(buf, nil))
	r.w.paused.Store(true)
	return r, f, h, buf
}

// T-I-16: in a pause, a Snapshot key write that meets a full disk is no stop.
// While the key is due, the writer calls no Check. It tries the write once for
// each minute of boot clock, not at each tick. After a commit, Check runs
// again. The Warn line comes once for each due state.
func TestTI16_FullSnapshotKeyWriteHoldsTheClock(t *testing.T) {
	r, f, h, buf := fullClock(t)
	r.start()
	serve := func(at time.Duration) { r.serveAt(f, at) }
	h.on.Store(true)
	serve(time.Hour) // the hourly key write fails
	if h.n.Load() != 1 || !r.w.Healthy() || strings.Count(buf.String(), dueLine) != 1 {
		t.Fatalf("%d tries, healthy %v, log %q", h.n.Load(), r.w.Healthy(), buf.String())
	}
	walls := f.walls.Load()
	serve(time.Hour + 30*time.Second)
	if h.n.Load() != 1 || f.walls.Load() != walls {
		t.Fatalf("%d tries and %d wall reads after 30 s; want 1 and %d", h.n.Load(), f.walls.Load(), walls)
	}
	serve(time.Hour + 61*time.Second)
	if h.n.Load() != 2 || f.walls.Load() != walls || strings.Count(buf.String(), dueLine) != 1 {
		t.Fatalf("%d tries, %d wall reads, log %q after 61 s; want 2, %d and one line", h.n.Load(), f.walls.Load(), buf.String(), walls)
	}
	r.noMarker()

	h.on.Store(false)
	serve(time.Hour + 2*time.Minute + 2*time.Second)
	if f.walls.Load() <= walls || r.key().BootClock != time.Hour+2*time.Minute+2*time.Second {
		t.Fatalf("%d wall reads, key at %v; want a Check and a new key", f.walls.Load(), r.key().BootClock)
	}
	if strings.Count(buf.String(), dueLine) != 1 {
		t.Fatalf("log %q after the commit", buf.String())
	}

	h.on.Store(true) // a new due state
	serve(2*time.Hour + 5*time.Minute)
	if n := strings.Count(buf.String(), dueLine); n != 2 || !r.w.Healthy() {
		t.Fatalf("%d lines, healthy %v after a second due state", n, r.w.Healthy())
	}
}

// T-I-16: in a pause, a run writes the key before its first chunk. If the disk
// is full, the run ends early. The writer stays healthy.
func TestTI16_FullKeyWriteOfARunEndsTheRunWithNoStop(t *testing.T) {
	r, _, h, _ := fullClock(t)
	h.on.Store(true)
	r.start()
	if err := r.askRun(); !isFull(err) || !r.w.Healthy() {
		t.Fatalf("run gave %v, healthy %v", err, r.w.Healthy())
	}
	h.on.Store(false)
	if err := r.askRun(); err != nil {
		t.Fatalf("next run: %v", err)
	}
}

// T-I-16: out of a pause, a full disk at the hourly key write stops the writer.
func TestTI16_FullSnapshotKeyWriteStopsOutOfAPause(t *testing.T) {
	r, f, h, _ := fullClock(t)
	r.w.paused.Store(false)
	h.on.Store(true)
	r.start()
	f.at(time.Hour)
	r.twoTicks()
	waitUntil(t, "the stop", func() bool { return !r.w.Healthy() })
}

// T-I-16: in a pause, the key write at shutdown that meets a full disk is no
// stop. It has no request, so it only logs. Run returns nil, and the writer
// stays healthy with no stop marker.
func TestTI16_FullShutdownKeyWriteIsNoStopInAPause(t *testing.T) {
	r, _, h, buf := fullClock(t)
	h.on.Store(true)
	stop := r.start()
	r.q.Close()
	if err := stop(); err != nil {
		t.Fatalf("Run gave %v", err)
	}
	if h.n.Load() == 0 || !r.w.Healthy() || r.w.Err() != nil {
		t.Fatalf("%d failed commits, healthy %v, err %v", h.n.Load(), r.w.Healthy(), r.w.Err())
	}
	if n := strings.Count(buf.String(), dueLine); n != 1 {
		t.Fatalf("%d due lines, log %q", n, buf.String())
	}
	r.noMarker()
}

// T-I-16: a run with more than one chunk reads the frame count between two
// chunks. In a pause, a full-disk error of that read ends the run with that
// error. The writer stays healthy and makes no stop marker.
func TestTI16_FullAtThePassCheckBetweenChunksIsNoStopInAPause(t *testing.T) {
	r := retentionRig(t, 1500, deleteRange(seedTS, math.MaxInt64))
	full := realFull(t)
	var checks atomic.Int64
	r.w.frameCheck = func(int) error {
		checks.Add(1)
		return full
	}
	r.w.paused.Store(true)
	r.start()
	if err := r.askRun(); !isFull(err) {
		t.Fatalf("run gave %v", err)
	}
	if checks.Load() != 1 || !r.w.Healthy() || r.w.Err() != nil {
		t.Fatalf("%d checks, healthy %v, err %v", checks.Load(), r.w.Healthy(), r.w.Err())
	}
	r.noMarker()
}

// serveAt sets the boot clock to at and sends three ticks. The writer reads a
// tick only after it has served the one before. So the third tick shows that
// the writer has served the second one.
func (r *rig) serveAt(f *fakeSrc, at time.Duration) {
	r.t.Helper()
	f.at(at)
	r.twoTicks()
	r.fire()
}

// T-I-16: after a failed Snapshot key write, a step of exactly 60 s of boot
// clock does the retry. A step of 59 s does not.
func TestTI16_FullSnapshotKeyRetryComesAtExactlyOneMinute(t *testing.T) {
	r, f, h, _ := fullClock(t)
	h.on.Store(true)
	r.start()
	r.serveAt(f, time.Hour) // the hourly key write fails
	if h.n.Load() != 1 {
		t.Fatalf("%d tries; want 1", h.n.Load())
	}
	r.serveAt(f, time.Hour+59*time.Second)
	if h.n.Load() != 1 {
		t.Fatalf("%d tries after 59 s; want 1", h.n.Load())
	}
	r.serveAt(f, time.Hour+checkEvery)
	if h.n.Load() != 2 || !r.w.Healthy() {
		t.Fatalf("%d tries after 60 s, healthy %v; want 2", h.n.Load(), r.w.Healthy())
	}
}

// fullFS fills the small file system to ENOSPC with the file name. It writes
// blocks of 4 KiB at the end, so the file system has no free block.
func fullFS(t *testing.T, name string) {
	t.Helper()
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, n := range []int{1 << 20, 4 << 10} {
		chunk := make([]byte, n)
		for i := 0; i < 1<<20; i++ {
			if _, err := f.Write(chunk); err != nil {
				break
			}
		}
	}
}

// T-I-16 on a real small file system. The writer pauses. Then the file system
// is full to ENOSPC. A checkpoint row request and a retention run fail with no
// stop and no stop marker. After the space is free, the writer resumes, and a
// row request and a run work. Set PHANTOM_DISKFULL to a directory on a tmpfs of
// at most 256 MiB.
func TestTI16_FullFileSystemRowAndRunDoNotStopThePausedWriter(t *testing.T) {
	state := smallFS(t)
	root, err := os.OpenRoot(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if err := root.Mkdir("tlog", 0o700); err != nil {
		t.Fatal(err)
	}
	db := mustOpen(t, root, "events.db")
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db, "origin"); err != nil {
		t.Fatal(err)
	}
	q, err := event.NewQueue(40, event.NewCounters())
	if err != nil {
		t.Fatal(err)
	}
	app := &testAppender{}
	w := NewWriter(db, q, false, nil, Recovery{State: root, Origin: "origin", Log: &fakeLog{testAppender: app}})
	g, err := OpenDiskGuard(root, "tlog", "events.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	w.SetDiskGuard(g)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	r := &rig{t: t, w: w, db: db, root: root}

	for range 3 {
		e, err := event.NewEvent(nil, event.Input{Kind: event.KindRequest})
		if err != nil || !q.Enqueue(e) {
			t.Fatalf("enqueue: %v", err)
		}
	}
	waitUntil(t, "the first rows", func() bool { return r.rows() == 3 })

	fill := filepath.Join(state, "fill")
	fullFS(t, fill)
	waitUntil(t, "the pause", w.Paused)
	if err := r.askRow(1); !isFull(err) {
		t.Fatalf("row reply %v at ENOSPC", err)
	}
	if err := r.askRun(); !isFull(err) {
		t.Fatalf("run gave %v at ENOSPC", err)
	}
	if !w.Healthy() || w.Err() != nil {
		t.Fatalf("healthy %v, err %v", w.Healthy(), w.Err())
	}
	r.noMarker()

	if err := os.Remove(fill); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the resume", func() bool { return !w.Paused() })
	if err := r.askRow(1); err != nil {
		t.Fatalf("row reply %v after the space is free", err)
	}
	if err := r.askRun(); err != nil || !w.Healthy() {
		t.Fatalf("run gave %v, healthy %v after the space is free", err, w.Healthy())
	}
}

// T-I-16: a check starts a cap run with the default run function. The run
// meets a full disk in a pause and ends early. The writer stays healthy and
// makes no stop marker. The test raises the limit. Then the next cap run works.
func TestTI16_CapRunOfACheckIsNoStopOnFullInAPause(t *testing.T) {
	r := newRig(t, 8)
	capDatasetAt(t, r, rollTDel)
	// The start check of a running writer needs the log to match the leaf rows.
	mustExec(t, r.db, "DELETE FROM event WHERE kind = 'callback'")
	size := truncated(t, r)
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(size*6/10, "events.db"))
	h := newFullHook(t)
	r.w.beforeCommit = h.commit
	r.w.paused.Store(true)
	ctx := context.Background()
	s.begin(ctx)
	r.start()
	oldRows := func() int {
		return count(t, r.db, fmt.Sprintf("SELECT count(*) FROM event WHERE kind = 'request' AND ts < %d", rollTDel.UnixMilli()-99*oneDay.Milliseconds()))
	}
	f.advance(time.Minute)
	s.check(ctx)
	if s.EarlyEnds() != 1 || h.n.Load() == 0 || !r.w.Healthy() || oldRows() == 0 {
		t.Fatalf("%d early ends, %d failed commits, err %v, %d old rows", s.EarlyEnds(), h.n.Load(), r.w.Err(), oldRows())
	}
	r.noMarker()
	h.on.Store(false)
	f.advance(time.Minute)
	s.check(ctx)
	if s.EarlyEnds() != 1 || !r.w.Healthy() || oldRows() != 0 {
		t.Fatalf("%d early ends, healthy %v, %d old rows after the limit was raised", s.EarlyEnds(), r.w.Healthy(), oldRows())
	}
}

// T-I-16: a pause run meets a full disk. It ends early, and the writer stays
// healthy. The pause is not marked done, so the next check starts a pause run
// again. The test raises the limit. Then that run works and marks it done.
func TestTI16_PauseRunIsNoStopOnFullAndStartsAgain(t *testing.T) {
	p := newPauseTrig(t, 1<<40)
	r, s := p.r, p.s
	s.run, s.limit = r.w.runSteps, hangBound
	p.fsUse(p.g.dbFS(), 950, 0)
	p.pause(true)
	h := newFullHook(t)
	r.w.beforeCommit = h.commit
	r.start()
	done := func() bool { return s.pauseRun == r.w.pauseStarts.Load() }
	minutes(s, p.f, 1)
	if s.EarlyEnds() != 1 || h.n.Load() != 1 || !r.w.Healthy() || done() {
		t.Fatalf("%d early ends, %d failed commits, healthy %v, pause done %v", s.EarlyEnds(), h.n.Load(), r.w.Healthy(), done())
	}
	r.noMarker()
	minutes(s, p.f, 1)
	if s.EarlyEnds() != 2 || h.n.Load() != 2 || !r.w.Healthy() {
		t.Fatalf("%d early ends, %d failed commits, healthy %v; want a second pause run", s.EarlyEnds(), h.n.Load(), r.w.Healthy())
	}
	h.on.Store(false)
	minutes(s, p.f, 1)
	if s.EarlyEnds() != 2 || !r.w.Healthy() || !done() {
		t.Fatalf("%d early ends, healthy %v, pause done %v after the limit was raised", s.EarlyEnds(), r.w.Healthy(), done())
	}
}

// jumpCount gives the number of clock_jump rows.
func jumpCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	return count(t, db, "SELECT count(*) FROM clock_jump")
}

// T-I-16: in a pause, a full disk at the key write after a Check with Write is
// no stop. This holds for a grace jump and for a move with no jump. The writer
// calls no Check while the write is pending. It tries the write again once for
// each minute of boot clock, not at each tick. The Warn line comes once for
// each due state. After the commit, a grace jump has one row. The key holds the
// jump, Now gives the new S, and Check runs again.
func TestTI16_FullKeyWriteAfterACheckHoldsTheClock(t *testing.T) {
	for _, c := range []struct {
		name       string
		boot, skew time.Duration
		rows       int
		jump       int64
	}{
		{"grace jump", 2 * time.Minute, 3 * time.Hour, 1, 1},
		{"move with no jump", time.Minute, 11 * time.Minute, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f, h, buf := fullClock(t)
			h.on.Store(true)
			r.start()
			start := f.walls.Load()
			f.skew.Store(c.skew.Milliseconds())
			r.serveAt(f, c.boot) // the Check; its key write fails
			walls := f.walls.Load()
			if walls != start+1 || h.n.Load() != 1 || !r.w.Healthy() || r.w.Err() != nil {
				t.Fatalf("%d wall reads (start %d), %d tries, healthy %v, err %v", walls, start, h.n.Load(), r.w.Healthy(), r.w.Err())
			}
			if st := r.key(); st.Jump.ID != 0 || st.S != wall0 || jumpCount(t, r.db) != 0 {
				t.Fatalf("key %+v and %d rows after the failed write", st, jumpCount(t, r.db))
			}
			if n := strings.Count(buf.String(), dueLine); n != 1 {
				t.Fatalf("%d due lines, log %q", n, buf.String())
			}
			r.noMarker()

			r.serveAt(f, c.boot+30*time.Second)
			if h.n.Load() != 1 || f.walls.Load() != walls {
				t.Fatalf("%d tries and %d wall reads after 30 s; want 1 and %d", h.n.Load(), f.walls.Load(), walls)
			}
			r.serveAt(f, c.boot+checkEvery)
			if h.n.Load() != 2 || f.walls.Load() != walls || !r.w.Healthy() || strings.Count(buf.String(), dueLine) != 1 {
				t.Fatalf("%d tries, %d wall reads, log %q after 60 s", h.n.Load(), f.walls.Load(), buf.String())
			}
			r.noMarker()

			h.on.Store(false)
			bc := c.boot + 2*checkEvery + time.Second
			r.serveAt(f, bc)
			want := wall0 + (c.boot + c.skew).Milliseconds() + (bc - c.boot).Milliseconds()
			st := r.key()
			if jumpCount(t, r.db) != c.rows || st.Jump.ID != c.jump || st.S != want {
				t.Fatalf("%d rows, key %+v; want %d rows, jump %d, S %d", jumpCount(t, r.db), st, c.rows, c.jump, want)
			}
			if s, err := r.w.clk.Now(); err != nil || s != want {
				t.Fatalf("Now %d %v; want %d", s, err, want)
			}
			if f.walls.Load() <= walls {
				t.Fatalf("%d wall reads after the commit; want a Check", f.walls.Load())
			}
			if strings.Count(buf.String(), dueLine) != 1 {
				t.Fatalf("log %q after the commit", buf.String())
			}

			h.on.Store(true) // a new due state
			f.skew.Store((c.skew + 3*time.Hour).Milliseconds())
			r.serveAt(f, c.boot+10*time.Minute)
			if n := strings.Count(buf.String(), dueLine); n != 2 || !r.w.Healthy() {
				t.Fatalf("%d lines, healthy %v after a second due state", n, r.w.Healthy())
			}
		})
	}
}

// T-I-16: after the commit of a pending grace jump, the kept jump is gone. A
// later Snapshot key write, the hourly one, commits with no second row for the
// jump. The writer stays healthy.
func TestTI16_KeyWriteAfterTheCommitOfAPendingGraceJumpHoldsNoJump(t *testing.T) {
	r, f, h, _ := fullClock(t)
	h.on.Store(true)
	r.start()
	f.skew.Store((3 * time.Hour).Milliseconds())
	r.serveAt(f, 2*time.Minute) // the Check; its key write fails
	h.on.Store(false)
	bc := 2*time.Minute + 2*checkEvery + time.Second
	r.serveAt(f, bc) // the retry commits the jump
	if jumpCount(t, r.db) != 1 || r.key().Jump.ID != 1 {
		t.Fatalf("%d rows, key %+v after the retry", jumpCount(t, r.db), r.key())
	}
	later := bc + time.Hour
	r.serveAt(f, later) // the hourly key write
	if !r.w.Healthy() || r.w.Err() != nil || jumpCount(t, r.db) != 1 || r.key().BootClock != later {
		t.Fatalf("healthy %v, err %v, %d rows, key at %v; want a commit at %v with one row", r.w.Healthy(), r.w.Err(), jumpCount(t, r.db), r.key().BootClock, later)
	}
}

// T-I-16: the key write after a Check with Write stops the writer out of a
// pause. It does the same in a pause for an error that is not the full-disk
// error. This holds for the first write and for each retry.
func TestTI16_FullKeyWriteAfterACheckStopsOutOfAPauseAndOnOtherErrors(t *testing.T) {
	const (
		pass = iota
		full
		other
	)
	for _, c := range []struct {
		name                  string
		paused, retryPaused   bool
		first, retry          int
		retryAfterFirstFailed bool
	}{
		{"not paused, full", false, false, full, pass, false},
		{"paused, other", true, true, other, pass, false},
		{"retry out of a pause, full", true, false, full, full, true},
		{"retry in a pause, other", true, true, full, other, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f, _, _ := fullClock(t)
			fullErr := realFull(t)
			var mode atomic.Int32
			mode.Store(int32(c.first))
			r.w.beforeCommit = func(*sql.Tx) error {
				switch mode.Load() {
				case full:
					return fullErr
				case other:
					return errors.New("no commit")
				}
				return nil
			}
			r.w.paused.Store(c.paused)
			r.start()
			f.skew.Store((3 * time.Hour).Milliseconds())
			r.serveAt(f, 2*time.Minute)
			if c.retryAfterFirstFailed {
				if !r.w.Healthy() {
					t.Fatal("the first failed write stopped the writer")
				}
				mode.Store(int32(c.retry))
				r.w.paused.Store(c.retryPaused)
				r.serveAt(f, 2*time.Minute+checkEvery)
			}
			waitUntil(t, "the stop", func() bool { return !r.w.Healthy() })
		})
	}
}

// T-I-16: while a grace jump waits in a pause, a batch with a row before an
// earlier grace jump commits. Its key write holds the clock_jump row of the
// waiting jump. So no commit publishes a jump with no row.
func TestTI16_BatchCommitWhileAGraceJumpWaitsWritesItsRow(t *testing.T) {
	r, f, h, _ := fullClock(t)
	at1 := graceNow(t, r, f, 2*time.Minute, 3*time.Hour)
	h.on.Store(true)
	f.at(4 * time.Minute)
	f.skew.Store((6 * time.Hour).Milliseconds())
	r.w.serveClock() // the second jump; its key write fails
	if !r.w.Healthy() || jumpCount(t, r.db) != 1 || r.key().Jump.ID != 1 {
		t.Fatalf("healthy %v, %d rows, key %+v", r.w.Healthy(), jumpCount(t, r.db), r.key())
	}
	h.on.Store(false)
	r.w.paused.Store(false)
	r.writeOK(evAt(t, event.KindRequest, at1-1))
	st := r.key()
	if jumpCount(t, r.db) != 2 || st.Jump.ID != 2 {
		t.Fatalf("%d rows, key %+v; want 2 rows and the jump 2", jumpCount(t, r.db), st)
	}
	if s, err := r.w.clk.Now(); err != nil || s < st.Jump.At {
		t.Fatalf("Now %d %v; want the new S", s, err)
	}
	if n := count(t, r.db, "SELECT count(*) FROM clock_jump WHERE id = 2 AND at = "+fmt.Sprint(st.Jump.At)); n != 1 {
		t.Fatalf("%d rows for the second jump", n)
	}
	// The batch key published jump 2, so a later row with a time at or after
	// the `at` of jump 1 and before the `at` of jump 2 moves the end of row 2.
	r.writeOK(evAt(t, event.KindRequest, st.Jump.At-1))
	if n := count(t, r.db, "SELECT count(*) FROM clock_jump WHERE id = 2 AND event_to = (SELECT max(id) FROM event)"); n != 1 {
		t.Fatalf("%d rows for the second jump with its end at the last event; ends %s", n, ends(t, r.db))
	}
}

// T-I-16: a grace jump waits in a pause. The key write of a run holds its
// clock_jump row. So does the key write at shutdown.
func TestTI16_RunAndShutdownKeyWriteWhileAGraceJumpWaitsWriteItsRow(t *testing.T) {
	for _, via := range []string{"run", "shutdown"} {
		t.Run(via, func(t *testing.T) {
			r, f, h, _ := fullClock(t)
			h.on.Store(true)
			stop := r.start()
			f.skew.Store((3 * time.Hour).Milliseconds())
			r.serveAt(f, 2*time.Minute)
			if jumpCount(t, r.db) != 0 || !r.w.Healthy() {
				t.Fatalf("%d rows, healthy %v", jumpCount(t, r.db), r.w.Healthy())
			}
			h.on.Store(false)
			if via == "run" {
				if err := r.askRun(); err != nil {
					t.Fatalf("run gave %v", err)
				}
			} else {
				r.q.Close()
				if err := stop(); err != nil {
					t.Fatalf("Run gave %v", err)
				}
			}
			if st := r.key(); jumpCount(t, r.db) != 1 || st.Jump.ID != 1 {
				t.Fatalf("%d rows, key %+v", jumpCount(t, r.db), st)
			}
		})
	}
}

// T-I-16 on a real small file system. The writer pauses at ENOSPC. The key
// write of a grace jump fails with no stop. The writer calls no Check and
// tries the write once for each minute of boot clock. After the space is free,
// the write commits with the clock_jump row. Set PHANTOM_DISKFULL to a
// directory on a tmpfs of at most 256 MiB.
func TestTI16_FullFileSystemGraceJumpKeyWriteDoesNotStopThePausedWriter(t *testing.T) {
	state := smallFS(t)
	root, err := os.OpenRoot(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	if err := root.Mkdir("tlog", 0o700); err != nil {
		t.Fatal(err)
	}
	db := mustOpen(t, root, "events.db")
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db, "origin"); err != nil {
		t.Fatal(err)
	}
	q, err := event.NewQueue(40, event.NewCounters())
	if err != nil {
		t.Fatal(err)
	}
	app := &testAppender{}
	w := NewWriter(db, q, false, nil, Recovery{State: root, Origin: "origin", Log: &fakeLog{testAppender: app}})
	f := &fakeSrc{}
	if err := w.StartClock(f.source()); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDiskGuard(root, "tlog", "events.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	w.SetDiskGuard(g)
	tick := make(chan time.Time)
	w.tick = tick
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	r := &rig{t: t, w: w, db: db, root: root, tick: tick}

	fill := filepath.Join(state, "fill")
	fullFS(t, fill)
	f.skew.Store((3 * time.Hour).Milliseconds())
	before := f.walls.Load()
	r.serveAt(f, 2*time.Minute) // the first tick pauses the writer
	walls := f.walls.Load()
	if !w.Paused() || !w.Healthy() || w.Err() != nil || walls != before+1 {
		t.Fatalf("paused %v, healthy %v, err %v, %d wall reads (before %d)", w.Paused(), w.Healthy(), w.Err(), walls, before)
	}
	if jumpCount(t, db) != 0 {
		t.Fatalf("%d rows at ENOSPC", jumpCount(t, db))
	}
	r.noMarker()
	r.serveAt(f, 2*time.Minute+30*time.Second)
	if f.walls.Load() != walls || !w.Healthy() {
		t.Fatalf("%d wall reads after 30 s; want %d", f.walls.Load(), walls)
	}

	if err := os.Remove(fill); err != nil {
		t.Fatal(err)
	}
	bc := 2*time.Minute + checkEvery
	f.at(bc)
	waitUntil(t, "the commit", func() bool {
		r.fire()
		return jumpCount(t, db) == 1
	})
	st := r.key()
	want := wall0 + (2*time.Minute + 3*time.Hour).Milliseconds() + checkEvery.Milliseconds()
	if st.Jump.ID != 1 || st.S != want || !w.Healthy() || w.Err() != nil {
		t.Fatalf("key %+v, healthy %v, err %v; want the jump 1 and S %d", st, w.Healthy(), w.Err(), want)
	}
	if s, err := w.clk.Now(); err != nil || s != want {
		t.Fatalf("Now %d %v; want %d", s, err, want)
	}
}
