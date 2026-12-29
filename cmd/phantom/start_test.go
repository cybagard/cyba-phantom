package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
	xtlog "golang.org/x/mod/sumdb/tlog"

	"github.com/cybagard/cyba-phantom/internal/config"
	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/safefile"
	"github.com/cybagard/cyba-phantom/internal/session"
	"github.com/cybagard/cyba-phantom/internal/store"
	"github.com/cybagard/cyba-phantom/internal/testutil"
	"github.com/cybagard/cyba-phantom/internal/tlog"
	"github.com/cybagard/cyba-phantom/internal/verify"
)

// shmTmpfsMagic is the filesystem type number of tmpfs in statfs(2). The file
// of requireTmpfs has the same number, but only for Linux.
const shmTmpfsMagic = 0x01021994

// The tests start the store part with realDeps. Most are not about the disk
// guard. The use of the disk of the host must not pause their writer. So the
// test binary has no guard in realDeps. A test of the guard asks for one with
// guarded. A package variable is set before init runs, so realOpenGuard holds
// the guard of production that init removes.
var realOpenGuard = realDeps.openGuard

func init() { realDeps.openGuard = nil }

func guarded(d startDeps) startDeps {
	d.openGuard = realOpenGuard
	return d
}

// opens counts the calls that open the log and the store, and the runs of the
// migration. Its deps method gives the real parts to start.
type opens struct{ log, store, migrate int }

func (o *opens) deps() startDeps {
	d := realDeps
	d.openLog = func(r *os.Root, dir string, report func()) (*tlog.Log, error) {
		o.log++
		return realDeps.openLog(r, dir, report)
	}
	d.openStore = func(r *os.Root, p string, opt store.Options) (*sql.DB, error) {
		o.store++
		return store.Open(r, p, opt)
	}
	d.migrate = func(db *sql.DB, origin string) error { o.migrate++; return store.Migrate(db, origin) }
	return d
}

func testParams(t *testing.T, storePath string) startParams {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil { // The log refuses a state directory with group or other bits.
		t.Fatal(err)
	}
	return startParams{Root: root, StorePath: storePath, TlogDir: "tlog", Origin: "test/origin", Interval: time.Hour, BodyPrefix: true, IPDays: 7, RawDays: 30, EventsDays: 90, MaxBytes: 1 << 30}
}

func launch(t *testing.T, p startParams, d startDeps) (*storePart, *event.Queue) {
	t.Helper()
	return launchLog(t, p, d, slog.New(slog.DiscardHandler))
}

func launchLog(t *testing.T, p startParams, d startDeps, lg *slog.Logger) (*storePart, *event.Queue) {
	t.Helper()
	c := event.NewCounters()
	q, err := event.NewQueue(8, c)
	if err != nil {
		t.Fatal(err)
	}
	s := start(p, q, d, lg)
	t.Cleanup(s.Stop)
	return s, q
}

func put(t *testing.T, q *event.Queue, k event.Kind, n int) {
	t.Helper()
	for range n {
		e, err := event.NewEvent(nil, event.Input{Kind: k})
		if err != nil || !q.Enqueue(e) {
			t.Fatalf("enqueue kind %d: %v", k, err)
		}
	}
}

// refusals are the stores that do not open. One row refuses the path, and one
// has a file that is not a database. One row refuses the schema, and one has
// a wrong auto_vacuum. The last row fails the migration.
var refusals = []struct {
	name, path string
	want       string // the text of the *store.Error in the log
	migrates   int    // the runs of the migration: only a database that opens reaches it
	prep       func(t *testing.T, file string)
}{
	{"refused path", "keys/events.db", "store: store.path must not be a reserved state path", 0, nil},
	{"not a database", "events.db", "store: events.db cannot be opened as a database", 0, func(t *testing.T, file string) {
		if err := os.WriteFile(file, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
			t.Fatal(err)
		}
	}},
	{"refused schema", "events.db", "store: database schema has tables and no schema version", 1, func(t *testing.T, file string) {
		prepDB(t, file, "PRAGMA auto_vacuum = 2; CREATE TABLE other (a)")
	}},
	{"auto_vacuum not 2", "events.db", "store: database schema must use auto_vacuum incremental", 1, func(t *testing.T, file string) {
		prepDB(t, file, "PRAGMA auto_vacuum = 0; CREATE TABLE other (a)")
	}},
	{"failed migration", "events.db", "store: database schema migration failed", 1, func(t *testing.T, file string) {
		// The meta table has no value column, so the read of the schema version
		// fails.
		prepDB(t, file, "PRAGMA auto_vacuum = 2; CREATE TABLE meta (key)")
	}},
}

// prepDB makes the database file and runs stmts in it.
func prepDB(t *testing.T, file, stmts string) {
	t.Helper()
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(stmts); err != nil {
		t.Fatal(err)
	}
	// The store refuses a file with group or other bits.
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestTU18_StoreRefused checks that a store that does not open leaves the
// process running. There is no writer, and the part is not healthy. One call
// opens the log and one call opens the store. The log has the reason. A
// refused schema leaves the database closed (T-U-18).
func TestTU18_StoreRefused(t *testing.T) {
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			p := testParams(t, c.path)
			if c.prep != nil {
				c.prep(t, filepath.Join(p.Root, c.path))
			}
			var o opens
			var db *sql.DB
			d := o.deps()
			migrate := d.migrate
			d.migrate = func(x *sql.DB, origin string) error { db = x; return migrate(x, origin) }
			var buf bytes.Buffer
			s, _ := launchLog(t, p, d, slog.New(slog.NewTextHandler(&buf, nil)))
			if s.Healthy() || s.writer != nil || s.db != nil {
				t.Errorf("healthy %v, writer %v, db %v; want not healthy, no writer, no database", s.Healthy(), s.writer, s.db)
			}
			s.Stop()
			if want := (opens{log: 1, store: 1, migrate: c.migrates}); o != want {
				t.Errorf("opens %+v, want %+v", o, want)
			}
			if out := buf.String(); !strings.Contains(out, "store does not open") || !strings.Contains(out, c.want) {
				t.Errorf("log %q; want \"store does not open\" and %q", out, c.want)
			}
			if db != nil && db.Ping() == nil {
				t.Error("the database is still open after the refusal")
			}
		})
	}
}

// TestTU18_LogRefused checks that a log that does not open gives no store, no
// writer and no key directory. The part is not healthy (T-U-18).
func TestTU18_LogRefused(t *testing.T) {
	var o opens
	d := o.deps()
	d.openLog = func(*os.Root, string, func()) (*tlog.Log, error) { o.log++; return nil, errors.New("refused") }
	p := testParams(t, "events.db")
	s, _ := launch(t, p, d)
	if s.Healthy() || s.TlogHealthy() || s.writer != nil {
		t.Errorf("healthy %v, tlog healthy %v, writer %v; want none", s.Healthy(), s.TlogHealthy(), s.writer)
	}
	if want := (opens{log: 1}); o != want {
		t.Errorf("opens %+v, want %+v", o, want)
	}
	if _, err := os.Stat(filepath.Join(p.Root, "keys")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("keys directory: %v; want it not made", err)
	}
}

// TestTU18_Checkpointer checks that a checkpointer that starts gives
// TlogHealthy. A signer that refuses leaves no checkpointer and no key file,
// and the writer runs. The signer refuses a log with a leaf, no key and no
// signer state (T-U-18).
func TestTU18_Checkpointer(t *testing.T) {
	t.Run("starts", func(t *testing.T) {
		s, _ := launch(t, testParams(t, "events.db"), realDeps)
		if !s.TlogHealthy() || !s.Healthy() {
			t.Errorf("tlog healthy %v, healthy %v; want both", s.TlogHealthy(), s.Healthy())
		}
	})
	t.Run("signer refuses", func(t *testing.T) {
		p := testParams(t, "events.db")
		r, err := os.OpenRoot(p.Root)
		if err != nil {
			t.Fatal(err)
		}
		l, err := tlog.OpenLog(r, p.TlogDir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(tlog.EventHash{1}); err != nil {
			t.Fatal(err)
		}
		l.Close()
		r.Close()
		s, _ := launch(t, p, realDeps)
		if s.cp != nil || s.TlogHealthy() {
			t.Errorf("checkpointer %v, tlog healthy %v; want none", s.cp, s.TlogHealthy())
		}
		// The writer sets Healthy in its own goroutine, so wait for it.
		testutil.WaitFor(t, s.Healthy, 10*time.Second)
		if _, err := os.Stat(filepath.Join(p.Root, "keys/checkpoint.key")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("key file: %v; want it not made", err)
		}
	})
}

// TestTU18_DrainWithoutStore checks that with no store, the drain takes the
// events out of both lanes at its tick. It counts each drop for its lane. The
// tick of the drain is fixed (250 ms), and a test cannot replace it. So the
// test waits for the drops with a limit of 10 s (T-U-18).
func TestTU18_DrainWithoutStore(t *testing.T) {
	s, q := launch(t, testParams(t, "keys/events.db"), realDeps)
	put(t, q, event.KindRequest, 2)
	put(t, q, event.KindCallback, 1)
	want := store.Drops{Bulk: 2, Evidence: 1}
	testutil.WaitFor(t, func() bool { return s.Drops() == want }, 10*time.Second)
	if got := s.Drops(); got != want {
		t.Errorf("drops %+v, want %+v", got, want)
	}
	if b := q.Bytes(); b != (event.Bytes{}) {
		t.Errorf("the lanes hold %+v bytes after the drain", b)
	}
}

// TestTU18_Sink checks that the checkpointer gets the checkpoint row sink and
// never the bare spool. This holds with the writer and with no writer. With the
// writer, the sink call stores the row (T-U-18).
func TestTU18_Sink(t *testing.T) {
	for _, c := range []struct {
		name, path string
		healthy    bool
		missing    uint64
	}{{"writer", "events.db", true, 0}, {"no writer", "keys/events.db", false, 1}} {
		t.Run(c.name, func(t *testing.T) {
			var sink tlog.NoteSink
			var signer note.Signer
			d := realDeps
			d.newCheckpointer = func(l *tlog.Log, sg note.Signer, v note.Verifier, sk tlog.NoteSink, r *os.Root, o string, i time.Duration, lg *slog.Logger) (*tlog.Checkpointer, error) {
				sink, signer = sk, sg
				return tlog.NewCheckpointer(l, sg, v, sk, r, o, i, lg)
			}
			s, _ := launch(t, testParams(t, c.path), d)
			ss, ok := sink.(*store.Sink)
			if !ok {
				t.Fatalf("the checkpointer sink is %T, want *store.Sink", sink)
			}
			if s.Healthy() != c.healthy {
				t.Errorf("healthy = %v, want %v", s.Healthy(), c.healthy)
			}
			msg, err := tlog.SignCheckpoint(signer, 1, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			if err := ss.Add(1, msg); err != nil {
				t.Fatal(err)
			}
			if got := ss.RowMissing(); got != c.missing {
				t.Errorf("RowMissing = %d, want %d", got, c.missing)
			}
			if c.healthy {
				var n int
				if err := s.db.QueryRow("SELECT count(*) FROM checkpoint WHERE tree_size = ?", 1).Scan(&n); err != nil || n != 1 {
					t.Errorf("checkpoint rows of size 1 = %d (%v), want 1", n, err)
				}
			}
		})
	}
}

// TestTU24_WriterSharesDayKey checks the holder of the writer (SEC-35). It is
// the holder that the store part gives out for the bait handler. Each start
// makes its own holder.
func TestTU24_WriterSharesDayKey(t *testing.T) {
	var got []*session.DayKey
	d := realDeps
	d.newWriter = func(db *sql.DB, q *event.Queue, bp bool, lg *slog.Logger, r store.Recovery, dk *session.DayKey) *store.Writer {
		got = append(got, dk)
		return realDeps.newWriter(db, q, bp, lg, r, dk)
	}
	var held []*session.DayKey
	for range 2 {
		s, _ := launch(t, testParams(t, "events.db"), d)
		held = append(held, s.DayKey())
	}
	if len(got) != 2 || got[0] == nil || got[0] != held[0] || got[1] != held[1] || held[0] == held[1] {
		t.Errorf("writer holders %p, store part holders %p", got, held)
	}
	// A store that does not open still has a holder for the bait handler.
	s, _ := launch(t, testParams(t, "keys/events.db"), realDeps)
	if s.DayKey() == nil {
		t.Error("no holder when the store did not open")
	}
}

// TestTU18_OneStart checks that a writer that stopped at its start check leaves
// the part not healthy. After that, the checkpointer runs and the drain ticks
// several times. start opens the log and the store one time each and makes one
// writer (T-U-18).
func TestTU18_OneStart(t *testing.T) {
	p := testParams(t, "events.db")
	p.Interval = 10 * time.Millisecond
	if err := os.WriteFile(filepath.Join(p.Root, "writer.stop"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var o opens
	writers := 0
	d := o.deps()
	d.newWriter = func(db *sql.DB, q *event.Queue, bp bool, lg *slog.Logger, r store.Recovery, dk *session.DayKey) *store.Writer {
		writers++
		return store.NewWriterWithDayKey(db, q, bp, lg, r, dk)
	}
	var runs atomic.Int32
	d.runCheckpointer = func(ctx context.Context, cp *tlog.Checkpointer) { runs.Add(1); cp.Run(ctx) }
	s, q := launch(t, p, d)
	if s.cp == nil || !s.TlogHealthy() {
		t.Errorf("checkpointer started %v, tlog healthy %v; want it to run", s.cp != nil, s.TlogHealthy())
	}
	testutil.WaitFor(t, func() bool { return !s.Healthy() }, 10*time.Second)
	// The stopped writer drops the events of the lanes only at its tick. A new
	// event does not wake it. So each drop that the count shows is one tick of
	// the drain. Wait for three, then check the counts. The checkpointer ticks
	// every 10 ms, so it ticked many times in these three.
	for want := uint64(1); want <= 3; want++ {
		put(t, q, event.KindRequest, 1)
		testutil.WaitFor(t, func() bool { return s.writer.Stats().Dropped.Bulk >= want }, 10*time.Second)
	}
	// Stop waits for the checkpointer goroutine, so runs is final after it.
	s.Stop()
	if want := (opens{log: 1, store: 1, migrate: 1}); o != want || writers != 1 {
		t.Errorf("opens %+v, writers %d; want %+v, 1", o, writers, want)
	}
	if n := runs.Load(); n != 1 {
		t.Errorf("checkpointer runs = %d, want 1", n)
	}
}

// TestTU18_StopOrder checks that Stop ends the checkpointer before it closes
// the queue (T-U-18).
func TestTU18_StopOrder(t *testing.T) {
	exited := make(chan bool, 1)
	c := event.NewCounters()
	q, err := event.NewQueue(8, c)
	if err != nil {
		t.Fatal(err)
	}
	d := realDeps
	d.runCheckpointer = func(ctx context.Context, cp *tlog.Checkpointer) { cp.Run(ctx); exited <- q.Closed() }
	s := start(testParams(t, "events.db"), q, d, slog.New(slog.DiscardHandler))
	if !s.Healthy() {
		t.Fatal("the part is not healthy")
	}
	s.Stop()
	select {
	case closed := <-exited:
		if closed {
			t.Error("the queue closed before the checkpointer ended")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the checkpointer did not end")
	}
}

// TestTU27_StartRunsTheSchedule checks that start runs the schedule with the
// days of the params when a writer runs. With no mark, the run at the start
// writes the mark (T-U-27). The wrapped schedule signals when the start check
// ends. The test then reads the mark one time, with a bounded wait.
func TestTU27_StartRunsTheSchedule(t *testing.T) {
	began := make(chan struct{})
	d := realDeps
	d.schedule = func(w *store.Writer, p startParams, lg *slog.Logger) (func(context.Context), error) {
		sc := store.NewSchedule(w, p.IPDays, p.RawDays, p.EventsDays, lg)
		go func() { <-sc.Began(); close(began) }()
		return sc.Run, nil
	}
	s, _ := launch(t, testParams(t, "events.db"), d)
	select {
	case <-began:
	case <-time.After(netWait):
		t.Fatal("the schedule did not end its start check")
	}
	var v string
	if err := s.db.QueryRow("SELECT value FROM meta WHERE key = 'retention_last'").Scan(&v); err != nil {
		t.Fatalf("the schedule wrote no mark: %v", err)
	}
}

// beganSchedule is the schedule of realDeps with no cap. It closes began
// when the start check of the run ends.
func beganSchedule(began chan struct{}) func(*store.Writer, startParams, *slog.Logger) (func(context.Context), error) {
	return func(w *store.Writer, p startParams, lg *slog.Logger) (func(context.Context), error) {
		sc := store.NewSchedule(w, p.IPDays, p.RawDays, p.EventsDays, lg)
		go func() { <-sc.Began(); close(began) }()
		return sc.Run, nil
	}
}

// TestTS13_FirstStartKeepsTheRunAtStart checks a first start with no cap: no
// key, an empty log and an empty store. The schedule is the store schedule.
// The run at the start writes the retention leaf, and it must not stop the
// new key (T-S-13, SEC-16, T-U-27). So after the run, the key exists, the
// checkpointer runs and the log has the leaf.
func TestTS13_FirstStartKeepsTheRunAtStart(t *testing.T) {
	began := make(chan struct{})
	d := realDeps
	d.schedule = beganSchedule(began)
	p := testParams(t, "events.db")
	s, _ := launch(t, p, d)
	select {
	case <-began:
	case <-time.After(netWait):
		t.Fatal("the schedule did not end its start check")
	}
	if _, err := os.Stat(filepath.Join(p.Root, tlog.VKeyName)); err != nil {
		t.Errorf("public key file: %v; want it made", err)
	}
	if s.cp == nil || !s.TlogHealthy() {
		t.Errorf("checkpointer started %v, tlog healthy %v; want both", s.cp != nil, s.TlogHealthy())
	}
	until(t, "leaf of the run at the start", func() bool {
		size, _ := s.log.Head()
		return size >= 1
	})
}

// TestTU27_RunStartsAfterTheCheckpointer checks the order of the start with no
// timing. The wrapped checkpointer sets a flag. The wrapped run reads the flag
// as its first step. A run that starts before the key check can write a leaf
// before it. Then the key check refuses a new key (T-U-27, T-S-13).
func TestTU27_RunStartsAfterTheCheckpointer(t *testing.T) {
	var made atomic.Bool
	sawFlag := make(chan bool, 1)
	d := realDeps
	d.newCheckpointer = func(l *tlog.Log, sg note.Signer, v note.Verifier, sink tlog.NoteSink,
		r *os.Root, origin string, iv time.Duration, lg *slog.Logger) (*tlog.Checkpointer, error) {
		made.Store(true)
		return tlog.NewCheckpointer(l, sg, v, sink, r, origin, iv, lg)
	}
	d.schedule = func(w *store.Writer, p startParams, lg *slog.Logger) (func(context.Context), error) {
		run, err := realDeps.schedule(w, p, lg)
		return func(ctx context.Context) {
			sawFlag <- made.Load()
			run(ctx)
		}, err
	}
	launch(t, testParams(t, "events.db"), d)
	select {
	case ok := <-sawFlag:
		if !ok {
			t.Error("the run started before the checkpointer")
		}
	case <-time.After(netWait):
		t.Fatal("the run did not start")
	}
}

// TestTU27_RunStartsWithoutCheckpointer checks a checkpointer that does not
// start, as the public key file is not the key of the signer. The run at the
// start still runs and writes its mark (T-U-27, T-U-18). The run does not
// depend on the checkpointer (C8).
func TestTU27_RunStartsWithoutCheckpointer(t *testing.T) {
	p := testParams(t, "events.db")
	savedKey(t, p)
	vpath := filepath.Join(p.Root, tlog.VKeyName)
	if err := os.Remove(vpath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vpath, []byte(otherKey(t, "other/origin")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	began := make(chan struct{})
	d := realDeps
	d.schedule = beganSchedule(began)
	s, _ := launch(t, p, d)
	select {
	case <-began:
	case <-time.After(netWait):
		t.Fatal("the schedule did not end its start check")
	}
	if s.cp != nil {
		t.Error("checkpointer started; want none")
	}
	var v string
	if err := s.db.QueryRow("SELECT value FROM meta WHERE key = 'retention_last'").Scan(&v); err != nil {
		t.Fatalf("the schedule wrote no mark: %v", err)
	}
}

// TestTU27_StartPassesTheScheduleValues checks that start gives the schedule
// the events days, the cap and the store path of the params. The values are not
// the defaults, so a start that passes the raw days or a constant fails
// (T-U-27).
func TestTU27_StartPassesTheScheduleValues(t *testing.T) {
	type got struct {
		days  [3]int
		max   int64
		store string
	}
	ch := make(chan got, 1)
	d := realDeps
	d.schedule = func(_ *store.Writer, p startParams, _ *slog.Logger) (func(context.Context), error) {
		ch <- got{[3]int{p.IPDays, p.RawDays, p.EventsDays}, p.MaxBytes, p.StorePath}
		return func(context.Context) {}, nil
	}
	p := testParams(t, "events.db")
	p.EventsDays, p.MaxBytes = 45, 123456789
	launch(t, p, d)
	select {
	case v := <-ch:
		if v != (got{[3]int{7, 30, 45}, 123456789, "events.db"}) {
			t.Errorf("schedule got %+v, want days [7 30 45], cap 123456789, store events.db", v)
		}
	case <-time.After(netWait):
		t.Fatal("the schedule did not start")
	}
}

// TestTU27_RealScheduleUsesTheEventsDays checks the schedule of realDeps. With
// the days 7, 30 and 45, its run at the start deletes a token of 60 d. It keeps
// a token of 40 d. A schedule with the raw days (30) as the events days deletes
// both tokens. A schedule with a constant 90 keeps both (T-U-27).
func TestTU27_RealScheduleUsesTheEventsDays(t *testing.T) {
	d := realDeps
	d.schedule = nil
	s, _ := launch(t, testParams(t, "events.db"), d)
	now := time.Now()
	for _, age := range []int{60, 40} {
		at := now.Add(-time.Duration(age) * 24 * time.Hour).UnixMilli()
		if _, err := s.db.Exec("INSERT INTO token (token_id, session_id, trap_id, issued_at, first_cb_at) VALUES ('t' || ?, 's', 't', ?, ?)",
			age, at, at); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p := testParams(t, "events.db")
	p.EventsDays = 45
	run, err := realDeps.schedule(s.writer, p, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	go func() { defer close(done); run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	until(t, "mark of the run", func() bool {
		var n int
		return s.db.QueryRow("SELECT count(*) FROM meta WHERE key = 'retention_last'").Scan(&n) == nil && n == 1
	})
	var ids string
	if err := s.db.QueryRow("SELECT coalesce(group_concat(token_id), '') FROM token").Scan(&ids); err != nil || ids != "t40" {
		t.Fatalf("tokens left %q, error %v; want t40", ids, err)
	}
}

// TestTU27_NoScheduleWithoutWriter checks that a store that does not open has
// no schedule (T-U-27).
func TestTU27_NoScheduleWithoutWriter(t *testing.T) {
	d := realDeps
	d.schedule = func(*store.Writer, startParams, *slog.Logger) (func(context.Context), error) {
		t.Error("schedule started")
		return nil, nil
	}
	launch(t, testParams(t, "keys/events.db"), d)
}

// TestTU27_StopEndsTheSchedule checks that Stop cancels the schedule and waits
// for it before it closes the queue. The fake schedule ends after its context
// ends, when the test lets it go. Until then, Stop must not return. After the
// release, the stop ends within the close bound (T-U-27).
func TestTU27_StopEndsTheSchedule(t *testing.T) {
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	ended := make(chan bool, 1)
	q, err := event.NewQueue(8, event.NewCounters())
	if err != nil {
		t.Fatal(err)
	}
	d := realDeps
	d.schedule = func(_ *store.Writer, p startParams, _ *slog.Logger) (func(context.Context), error) {
		if p.IPDays != 7 || p.RawDays != 30 || p.EventsDays != 90 {
			t.Errorf("days %d, %d and %d, want 7, 30 and 90", p.IPDays, p.RawDays, p.EventsDays)
		}
		return func(ctx context.Context) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-release
			ended <- q.Closed()
		}, nil
	}
	s := start(testParams(t, "events.db"), q, d, slog.New(slog.DiscardHandler))
	recv := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(netWait):
			close(release)
			t.Fatal(what)
		}
	}
	recv(started, "the schedule did not start")
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	recv(cancelled, "Stop did not cancel the schedule")
	select {
	case <-stopped:
		t.Error("Stop ended before the schedule ended")
	case <-time.After(closeMargin):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(boundTime + closeMargin):
		t.Fatal("Stop did not end in the close bound")
	}
	select {
	case closed := <-ended:
		if closed {
			t.Error("the queue closed before the schedule ended")
		}
	case <-time.After(netWait):
		t.Fatal("the schedule did not report")
	}
}

// savedKey makes the signer key and the public key file in the state
// directory of p. An earlier start did the same.
func savedKey(t *testing.T, p startParams) {
	t.Helper()
	r, err := os.OpenRoot(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := tlog.LoadOrCreateSigner(r, nil, p.Origin, false, 0); err != nil {
		t.Fatal(err)
	}
}

// otherKey returns the public key text of a new key with the given name.
func otherKey(t *testing.T, name string) string {
	t.Helper()
	_, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	return vkey
}

// TestTU18_VkeyMismatch checks a public key file that is not the key of the
// signer. Start gives an error, and the spool does not open (T-U-18). The
// table has no key with the same name and the same 32-bit key hash as the
// signer. Such a key needs about 2^32 keys, and NewVerifier checks the hash.
// TestTU18_SameKey covers it.
func TestTU18_VkeyMismatch(t *testing.T) {
	for _, c := range []struct {
		name string
		// the new public key text
		vkey func(t *testing.T, p startParams, saved string) string
	}{
		{"other name", func(t *testing.T, p startParams, _ string) string { return otherKey(t, "other/origin") }},
		{"same name, other key", func(t *testing.T, p startParams, _ string) string { return otherKey(t, p.Origin) }},
		{"same key, other name", func(t *testing.T, _ startParams, saved string) string {
			// The text is name+hash+base64(algorithm byte, public key).
			parts := strings.SplitN(strings.TrimSpace(saved), "+", 3)
			if len(parts) != 3 {
				t.Fatalf("public key text has %d parts, want 3", len(parts))
			}
			raw, err := base64.StdEncoding.DecodeString(parts[2])
			if err != nil || len(raw) != 1+ed25519.PublicKeySize {
				t.Fatalf("public key bytes: %d, %v", len(raw), err)
			}
			v, err := note.NewEd25519VerifierKey("other/origin", ed25519.PublicKey(raw[1:]))
			if err != nil {
				t.Fatal(err)
			}
			return v
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := testParams(t, "events.db")
			savedKey(t, p)
			vpath := filepath.Join(p.Root, tlog.VKeyName)
			saved, err := os.ReadFile(vpath)
			if err != nil {
				t.Fatal(err)
			}
			vkey := c.vkey(t, p, string(saved))
			if err := os.Remove(vpath); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(vpath, []byte(vkey+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			checkpointerCalls := 0
			d := realDeps
			d.newCheckpointer = func(*tlog.Log, note.Signer, note.Verifier, tlog.NoteSink, *os.Root, string, time.Duration, *slog.Logger) (*tlog.Checkpointer, error) {
				checkpointerCalls++
				return nil, errors.New("the checkpointer must not start")
			}
			s, _ := launchLog(t, p, d, slog.New(slog.NewTextHandler(&buf, nil)))
			if s.cp != nil || s.TlogHealthy() || checkpointerCalls != 0 {
				t.Errorf("checkpointer started %v, tlog healthy %v, checkpointer calls %d; want none", s.cp != nil, s.TlogHealthy(), checkpointerCalls)
			}
			if !strings.Contains(buf.String(), "checkpointer does not start") {
				t.Errorf("log %q; want \"checkpointer does not start\"", buf.String())
			}
			if _, err := os.Stat(filepath.Join(p.Root, tlog.SpoolDirName)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("spool directory: %v; want it not made", err)
			}
		})
	}
}

// startBadVkey saves a key and moves its public key file to copy.vkey in the
// state directory. prep makes the file at vpath. Then start must return in
// 10 s, start no checkpointer, and log the error text want.
func startBadVkey(t *testing.T, want error, prep func(vpath string) error) {
	t.Helper()
	p := testParams(t, "events.db")
	savedKey(t, p)
	vpath := filepath.Join(p.Root, tlog.VKeyName)
	if err := os.Rename(vpath, filepath.Join(p.Root, "copy.vkey")); err != nil {
		t.Fatal(err)
	}
	if err := prep(vpath); err != nil {
		t.Fatal(err)
	}
	cnt := event.NewCounters()
	q, err := event.NewQueue(8, cnt)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan *storePart, 1)
	var buf bytes.Buffer
	go func() { done <- start(p, q, realDeps, slog.New(slog.NewTextHandler(&buf, nil))) }()
	select {
	case s := <-done:
		t.Cleanup(s.Stop)
		if s.cp != nil {
			t.Error("checkpointer started; want none")
		}
		for _, w := range []string{"checkpointer does not start", want.Error()} {
			if !strings.Contains(buf.String(), w) {
				t.Errorf("log %q; want %q", buf.String(), w)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("start did not return")
	}
}

// TestTU18_VkeyFifo checks a FIFO at the public key file (T-U-18).
func TestTU18_VkeyFifo(t *testing.T) {
	startBadVkey(t, safefile.ErrType, func(v string) error { return syscall.Mkfifo(v, 0o600) })
}

// TestTU18_VkeyRefused checks a public key file that is a directory, a
// symlink to a correct file, or over 1 KiB. Each gives its own error (T-U-18).
func TestTU18_VkeyRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		want error
		prep func(vpath string) error
	}{
		{"directory", safefile.ErrType, func(v string) error { return os.Mkdir(v, 0o700) }},
		{"symlink", safefile.ErrSymlink, func(v string) error { return os.Symlink("../copy.vkey", v) }},
		{"over 1 KiB", safefile.ErrSize, func(v string) error {
			return os.WriteFile(v, bytes.Repeat([]byte("k"), verify.MaxKeyBytes+1), 0o600)
		}},
	} {
		t.Run(c.name, func(t *testing.T) { startBadVkey(t, c.want, c.prep) })
	}
}

// sigtermHelperEnv makes TestTU18_SigtermHelper run. If it is not set, the
// helper skips.
const sigtermHelperEnv = "PHANTOM_TEST_SIGTERM_HELPER"

// sigtermRootEnv gives the helper the state directory that the parent made.
const sigtermRootEnv = "PHANTOM_TEST_SIGTERM_ROOT"

// TestTU18_SigtermDuringStart runs the real serve function in a child process
// with a FIFO at the public key file. A SIGTERM during the start must end the
// child with exit code 0 before the deadline (T-U-18).
func TestTU18_SigtermDuringStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTU18_SigtermHelper$")
	// The child ends with os.Exit, so its cleanup does not run.
	// The parent makes the state directory of the child, so the parent
	// removes it. On Linux it is on a memory filesystem (stateRoot).
	// t.TempDir uses GOTMPDIR before TMPDIR. The test sets both to tmp.
	// So the other files of the child are in tmp, and the parent removes tmp.
	root := stateRoot(t)
	tmp := t.TempDir()
	// The htpasswd file of the child is below the package directory.
	fixtures, err := os.MkdirTemp(pkgDir, "_tmp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(fixtures) })
	cmd.Env = append(os.Environ(), sigtermHelperEnv+"=1", fixtureDirEnv+"="+fixtures, sigtermRootEnv+"="+root, "GOTMPDIR="+tmp, "TMPDIR="+tmp)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v (context %v), output:\n%s", err, ctx.Err(), out)
	}
	// The helper must use the state directory that the parent made. The helper
	// writes the key files there before serve starts. So this check shows only
	// that the helper used the directory.
	if ents, err := os.ReadDir(root); err != nil {
		t.Fatal(err)
	} else if len(ents) == 0 {
		t.Fatal("the child made no file in its state directory")
	}
	// A skipped helper or a pattern with no test also exits 0.
	for _, w := range []string{"checkpointer does not start", safefile.ErrType.Error()} {
		if !strings.Contains(string(out), w) {
			t.Errorf("child output has no %q:\n%s", w, out)
		}
	}
}

// TestTU18_SigtermHelper is the child of TestTU18_SigtermDuringStart. The
// migrate step sends SIGTERM to the process, so the signal comes during start.
func TestTU18_SigtermHelper(t *testing.T) {
	if os.Getenv(sigtermHelperEnv) == "" {
		t.Skip("child of TestTU18_SigtermDuringStart")
	}
	https, plain, ca := openListeners(t)
	cfg := serveCfg(t, https.Addr().String(), plain.Addr().String(), ca)
	p := paramsOf(cfg)
	// The child ends with os.Exit, so its cleanup does not run. The parent
	// made the state directory and removes it.
	p.Root = os.Getenv(sigtermRootEnv)
	if p.Root == "" {
		t.Fatal(sigtermRootEnv + " is not set")
	}
	savedKey(t, p)
	vpath := filepath.Join(p.Root, tlog.VKeyName)
	if err := os.Remove(vpath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(vpath, 0o600); err != nil {
		t.Fatal(err)
	}
	d := realDeps
	d.migrate = func(db *sql.DB, origin string) error {
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Error(err)
		}
		return store.Migrate(db, origin)
	}
	sm := *seamsOf(t)
	sm.serveSetup = func(startParams) (startParams, startDeps) { return p, d }
	os.Exit(serveOn(sm, cfg, content{}, io.Discard, os.Stderr))
}

// rejectingKey has the name and the key hash of a key, and verifies no
// signature.
type rejectingKey struct{ note.Verifier }

func (rejectingKey) Verify(msg, sig []byte) bool { return false }

// otherIdentity wraps a verifier and gives another name or another key hash.
// Verify is the one of the real key, so it accepts the signature.
type otherIdentity struct {
	note.Verifier
	name string
	hash uint32
}

func (o otherIdentity) Name() string    { return o.name }
func (o otherIdentity) KeyHash() uint32 { return o.hash }

// TestTU18_SameKey checks that sameKey accepts the public key of the signer.
// It also checks that sameKey refuses a verifier with the name and the key
// hash of the signer. That verifier does not verify the signature of the
// signer. It refuses a verifier with the name of the signer and another key
// hash. It refuses a verifier with the key hash of the signer and another
// name. Both verifiers accept the signature (T-U-18).
func TestTU18_SameKey(t *testing.T) {
	skey, vkey, err := note.GenerateKey(rand.Reader, "test/origin")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	v, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	if err := sameKey(signer, v); err != nil {
		t.Errorf("the key of the signer: %v", err)
	}
	if err := sameKey(signer, rejectingKey{v}); err == nil {
		t.Error("a verifier with the same name and hash that rejects the signature: no error")
	}
	const want = "public key file does not match the signer"
	for _, c := range []struct {
		name string
		v    note.Verifier
	}{
		{"same name, other hash", otherIdentity{v, signer.Name(), signer.KeyHash() + 1}},
		{"same hash, other name", otherIdentity{v, signer.Name() + "x", signer.KeyHash()}},
	} {
		if err := sameKey(signer, c.v); err == nil || err.Error() != want {
			t.Errorf("%s: error %v, want %q", c.name, err, want)
		}
	}
}

// storeWithCheckpointRow makes the store of p with one checkpoint row, and
// closes it.
func storeWithCheckpointRow(t *testing.T, p startParams) {
	t.Helper()
	storeWithRow(t, p, "INSERT INTO checkpoint (tree_size, root_hash, signed_note, created_at) VALUES (1, zeroblob(32), 'n', 1)")
}

// storeWithEvidenceRow makes the store of p with one event row that has a
// leaf index, and closes it.
func storeWithEvidenceRow(t *testing.T, p startParams) {
	t.Helper()
	storeWithRow(t, p, "INSERT INTO event (ts, kind, hash, leaf_index) VALUES (1, 'callback', zeroblob(32), 0)")
}

// storeWithRow makes the store of p, runs the statement stmt, and closes it.
func storeWithRow(t *testing.T, p startParams, stmt string) {
	t.Helper()
	r, err := os.OpenRoot(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	db, err := store.Open(r, p.StorePath, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.Migrate(db, p.Origin); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(stmt); err != nil {
		t.Fatal(err)
	}
}

// TestTS13_NoKeyOverRows checks a start with keys/, checkpoint.state and tlog/
// removed. A store with a checkpoint row gives no new key, no signer state and
// no checkpointer. A spool with an entry does the same (T-S-13, SEC-16). A
// store with an event row that has a leaf index does the same. A query of
// that row that fails gives no key, and start returns. A store with rows that
// have no leaf index still makes a key. A store that exists and does not open
// also gives no key. A store path that
// cannot be examined gives no key and names that cause. A spool that start
// cannot read does the same. A spool that is a FIFO or a symlink gives no key,
// and start returns. The empty store with no spool entry still makes a key
// (first start).
func TestTS13_NoKeyOverRows(t *testing.T) {
	for _, c := range []struct {
		name       string
		prep       func(t *testing.T, p startParams)
		deps       func(d *startDeps, hookErr *error)
		wantKey    bool   // a first start: the key and the checkpointer
		storePath  string // the store path; empty means events.db
		writerRuns bool   // the writer runs
		opens      bool   // the store opens
		skipAsRoot bool   // the row cannot run as root, so root skips it
		wantLog    string // text that the log must have
		notLog     string // text that the log must not have
	}{
		{name: "checkpoint row", writerRuns: true, prep: storeWithCheckpointRow},
		{name: "store path cannot be examined", storePath: "x/events.db",
			wantLog: "store path cannot be examined", notLog: "is missing but",
			prep: func(t *testing.T, p startParams) {
				// x is a file, so the Lstat of x/events.db gives ENOTDIR.
				if err := os.WriteFile(filepath.Join(p.Root, "x"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "store with a checkpoint row that does not open", prep: func(t *testing.T, p startParams) {
			storeWithCheckpointRow(t, p)
			// The store refuses a file with group or other bits.
			if err := os.Chmod(filepath.Join(p.Root, p.StorePath), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "checkpoint query fails", opens: true,
			deps: func(d *startDeps, hookErr *error) {
				d.migrate = func(db *sql.DB, origin string) error {
					if err := store.Migrate(db, origin); err != nil {
						return err
					}
					_, *hookErr = db.Exec("DROP TABLE checkpoint")
					return *hookErr
				}
			}},
		{name: "evidence row only", prep: storeWithEvidenceRow,
			wantLog: refusalText},
		{name: "evidence row query fails", opens: true, wantLog: "no such table: event",
			// The clock reads the event table before the hook. So the hook
			// drops it later, in the schedule step. The writer can stop
			// after the drop. The row does not depend on it.
			deps: func(d *startDeps, hookErr *error) {
				var db *sql.DB
				newWriter := d.newWriter
				d.newWriter = func(h *sql.DB, q *event.Queue, bp bool, lg *slog.Logger, r store.Recovery, dk *session.DayKey) *store.Writer {
					db = h
					return newWriter(h, q, bp, lg, r, dk)
				}
				d.schedule = func(*store.Writer, startParams, *slog.Logger) (func(context.Context), error) {
					_, *hookErr = db.Exec("DROP TABLE event")
					return nil, nil
				}
			}},
		{name: "spool entry", prep: func(t *testing.T, p startParams) {
			if err := os.Mkdir(filepath.Join(p.Root, tlog.SpoolDirName), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p.Root, tlog.SpoolDirName, "1.note"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "spool is a file", prep: func(t *testing.T, p startParams) {
			if err := os.WriteFile(filepath.Join(p.Root, tlog.SpoolDirName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "spool is a FIFO", prep: func(t *testing.T, p startParams) {
			if err := syscall.Mkfifo(filepath.Join(p.Root, tlog.SpoolDirName), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "spool is a symlink", prep: func(t *testing.T, p startParams) {
			if err := os.Mkdir(filepath.Join(p.Root, "empty"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("empty", filepath.Join(p.Root, tlog.SpoolDirName)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "spool is a dangling symlink", prep: func(t *testing.T, p startParams) {
			if err := os.Symlink("missing", filepath.Join(p.Root, tlog.SpoolDirName)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "spool directory does not open", skipAsRoot: true, prep: func(t *testing.T, p startParams) {
			dir := filepath.Join(p.Root, tlog.SpoolDirName)
			if err := os.Mkdir(dir, 0o000); err != nil {
				t.Fatal(err)
			}
			// The cleanup of the temporary directory needs the mode back.
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
		}},
		{name: "rows with no leaf index only", wantKey: true, prep: func(t *testing.T, p startParams) {
			for _, k := range []string{"request", "refused", "beacon"} {
				storeWithRow(t, p, "INSERT INTO event (ts, kind) VALUES (1, '"+k+"')")
			}
		}},
		{name: "empty store, no spool", wantKey: true},
		{name: "empty store, empty spool directory", wantKey: true, prep: func(t *testing.T, p startParams) {
			if err := os.Mkdir(filepath.Join(p.Root, tlog.SpoolDirName), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.skipAsRoot && os.Geteuid() == 0 {
				t.Skip("root reads a directory with mode 0")
			}
			storePath := c.storePath
			if storePath == "" {
				storePath = "events.db"
			}
			p := testParams(t, storePath)
			if c.prep != nil {
				c.prep(t, p)
			}
			d := realDeps
			var hookErr error
			if c.deps != nil {
				c.deps(&d, &hookErr)
			}
			cnt := event.NewCounters()
			q, err := event.NewQueue(8, cnt)
			if err != nil {
				t.Fatal(err)
			}
			// A FIFO in the spool path must not block start.
			done := make(chan *storePart, 1)
			var buf syncBuf // the retention run also writes the log
			go func() { done <- start(p, q, d, slog.New(slog.NewTextHandler(&buf, nil))) }()
			var s *storePart
			select {
			case s = <-done:
				t.Cleanup(s.Stop)
			case <-time.After(10 * time.Second):
				t.Fatal("start did not return")
			}
			if hookErr != nil {
				t.Fatalf("migrate hook: %v", hookErr)
			}
			if c.opens && s.db == nil {
				t.Error("the store did not open; want it open")
			}
			if c.writerRuns {
				// The writer sets Healthy in its own goroutine, so wait for it.
				testutil.WaitFor(t, s.Healthy, 10*time.Second)
			}
			if c.wantKey {
				if s.cp == nil {
					t.Error("no checkpointer; want a first start to make one")
				}
				if _, err := os.Stat(filepath.Join(p.Root, tlog.VKeyName)); err != nil {
					t.Errorf("public key file: %v; want it made", err)
				}
				return
			}
			if s.cp != nil || s.TlogHealthy() {
				t.Errorf("checkpointer started %v, tlog healthy %v; want none", s.cp != nil, s.TlogHealthy())
			}
			if c.wantLog != "" && !strings.Contains(buf.String(), c.wantLog) {
				t.Errorf("log %q; want %q", buf.String(), c.wantLog)
			}
			if c.notLog != "" && strings.Contains(buf.String(), c.notLog) {
				t.Errorf("log %q; want no %q", buf.String(), c.notLog)
			}
			for _, name := range []string{"keys", "checkpoint.state"} {
				if _, err := os.Stat(filepath.Join(p.Root, name)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s: %v; want it not made", name, err)
				}
			}
		})
	}
}

// refusalText is the rule text of the refusal to make a new key. The state may
// hold an earlier key (SEC-16).
const refusalText = "is missing but the state directory may hold a signed checkpoint, evidence or leaves; no new key is made"

// TestTS13_NoKeyAfterEvidenceWithoutCheckpoint runs a first start with no
// schedule. It signs no checkpoint and writes one callback event. After a
// stop, it removes the key files, the log and the signer state. The second
// start makes no key, no public key file and no checkpointer. Its log has the
// refusal (T-S-13, SEC-16).
func TestTS13_NoKeyAfterEvidenceWithoutCheckpoint(t *testing.T) {
	p := testParams(t, "events.db")
	q, err := event.NewQueue(8, event.NewCounters())
	if err != nil {
		t.Fatal(err)
	}
	// With no schedule, no retention run writes a second evidence row.
	first := realDeps
	first.schedule = func(*store.Writer, startParams, *slog.Logger) (func(context.Context), error) {
		return nil, nil
	}
	s := start(p, q, first, slog.New(slog.DiscardHandler))
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			s.Stop()
		}
	})
	testutil.WaitFor(t, s.Healthy, 10*time.Second)
	put(t, q, event.KindCallback, 1)
	count := func(query string) (n int) {
		if err := s.db.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	testutil.WaitFor(t, func() bool {
		return count("SELECT count(*) FROM event WHERE leaf_index IS NOT NULL") == 1
	}, 10*time.Second)
	if n := count("SELECT count(*) FROM checkpoint"); n != 0 {
		t.Fatalf("%d checkpoint rows after the first start; want 0", n)
	}
	s.Stop()
	stopped = true
	for _, name := range []string{p.TlogDir, "keys", "checkpoint.state", tlog.SpoolDirName} {
		if err := os.RemoveAll(filepath.Join(p.Root, name)); err != nil {
			t.Fatal(err)
		}
	}
	var buf syncBuf
	s2, _ := launchLog(t, p, realDeps, slog.New(slog.NewTextHandler(&buf, nil)))
	if s2.cp != nil {
		t.Error("checkpointer started; want none")
	}
	if !strings.Contains(buf.String(), refusalText) {
		t.Errorf("log %q; want the refusal text", buf.String())
	}
	for _, name := range []string{"keys", tlog.VKeyName, "checkpoint.state"} {
		if _, err := os.Stat(filepath.Join(p.Root, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v; want it not made", name, err)
		}
	}
}

// TestTS13_KeyOnlyRestoreIsAFault runs a first start with no schedule. It
// writes one callback event. After a stop, it removes every entry of the
// state directory except keys/. The second start has the old key and no signer
// state. Its checkpointer has the missing-state fault and its tlog is not
// healthy. The second start gets one event and then many checkpointer ticks
// of a short interval. After them, there is no new key, no signer state, no
// spool note and no checkpoint row (T-S-13, SEC-16).
func TestTS13_KeyOnlyRestoreIsAFault(t *testing.T) {
	p := testParams(t, "events.db")
	q, err := event.NewQueue(8, event.NewCounters())
	if err != nil {
		t.Fatal(err)
	}
	// With no schedule, no retention run writes a second evidence row.
	first := realDeps
	first.schedule = func(*store.Writer, startParams, *slog.Logger) (func(context.Context), error) {
		return nil, nil
	}
	s := start(p, q, first, slog.New(slog.DiscardHandler))
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			s.Stop()
		}
	})
	testutil.WaitFor(t, s.Healthy, 10*time.Second)
	put(t, q, event.KindCallback, 1)
	count := func(sp *storePart, query string) (n int) {
		if err := sp.db.QueryRow(query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	testutil.WaitFor(t, func() bool {
		return count(s, "SELECT count(*) FROM event WHERE leaf_index IS NOT NULL") == 1
	}, 10*time.Second)
	keyPath := filepath.Join(p.Root, "keys", "checkpoint.key")
	statePath := filepath.Join(p.Root, "checkpoint.state")
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("%s: %v; want it made by the first start", statePath, err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	s.Stop()
	stopped = true
	entries, err := os.ReadDir(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "keys" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(p.Root, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	entries, err = os.ReadDir(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "keys" {
		t.Fatalf("state directory entries %v; want only keys", entries)
	}

	p.Interval = 20 * time.Millisecond
	// The second start has no schedule too, so the wait below counts only the
	// callback row.
	s2, q2 := launch(t, p, first)
	if s2.cp == nil {
		t.Fatal("no checkpointer; want one with the missing-state fault")
	}
	if err := s2.cp.Err(); err == nil || !strings.Contains(err.Error(), "the signer state is missing") {
		t.Errorf("checkpointer error %v; want the missing signer state", err)
	}
	if s2.TlogHealthy() {
		t.Error("tlog healthy; want not healthy")
	}
	put(t, q2, event.KindCallback, 1)
	testutil.WaitFor(t, func() bool {
		return count(s2, "SELECT count(*) FROM event WHERE leaf_index IS NOT NULL") == 1
	}, 10*time.Second)
	// The checks below need that nothing happens. That needs many ticks of the
	// checkpointer; the sleep is not a wait for a result.
	time.Sleep(50 * p.Interval)
	if got, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(got, key) {
		t.Errorf("key file read error %v, same bytes %v; want the old key", err, bytes.Equal(got, key))
	}
	if _, err := os.Stat(statePath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("checkpoint.state: %v; want it not made", err)
	}
	if spool, err := os.ReadDir(filepath.Join(p.Root, tlog.SpoolDirName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	} else if len(spool) != 0 {
		t.Errorf("%d spool entries; want none", len(spool))
	}
	if n := count(s2, "SELECT count(*) FROM checkpoint"); n != 0 {
		t.Errorf("%d checkpoint rows; want 0", n)
	}
}

// TestParamsOf checks the values that start takes from the loaded config
// (FR-07, FR-12). It has no spec test ID: it tests the mapping of the config
// values, not the start.
func TestParamsOf(t *testing.T) {
	cfg, err := config.Load(writeFile(t, validBody(t)), []string{"CKPT_TOKEN=" + strings.Repeat("t", 32)})
	if err != nil {
		t.Fatal(err)
	}
	want := startParams{Root: "/var/lib/phantom", StorePath: "events.db", TlogDir: "tlog", Origin: "test/origin", CacheDir: "certs", BundlePath: "bundle/current.cbnd",
		Reserved: []string{"tlog", "certs", "bundle"}, Interval: time.Hour, BodyPrefix: true, IPDays: 7, RawDays: 30, EventsDays: 90, MaxBytes: 10737418240}
	if got := paramsOf(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("params %+v, want %+v", got, want)
	}
	// A non-default value shows that paramsOf reads the events key, not a
	// constant and not the raw days.
	cfg, err = config.Load(writeFile(t, validBody(t)), []string{"CKPT_TOKEN=" + strings.Repeat("t", 32), "PHANTOM_STORE_RETENTION_DAYS_EVENTS=45"})
	if err != nil {
		t.Fatal(err)
	}
	if got := paramsOf(cfg); got.EventsDays != 45 || got.RawDays != 30 {
		t.Errorf("events days %d and raw days %d, want 45 and 30", got.EventsDays, got.RawDays)
	}
	// A non-default cap shows that paramsOf reads store.max_bytes.
	cfg, err = config.Load(writeFile(t, validBody(t)), []string{"CKPT_TOKEN=" + strings.Repeat("t", 32), "PHANTOM_STORE_MAX_BYTES=300000000"})
	if err != nil {
		t.Fatal(err)
	}
	if got := paramsOf(cfg); got.MaxBytes != 300000000 {
		t.Errorf("max bytes %d, want 300000000", got.MaxBytes)
	}
}

// T-I-16: start opens the disk guard and gives it to the writer. The test shows
// the second step: after the guard is closed, the writer reports failed checks.
// A guard that does not open gives one log line with no path. The writer then
// runs with no guard.
func TestTI16_StartOpensTheGuard(t *testing.T) {
	s, _ := launch(t, testParams(t, "events.db"), guarded(realDeps))
	if s.guard == nil {
		t.Fatal("start opened no guard")
	}
	if err := s.guard.Close(); err != nil {
		t.Fatal(err)
	}
	until(t, "failed disk check", func() bool { return s.writer.DiskCheckErrors() > 0 })
	var buf bytes.Buffer
	d := realDeps
	d.openGuard = func(*os.Root, string, string) (*store.DiskGuard, error) { return nil, errors.New("/secret/path") }
	s, _ = launchLog(t, testParams(t, "events.db"), d, slog.New(slog.NewTextHandler(&buf, nil)))
	if s.guard != nil || !s.Healthy() || !strings.Contains(buf.String(), "disk guard does not open") || strings.Contains(buf.String(), "secret") {
		t.Fatalf("guard %v, healthy %v, log %q", s.guard, s.Healthy(), buf.String())
	}
	// The start line says that the guard is not open. The store stays healthy.
	want := "phantom: started — disk guard not open — bundle not healthy"
	if got := startLine(s, &bundlePart{}, false, "", false); got != want {
		t.Errorf("start line %q, want %q", got, want)
	}
	// No suffix without an openGuard function. No suffix without a store.
	s, _ = launch(t, testParams(t, "events.db"), realDeps)
	if got := startLine(s, &bundlePart{}, false, "", false); strings.Contains(got, "disk guard") {
		t.Errorf("start line %q with no openGuard", got)
	}
	d.openStore = func(*os.Root, string, store.Options) (*sql.DB, error) { return nil, errors.New("no store") }
	s, _ = launch(t, testParams(t, "events.db"), d)
	if got := startLine(s, &bundlePart{}, false, "", false); strings.Contains(got, "disk guard") || !strings.Contains(got, "store not healthy") {
		t.Errorf("start line %q with no store", got)
	}
}

// holdRunLog is a log whose root read fails in a call from the start check.
// It waits in a call from Run. So a start check that runs in the Run
// goroutine has no result until the test lets it go.
type holdRunLog struct {
	*tlog.Log
	release chan struct{}
}

func (l *holdRunLog) RootAt(n int64) (xtlog.Hash, error) {
	if strings.Contains(string(debug.Stack()), "(*Writer).Run(") {
		<-l.release
		return l.Log.RootAt(n)
	}
	return xtlog.Hash{}, errors.New("no root")
}

// T-U-30: start runs the start check before it returns, not in the goroutine of
// Run. A check that fails in start is a stopped writer at once. The test holds
// Run in its own check, so a check that only Run runs would not have a result.
func TestTU30_StartRunsTheStartCheckBeforeItReturns(t *testing.T) {
	release := make(chan struct{})
	d := realDeps
	d.newWriter = func(db *sql.DB, q *event.Queue, b bool, lg *slog.Logger, r store.Recovery, dk *session.DayKey) *store.Writer {
		r.Log = &holdRunLog{Log: r.Log.(*tlog.Log), release: release}
		return realDeps.newWriter(db, q, b, lg, r, dk)
	}
	s, _ := launch(t, testParams(t, "events.db"), d)
	t.Cleanup(func() { close(release) })
	if s.Healthy() || s.writer.Err() == nil {
		t.Errorf("healthy %v, writer error %v; want a stopped writer when start returns", s.Healthy(), s.writer.Err())
	}
}

// T-U-30: with writer.stop present, the store part is not healthy as soon as
// start returns. The start check has run: no wait, no poll. The marker stays.
func TestTU30_StartSettledWithStopMarker(t *testing.T) {
	p := testParams(t, "events.db")
	startAndStop(t, p)
	mustOK(t, os.WriteFile(filepath.Join(p.Root, "writer.stop"), nil, 0o600))
	s, _ := launch(t, p, realDeps)
	if s.Healthy() || !errors.Is(s.writer.Err(), store.ErrStopMarker) {
		t.Errorf("healthy %v, writer error %v; want a stop with the marker rule", s.Healthy(), s.writer.Err())
	}
	if got := startLine(s, &bundlePart{}, false, "", false); !strings.Contains(got, "store not healthy") {
		t.Errorf("start line %q", got)
	}
}

// T-I-16: start gives the store path to the guard. The test checks the name
// that the guard gets. It checks a guard that is not nil and a cap with no
// error. A measure of the guard then gives no error.
func TestTI16_StartGivesTheStorePathToTheGuard(t *testing.T) {
	p := testParams(t, "db/events.db")
	if err := os.Mkdir(filepath.Join(p.Root, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	var got string
	d := guarded(realDeps)
	open := d.openGuard
	d.openGuard = func(r *os.Root, tlogDir, dbRel string) (*store.DiskGuard, error) {
		got = dbRel
		return open(r, tlogDir, dbRel)
	}
	s, _ := launch(t, p, d)
	if got != "db/events.db" || s.guard == nil || s.capErr != nil {
		t.Fatalf("store path %q, guard %v, cap error %v", got, s.guard, s.capErr)
	}
	if _, err := s.guard.Use(); err != nil {
		t.Fatal(err)
	}
}

// T-I-16 through the started store part, on a real small file system. At 92 %
// use the store part is not healthy. The offers to the queue return. After the
// fill file is gone, the store part is healthy again. Set PHANTOM_DISKFULL to
// a directory on a tmpfs of at most 256 MiB. Else the test skips. The test of
// the writer in internal/store shows the rows, the drops and the stop marker.
func TestTI16_StorePartNotHealthyOnAFullFileSystem(t *testing.T) {
	dir := os.Getenv("PHANTOM_DISKFULL")
	if dir == "" {
		t.Skip("PHANTOM_DISKFULL is not set: it names a directory on a small tmpfs")
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		t.Fatal(err)
	}
	if size := uint64(st.Bsize) * uint64(st.Blocks); size > 256<<20 {
		t.Skipf("PHANTOM_DISKFULL is on a file system of %d MiB: the limit is 256 MiB", size>>20)
	}
	p := testParams(t, "events.db")
	p.Root = filepath.Join(dir, "phantom-diskfull-"+filepath.Base(p.Root))
	if err := os.Mkdir(p.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(p.Root) })
	s, q := launch(t, p, guarded(realDeps))
	if !s.Healthy() {
		t.Fatal("not healthy at the start")
	}
	fill := filepath.Join(p.Root, "fill")
	f, err := os.Create(fill)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	chunk := make([]byte, 256<<10)
	var u float64
	for i := 0; i < 1100; i++ {
		if u, err = s.guard.Use(); err != nil {
			t.Fatal(err)
		}
		if u >= 0.92 {
			break
		}
		if _, err := f.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if u < 0.92 {
		t.Fatalf("the fill reached a use of %v, not 0.92", u)
	}
	until(t, "not healthy", func() bool { return !s.Healthy() })
	// An offer never waits for the writer, so the request path serves.
	begin := time.Now()
	put(t, q, event.KindRequest, 3)
	if d := time.Since(begin); d > time.Second {
		t.Fatalf("3 offers took %v while the writer paused", d)
	}
	until(t, "the drops", func() bool { return s.writer.Stats().Dropped.Bulk == 3 })
	// An open file keeps its blocks, so close it before the remove.
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(fill); err != nil {
		t.Fatal(err)
	}
	until(t, "healthy again", s.Healthy)
}

// T-I-16 through a started sensor, with a real decoy request. The state
// directory is on a small tmpfs and the writer has the real disk guard. At 92 %
// use the writer pauses. A request for /page still gets status 200 and the
// page of the bait handler. Its event is dropped and counted, the event table
// gets no row for it, and there is no stop marker. After the fill file is gone,
// the writer resumes and the next request has a row. Set PHANTOM_DISKFULL to
// run it. The test fills /dev/shm, where startBait puts the state directory,
// whatever PHANTOM_DISKFULL names. It skips when /dev/shm is not a tmpfs or is
// larger than 256 MiB.
func TestTI16_DecoyServesWhilePaused(t *testing.T) {
	if os.Getenv("PHANTOM_DISKFULL") == "" {
		t.Skip("PHANTOM_DISKFULL is not set: the test fills a small tmpfs")
	}
	old := realDeps
	t.Cleanup(func() { realDeps = old })
	var kept atomic.Pointer[store.Writer]
	realDeps.openGuard = realOpenGuard
	realDeps.newWriter = func(db *sql.DB, q *event.Queue, bp bool, lg *slog.Logger, r store.Recovery, dk *session.DayKey) *store.Writer {
		w := old.newWriter(db, q, bp, lg, r, dk)
		kept.Store(w)
		return w
	}
	// startBait puts the state directory on /dev/shm. Fill only a small tmpfs.
	var st syscall.Statfs_t
	if runtime.GOOS != "linux" {
		t.Skip("the test fills /dev/shm, a tmpfs of Linux")
	}
	if err := syscall.Statfs("/dev/shm", &st); err != nil {
		t.Skipf("cannot read /dev/shm: %v", err)
	}
	if int64(st.Type) != shmTmpfsMagic {
		t.Skip("/dev/shm is not a tmpfs")
	}
	if size := uint64(st.Bsize) * uint64(st.Blocks); size > 256<<20 {
		t.Skipf("/dev/shm is a file system of %d MiB: the limit is 256 MiB", size>>20)
	}
	s := startBait(t, baitOpt{bundle: true})
	w := kept.Load()
	if w == nil {
		t.Fatal("start made no writer")
	}
	rows := func() int {
		db, err := sql.Open("sqlite", "file:"+filepath.Join(s.p.Root, s.p.StorePath)+"?mode=ro")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM event WHERE kind = 'request' AND vhost = ? AND path = '/page'", decoyName).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The probe request of the start has its row. So no event of the start
	// waits in the queue or in a batch. Its drop cannot count as the drop of
	// the request below.
	until(t, "the row of the start probe", func() bool { return rows() == 1 })
	fill := filepath.Join(s.p.Root, "fill")
	f, err := os.Create(fill)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	chunk := make([]byte, 256<<10)
	var use float64
	for i := 0; i < 1100 && use < 0.92; i++ {
		if _, err := f.Write(chunk); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Statfs(s.p.Root, &st); err != nil {
			t.Fatal(err)
		}
		use = 1 - float64(st.Bavail)/float64(st.Blocks)
	}
	if use < 0.92 {
		t.Fatalf("the fill reached a use of %v, not 0.92", use)
	}
	until(t, "paused writer", w.Paused)
	// The flush that sets the pause counts the drops of its batch after it sets
	// the pause.
	// Read the baseline when the count has not changed for more than 2 ticks
	// of the writer (250 ms each).
	const settle = 3 * 250 * time.Millisecond
	dropped, since := w.Stats().Dropped.Bulk, time.Now()
	for time.Since(since) <= settle {
		if now := w.Stats().Dropped.Bulk; now != dropped {
			dropped, since = now, time.Now()
		}
		time.Sleep(10 * time.Millisecond)
	}
	before := rows()
	page := fetch(t, s.https, decoyName, "/page", "")
	if page.status != 200 || !strings.Contains(page.body, "<h1>page</h1>") || !strings.Contains(page.body, "bait note") {
		t.Errorf("/page while paused: status %d, body %q; want 200 and the bait page", page.status, page.body)
	}
	until(t, "the drop of the request", func() bool { return w.Stats().Dropped.Bulk == dropped+1 })
	// No other event counts later, and the writer wrote no row.
	time.Sleep(settle)
	if got := w.Stats().Dropped.Bulk; got != dropped+1 {
		t.Errorf("bulk drops after the request: %d, want %d", got, dropped+1)
	}
	if got := rows(); got != before {
		t.Errorf("/page rows while paused: %d, want %d", got, before)
	}
	if _, err := os.Lstat(filepath.Join(s.p.Root, "writer.stop")); !errors.Is(err, fs.ErrNotExist) || !w.Healthy() {
		t.Errorf("stop marker: %v, healthy %v; want none and true", err, w.Healthy())
	}
	// An open file keeps its blocks, so close it before the remove.
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(fill); err != nil {
		t.Fatal(err)
	}
	until(t, "resumed writer", func() bool { return !w.Paused() })
	if r := fetch(t, s.https, decoyName, "/page", ""); r.status != 200 {
		t.Errorf("/page after the resume: status %d, want 200", r.status)
	}
	until(t, "the row of the request", func() bool { return rows() == before+1 })
	s.stop(t)
}

// lockDir makes an empty state directory with mode 0700 and opens a root on it.
func lockDir(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, dir
}

// listing gives the name, mode and size of each entry of dir.
func listing(t *testing.T, dir string) string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range es {
		fi, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(e.Name() + " " + fi.Mode().String() + " " + strconv.FormatInt(fi.Size(), 10) + "\n")
	}
	return b.String()
}

// settleGC runs the collector three times and waits for the finalizers and
// cleanups that it queued. Then an unreachable file has closed.
func settleGC(t *testing.T) {
	t.Helper()
	for range 3 {
		fin, clean := make(chan struct{}), make(chan struct{})
		func() {
			a, b := new([64]byte), new([64]byte)
			runtime.SetFinalizer(a, func(*[64]byte) { close(fin) })
			runtime.AddCleanup(b, func(struct{}) { close(clean) }, struct{}{})
		}()
		runtime.GC()
		for _, c := range []chan struct{}{fin, clean} {
			select {
			case <-c:
			case <-time.After(10 * time.Second):
				t.Fatal("the collector did not run a finalizer")
			}
		}
	}
}

// tryLock calls lockStore. It fails the test when the call does not return,
// which is the case for a lock call that waits.
func tryLock(t *testing.T, root *os.Root, release func()) (*storeLock, error) {
	t.Helper()
	type res struct {
		f   *storeLock
		err error
	}
	ch := make(chan res, 1)
	go func() { f, err := lockStore(root); ch <- res{f, err} }()
	select {
	case r := <-ch:
		return r.f, r.err
	case <-time.After(10 * time.Second):
		release() // the held lock goes, so the call can end
		t.Fatal("lockStore waits for the lock")
		return nil, nil
	}
}

// T-U-30: the helper takes a free lock, and gives the sensor runs error while
// another holder has it. The lock is free again after the holder closes.
func TestTU30_LockStore(t *testing.T) {
	root, dir := lockDir(t)
	f1, err := lockStore(root)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dir, lockName))
	if err != nil || fi.Mode() != 0o600 {
		t.Errorf("new lock file: %v, %v; want mode 0600", fi, err)
	}
	f2, err := tryLock(t, root, func() { f1.Close() })
	if f2 != nil || !errors.Is(err, errSensorRuns) {
		t.Fatalf("second lock = %v, %v; want %v", f2, err, errSensorRuns)
	}
	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}
	f3, err := lockStore(root)
	if err != nil {
		t.Fatalf("lock after the holder closed: %v", err)
	}
	f3.Close()
}

// T-U-30: the lock stays held while the part lives, also after the collector
// ran. The file is in a field, so the collector does not close it.
func TestTU30_LockSurvivesCollector(t *testing.T) {
	p := testParams(t, "events.db")
	s, _ := launch(t, p, realDeps)
	settleGC(t)
	root, err := os.OpenRoot(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if f, err := tryLock(t, root, func() {}); f != nil || !errors.Is(err, errSensorRuns) {
		t.Errorf("lock after the collector = %v, %v; want %v", f, err, errSensorRuns)
	}
	runtime.KeepAlive(s)
}

// T-U-30: the lock call uses a non-blocking exclusive lock, and repeats after
// EINTR. Another error is an error, and the file closes.
func TestTU30_LockCall(t *testing.T) {
	root, _ := lockDir(t)
	orig := flockFn
	t.Cleanup(func() { flockFn = orig })
	calls := 0
	flockFn = func(fd, how int) error {
		calls++
		if how != syscall.LOCK_EX|syscall.LOCK_NB {
			t.Errorf("lock mode %d, want LOCK_EX|LOCK_NB", how)
		}
		if calls < 3 {
			return syscall.EINTR
		}
		return orig(fd, how)
	}
	// The directory takes 3 calls, and the lock file takes 1.
	f, err := lockStore(root)
	if err != nil || calls != 4 {
		t.Fatalf("lockStore = %v after %d calls; want success after 4", err, calls)
	}
	f.Close()
	flockFn = func(int, int) error { return syscall.EBADF }
	g, err := lockStore(root)
	if g != nil || !errors.Is(err, syscall.EBADF) || errors.Is(err, errSensorRuns) {
		t.Errorf("other lock error = %v, %v", g, err)
	}
}

// dirLockFree opens the directory again and takes an exclusive flock on it.
// A flock belongs to an open file description. So the call fails with
// EWOULDBLOCK while a file of an earlier open of the directory stays open.
func dirLockFree(t *testing.T, dir string) {
	t.Helper()
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Errorf("the directory lock is not free after the error: %v", err)
	}
}

// T-U-30: when lockStore fails, it closes the directory file. The test looks
// at the directory lock after the error. Two cases fail a lock call. One case
// has a lock file that the rule refuses. One case has a directory with no
// write bit, so the make of the lock file fails. The check sees a directory
// file that stays open only when that file holds the lock. A failed first
// lock call takes no lock, so that case does not show a leak.
func TestTU30_LockErrorClosesFiles(t *testing.T) {
	orig := flockFn
	t.Cleanup(func() { flockFn = orig })
	for _, failAt := range []int{1, 2} {
		t.Run("lock call "+strconv.Itoa(failAt), func(t *testing.T) {
			root, dir := lockDir(t)
			calls := 0
			flockFn = func(fd, how int) error {
				if calls++; calls == failAt {
					return syscall.EBADF
				}
				return orig(fd, how)
			}
			t.Cleanup(func() { flockFn = orig })
			if l, err := lockStore(root); l != nil || !errors.Is(err, syscall.EBADF) {
				t.Fatalf("lockStore = %v, %v; want %v", l, err, syscall.EBADF)
			}
			if calls != failAt {
				t.Fatalf("%d lock calls, want %d", calls, failAt)
			}
			flockFn = orig
			dirLockFree(t, dir)
		})
	}
	t.Run("lock file mode 0644", func(t *testing.T) {
		root, dir := lockDir(t)
		name := filepath.Join(dir, lockName)
		if err := os.WriteFile(name, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(name, 0o644); err != nil {
			t.Fatal(err)
		}
		if l, err := lockStore(root); l != nil || err == nil || errors.Is(err, errSensorRuns) {
			t.Fatalf("lockStore = %v, %v; want a refusal that is not %v", l, err, errSensorRuns)
		}
		dirLockFree(t, dir)
	})
	t.Run("directory mode 0500", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores the directory mode")
		}
		root, dir := lockDir(t)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		if l, err := lockStore(root); l != nil || err == nil || errors.Is(err, errSensorRuns) {
			t.Fatalf("lockStore = %v, %v; want a refusal that is not %v", l, err, errSensorRuns)
		}
		dirLockFree(t, dir)
	})
}

// T-U-30: the state directory lock holds when someone deletes the lock file
// and makes it again. No link and no other handle of the old file stays. A
// second lock, and a second start, refuse with the sensor runs error.
func TestTU30_LockSurvivesNewLockFile(t *testing.T) {
	root, dir := lockDir(t)
	held, err := lockStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	name := filepath.Join(dir, lockName)
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := tryLock(t, root, func() { held.Close() }); f != nil || !errors.Is(err, errSensorRuns) {
		t.Errorf("lock after a new lock file = %v, %v; want %v", f, err, errSensorRuns)
	}
}

// T-U-30: a refused lock makes no lock file. A holder runs, and someone
// deletes the lock file and makes no new one. Then lockStore gives the sensor
// runs error, and the lock file is still absent. So lockStore takes the
// directory lock before it makes the lock file.
func TestTU30_RefusedLockMakesNoLockFile(t *testing.T) {
	root, dir := lockDir(t)
	held, err := lockStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	name := filepath.Join(dir, lockName)
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if f, err := tryLock(t, root, func() { held.Close() }); f != nil || !errors.Is(err, errSensorRuns) {
		t.Errorf("lock beside a holder = %v, %v; want %v", f, err, errSensorRuns)
	}
	if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("lock file after the refusal: %v; want %v", err, fs.ErrNotExist)
	}
}

// T-U-30: a running sensor keeps its lock when someone deletes the lock file
// and makes it again. A second start refuses with the sensor runs line, and it
// opens no log and no store.
func TestTU30_SensorSurvivesNewLockFile(t *testing.T) {
	p := testParams(t, "events.db")
	first, _ := launch(t, p, realDeps)
	if first.refusal() != "" || !first.Healthy() {
		t.Fatalf("first start: refusal %q, healthy %v", first.refusal(), first.Healthy())
	}
	name := filepath.Join(p.Root, lockName)
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var o opens
	second, _ := launch(t, p, o.deps())
	if got := second.refusal(); got != "phantom: sensor runs" || o != (opens{}) {
		t.Errorf("second start: refusal %q, opens %+v", got, o)
	}
}

// T-U-30: lockStore refuses a state directory with a group or other bit. The
// error is not the sensor runs error. lockStore takes no lock. As root, a
// directory of another owner gives the same. Only root can change an owner.
func TestTU30_LockDirRefused(t *testing.T) {
	check := func(t *testing.T, dir string) {
		t.Helper()
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		orig := flockFn
		t.Cleanup(func() { flockFn = orig })
		calls := 0
		flockFn = func(fd, how int) error { calls++; return orig(fd, how) }
		f, err := lockStore(root)
		if f != nil || err == nil || errors.Is(err, errSensorRuns) || calls != 0 {
			t.Errorf("lockStore = %v, %v after %d lock calls; want a refusal and no lock call", f, err, calls)
		}
	}
	for _, mode := range []os.FileMode{0o750, 0o710, 0o705, 0o701} {
		t.Run(mode.String(), func(t *testing.T) {
			_, dir := lockDir(t)
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			check(t, dir)
		})
	}
	t.Run("other owner", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("the test must run as root to change an owner")
		}
		_, dir := lockDir(t)
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		check(t, dir)
	})
}

// T-U-30: a start in a state directory with a group bit refuses. The line is
// the lock line, not the sensor runs line. No log or store opens.
func TestTU30_StartRefusesBadDir(t *testing.T) {
	p := testParams(t, "events.db")
	if err := os.Chmod(p.Root, 0o750); err != nil {
		t.Fatal(err)
	}
	var o opens
	s, _ := launch(t, p, o.deps())
	if got := s.refusal(); got != "phantom: store lock does not open" || o != (opens{}) {
		t.Errorf("refusal %q, opens %+v", got, o)
	}
}

// T-U-30: a lock file that fails the rule is refused with an error that is
// not the sensor runs error. A closed root gives an error too.
func TestTU30_LockFileRefused(t *testing.T) {
	write := func(t *testing.T, p string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(p, nil, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // the umask does not apply
			t.Fatal(err)
		}
	}
	rows := []struct {
		name string
		prep func(t *testing.T, dir string)
	}{
		{"symlink", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "other"), 0o600)
			if err := os.Symlink("other", filepath.Join(dir, lockName)); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, lockName), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"mode 0644", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, lockName), 0o644)
		}},
		{"mode 0604", func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, lockName), 0o604)
		}},
		{"second link", func(t *testing.T, dir string) {
			p := filepath.Join(dir, lockName)
			write(t, p, 0o600)
			if err := os.Link(p, filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			root, dir := lockDir(t)
			r.prep(t, dir)
			f, err := lockStore(root)
			if f != nil || err == nil || errors.Is(err, errSensorRuns) {
				t.Errorf("lockStore = %v, %v; want a refusal that is not %v", f, err, errSensorRuns)
			}
		})
	}
	root, _ := lockDir(t)
	root.Close()
	if f, err := lockStore(root); f != nil || err == nil || errors.Is(err, errSensorRuns) {
		t.Errorf("closed root: lockStore = %v, %v", f, err)
	}
}

// T-U-30: a second start, while the lock is held, gives the fixed line. It
// opens no log and no store, and it changes nothing in the state directory.
func TestTU30_SecondStartRefused(t *testing.T) {
	p := testParams(t, "events.db")
	root, err := os.OpenRoot(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	holder, err := lockStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	before := listing(t, p.Root)
	var o opens
	s, _ := launch(t, p, o.deps())
	if got := s.refusal(); got != "phantom: sensor runs" {
		t.Errorf("refusal = %q, want the sensor runs line", got)
	}
	if o != (opens{}) || s.log != nil || s.db != nil || s.writer != nil || s.Healthy() {
		t.Errorf("opens %+v, log %v, db %v; want nothing opened", o, s.log, s.db)
	}
	s.Stop()
	if after := listing(t, p.Root); after != before {
		t.Errorf("state directory changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if _, err := os.Lstat(filepath.Join(p.Root, "writer.stop")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("writer.stop: %v; want no file", err)
	}
}

// T-U-30: with a first sensor started, a second start refuses and opens
// nothing. After the first Stop, a new start works.
func TestTU30_SecondStartAfterFirst(t *testing.T) {
	p := testParams(t, "events.db")
	first, _ := launch(t, p, realDeps)
	if first.refusal() != "" || !first.Healthy() {
		t.Fatalf("first start: refusal %q, healthy %v", first.refusal(), first.Healthy())
	}
	var o opens
	second, _ := launch(t, p, o.deps())
	if got := second.refusal(); got != "phantom: sensor runs" || o != (opens{}) {
		t.Errorf("second start: refusal %q, opens %+v", got, o)
	}
	second.Stop()
	first.Stop()
	third, _ := launch(t, p, realDeps)
	if third.refusal() != "" || !third.Healthy() {
		t.Errorf("start after Stop: refusal %q, healthy %v", third.refusal(), third.Healthy())
	}
}

// T-U-30: a lock file that fails the rule refuses the start. The fixed line
// is not the sensor runs line. No log or store opens.
func TestTU30_StartRefusesBadLockFile(t *testing.T) {
	p := testParams(t, "events.db")
	lock := filepath.Join(p.Root, lockName)
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lock, 0o644); err != nil {
		t.Fatal(err)
	}
	var o opens
	s, _ := launch(t, p, o.deps())
	if got := s.refusal(); got != "phantom: store lock does not open" || o != (opens{}) {
		t.Errorf("refusal %q, opens %+v", got, o)
	}
}

// T-S-11: --check refuses store.lock and a path in it, also in another case.
// This holds for store.path, tlog.dir, acme.cache_dir and bundle.path. The
// text names the key. A name that starts like store.lock loads.
func TestTS11_CheckStoreLock(t *testing.T) {
	const s = "/var/lib/phantom/"
	file := writeFile(t, validBody(t))
	type key struct{ key, env, suffix string }
	keys := []key{
		{"store.path", "PHANTOM_STORE_PATH", ""},
		{"tlog.dir", "PHANTOM_TLOG_DIR", ""},
		{"acme.cache_dir", "PHANTOM_ACME_CACHE_DIR", ""},
		// The directory of the bundle file is the path.
		{"bundle.path", "PHANTOM_BUNDLE_PATH", "/x.cbnd"},
	}
	check := func(k key, v string) (int, string, error) {
		env := []string{"CKPT_TOKEN=" + strings.Repeat("t", 32), k.env + "=" + v}
		var so, se strings.Builder
		code := run([]string{"--check", file}, env, &so, &se)
		_, err := config.Load(file, env)
		return code, se.String(), err
	}
	for _, k := range keys {
		for _, c := range []struct{ name, path string }{
			{"store.lock", s + "store.lock"},
			{"in store.lock", s + "store.lock/a"},
			{"in other case", s + "STORE.LOCK/a"},
			{"itself in other case", s + "Store.Lock"},
		} {
			t.Run(k.key+" "+c.name, func(t *testing.T) {
				code, se, loadErr := check(k, c.path+k.suffix)
				want := k.key + " at " + k.env + ": "
				if code != 1 || loadErr == nil || !strings.Contains(se, want) ||
					!strings.Contains(se, "store.lock") || se != loadErr.Error()+"\n" {
					t.Errorf("exit %d, stderr %q, load error %v; want key %q", code, se, loadErr, want)
				}
			})
		}
		t.Run(k.key+" name that starts like store.lock", func(t *testing.T) {
			if code, se, err := check(k, s+"store.lock2"+k.suffix); code != 0 || err != nil {
				t.Errorf("exit %d, stderr %q, load error %v; want a load", code, se, err)
			}
		})
	}
}
