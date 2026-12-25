package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
)

// capRig makes a schedule on a real database, with a cap and a fake run
// function. The start is 03:13 UTC. The mark is 1 h before. So the day rule
// starts a run at 03:15, not before. The run function records the minute and
// the step count of each run. It evicts nothing, so the files stay above a
// small cap.
func capRig(t *testing.T, capBytes int64, lg *slog.Logger) (*rig, *Schedule, *fakeClock, *[]string) {
	t.Helper()
	r := newRig(t, 8)
	start := time.Date(2027, 2, 11, 3, 13, 0, 0, time.UTC)
	setMark(t, r.db, start.Add(-time.Hour))
	s, f := fakeSchedule(t, r, time.UTC, start, lg)
	check(t, s.SetMaxBytes(capBytes, "events.db"))
	runs := &[]string{}
	s.run = func(_ context.Context, steps []retentionStep) error {
		*runs = append(*runs, fmt.Sprintf("%s %d", f.wall().Format("15:04"), len(steps)))
		return nil
	}
	s.begin(context.Background())
	return r, s, f, runs
}

// fullSteps is the step count of a scheduled run with the cap steps.
var fullSteps = len(runSteps(rollTDel, rollTDel, rollTDel, 7, 30, 90)) + 2

// T-U-31: the files are above the cap at a check. The check starts one cap run
// of the two cap steps. The rows of the oldest day go, and a later day stays.
// The mark, the last run day and the last run time do not change. The event of
// the run has 0 for both cutoffs and frees pages, and the file gets smaller.
func TestTU31CheckAboveTheCapStartsOneCapRun(t *testing.T) {
	r := newRig(t, 8)
	capDatasetAt(t, r, rollTDel)
	size := truncated(t, r)
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(size*6/10, "events.db"))
	var got []int
	run := serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error {
		got = append(got, len(steps))
		return run(ctx, steps)
	}
	s.begin(context.Background())
	mark, day, last := metaValue(t, r.db, retentionLastKey), s.lastDay, s.lastRun
	f.advance(time.Minute)
	s.check(context.Background())
	base := rollTDel.UnixMilli()
	old := count(t, r.db, fmt.Sprintf("SELECT count(*) FROM event WHERE kind = 'request' AND ts < %d", base-99*oneDay.Milliseconds()))
	young := count(t, r.db, fmt.Sprintf("SELECT count(*) FROM event WHERE kind = 'request' AND ts > %d", base-oneDay.Milliseconds()))
	if fmt.Sprint(got) != "[2]" || old != 0 || young != 100 || retentionRows(t, r) != 1 {
		t.Fatalf("runs of %v steps, %d rows of the oldest day, %d of the newest, %d retention rows; want [2], 0, 100, 1", got, old, young, retentionRows(t, r))
	}
	if m := metaValue(t, r.db, retentionLastKey); m != mark || s.lastDay != day || s.lastRun != last {
		t.Fatalf("mark %s, day %s, run time %v after the cap run; want %s, %s, %v", m, s.lastDay, s.lastRun, mark, day, last)
	}
	var text string
	check(t, r.db.QueryRow("SELECT detail FROM event WHERE kind = 'retention'").Scan(&text))
	d, err := event.ParseDetail(text)
	check(t, err)
	if d["cutoff_ip"] != event.Int(0) || d["cutoff_raw"] != event.Int(0) || d["vacuumed"] == event.Int(0) {
		t.Fatalf("detail %v; want cutoff_ip 0, cutoff_raw 0 and vacuumed above 0", d)
	}
	if after := fileSize(filepath.Join(r.state, "events.db")); after >= size {
		t.Fatalf("file of %d bytes after the cap run, %d before; want smaller", after, size)
	}
}

// T-U-31: the cap run settles the WAL before its first eviction call. A test
// leaves a row in the WAL. The measure hook reads the size of the WAL file at
// that call.
func TestTU31CapRunSettlesTheWALBeforeItsFirstEviction(t *testing.T) {
	r := newRig(t, 8)
	size := capFixture(t, r)
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(size/2, "events.db"))
	wal := filepath.Join(r.state, "events.db-wal")
	addEvents(t, r.db, "request", 1, rollTDel.UnixMilli()-3600_000, 1, nil, nil)
	var before, first int64
	first = -1
	s.tune = func(cr *capRun) {
		cr.measure = func(context.Context, *sql.Tx) (int64, error) {
			if first < 0 {
				first = fileSize(wal)
			}
			return 0, nil
		}
	}
	run := serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error {
		before = fileSize(wal)
		return run(ctx, steps)
	}
	s.begin(context.Background())
	f.advance(time.Minute)
	s.check(context.Background())
	if before == 0 || first != 0 {
		t.Fatalf("WAL of %d bytes before the run, %d at the first eviction call; want above 0 and 0", before, first)
	}
}

// T-U-31: a reason that a cap run counts after the start of a scheduled run
// sets no lock. A reason before it does. The reason function of a run that a
// check started is the one that the test calls.
func TestTU31LateReasonOfACapRunSetsNoLock(t *testing.T) {
	for _, c := range []struct {
		name   string
		clear  bool // a scheduled run starts before the reason
		locked bool
	}{{"before the clear", false, true}, {"after the clear", true, false}} {
		_, s, f, _ := capRig(t, 1, nil)
		var note func(string)
		s.tune = func(cr *capRun) {
			if note == nil { // the first run is the cap run
				note = cr.unmet
			}
		}
		minutes(s, f, 1) // the cap run
		if c.clear {
			minutes(s, f, 1) // the scheduled run
		}
		note(reasonKept)
		if s.capLocked() != c.locked || s.CapUnmet().Kept != 1 {
			t.Fatalf("%s: lock %v, kept %d; want %v and 1", c.name, s.capLocked(), s.CapUnmet().Kept, c.locked)
		}
	}
}

// T-U-31: below the cap, or at the cap, a check starts no run. One byte below
// the size gives a cap run.
func TestTU31CheckAtOrBelowTheCapStartsNoRun(t *testing.T) {
	for _, c := range []struct {
		name  string
		delta int64 // the cap minus the size
		want  string
	}{{"at", 0, "[]"}, {"above", 1, "[]"}, {"far above", 1 << 40, "[]"}, {"below", -1, "[03:14 2]"}} {
		_, s, f, runs := capRig(t, 1, nil)
		size, ok := s.w.diskBytes("events.db")
		if !ok {
			t.Fatal("the size is not read")
		}
		check(t, s.SetMaxBytes(size+c.delta, "events.db"))
		minutes(s, f, 1)
		if fmt.Sprint(*runs) != c.want {
			t.Fatalf("cap %s the size %d: runs %v, want %s", c.name, size, *runs, c.want)
		}
	}
}

// T-U-31: a scheduled run that is due at the check comes first. It has the cap
// steps too. The check after it starts a cap run. The three checks of one day
// give one scheduled run and two cap runs.
func TestTU31ScheduledRunComesBeforeTheCapRun(t *testing.T) {
	_, s, f, runs := capRig(t, 1, nil)
	minutes(s, f, 3)
	want := []string{"03:14 2", "03:15 " + fmt.Sprint(fullSteps), "03:16 2"}
	if fmt.Sprint(*runs) != fmt.Sprint(want) {
		t.Fatalf("runs %v, want %v", *runs, want)
	}
}

// T-U-31: a cap run that ends early starts again at the next check. The first
// run cancels its context in the first call of the eviction step. So the writer
// has taken the request, and one chunk commits. Then the run ends with an error
// and counts as an early end. The second run evicts more rows.
func TestTU31CapRunThatEndsEarlyStartsAgain(t *testing.T) {
	r := newRig(t, 8)
	size := capFixture(t, r)
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	s, f := fakeSchedule(t, r, time.UTC, rollTDel, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(size/2, "events.db"))
	calls, run := 0, serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error {
		calls++
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		if calls == 1 {
			steps[0] = onCall(steps[0], func(int, *sql.Tx) { cancel() })
		}
		return run(ctx, steps)
	}
	s.begin(context.Background())
	const rows = "SELECT count(*) FROM event WHERE kind = 'request'"
	minutes(s, f, 1)
	first := count(t, r.db, rows)
	if calls != 1 || s.EarlyEnds() != 1 || s.capLocked() || first >= 3000 {
		t.Fatalf("%d runs, %d early ends, lock %v, %d rows left; want 1, 1, no lock and fewer than 3000", calls, s.EarlyEnds(), s.capLocked(), first)
	}
	minutes(s, f, 1)
	if second := count(t, r.db, rows); calls != 2 || second >= first {
		t.Fatalf("%d runs, %d rows left after the second, %d after the first; want 2 and fewer", calls, second, first)
	}
}

// T-U-31: a cap run that a check started counts each of the four reasons. Each
// adds 1 to its own count and sets the lock. A measure hook calls the note of
// the cap state, as the cap step does. The next 60 checks start no run.
func TestTU31EachReasonLocksTheCapRun(t *testing.T) {
	for _, c := range []struct {
		reason string
		want   CapUnmet
	}{{reasonKept, CapUnmet{Kept: 1}}, {reasonSlow, CapUnmet{Slow: 1}},
		{reasonStuck, CapUnmet{Stuck: 1}}, {reasonFault, CapUnmet{Fault: 1}}} {
		r := newRig(t, 8)
		setMark(t, r.db, day10.Add(-time.Hour))
		s, f := fakeSchedule(t, r, time.UTC, day10, nil)
		s.limit = hangBound
		check(t, s.SetMaxBytes(1, "events.db"))
		s.tune = func(cr *capRun) {
			cr.measure = func(context.Context, *sql.Tx) (int64, error) { cr.note(c.reason); return 0, nil }
		}
		calls, run := 0, serveWithRun(r)
		s.run = func(ctx context.Context, steps []retentionStep) error {
			calls++
			return run(ctx, steps)
		}
		s.begin(context.Background())
		minutes(s, f, 61)
		if calls != 1 || s.CapUnmet() != c.want || !s.capLocked() {
			t.Fatalf("reason %s: %d runs, counts %+v, lock %v; want 1 run, %+v and a lock", c.reason, calls, s.CapUnmet(), s.capLocked(), c.want)
		}
	}
}

// T-U-31: a cap run that counts a reason starts no cap run at the next 60
// checks. The reason is kept: the schema alone holds the cap. The scheduled
// run still starts. It counts the reason too, but it sets no lock. After it,
// a check above the cap starts a cap run again.
func TestTU31CapRunThatCountsAReasonLocksTheCapRun(t *testing.T) {
	r := newRig(t, 8)
	setMark(t, r.db, day10.Add(-time.Hour))
	s, f := fakeSchedule(t, r, time.UTC, day10, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(1, "events.db"))
	var got []int
	run := serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error {
		got = append(got, len(steps))
		return run(ctx, steps)
	}
	s.begin(context.Background())
	minutes(s, f, 1)
	if s.CapUnmet().Kept != 1 || !s.capLocked() {
		t.Fatalf("counts %+v, lock %v after the cap run; want 1 kept and a lock", s.CapUnmet(), s.capLocked())
	}
	minutes(s, f, 60)
	if fmt.Sprint(got) != "[2]" {
		t.Fatalf("runs of %v steps after 61 checks, want [2]", got)
	}
	f.advance(15 * time.Hour)
	minutes(s, f, 2)
	if want := fmt.Sprintf("[2 %d 2]", fullSteps); fmt.Sprint(got) != want || s.CapUnmet().Kept != 3 {
		t.Fatalf("runs of %v steps, kept %d; want %s and 3", got, s.CapUnmet().Kept, want)
	}
	if !s.capLocked() {
		t.Fatal("no lock after the cap run that follows the scheduled run")
	}
	minutes(s, f, 5)
	if fmt.Sprint(got) != fmt.Sprintf("[2 %d 2]", fullSteps) {
		t.Fatalf("runs of %v steps after 5 more checks, want no new run", got)
	}
}

// T-U-31: with a cap of 0, a check starts no cap run. A test gives the schedule
// a real name, so only the cap guard stops the run.
func TestTU31NoCapMeansNoCapRun(t *testing.T) {
	_, s, f, runs := capRig(t, 1, nil)
	check(t, s.SetMaxBytes(0, ""))
	s.dbRel = "events.db"
	minutes(s, f, 1)
	if len(*runs) != 0 {
		t.Fatalf("runs %v with no cap, want none", *runs)
	}
}

// T-U-31: a size read that fails starts no cap run. It adds no count and writes
// no log line. The scheduled run measures the files and counts the fault.
func TestTU31FailedSizeReadStartsNoCapRun(t *testing.T) {
	var out bytes.Buffer
	_, s, f, runs := capRig(t, 1, slog.New(slog.NewTextHandler(&out, nil)))
	s.dbRel = strings.Repeat("x", 8)
	minutes(s, f, 1)
	if len(*runs) != 0 || s.CapUnmet() != (CapUnmet{}) || out.Len() != 0 {
		t.Fatalf("runs %v, counts %+v, log %q; want none, zero and no log", *runs, s.CapUnmet(), out.String())
	}
}

// T-U-31: a cap run does not change the last run day or the last run time. The
// wall clock goes back one day, so the day of the check is before the last run
// day. The cap run starts, and a copy of that day would lower the last run day.
func TestTU31CapRunKeepsTheLastRunDayAndTime(t *testing.T) {
	_, s, f, runs := capRig(t, 1, nil)
	day, last := s.lastDay, s.lastRun
	f.jump(-oneDay)
	minutes(s, f, 1)
	if len(*runs) != 1 || s.lastDay != day || s.lastRun != last {
		t.Fatalf("runs %v, day %s, run time %v; want 1 run, %s and %v", *runs, s.lastDay, s.lastRun, day, last)
	}
}

// T-U-31: a cap run that returns an error counts as an early end. A scheduled
// run does the same.
func TestTU31CapRunErrorCountsAsEarlyEnd(t *testing.T) {
	_, s, f, _ := capRig(t, 1, nil)
	s.run = func(context.Context, []retentionStep) error { return errors.New("x") }
	minutes(s, f, 1)
	if s.EarlyEnds() != 1 {
		t.Fatalf("%d early ends, want 1", s.EarlyEnds())
	}
}

// idleRig makes a schedule with real cap steps. The cap is 10 % above the
// database file. The run function counts the cap runs. A scheduled run does
// nothing. bump rewrites each request row in place. The file stays the same.
// The WAL gets larger than the 10 %. So the files are over the cap, but the
// database file alone is not.
func idleRig(t *testing.T) (r *rig, s *Schedule, f *fakeClock, runs *int, size int64, bump func()) {
	t.Helper()
	r = newRig(t, 8)
	size = capFixture(t, r)
	setMark(t, r.db, rollTDel.Add(-time.Hour))
	s, f = fakeSchedule(t, r, time.UTC, rollTDel, nil)
	s.limit = hangBound
	check(t, s.SetMaxBytes(size*11/10, "events.db"))
	runs = new(int)
	serve := serveWithRun(r)
	s.run = func(ctx context.Context, steps []retentionStep) error {
		if len(steps) == fullSteps {
			return nil
		}
		*runs++
		return serve(ctx, steps)
	}
	s.begin(context.Background())
	bump = func() {
		mustExec(t, r.db, "UPDATE event SET body_prefix = randomblob(300) WHERE kind = 'request'")
	}
	return r, s, f, runs, size, bump
}

// T-U-31: a cap run that a check started finds the files at or below the cap.
// It settled the WAL. The next 4 checks start no run, while only the WAL is
// over the cap. So 5 checks give 1 cap run and 1 retention event. Then the
// database file alone is over the cap, and the next check starts a cap run.
func TestTU31CapRunWithNoWorkStartsNoRunForTheWALAlone(t *testing.T) {
	r, s, f, runs, size, bump := idleRig(t)
	for range 5 {
		bump()
		minutes(s, f, 1)
	}
	if n := retentionRows(t, r); *runs != 1 || n != 1 || s.CapUnmet() != (CapUnmet{}) || s.capLocked() {
		t.Fatalf("%d cap runs, %d retention events, counts %+v; want 1, 1 and zero", *runs, n, s.CapUnmet())
	}
	s.maxBytes = size - 1
	minutes(s, f, 1)
	if *runs != 2 {
		t.Fatalf("%d cap runs with the file over the cap, want 2", *runs)
	}
}

// T-U-31: a cap run with work clears the state of the cap run with no work.
// The file alone is over the cap, so the run has work. After it, the files are
// over a new cap by the WAL alone. The next check starts a cap run.
func TestTU31CapRunWithWorkClearsTheNoWorkState(t *testing.T) {
	r, s, f, runs, size, bump := idleRig(t)
	bump()
	minutes(s, f, 1)
	s.maxBytes = size * 8 / 10
	minutes(s, f, 1)
	if *runs != 2 || s.capIdle.Load() != 0 {
		t.Fatalf("%d cap runs, state %d; want 2 and a clear state", *runs, s.capIdle.Load())
	}
	s.maxBytes = fileSize(filepath.Join(r.state, "events.db")) * 11 / 10
	bump()
	minutes(s, f, 1)
	if *runs != 3 {
		t.Fatalf("%d cap runs with the WAL over the new cap, want 3", *runs)
	}
}

// T-U-31: a scheduled run clears the state of the cap run with no work. After
// it, a check with only the WAL over the cap starts a cap run.
func TestTU31ScheduledRunClearsTheNoWorkState(t *testing.T) {
	_, s, f, runs, _, bump := idleRig(t)
	bump()
	minutes(s, f, 1)
	f.advance(25 * time.Hour)
	minutes(s, f, 1) // the scheduled run
	bump()
	minutes(s, f, 1)
	if *runs != 2 {
		t.Fatalf("%d cap runs after the scheduled run, want 2", *runs)
	}
}
