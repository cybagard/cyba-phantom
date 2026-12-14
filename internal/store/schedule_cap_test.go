package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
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
// The mark, the last run day and the last run time do not change.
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
// steps too. The check after it starts a cap run, and the next day gets its own
// scheduled run.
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
	if calls != 1 || s.EarlyEnds() != 1 || s.capLock.Load() || first >= 3000 {
		t.Fatalf("%d runs, %d early ends, lock %v, %d rows left; want 1, 1, no lock and fewer than 3000", calls, s.EarlyEnds(), s.capLock.Load(), first)
	}
	minutes(s, f, 1)
	if second := count(t, r.db, rows); calls != 2 || second >= first {
		t.Fatalf("%d runs, %d rows left after the second, %d after the first; want 2 and fewer", calls, second, first)
	}
}

// T-U-31: each of the four reasons, counted by a cap run that a check started,
// adds 1 to its own count and sets the lock. A measure hook calls the note of
// the cap state, as the cap step does. Then the next 60 checks start no run.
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
		if calls != 1 || s.CapUnmet() != c.want || !s.capLock.Load() {
			t.Fatalf("reason %s: %d runs, counts %+v, lock %v; want 1 run, %+v and a lock", c.reason, calls, s.CapUnmet(), s.capLock.Load(), c.want)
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
	if s.CapUnmet().Kept != 1 || !s.capLock.Load() {
		t.Fatalf("counts %+v, lock %v after the cap run; want 1 kept and a lock", s.CapUnmet(), s.capLock.Load())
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
