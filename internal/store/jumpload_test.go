package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	minuteMs = int64(time.Minute / time.Millisecond)
	// loadRows is the count of event rows and of session rows of a test.
	loadRows = 5000
	// chunkSlack is the time that the runner can use between two statements.
	// The gap was 12 µs at most in 20 runs. So 5 ms covers a slow host.
	chunkSlack = 5 * time.Millisecond
)

// addNested adds 360 grace rows, as one grace jump each minute of a 6 h grace
// gives them. Row i has the rowids 1 to n-359+i in both tables, so the ranges
// nest. Its `at` is at0 plus i minutes. Its J is 1 h plus (i+1) times jStep.
func addNested(tb testing.TB, db *sql.DB, n, at0, jStep int64) []graceRow {
	tb.Helper()
	rows := make([]graceRow, 360)
	for i := range rows {
		k := int64(i)
		rows[i] = graceRow{1, n - 359 + k, hourMs + (k+1)*jStep, at0 + k*minuteMs}
		addGrace(tb, db, k+1, rows[i].from, rows[i].to, rows[i].j, rows[i].at)
	}
	return rows
}

// graceSum is the oracle of the tests. It adds the j of each row that holds
// the rowid id. The row must have an `at` after the row time ts.
func graceSum(rows []graceRow, id, ts int64) (sum int64) {
	for _, g := range rows {
		if g.from <= id && id <= g.to && ts < g.at {
			sum += g.j
		}
	}
	return sum
}

// T-U-27: the database has 360 grace rows. It has 5 000 event rows with raw
// fields and 5 000 session rows with an address. The cursor reads still search
// their index. No ANALYZE runs, as in production. A plan has no SCAN of event
// or session. It has no temporary B-tree. The read of clock_jump scans the
// table by design, because the step sorts the rows in Go. It must get no
// temporary B-tree.
func TestTU27ReadPlansWithGraceRowsSearchTheirIndexes(t *testing.T) {
	db := migrated(t)
	addNested(t, db, loadRows, rollCutoff(1), minuteMs)
	bulkEvent("request")(t, db, 1, loadRows, rollCutoff(30))
	bulkSession(t, db, 1, loadRows, rollCutoff(7))
	for _, c := range []struct {
		q, plan string
		args    []any
	}{
		{clearRead.eq, "SEARCH event USING INDEX event_raw_ts (ts=? AND rowid>? AND rowid<?)", []any{1, 1, loadRows, 1000}},
		{clearRead.gt, "SEARCH event USING INDEX event_raw_ts (ts>? AND ts<?)", []any{1, 2, loadRows, 1000}},
		{ipRead.eq, "SEARCH session USING INDEX session_ip_first (first_seen=? AND rowid>? AND rowid<?)", []any{1, 1, loadRows, 1000}},
		{ipRead.gt, "SEARCH session USING INDEX session_ip_first (first_seen>? AND first_seen<?)", []any{1, 2, loadRows, 1000}},
		{"SELECT event_from, event_to, j, at FROM clock_jump WHERE event_from <= event_to", "SCAN clock_jump", nil},
		{"SELECT session_from, session_to, j, at FROM clock_jump WHERE session_from <= session_to", "SCAN clock_jump", nil},
	} {
		if p := strings.Join(queryPlan(t, db, c.q, c.args...), "\n"); p != c.plan {
			t.Errorf("plan of %q:\n%s\nwant:\n%s", c.q, p, c.plan)
		}
	}
}

// T-U-27: there are 360 nested grace rows of one host boot. The field clear
// and the 7-day step act on a row exactly at a point. The point is S minus the
// days minus the sum of j of the row. The rows are the first rowid, one in the
// middle, and the last two. Each row has a time 1 ms before that point, or at
// it. The row 4999 has the
// time of the `at` of the row 358, which gives no J to it. A test "at or
// before" in place of "before" fails here. In the case "at it", each row is
// before the cutoff. The plain statement would clear all of them. The step
// clears none. This shows that the step runs the cursor statements.
func TestTU27GraceRowsActAtTheirSum(t *testing.T) {
	ids := []int64{1, 4820, 4999, 5000}
	for _, c := range []struct {
		name                  string
		days                  int
		mk                    func() retentionStep
		fill                  func(testing.TB, *sql.DB, int64, int64, int64)
		setTS, plain, cleared string
	}{
		{"field clear", 30, func() retentionStep { return newFieldClearStep(rollTDel, 30) }, bulkEvent("request"),
			"UPDATE event SET ts = ? WHERE id = ?",
			"SELECT count(*) FROM event WHERE ts < %d",
			"SELECT coalesce(group_concat(id, ' '), '') FROM (SELECT id FROM event WHERE body_prefix IS NULL ORDER BY id)"},
		{"7-day step", 7, func() retentionStep { return newIPStep(rollTDel, 7) }, bulkSession,
			"UPDATE session SET first_seen = ? WHERE rowid = ?",
			"SELECT count(*) FROM session WHERE first_seen < %d",
			"SELECT coalesce(group_concat(rowid, ' '), '') FROM (SELECT rowid FROM session WHERE ip IS NULL ORDER BY rowid)"},
	} {
		for _, off := range []int64{-1, 0} {
			t.Run(fmt.Sprint(c.name, " ", off), func(t *testing.T) {
				cutoff, db := rollCutoff(c.days), migrated(t)
				// The row 359 is the last row. Its j is the J of the row 4999.
				last := hourMs + 360*minuteMs
				rows := addNested(t, db, loadRows, cutoff+off-last-358*minuteMs, minuteMs)
				c.fill(t, db, 1, loadRows, cutoff+1)
				var want []string
				for _, id := range ids {
					ts := cutoff + off - graceSum(rows, id, 0)
					if id == 4999 {
						ts = cutoff + off - last
					}
					mustExec(t, db, c.setTS, ts, id)
					if ts < cutoff-graceSum(rows, id, ts) {
						want = append(want, fmt.Sprint(id))
					}
				}
				if (off == -1) != (len(want) == len(ids)) || (off == 0) != (len(want) == 0) {
					t.Fatalf("the oracle gives the rows %v for the offset %d", want, off)
				}
				if n := count(t, db, fmt.Sprintf(c.plain, cutoff)); n != len(ids) {
					t.Fatalf("%d rows are before the cutoff, want %d", n, len(ids))
				}
				call(t, db, c.mk(), 10000)
				if got := rawText(t, db, c.cleared); got != strings.Join(want, " ") {
					t.Fatalf("rows cleared %q, want %q", got, strings.Join(want, " "))
				}
			})
		}
	}
}

// A loadCall is one step call of a run. It has the step index, the count that
// it returned, and its start and end. A loadChunk is one chunk of the run.
type loadCall struct {
	step, n    int
	start, end time.Time
}

type loadChunk struct {
	start, end time.Time
	calls      []loadCall
}

// T-U-27, ADR-040: there are 360 grace rows. A run with the real clock ends
// each chunk in its budget plus one statement. Each corrected step has work for
// more than one chunk. No step call starts after its chunk reached 100 ms. No
// chunk takes more than 100 ms plus its last step call. One call can take the
// whole budget under -race. So the test sets no bound on one call. It logs the
// longest chunk, call and gap. The rows are before all cutoffs. The grace rows
// give no row a reason to stay.
func TestTU27ChunksWith360GraceRowsEndInTheirBudget(t *testing.T) {
	r := newRig(t, 8)
	addNested(t, r.db, 4500, rollTDel.UnixMilli()-6*hourMs, 1000)
	bulkEvent("refused")(t, r.db, 1, 1500, rollCutoff(130))
	addEvents(t, r.db, "callback", 1500, rollCutoff(120), 1, nil, nil)
	addEvents(t, r.db, "callback", 1500, rollCutoff(60), 1, nil, nil)
	mustExec(t, r.db, "UPDATE event SET detail = '{}', body_prefix = x'62' WHERE id > 3000")
	bulkSession(t, r.db, 1, 1500, rollCutoff(40))
	bulkSession(t, r.db, 1501, 2100, rollCutoff(120))

	var chunks []*loadChunk
	steps := runStepsKnown(rollTDel, rollTDel, rollTDel, 7, 30, 90, nil)
	for i, step := range steps {
		steps[i] = func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
			s := ctx.Value(chunkStartKey{}).(time.Time)
			if len(chunks) == 0 || !chunks[len(chunks)-1].start.Equal(s) {
				chunks = append(chunks, &loadChunk{start: s})
			}
			c, start := chunks[len(chunks)-1], time.Now()
			n, err := step(ctx, tx, limit)
			c.calls = append(c.calls, loadCall{i, n, start, time.Now()})
			return n, err
		}
	}
	r.w.beforeCommit = func(*sql.Tx) error { chunks[len(chunks)-1].end = time.Now(); return nil }
	check(t, direct(r)(context.Background(), steps))

	// The steps 2, 3, 5, 7 and 9 are the corrected steps.
	work := map[int]int{}
	var longChunk, longCall, longGap time.Duration
	for i, c := range chunks {
		last := c.calls[len(c.calls)-1]
		if d, most := c.end.Sub(c.start), chunkBudget+last.end.Sub(last.start)+chunkSlack; d > most {
			t.Errorf("chunk %d took %v, want at most %v", i, d, most)
		}
		longChunk = max(longChunk, c.end.Sub(c.start))
		for k, call := range c.calls {
			if k > 0 && c.calls[k-1].end.Sub(c.start) >= chunkBudget {
				t.Errorf("chunk %d: the call %d starts after the chunk reached the budget", i, k)
			}
			longCall = max(longCall, call.end.Sub(call.start))
			if call.n > 0 {
				work[call.step]++
			}
		}
		longGap = max(longGap, c.end.Sub(last.end))
	}
	t.Logf("%d chunks, longest chunk %v, longest step call %v, longest gap %v",
		len(chunks), longChunk, longCall, longGap)
	for _, s := range []int{2, 3, 5, 7, 9} {
		if work[s] < 2 {
			t.Errorf("step %d had work in %d chunks, want 2 or more", s, work[s])
		}
	}
	if n := count(t, r.db, "SELECT count(*) FROM event WHERE kind = 'refused' OR ts < "+fmt.Sprint(rollCutoff(90))+
		" OR body_prefix IS NOT NULL"); n != 0 {
		t.Errorf("%d event rows left that a step must remove or clear", n)
	}
	if n := count(t, r.db, "SELECT count(*) FROM session WHERE ip IS NOT NULL OR last_seen < "+fmt.Sprint(rollCutoff(90))); n != 0 {
		t.Errorf("%d session rows left that a step must remove or clear", n)
	}
}

// hundredDays returns the counts that the 100-day run leaves, as text.
func hundredDays(t *testing.T, db *sql.DB, st int64) string {
	t.Helper()
	q := func(format string, days ...int) int {
		args := make([]any, len(days))
		for i, d := range days {
			args[i] = st - int64(d)*rawDay
		}
		return count(t, db, fmt.Sprintf(format, args...))
	}
	return fmt.Sprint("requests ", q("SELECT count(*) FROM event WHERE kind = 'request'"),
		", callbacks ", q("SELECT count(*) FROM event WHERE kind = 'callback'"),
		", sessions ", q("SELECT count(*) FROM session"),
		", addresses of 7 d and older ", q("SELECT count(*) FROM session WHERE ip IS NOT NULL AND first_seen < %d", 7),
		", fields of 30 d and older ", q("SELECT count(*) FROM event WHERE (detail IS NOT NULL OR body_prefix IS NOT NULL) AND ts < %d", 30),
		", aggregated requests ", q("SELECT coalesce(sum(requests), 0) FROM aggregate_day"))
}

// T-U-11: the run over 100 days of data uses S, not the wall clock. The data
// is before S. A wall clock 40 d back gives the same result as a run on S. So
// does one 40 d ahead after the first 6 h of the host boot. S moves at most
// 4 min for each minute of boot clock. A run on the wall clock differs. With
// the wall clock 40 d back, it keeps 7 000 request rows, not 3 000. With the
// wall clock 40 d ahead, it keeps none.
func TestTU11HundredDayRunUsesSensorTimeNotTheWallClock(t *testing.T) {
	base, s, _ := prodRig(t, 0, nil)
	capDataset(t, base)
	s.runOnce(context.Background())
	want := hundredDays(t, base.db, rollTDel.UnixMilli())
	if !strings.HasPrefix(want, "requests 3000, ") || !strings.Contains(want, ", addresses of 7 d and older 0, fields of 30 d and older 0, ") {
		t.Fatalf("the run on S left %s", want)
	}
	for _, c := range []struct {
		name string
		move func(r *rig, f *fakeSrc)
	}{
		{"wall 40 d back", func(r *rig, f *fakeSrc) {
			f.at(7 * time.Hour)
			f.skew.Store(-40 * rawDay)
			r.w.serveClock()
		}},
		{"wall 40 d ahead", func(r *rig, f *fakeSrc) {
			f.at(6*time.Hour + time.Minute)
			r.w.serveClock()
			f.skew.Store(40 * rawDay)
			f.at(6*time.Hour + 2*time.Minute)
			r.w.serveClock()
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, f := clockRig(t)
			c.move(r, f)
			st, err := r.w.stored()
			check(t, err)
			if off := wall0 + f.boot.Load()/int64(time.Millisecond) + f.skew.Load() - st.UnixMilli(); off > -39*rawDay && off < 39*rawDay {
				t.Fatalf("the wall clock is %d ms from S, want 39 d or more", off)
			}
			if moved := st.UnixMilli() - wall0 - f.boot.Load()/int64(time.Millisecond); moved < 0 || moved > 4*minuteMs {
				t.Fatalf("S moved %d ms, want 0 to 4 min", moved)
			}
			capDatasetAt(t, r, st)
			s := NewSchedule(r.w, 7, 30, 90, nil)
			s.run = direct(r)
			s.runOnce(context.Background())
			if got := hundredDays(t, r.db, st.UnixMilli()); got != want {
				t.Fatalf("the run left %s\nwant %s", got, want)
			}
		})
	}
}
