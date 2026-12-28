package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	minuteMs = int64(time.Minute / time.Millisecond)
	// loadRows is the count of event rows and of session rows of a test.
	loadRows = 5000
)

// addNested adds n grace rows, as one grace jump each minute gives them. A 6 h
// grace gives 360 of them. Row i has the rowids 1 to top-n+1+i in both tables,
// so the ranges nest. Its `at` is at0 plus i minutes. Its J is j0 plus (i+1)
// times jStep. The writer puts the `at` of two grace rows at least J apart. So
// these rows are not a shape that the writer makes. The tests still hold. One
// call costs one compare for each grace row for each entry, for any shape. The
// oracle reads the same rows as the step.
func addNested(tb testing.TB, db *sql.DB, top int64, n int, at0, j0, jStep int64) []graceRow {
	tb.Helper()
	rows := make([]graceRow, n)
	for i := range rows {
		k := int64(i)
		rows[i] = graceRow{1, top - int64(n) + 1 + k, j0 + (k+1)*jStep, at0 + k*minuteMs}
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
// table by design, because the step sorts the rows in Go. The test gets the
// plan of the statement that rowKind.sums runs. That statement must get no
// temporary B-tree.
func TestTU27ReadPlansWithGraceRowsSearchTheirIndexes(t *testing.T) {
	db := migrated(t)
	addNested(t, db, loadRows, 360, rollCutoff(1), hourMs, minuteMs)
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
		{eventRows.sumsSQL(), "SCAN clock_jump", nil},
		{sessionRows.sumsSQL(), "SCAN clock_jump", nil},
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
// it. The row 4999 has the time of the `at` of the grace row 358. That grace
// row gives no j to the row 4999. A compare "at or before" in place of
// "before" fails here. In the case "at it", each row is before the cutoff. The
// plain statement would clear all of them. The step clears none. This shows
// that the step runs the cursor statements.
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
				rows := addNested(t, db, loadRows, 360, cutoff+off-last-358*minuteMs, hourMs, minuteMs)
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

const (
	// loadFactor is the speed of the test clock, as a multiple of real time.
	// So the budget of 100 ms is 20 µs of real time.
	loadFactor = 5000
	// loadSlack is the time that the runner can use between its last step
	// call and the end of the chunk. In that time, the runner checks the
	// budget and ends the chunk. In 200 runs with -race, this took at most
	// 17 µs of real time. The test allows 5 ms of real time, written in test
	// clock time. The wide margin keeps a busy host from failing the test.
	loadSlack = 5 * time.Millisecond * loadFactor
	// loadCallMax is the bound on one step call, in real time, without -race.
	// In 400 runs without -race, the longest call of a run took 2.4 to
	// 4.5 ms. The bound is more than 5 times the longest of these.
	loadCallMax = 25 * time.Millisecond
	// loadCallMaxCapped is the bound for the case of 4 096 grace rows. It is
	// the chunk budget of ADR-040 in real time. One step call reads all the
	// rows, and the host load changes its time. In 200 runs without -race at
	// 1 CPU, the longest call took 11.0 ms.
	loadCallMaxCapped = 100 * time.Millisecond
)

// A loadClock reports the real elapsed time times loadFactor. It does not
// count the time that the test spends in its own probes.
type loadClock struct {
	t0     time.Time
	paused atomic.Int64 // real ns
}

func (c *loadClock) now() time.Time {
	return c.t0.Add((time.Since(c.t0) - time.Duration(c.paused.Load())) * loadFactor)
}

// Each probe column is a count of rows. With this data, only one corrected
// step can lower each count. A call that lowers a count is a call of that step.
// The raw delete removes the refused rows (60 d). The event delete removes the
// callbacks of 120 d. The field clear clears the fields of the callbacks of
// 60 d. The 7-day step clears the addresses of the sessions of 40 d. The
// session delete removes the sessions of 120 d.
const loadProbeSQL = `SELECT
	(SELECT count(*) FROM event WHERE kind = 'refused'),
	(SELECT count(*) FROM event WHERE kind <> 'refused' AND ts < ?1),
	(SELECT count(*) FROM event WHERE kind <> 'refused' AND body_prefix IS NOT NULL),
	(SELECT count(*) FROM session WHERE ip IS NOT NULL AND last_seen >= ?1),
	(SELECT count(*) FROM session WHERE last_seen < ?1)`

var correctedNames = [...]string{"raw delete", "event delete", "field clear", "7-day step", "session delete"}

// A loadCall is one step call of a run. It has the count that it returned. It
// has its start and end in the test clock, and its real time. It also has a
// flag for each corrected step that it changed rows for. A loadChunk is one
// chunk of the run.
type loadCall struct {
	n          int
	start, end time.Time
	real       time.Duration
	changed    [len(correctedNames)]bool
}

type loadChunk struct {
	start, end time.Time
	closed     bool
	calls      []loadCall
}

// loadCheckAges checks the data of the chunk test with the oracle. The grace
// rows move the time of a row by at most 15.8 d. A row of more than 90 d
// stays older than 90 d. Each other row stays younger than 90 d. It also stays
// older than the cutoff of its step. That is 30 d for events and 7 d for
// sessions. So the refused rows, which are at 60 d, are older than 30 d and
// younger than 90 d. Only the raw delete can remove them.
func loadCheckAges(t *testing.T, db *sql.DB, grace []graceRow) {
	t.Helper()
	old := rollCutoff(90)
	for _, c := range []struct {
		q    string
		step int64
	}{
		{"SELECT id, ts FROM event", rollCutoff(30)},
		{"SELECT rowid, first_seen FROM session", rollCutoff(7)},
	} {
		rows, err := db.Query(c.q)
		check(t, err)
		for rows.Next() {
			var id, ts int64
			check(t, rows.Scan(&id, &ts))
			moved := ts + graceSum(grace, id, ts)
			if ts < old && moved >= old || ts >= old && (moved < old || moved >= c.step) {
				t.Errorf("%q: the row %d is at %d after the correction", c.q, id, moved)
			}
		}
		check(t, rows.Err())
		check(t, rows.Close())
	}
}

// T-U-27, SEC-40: the budget test runs two times. The first run has the 360
// grace rows of a 6 h grace. The second run has 4 096 rows, the most that the
// writer adds. In the second run, row i has a J of 1 s plus (i+1) ms. So the
// sums of the entries stay small. The cost of a call does not depend on J.
func TestTU27ChunksWithGraceRowsEndInTheirBudget(t *testing.T) {
	for _, c := range []struct {
		rows        int
		j0, jStep   int64
		callMaxReal time.Duration
	}{{360, hourMs, 1000, loadCallMax}, {4096, 1000, 1, loadCallMaxCapped}} {
		t.Run(fmt.Sprint(c.rows, " rows"), func(t *testing.T) {
			start := time.Now()
			loadBudgetRun(t, c.rows, c.j0, c.jStep, c.callMaxReal)
			t.Logf("%d rows: one pass took %v", c.rows, time.Since(start))
		})
	}
}

// loadBudgetRun is the run of TestTU27ChunksWithGraceRowsEndInTheirBudget. The
// table has the given count of nested grace rows.
//
// T-U-27, ADR-040: a run ends each chunk in its
// budget plus one step call. The test clock is the real time times loadFactor.
// So 100 ms of budget is 20 µs of real time. The runner and the test read that
// clock. At least 5 chunks end on the budget. Such a chunk changed fewer
// than 1 000 rows, and it is not the last chunk of the run. No step call
// starts after its chunk reached the budget. No chunk takes more than the
// budget plus its last step call plus loadSlack. Without -race, one step call
// takes less than callMax of real time. With -race, the test logs the
// longest call. The probes find the step of a call by the rows that it
// changes. Only one step can lower the count of each probe column. Each
// corrected step has work in 2 or more chunks.
func loadBudgetRun(t *testing.T, rows int, j0, jStep int64, callMax time.Duration) {
	r := newRig(t, 8)
	clk := &loadClock{t0: time.Now()}
	r.w.clock = clk.now
	grace := addNested(t, r.db, 4500, rows, rollTDel.UnixMilli()-6*hourMs, j0, jStep)
	bulkEvent("refused")(t, r.db, 1, 1500, rollCutoff(60))
	addEvents(t, r.db, "callback", 1500, rollCutoff(120), 1, nil, nil)
	addEvents(t, r.db, "callback", 1500, rollCutoff(60), 1, nil, nil)
	mustExec(t, r.db, "UPDATE event SET detail = '{}', body_prefix = x'62' WHERE id > 3000")
	bulkSession(t, r.db, 1, 1500, rollCutoff(40))
	bulkSession(t, r.db, 1501, 2100, rollCutoff(120))
	loadCheckAges(t, r.db, grace)

	var chunks []*loadChunk
	var before [len(correctedNames)]int
	probe := func(tx *sql.Tx) (v [len(correctedNames)]int) {
		p0 := time.Now()
		defer func() { clk.paused.Add(int64(time.Since(p0))) }()
		cut := rollCutoff(90)
		check(t, tx.QueryRow(loadProbeSQL, cut).Scan(&v[0], &v[1], &v[2], &v[3], &v[4]))
		return v
	}
	steps := runStepsKnown(rollTDel, rollTDel, rollTDel, 7, 30, 90, nil, func() (time.Time, error) { return rollTDel, nil })
	for i, step := range steps {
		steps[i] = func(ctx context.Context, tx *sql.Tx, limit int) (int, error) {
			if len(chunks) == 0 {
				before = probe(tx)
			}
			if c := chunks; len(c) == 0 || c[len(c)-1].closed {
				chunks = append(chunks, &loadChunk{start: ctx.Value(chunkStartKey{}).(time.Time)})
			}
			c, start, real := chunks[len(chunks)-1], r.w.now(), time.Now()
			n, err := step(ctx, tx, limit)
			call := loadCall{n: n, start: start, end: r.w.now(), real: time.Since(real)}
			if err == nil {
				after := probe(tx)
				for k := range after {
					call.changed[k] = after[k] < before[k]
				}
				before = after
			}
			c.calls = append(c.calls, call)
			return n, err
		}
	}
	r.w.beforeCommit = func(*sql.Tx) error {
		if c := chunks[len(chunks)-1]; !c.closed {
			c.end, c.closed = r.w.now(), true
		}
		return nil
	}
	check(t, direct(r)(context.Background(), steps))

	var work [len(correctedNames)]int
	var longChunk, longCall, longGap time.Duration
	onBudget := 0
	for i, c := range chunks {
		last, rows := c.calls[len(c.calls)-1], 0
		if d, most := c.end.Sub(c.start), chunkBudget+last.end.Sub(last.start)+loadSlack; d > most {
			t.Errorf("chunk %d took %v, want at most %v", i, d, most)
		}
		longChunk = max(longChunk, c.end.Sub(c.start))
		var seen [len(correctedNames)]bool
		for k, call := range c.calls {
			if k > 0 && c.calls[k-1].end.Sub(c.start) >= chunkBudget {
				t.Errorf("chunk %d: the call %d starts after the chunk reached the budget", i, k)
			}
			longCall = max(longCall, call.real)
			rows += call.n
			for s, ok := range call.changed {
				seen[s] = seen[s] || ok
			}
		}
		for s, ok := range seen {
			if ok {
				work[s]++
			}
		}
		if i < len(chunks)-1 && rows < chunkRows {
			onBudget++
			if c.end.Sub(c.start) < chunkBudget {
				t.Errorf("chunk %d has %d rows and ends before the budget", i, rows)
			}
		}
		longGap = max(longGap, c.end.Sub(last.end))
	}
	t.Logf("%d chunks, %d on the budget; real time: longest chunk %v, longest step call %v, longest gap %v",
		len(chunks), onBudget, longChunk/loadFactor, longCall, longGap/loadFactor)
	if onBudget < 5 {
		t.Errorf("%d chunks end on the budget, want 5 or more", onBudget)
	}
	if !loadRace && longCall >= callMax {
		t.Errorf("one step call took %v, want less than %v", longCall, callMax)
	}
	for s, name := range correctedNames {
		if work[s] < 2 {
			t.Errorf("the %s had work in %d chunks, want 2 or more", name, work[s])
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

// hundredRun seeds the 100-day data set before st and runs the schedule s. With
// withCap, a second run has a cap. The cap is 95 % of the pages in use after
// the first run, as in TestTU11CapRunOverAHundredDays. The result has the
// counts of hundredDays. With the cap, it also has the request days left.
func hundredRun(t *testing.T, r *rig, s *Schedule, st time.Time, withCap bool) string {
	t.Helper()
	capDatasetAt(t, r, st)
	s.limit, s.run = hangBound, serveWithRun(r)
	s.runOnce(context.Background())
	if !withCap {
		return hundredDays(t, r.db, st.UnixMilli())
	}
	check(t, s.SetMaxBytes(livePages(t, r.db)*95/100, "events.db"))
	s.runOnce(context.Background())
	days := rawText(t, r.db, fmt.Sprintf(`SELECT coalesce(group_concat(k || ':' || n), '') FROM (SELECT (%d - ts) / 86400000 AS k, count(*) AS n
		FROM event WHERE kind = 'request' GROUP BY k ORDER BY k)`, st.UnixMilli()))
	return hundredDays(t, r.db, st.UnixMilli()) + ", request days " + days
}

// T-U-11: the run over 100 days of data uses S, not the wall clock. The data
// is before S. A wall clock 40 d back gives the same result as a run on S. So
// does one 40 d ahead after the first 6 h of the host boot. S moves at most
// 4 min for each minute of boot clock. Each case runs with no cap and with the
// cap of TestTU11CapRunOverAHundredDays. The result is that of the same run on
// a writer with no sensor clock. A run on the wall clock differs. With the wall
// clock 40 d back and no cap, it keeps 7 000 request rows, not 3 000. With the
// wall clock 40 d ahead, it keeps none.
func TestTU11HundredDayRunUsesSensorTimeNotTheWallClock(t *testing.T) {
	want := map[bool]string{}
	for _, withCap := range []bool{false, true} {
		base, s, _ := prodRig(t, 0, nil)
		want[withCap] = hundredRun(t, base, s, rollTDel, withCap)
	}
	if !strings.HasPrefix(want[false], "requests 3000, ") || !strings.Contains(want[false], ", addresses of 7 d and older 0, fields of 30 d and older 0, ") {
		t.Fatalf("the run on S left %s", want[false])
	}
	if c := want[true]; strings.HasPrefix(c, "requests 0, ") || strings.HasPrefix(c, "requests 3000, ") || !strings.Contains(c, ", callbacks 90, ") {
		t.Fatalf("the run on S with the cap left %s", c)
	}
	t.Logf("the run on S left %s\nwith the cap: %s", want[false], want[true])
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
		for _, withCap := range []bool{false, true} {
			t.Run(fmt.Sprint(c.name, " cap ", withCap), func(t *testing.T) {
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
				s := NewSchedule(r.w, 7, 30, 90, nil)
				if got := hundredRun(t, r, s, st, withCap); got != want[withCap] {
					t.Fatalf("the run left %s\nwant %s", got, want[withCap])
				}
			})
		}
	}
}
