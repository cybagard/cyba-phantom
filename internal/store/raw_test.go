package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybagard/cyba-phantom/internal/event"
	"github.com/cybagard/cyba-phantom/internal/token"
)

const (
	rawDay = int64(24 * time.Hour / time.Millisecond)
	// rawCleared selects the rows whose three fields are all NULL. rawFull
	// selects the rows with a value in at least one field.
	rawCleared = "body_prefix IS NULL AND detail IS NULL AND record IS NULL"
	rawFull    = "(body_prefix IS NOT NULL OR detail IS NOT NULL OR record IS NOT NULL)"
)

// addFull inserts n rows of kind with ts = ts0 + i*step. Each row has a value
// in each field that the clear sets to NULL. A bulk row has no record (CHECK).
func addFull(tb testing.TB, db *sql.DB, kind string, n int, ts0, step int64) {
	tb.Helper()
	ev := kind == "callback"
	mustExec(tb, db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < ?)
		INSERT INTO event (ts, kind, body_prefix, detail, record, hash, leaf_index)
		SELECT ? + i*?, ?, x'62', '{}', CASE WHEN ? THEN x'7b7d' END, CASE WHEN ? THEN zeroblob(32) END,
		CASE WHEN ? THEN i + (SELECT coalesce(max(leaf_index) + 1, 0) FROM event) END FROM c`,
		n-1, ts0, step, kind, ev, ev, ev)
}

// rawText returns the first column of a query as text.
func rawText(tb testing.TB, db *sql.DB, q string) (s string) {
	tb.Helper()
	check(tb, db.QueryRow(q).Scan(&s))
	return s
}

// T-U-11: a row with ts before the cutoff has the three fields NULL, also a
// callback row with a record. A row at the cutoff or after it keeps them. The
// step writes no meta key. A run with a later cutoff clears a row that has a
// value again.
func TestTU11FieldClearBeforeTheCutoff(t *testing.T) {
	r, chunks := rollRig(t, newFieldClearStep(rollTDel, 30))
	cut := rollCutoff(30)
	for _, k := range []string{"callback", "request"} {
		for _, d := range []int64{-10_000, -1, 0, 1000} {
			addFull(t, r.db, k, 1, cut+d, 0)
		}
	}
	runOK(t, r)
	q := "SELECT group_concat(kind || ':' || (ts - " + strconv.FormatInt(cut, 10) + "), ' ') FROM (SELECT * FROM event WHERE " + rawCleared + " ORDER BY kind, ts)"
	if got, want := rawText(t, r.db, q), "callback:-10000 callback:-1 request:-10000 request:-1"; got != want || fmt.Sprint(*chunks) != "[4]" {
		t.Fatalf("cleared rows %q, chunks %v; want %q and [4]", got, *chunks, want)
	}
	if n := count(t, r.db, "SELECT count(*) FROM meta WHERE key LIKE 'retention%'"); n != 0 {
		t.Fatalf("the step wrote %d meta keys", n)
	}
	mustExec(t, r.db, "UPDATE event SET body_prefix = x'62' WHERE ts = ?", cut-1)
	later := rollTDel.Add(time.Hour)
	runAgain(t, r, newFieldClearStep(later, 30))
	if n := count(t, r.db, "SELECT count(*) FROM event WHERE "+rawFull); n != 0 {
		t.Fatalf("%d rows with a value after the run with a later cutoff, want 0", n)
	}
}

// T-U-11: the filter of the clear statement has three terms. A row with only
// one of the three fields is cleared and counted. A row with none is skipped,
// so the count is 3 and not 4.
func TestTU11FieldClearFilterHasThreeTerms(t *testing.T) {
	r, _ := rollRig(t, newFieldClearStep(rollTDel, 30))
	mustExec(t, r.db, "INSERT INTO event (ts, kind, body_prefix) VALUES (10, 'request', x'62')")
	mustExec(t, r.db, "INSERT INTO event (ts, kind, detail) VALUES (11, 'request', '{}')")
	mustExec(t, r.db, "INSERT INTO event (ts, kind, record, hash, leaf_index) VALUES (12, 'callback', x'7b7d', zeroblob(32), 1)")
	mustExec(t, r.db, "INSERT INTO event (ts, kind) VALUES (13, 'request')")
	var tl tally
	ctx := context.WithValue(context.Background(), tallyKey{}, &tl)
	tx, err := r.db.Begin()
	check(t, err)
	if _, err := newFieldClearStep(rollTDel, 30)(ctx, tx, chunkRows); err != nil {
		t.Fatal(err)
	}
	check(t, tx.Commit())
	if n := count(t, r.db, "SELECT count(*) FROM event WHERE "+rawFull); n != 0 || tl[memFields] != 3 {
		t.Fatalf("%d rows keep a value, %d rows counted; want 0 and 3", n, tl[memFields])
	}
}

// callTally is callWithin that also returns the rows that the fields member
// counted.
func callTally(t *testing.T, db *sql.DB, step retentionStep, limit int) (n, fields int) {
	t.Helper()
	var tl tally
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), tallyKey{}, &tl), 5*time.Second)
	defer cancel()
	tx, err := db.Begin()
	check(t, err)
	n, err = step(ctx, tx, limit)
	check(t, err)
	check(t, tx.Commit())
	return n, int(tl[memFields])
}

// T-U-11: 2 500 rows share one ts. With 2 other old rows, they go in chunks
// of 1 000, 1 000 and 502. The last call returns 502, below the limit, as no
// row is left.
func TestTU11FieldClearManyRowsWithOneTS(t *testing.T) {
	r, chunks := rollRig(t, newFieldClearStep(rollTDel, 30))
	cut := rollCutoff(30)
	addFull(t, r.db, "request", 2500, 5, 0)
	for _, ts := range []int64{0, cut - 1, cut} {
		addFull(t, r.db, "request", 1, ts, 0)
	}
	runOK(t, r)
	if n := count(t, r.db, "SELECT count(*) FROM event WHERE "+rawFull); n != 1 || fmt.Sprint(*chunks) != "[1000 1000 502]" {
		t.Fatalf("%d rows keep a value, chunks %v; want 1 and [1000 1000 502]", n, *chunks)
	}
}

// T-U-27: 5 rows before the cutoff and a limit of 4. The first call clears 4
// rows and counts 4. The second call clears the last row, and returns 1, below
// the limit. The third call returns 0. The fields count is the rows changed.
func TestTU27FieldClearCountAndOrder(t *testing.T) {
	db := migrated(t)
	addFull(t, db, "request", 5, 1, 1)
	step := newFieldClearStep(rollTDel, 30)
	for i, want := range []int{4, 1, 0} {
		if n, fields := callTally(t, db, step, 4); n != want || fields != want {
			t.Fatalf("call %d returned %d, fields %d; want %d", i+1, n, fields, want)
		}
	}
	if n := count(t, db, "SELECT count(*) FROM event WHERE "+rawFull); n != 0 {
		t.Fatalf("%d rows keep a value", n)
	}
}

// T-U-27: the step takes the largest id at its first call. After the first
// call, the test writes 2 rows before the cutoff. Both keep their fields. The
// next call returns 2, below the limit, so the step ends. A new step, as in the
// next run, clears them.
func TestTU27FieldClearChangesNoRowAboveTheFirstCallRowid(t *testing.T) {
	db := migrated(t)
	addFull(t, db, "request", 6, 1, 1)
	step := newFieldClearStep(rollTDel, 30)
	if n := callWithin(t, db, step, 4); n != 4 {
		t.Fatalf("first call returned %d, want 4", n)
	}
	addFull(t, db, "request", 2, 1, 0)
	for i, want := range []int{2, 0} {
		if n := callWithin(t, db, step, 4); n != want {
			t.Fatalf("call %d returned %d, want %d", i+2, n, want)
		}
	}
	if n := count(t, db, "SELECT count(*) FROM event WHERE id > 6 AND "+rawFull); n != 2 || count(t, db, "SELECT count(*) FROM event WHERE "+rawFull) != 2 {
		t.Fatalf("%d new rows keep a value, want 2 and no other row", n)
	}
	if n := callWithin(t, db, newFieldClearStep(rollTDel, 30), 4); n != 2 || count(t, db, "SELECT count(*) FROM event WHERE "+rawFull) != 0 {
		t.Fatalf("the new step changed %d rows, want 2 and no row with a value", n)
	}
}

// T-U-27: 5 000 cleared rows, then one row with a field. One call clears the
// row and returns 1: the cleared rows are not in the index.
func TestTU27FieldClearOneCallClearsTheRowAfterClearedRows(t *testing.T) {
	db := migrated(t)
	mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < 5000)
		INSERT INTO event (ts, kind) SELECT i, 'request' FROM c`)
	addFull(t, db, "request", 1, 6000, 0)
	if n, fields := callTally(t, db, newFieldClearStep(rollTDel, 30), 1000); n != 1 || fields != 1 || count(t, db, "SELECT count(*) FROM event WHERE "+rawFull) != 0 {
		t.Fatalf("one call returned %d, fields %d; want 1, 1 and no row with a field", n, fields)
	}
}

// T-U-27: the clear statement names INDEXED BY event_raw_ts and repeats its
// WHERE text. Its plan uses the index, with no SCAN and no temporary B-tree.
func TestTU27FieldClearUsesTheRawIndex(t *testing.T) {
	db := migrated(t)
	def := rawText(t, db, "SELECT sql FROM sqlite_master WHERE name = 'event_raw_ts'")
	where := def[strings.Index(def, " WHERE ")+len(" WHERE "):]
	q := clearPastSQL
	if !strings.Contains(q, "INDEXED BY event_raw_ts") || !strings.Contains(q, "("+where+")") {
		t.Fatalf("no INDEXED BY, or no WHERE text %q of the index: %s", where, q)
	}
	p := strings.Join(queryPlan(t, db, q, 1, 5, 1000), "\n")
	if !strings.Contains(p, "USING INDEX event_raw_ts (ts") || strings.Contains(p, "SCAN event") || strings.Contains(p, "TEMP B-TREE") {
		t.Fatalf("plan:\n%s", p)
	}
}

// T-U-11: the delete takes refused and beacon rows before the cutoff. A row at
// the cutoff stays, and so does each request and callback row. 1 500 refused
// and 1 000 beacon rows go in chunks of 1 000, 1 000 and 500.
func TestTU11RawDeleteRefusedAndBeacon(t *testing.T) {
	r, chunks := rollRig(t, newRawDeleteStep(rollTDel, 30))
	cut := rollCutoff(30)
	for _, k := range []string{"refused", "beacon", "request", "callback"} {
		for _, d := range []int64{-rawDay, -1, 0, rawDay} {
			addEvents(t, r.db, k, 1, cut+d, 0, nil, nil)
		}
	}
	runOK(t, r)
	q := "SELECT group_concat(kind || ':' || n, ' ') FROM (SELECT kind, count(*) n FROM event GROUP BY kind ORDER BY kind)"
	if got, want := rawText(t, r.db, q), "beacon:2 callback:4 refused:2 request:4"; got != want || fmt.Sprint(*chunks) != "[4]" {
		t.Fatalf("rows left %q, chunks %v; want %q and [4]", got, *chunks, want)
	}
	if n := count(t, r.db, "SELECT count(*) FROM event WHERE kind IN ('refused', 'beacon') AND ts < "+strconv.FormatInt(cut, 10)); n != 0 {
		t.Fatalf("%d old refused and beacon rows left", n)
	}
	r, chunks = rollRig(t, newRawDeleteStep(rollTDel, 30))
	addEvents(t, r.db, "refused", 1500, 1, 1, nil, nil)
	addEvents(t, r.db, "beacon", 1000, 1, 1, nil, nil)
	runOK(t, r)
	if r.events() != 0 || fmt.Sprint(*chunks) != "[1000 1000 500]" {
		t.Fatalf("%d rows left, chunks %v; want 0 and [1000 1000 500]", r.events(), *chunks)
	}
}

// T-U-11, T-S-34: a days value outside 1 to 30 and a zero time give a step that
// runs no statement. The run stops the writer, and no row changes.
func TestTU11RawStepsRefuseBadParameters(t *testing.T) {
	for _, c := range []struct {
		name        string
		tPriv, tDel time.Time
		days        int
	}{{"0 days", rollTDel, rollTDel, 0}, {"31 days", rollTDel, rollTDel, 31}, {"zero time", time.Time{}, time.Time{}, 30}, {"zero tDel", rollTDel, time.Time{}, 30}} {
		for i, mk := range []func(tPriv, tDel time.Time, days int) retentionStep{
			func(tPriv, _ time.Time, days int) retentionStep { return newFieldClearStep(tPriv, days) },
			func(_, tDel time.Time, days int) retentionStep { return newRawDeleteStep(tDel, days) },
			func(_, tDel time.Time, days int) retentionStep { return newMintStep(tDel, days, fixedS(tDel)) },
		} {
			// The field clear reads tPriv only. A zero tDel does not refuse it.
			if i == 0 && c.name == "zero tDel" {
				continue
			}
			t.Run(fmt.Sprint(c.name, " step ", i), func(t *testing.T) {
				r, chunks := rollRig(t, mk(c.tPriv, c.tDel, c.days))
				addFull(t, r.db, "refused", 1, 1, 0)
				mustExec(t, r.db, "INSERT INTO mint VALUES (x'01', 1, 1, 1, 's', 1)")
				stops(t, r)
				if r.events() != 1 || count(t, r.db, "SELECT count(*) FROM mint") != 1 || rowsChanged(*chunks) != 0 {
					t.Fatalf("rows changed %d; want no change", rowsChanged(*chunks))
				}
			})
		}
	}
}

// callWithin is call with a bound of 5 s. A step that loops for ever fails the
// test, as its statements return the error of the ended context.
func callWithin(t *testing.T, db *sql.DB, step retentionStep, limit int) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := db.Begin()
	check(t, err)
	n, err := step(ctx, tx, limit)
	check(t, err)
	check(t, tx.Commit())
	return n
}

// unitTime returns a time in the middle of the time unit u.
func unitTime(u int) time.Time {
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(u)*10*time.Minute + 5*time.Minute)
}

// addMintRow inserts a mint row of the set `set` with the counters first to
// first+9.
func addMintRow(t *testing.T, db *sql.DB, set byte, unit, first, issued int64) {
	t.Helper()
	mustExec(t, db, "INSERT INTO mint VALUES (?, ?, ?, 10, 's', ?)", []byte{set}, unit, first, issued)
}

// mintLeft returns the rows of mint as set/unit/first, in key order.
func mintLeft(t *testing.T, db *sql.DB) string {
	t.Helper()
	return rawText(t, db, `SELECT coalesce(group_concat(hex(set_id) || '/' || unit || '/' || first, ' '), '') FROM
		(SELECT * FROM mint ORDER BY set_id, unit, first)`)
}

// fixedS returns a clock function that always gives t.
func fixedS(t time.Time) func() (time.Time, error) {
	return func() (time.Time, error) { return t, nil }
}

// mintDays is the count of units in 30 days.
const mintDays = 30 * 24 * 6

// mintAt returns the mint step for 30 days. S is tStart at the start of the
// run, and S is tStart at the step.
func mintAt(tStart time.Time) retentionStep {
	return newMintStep(tStart, 30, fixedS(tStart))
}

// mintUnit returns the unit u modulo 2^20.
func mintUnit(u int) int64 { return int64(u) & (event.MintUnitLimit - 1) }

// unitsLeft returns the units of the mint rows that are left, in order.
func unitsLeft(t *testing.T, db *sql.DB) string {
	t.Helper()
	return rawText(t, db, "SELECT coalesce(group_concat(unit, ' '), '') FROM (SELECT DISTINCT unit FROM mint ORDER BY unit)")
}

// addUnitPairs inserts two mint rows in each of the units.
func addUnitPairs(t *testing.T, db *sql.DB, units ...int64) {
	t.Helper()
	for _, u := range units {
		addMintRow(t, db, 1, u, 0, 0)
		addMintRow(t, db, 1, u, 5, 0)
	}
}

// wantUnits returns the text of unitsLeft for the units, in order.
func wantUnits(units ...int64) string {
	slices.Sort(units)
	s := make([]string, len(units))
	for i, u := range units {
		s[i] = strconv.FormatInt(u, 10)
	}
	return strings.Join(s, " ")
}

// windowLeft puts two rows in each of the units. It runs the mint step. The S
// of the start is in unit start. The S of the step is in unit mint. It checks
// that each unit left has both rows. It returns the units left.
func windowLeft(t *testing.T, start, mint int, units []int64) string {
	t.Helper()
	db := migrated(t)
	addUnitPairs(t, db, units...)
	callWithin(t, db, newMintStep(unitTime(start), 30, fixedS(unitTime(mint))), chunkRows)
	got := unitsLeft(t, db)
	if rows, want := count(t, db, "SELECT count(*) FROM mint"), 2*len(strings.Fields(got)); rows != want {
		t.Fatalf("%d rows left, want %d: a unit lost a row", rows, want)
	}
	return got
}

// T-S-34: two rows of one unit cover one counter. A cutoff time between their
// issued_at deletes both or neither. With the cutoff in the unit of the rows,
// both stay. With the cutoff in the next unit, both go.
func TestTS34MintSplitUnitGoesTogether(t *testing.T) {
	const u = 400_000
	for _, c := range []struct {
		name string
		cut  int
		want string
	}{{"cutoff in the unit", u, "01/400000/500 01/400000/505"}, {"cutoff in the next unit", u + 1, ""}} {
		t.Run(c.name, func(t *testing.T) {
			db := migrated(t)
			cutTime := unitTime(c.cut)
			// The two rows are in unit u. In the first case, the cutoff is
			// between their issued_at.
			a, b := unitTime(u).Add(-time.Minute), unitTime(u).Add(time.Minute)
			if c.cut == u {
				a, b = cutTime.Add(-time.Second), cutTime.Add(time.Second)
			}
			if token.Unit(a) != u || token.Unit(b) != u || token.Unit(cutTime) != uint32(c.cut) {
				t.Fatal("the test times are not in the units that the test needs")
			}
			addMintRow(t, db, 1, u, 500, a.UnixMilli())
			addMintRow(t, db, 1, u, 505, b.UnixMilli())
			callWithin(t, db, mintAt(cutTime.Add(30*24*time.Hour)), chunkRows)
			if got := mintLeft(t, db); got != c.want {
				t.Fatalf("rows left %q, want %q", got, c.want)
			}
		})
	}
}

// T-S-34: the window holds the units from lo to hi, both ends included. Here lo
// is unit(S at the start - 30 d), and hi is unit(S at the step) + 6. A unit
// before lo goes. A unit after hi goes, also a unit far ahead. Each unit goes
// with both its rows.
func TestTS34MintWindowKeepsItsUnits(t *testing.T) {
	const u = 400_000
	lo, hi := u-mintDays, u+6
	for _, c := range []struct {
		name        string
		start, mint int
		units       []int64
		want        []int64
	}{
		{"S at the start", u, u, []int64{mintUnit(lo - 1), mintUnit(lo), mintUnit(hi), mintUnit(hi + 1), mintUnit(hi + 1000), 0},
			[]int64{mintUnit(lo), mintUnit(hi)}},
		{"S later at the step", u, u + 3, []int64{mintUnit(lo - 1), mintUnit(lo), mintUnit(hi + 3), mintUnit(hi + 4)},
			[]int64{mintUnit(lo), mintUnit(hi + 3)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got, want := windowLeft(t, c.start, c.mint, c.units), wantUnits(c.want...); got != want {
				t.Fatalf("units left %q, want %q", got, want)
			}
		})
	}
}

// T-S-34: the window works over the wrap of the unit at 2^20. In the first
// case, lo is near the top and hi is after 0. In the second case, hi is after
// the top and lo is below it. In the third case, hi is the last unit.
func TestTS34MintWindowAtTheWrap(t *testing.T) {
	const top = event.MintUnitLimit
	for _, c := range []struct {
		name  string
		start int
		units []int
		want  []int
	}{
		{"lo near the top", 2000, []int{top + 2000 - mintDays - 1, top + 2000 - mintDays, top - 1, 0, 2006, 2007, 500_000},
			[]int{top + 2000 - mintDays, top - 1, 0, 2006}},
		{"hi past the top", top - 3, []int{top - 3 - mintDays - 1, top - 3 - mintDays, top - 1, top, top + 3, top + 4, 500_000},
			[]int{top - 3 - mintDays, top - 1, 0, 3}},
		{"hi is the last unit", top - 7, []int{top - 7 - mintDays - 1, top - 7 - mintDays, top - 1, top, 500_000},
			[]int{top - 7 - mintDays, top - 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var units, want []int64
			for _, u := range c.units {
				units = append(units, mintUnit(u))
			}
			for _, u := range c.want {
				want = append(want, mintUnit(u))
			}
			if got := windowLeft(t, c.start, c.start, units); got != wantUnits(want...) {
				t.Fatalf("units left %q, want %q", got, wantUnits(want...))
			}
		})
	}
}

// T-S-34: with S at the true time, rows of the last day stay. A row of 31 days
// goes. A window can start 2^19 + 1 units before the rows. Then the rows are
// outside the window and go, also the row 2^19 units after lo. A row in the
// window stays. Units are modulo 2^20, but the window is 30 days.
func TestTS34MintWindowFarBeforeTheRows(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	db := migrated(t)
	for i, age := range []time.Duration{24 * time.Hour, 2 * time.Hour, 31 * 24 * time.Hour} {
		addMintRow(t, db, 1, int64(token.Unit(now.Add(-age))), int64(i), 0)
	}
	callWithin(t, db, mintAt(now), chunkRows)
	if n := count(t, db, "SELECT count(*) FROM mint"); n != 2 {
		t.Fatalf("%d rows left with S at the true time, want 2", n)
	}
	const rows, half = 800_000, event.MintUnitLimit / 2
	lo := rows - half - 1
	if got, want := windowLeft(t, lo+mintDays, lo+mintDays, []int64{rows - 1, rows, int64(lo + 10)}), wantUnits(int64(lo+10)); got != want {
		t.Fatalf("units left %q, want %q", got, want)
	}
}

// endedCtx returns a context that has ended.
func endedCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// stepRuns calls the step, in a transaction, with a context that has ended. A
// step that runs a statement returns the error of the context.
func stepRuns(t *testing.T, db *sql.DB, step retentionStep) (int, error) {
	t.Helper()
	tx, err := db.Begin()
	check(t, err)
	defer func() { check(t, tx.Rollback()) }()
	return step(endedCtx(), tx, chunkRows)
}

// T-S-34: a run that crosses a unit boundary keeps the units that the sensor
// mints. S is in unit u at the start and in unit u + 1 at the step. The step
// reads the clock at each call. It does not read the clock at its
// construction. Lo is from the S of the start, so the unit lo stays.
func TestTS34MintRunThatCrossesAUnitBoundary(t *testing.T) {
	const u = 400_000
	db := migrated(t)
	addUnitPairs(t, db, u-mintDays-1, u-mintDays, u, u+1, u+7, u+8)
	var calls int
	step := newMintStep(unitTime(u), 30, func() (time.Time, error) {
		calls++
		return unitTime(u + 1), nil
	})
	if calls != 0 {
		t.Fatalf("%d clock reads at construction, want 0", calls)
	}
	callWithin(t, db, step, chunkRows)
	callWithin(t, db, step, chunkRows)
	if got, want := unitsLeft(t, db), wantUnits(u-mintDays, u, u+1, u+7); got != want || calls != 2 {
		t.Fatalf("units left %q, %d clock reads; want %q and 2", got, calls, want)
	}
}

// T-S-34: the step reads S at each call. After the first call, S moves 7
// units, 1 d or 20 d on. The sensor then stores rows in a later set_id. The
// rows of the unit of S and of the unit + 6 stay. The row of the unit + 7 goes.
// Then the clock steps back. The end of the window does not go back. A row at
// the later unit of S + 6 thus stays. An error of the clock at a later call is
// the error of that call, and no row goes.
func TestTS34MintReadsSAtEachCall(t *testing.T) {
	const u = 400_000
	for _, adv := range []int{7, 144, 2880} {
		t.Run(fmt.Sprint(adv, " units later"), func(t *testing.T) {
			db := migrated(t)
			addMintRow(t, db, 1, u-mintDays-1, 0, 0)
			addMintRow(t, db, 1, u-mintDays-2, 0, 0)
			now := unitTime(u)
			step := newMintStep(unitTime(u), 30, func() (time.Time, error) { return now, nil })
			if n := callWithin(t, db, step, 1); n != 1 {
				t.Fatalf("first call returned %d, want 1", n)
			}
			now = unitTime(u + adv)
			for _, d := range []int{0, 6, 7} {
				addMintRow(t, db, 2, int64(u+adv+d), 0, 0)
			}
			callWithin(t, db, step, chunkRows)
			want := fmt.Sprintf("02/%d/0 02/%d/0", u+adv, u+adv+6)
			if got := mintLeft(t, db); got != want {
				t.Fatalf("rows left %q, want %q", got, want)
			}
		})
	}
	// S moves two times, each time by more than 6 units. The rows that the
	// sensor stores at the unit of the last S and at the unit + 6 stay.
	t.Run("clock moves two times", func(t *testing.T) {
		db := migrated(t)
		for i := int64(1); i <= 3; i++ {
			addMintRow(t, db, 1, u-mintDays-i, 0, 0)
		}
		now := unitTime(u)
		step := newMintStep(unitTime(u), 30, func() (time.Time, error) { return now, nil })
		callWithin(t, db, step, 1)
		now = unitTime(u + 10)
		callWithin(t, db, step, 1)
		now = unitTime(u + 20)
		for _, d := range []int64{20, 26, 27} {
			addMintRow(t, db, 2, u+d, 0, 0)
		}
		callWithin(t, db, step, chunkRows)
		want := fmt.Sprintf("02/%d/0 02/%d/0", u+20, u+26)
		if got := mintLeft(t, db); got != want {
			t.Fatalf("rows left %q, want %q", got, want)
		}
	})
	t.Run("clock steps back", func(t *testing.T) {
		db := migrated(t)
		now := unitTime(u + 144)
		step := newMintStep(unitTime(u), 30, func() (time.Time, error) { return now, nil })
		callWithin(t, db, step, chunkRows)
		addMintRow(t, db, 2, u+144+6, 0, 0)
		addMintRow(t, db, 2, u+144+7, 0, 0)
		now = unitTime(u)
		callWithin(t, db, step, chunkRows)
		if got, want := mintLeft(t, db), fmt.Sprintf("02/%d/0", u+144+6); got != want {
			t.Fatalf("rows left %q, want %q", got, want)
		}
	})
	t.Run("clock error at a later call", func(t *testing.T) {
		db := migrated(t)
		addUnitPairs(t, db, u-mintDays-1, u-mintDays-2)
		bad := errors.New("no clock")
		var fail bool
		step := newMintStep(unitTime(u), 30, func() (time.Time, error) {
			if fail {
				return time.Time{}, bad
			}
			return unitTime(u), nil
		})
		callWithin(t, db, step, 2)
		fail = true
		tx, err := db.Begin()
		check(t, err)
		n, err := step(context.Background(), tx, chunkRows)
		check(t, tx.Rollback())
		if n != 0 || !errors.Is(err, bad) {
			t.Fatalf("step returned %d, %v; want 0 and the clock error", n, err)
		}
		if n := count(t, db, "SELECT count(*) FROM mint"); n != 2 {
			t.Fatalf("%d rows left, want 2", n)
		}
	})
}

// T-S-34: a run of the writer, with the S of its clock. The sensor stores rows
// between two chunks of the mint step, and S moves 100 min, 10 units. The step
// uses the new S. The rows at the unit of S and at the unit + 6 stay. The row
// at the unit + 7 goes. A step with the S of the run start deletes them. This
// test also fails when the run gives the step a clock with the S of the run
// start. The run must give the step the clock of the writer.
func TestTS34MintRunKeepsRowsStoredBetweenChunks(t *testing.T) {
	start := token.Epoch().Add(500_000 * 10 * time.Minute)
	k := sSchedule(t, start, time.UTC)
	u := int64(token.Unit(start))
	addMintRows(t, k.r.db, 1, u-mintDays-1, chunkRows)
	addMintRows(t, k.r.db, 1, u-mintDays-2, chunkRows)
	addMintRow(t, k.r.db, 3, u, 0, 0)
	var calls int
	serve := serveWithRun(k.r)
	k.s.run = func(ctx context.Context, steps []retentionStep) error {
		// The mint step is the 11th step, before the mark step.
		mint := steps[10]
		steps[10] = func(c context.Context, tx *sql.Tx, limit int) (int, error) {
			if calls++; calls == 2 {
				k.f.at(100 * time.Minute)
				for _, unit := range []int64{u + 10, u + 16, u + 17} {
					if _, err := tx.ExecContext(c, "INSERT INTO mint VALUES (x'02', ?, 0, 10, 's', 0)", unit); err != nil {
						return 0, err
					}
				}
			}
			return mint(c, tx, limit)
		}
		return serve(ctx, steps)
	}
	k.s.runOnce(context.Background())
	want := fmt.Sprintf("02/%d/0 02/%d/0 03/%d/0", u+10, u+16, u)
	if got := mintLeft(t, k.r.db); got != want || calls != 3 {
		t.Fatalf("rows left %q after %d calls, want %q after 3", got, calls, want)
	}
}

// T-S-34: a clock error at the mint step of a run stops the writer. The error
// of the run is the fixed database error of the writer. No row goes.
func TestTS34MintClockErrorStopsTheWriter(t *testing.T) {
	const u = 400_000
	r, _ := rollRig(t, newMintStep(unitTime(u), 30, func() (time.Time, error) {
		return time.Time{}, errors.New("no clock")
	}))
	addUnitPairs(t, r.db, u-mintDays-1, u)
	err := r.runDirect()
	if err == nil || err.Error() != "store: writer database write failed" || r.w.Healthy() {
		t.Fatalf("run error %v, healthy %v; want the writer database error and a stopped writer", err, r.w.Healthy())
	}
	if got, want := unitsLeft(t, r.db), wantUnits(u-mintDays-1, u); got != want {
		t.Fatalf("units left %q, want %q", got, want)
	}
}

// T-S-34: the ranges that are outside the window are in ascending unit number.
// In the wrap case, the range from 0 is first. The step with a limit of 2 then
// deletes unit 0 before unit 2^20 - 1.
func TestTS34MintOutsideRangesAreAscending(t *testing.T) {
	const top = event.MintUnitLimit
	for _, c := range []struct {
		name   string
		lo, hi uint32
		want   [][2]int64
	}{
		{"window inside", 100, 200, [][2]int64{{0, 99}, {201, top - 1}}},
		{"window over the wrap", top - 10, 5, [][2]int64{{6, top - 11}}},
		{"window at the start", 0, 5, [][2]int64{{6, top - 1}}},
	} {
		if got := mintOutside(c.lo, c.hi); !slices.Equal(got, c.want) {
			t.Errorf("%s: ranges %v, want %v", c.name, got, c.want)
		}
	}
	const u = 400_000
	db := migrated(t)
	addUnitPairs(t, db, top-1, 0)
	step := newMintStep(unitTime(u), 30, fixedS(unitTime(u)))
	if n := callWithin(t, db, step, 2); n != 2 {
		t.Fatalf("first call returned %d, want 2", n)
	}
	if got, want := unitsLeft(t, db), wantUnits(top-1); got != want {
		t.Fatalf("units left %q, want %q", got, want)
	}
}

// T-S-34: S at the start is before the token epoch. The step runs no statement
// and does not read the clock. The clock gives a later time. The step still
// deletes no row. A row that is outside any window stays. With S at the
// epoch, the rows outside the window go.
func TestTS34MintBeforeTheEpochDeletesNothing(t *testing.T) {
	later := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		start time.Time
	}{
		{"1970", time.Unix(0, 0)},
		{"2015", time.Date(2015, 2, 10, 0, 0, 0, 0, time.UTC)},
		{"last ms before the epoch", token.Epoch().Add(-time.Millisecond)},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := migrated(t)
			addUnitPairs(t, db, 5, 100, 500_000, event.MintUnitLimit-mintDays-1)
			var calls int
			step := newMintStep(c.start, 30, func() (time.Time, error) { calls++; return later, nil })
			if n, err := stepRuns(t, db, step); n != 0 || err != nil {
				t.Fatalf("step returned %d, %v; want 0 and no error", n, err)
			}
			if got, want := count(t, db, "SELECT count(*) FROM mint"), 8; got != want || calls != 0 {
				t.Fatalf("%d rows left, %d clock reads; want %d and 0", got, calls, want)
			}
		})
	}
	t.Run("at the epoch", func(t *testing.T) {
		db := migrated(t)
		const top = event.MintUnitLimit
		addUnitPairs(t, db, 5, 6, 7, 100, 500_000, top-1, top-mintDays, top-mintDays-1)
		callWithin(t, db, mintAt(token.Epoch()), chunkRows)
		if got, want := unitsLeft(t, db), wantUnits(5, 6, top-1, top-mintDays); got != want {
			t.Fatalf("units left %q, want %q", got, want)
		}
	})
}

// T-S-34: the clock can give a time before the S of the start. A writer with no
// clock can step back. The end of the window then comes from the S of the
// start. A window of all units deletes nothing and runs no statement. A window
// of all units but one deletes the one unit. An error of the clock is the error
// of the call, and no row goes.
func TestTS34MintClockEdges(t *testing.T) {
	const u = 400_000
	start := unitTime(u)
	t.Run("clock before the start", func(t *testing.T) {
		db := migrated(t)
		addUnitPairs(t, db, u, u+6, u+7)
		callWithin(t, db, newMintStep(start, 30, fixedS(start.Add(-24*time.Hour))), chunkRows)
		if got, want := unitsLeft(t, db), wantUnits(u, u+6); got != want {
			t.Fatalf("units left %q, want %q", got, want)
		}
	})
	// The start is on a unit boundary, so the window is exact.
	boundary := start.Add(-5 * time.Minute)
	from := boundary.Add(-30 * 24 * time.Hour)
	lo := int64(token.Unit(from))
	t.Run("window of all units", func(t *testing.T) {
		// The second S is 5000 units after the first edge. The window goes once
		// round all units and 5000 units more.
		for _, late := range []time.Duration{0, 5000 * 10 * time.Minute} {
			db := migrated(t)
			addUnitPairs(t, db, 1, lo-1, lo, 500_000)
			step := newMintStep(boundary, 30, fixedS(from.Add(mintAll+late)))
			if n, err := stepRuns(t, db, step); n != 0 || err != nil {
				t.Fatalf("step returned %d, %v; want 0 and no error", n, err)
			}
			if n := count(t, db, "SELECT count(*) FROM mint"); n != 8 {
				t.Fatalf("%d rows left, want 8", n)
			}
		}
	})
	// The latest S is after the window start by mintAll to mintAll + raw days.
	// It is less than mintAll after tStart. The step still sees the window of
	// all units. The young rows stay, and the step runs no statement.
	t.Run("window of all units, S less than mintAll after the start", func(t *testing.T) {
		const mask = event.MintUnitLimit - 1
		for _, late := range []time.Duration{time.Millisecond, 10 * time.Minute, 1000 * 10 * time.Minute, 30*24*time.Hour - time.Millisecond} {
			db := migrated(t)
			tMint := from.Add(mintAll + late)
			if tMint.Sub(boundary) >= mintAll {
				t.Fatalf("late %v: S is mintAll or more after the start", late)
			}
			uMint := int64(token.Unit(tMint))
			addUnitPairs(t, db, (uMint-mintDays)&mask, uMint&mask, (uMint+6)&mask)
			before := count(t, db, "SELECT count(*) FROM mint")
			step := newMintStep(boundary, 30, fixedS(tMint))
			if n, err := stepRuns(t, db, step); n != 0 || err != nil {
				t.Fatalf("late %v: step returned %d, %v; want 0 and no error", late, n, err)
			}
			if n := count(t, db, "SELECT count(*) FROM mint"); n != before {
				t.Fatalf("late %v: %d rows left, want %d", late, n, before)
			}
		}
	})
	t.Run("window of all units but one", func(t *testing.T) {
		db := migrated(t)
		addUnitPairs(t, db, lo-2, lo-1, lo)
		callWithin(t, db, newMintStep(boundary, 30, fixedS(from.Add(mintAll-time.Millisecond))), chunkRows)
		if got, want := unitsLeft(t, db), wantUnits(lo-2, lo); got != want {
			t.Fatalf("units left %q, want %q", got, want)
		}
	})
	t.Run("clock error", func(t *testing.T) {
		db := migrated(t)
		addUnitPairs(t, db, 5, u)
		bad := errors.New("no clock")
		tx, err := db.Begin()
		check(t, err)
		n, err := newMintStep(start, 30, func() (time.Time, error) { return time.Time{}, bad })(context.Background(), tx, chunkRows)
		check(t, tx.Rollback())
		if n != 0 || !errors.Is(err, bad) {
			t.Fatalf("step returned %d, %v; want 0 and the clock error", n, err)
		}
		if n := count(t, db, "SELECT count(*) FROM mint"); n != 4 {
			t.Fatalf("%d rows left, want 4", n)
		}
	})
}

// T-S-34: a run that ends early, after the first chunk, leaves each unit of at
// most 1 000 rows whole. Five units of 400 rows are outside the window. The
// first chunk deletes two. The third does not fit, and it stays with its 400
// rows. The context ends at the second chunk, so the run ends with an error.
func TestTS34MintEarlyEndLeavesUnitsWhole(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner := newMintStep(unitTime(4420), 30, fixedS(unitTime(4420)))
	var calls int
	r, _ := rollRig(t, func(c context.Context, tx *sql.Tx, limit int) (int, error) {
		if calls++; calls == 2 {
			cancel()
			return 0, ctx.Err()
		}
		return inner(c, tx, limit)
	})
	for u := int64(1); u <= 5; u++ {
		addMintRows(t, r.db, 1, u, 400)
	}
	rq := retentionRequest{reply: make(chan error, 1), gone: ctx.Done()}
	r.w.serveRetention(ctx, r.tick, nil, rq)
	if err := <-rq.reply; err == nil {
		t.Fatal("the run ended with no error, want an early end")
	}
	got := rawText(t, r.db, "SELECT coalesce(group_concat(unit || ':' || n, ' '), '') FROM (SELECT unit, count(*) AS n FROM mint GROUP BY unit ORDER BY unit)")
	if want := "3:400 4:400 5:400"; got != want || calls != 2 {
		t.Fatalf("units left %q after %d calls, want %q after 2", got, calls, want)
	}
}

// T-S-34: four set_ids, one of them with no row to delete, and a limit of 4.
// The position crosses set_ids and chunks. The window is units 3 to 4329. Sets
// 1, 2 and 4 have rows in both unit ranges outside it. Set 3 has rows inside
// it only. The calls return the rows that they deleted.
func TestTS34MintPositionCrossesSetsAndChunks(t *testing.T) {
	db := migrated(t)
	for set := byte(1); set <= 4; set++ {
		for _, u := range []int64{3, 4} {
			addMintRow(t, db, set, u, u, 0)
		}
		if set == 3 {
			continue
		}
		for _, u := range []int64{event.MintUnitLimit - 3, event.MintUnitLimit - 2, event.MintUnitLimit - 1, 0, 1} {
			addMintRow(t, db, set, u, u, 0)
		}
	}
	step, total := mintAt(unitTime(3+mintDays)), 0
	for n := 4; n == 4; {
		n = callWithin(t, db, step, 4)
		total += n
	}
	if want := "01/3/3 01/4/4 02/3/3 02/4/4 03/3/3 03/4/4 04/3/3 04/4/4"; mintLeft(t, db) != want || total != 15 {
		t.Fatalf("rows left %q, %d deleted; want %q and 15", mintLeft(t, db), total, want)
	}
}

// T-S-34: the statements of the mint step use the primary key.
func TestTS34MintStatementsUsePrimaryKey(t *testing.T) {
	db := migrated(t)
	for _, c := range []struct {
		q    string
		args []any
	}{{mintNextSQL, []any{""}}, {mintUnitSQL, []any{[]byte{1}, 0, 5}}, {mintCountSQL, []any{[]byte{1}, 5, 1000}},
		{mintDropSQL, []any{[]byte{1}, 5}}, {mintDeleteSQL, []any{[]byte{1}, 5, 1000}}} {
		if plan := strings.Join(queryPlan(t, db, c.q, c.args...), "\n"); !strings.Contains(plan, "PRIMARY KEY") || strings.Contains(plan, "SCAN mint") {
			t.Errorf("plan of %q:\n%s", c.q, plan)
		}
	}
}

// T-U-11, T-S-34: the run of the writer takes the three steps, and each step
// gets the one time S. Each step in the run gets S. A raw row 1 min before
// the cutoff of 30 d is gone. A raw row 1 min after it stays with its fields.
// A callback row 1 min before it keeps its row and loses its fields. The
// roll-up step counts the request row before the cutoff and keeps the one
// after it. The day step counts the callback of the done day 2027-01-10, and
// not those of 2027-01-11. A session row 1 min before the 7 d cutoff loses its
// address. The mint step keeps the units up to unit(S) + 6. A unit after that
// goes. The mint rows are 12 h from their cutoff. So a step with S 24 h off
// gives another result.
func TestTU11RunStepsRunsTheRawSteps(t *testing.T) {
	s := rollTDel
	cut, half, near := rollCutoff(30), rawDay/2, int64(time.Minute/time.Millisecond)
	// The three callback rows have a leaf in a real log, so the writer starts.
	r := evidenceRig(t, []string{"callback", "callback", "callback"}, []int64{cut - near, cut + near, cut - rawDay})
	mustExec(t, r.db, "UPDATE event SET body_prefix = x'62', detail = '{}'")
	oldUnit, youngUnit := int64(token.Unit(time.UnixMilli(cut-half))), int64(token.Unit(time.UnixMilli(cut+half)))
	for _, k := range []string{"refused", "beacon"} {
		addFull(t, r.db, k, 1, cut-near, 0)
		addFull(t, r.db, k, 1, cut+near, 0)
	}
	addEvents(t, r.db, "request", 1, cut-near, 0, nil, "v")
	addEvents(t, r.db, "request", 1, cut+near, 0, nil, "v")
	cutIP := rollCutoff(7)
	for i, at := range []int64{cutIP - near, cutIP + near} {
		mustExec(t, r.db, "INSERT INTO session (id, first_seen, last_seen, ip, ip_hmac, band) VALUES (?, ?, ?, 'a', 'h', 'human')",
			fmt.Sprint("ip", i), at, s.UnixMilli())
	}
	addMintRow(t, r.db, 1, oldUnit, 1, 0)
	addMintRow(t, r.db, 1, youngUnit, 2, 0)
	nowUnit := int64(token.Unit(s))
	addMintRow(t, r.db, 1, nowUnit+6, 3, 0)
	addMintRow(t, r.db, 1, nowUnit+7, 4, 0)
	// The trigger notes each row that an UPDATE changes. The delete runs before
	// the clear, so the clear never writes the two old rows of the raw kinds.
	mustExec(t, r.db, "CREATE TABLE touched (id INTEGER)")
	mustExec(t, r.db, "CREATE TRIGGER note AFTER UPDATE ON event BEGIN INSERT INTO touched VALUES (old.id); END")
	if err := runWith(t, r, runSteps(s, 7, 30, 90)); err != nil {
		t.Fatal(err)
	}
	q := "SELECT group_concat(kind || ':' || (ts - " + strconv.FormatInt(cut, 10) + ") || ':' || (" + rawCleared + "), ' ') FROM (SELECT * FROM event WHERE kind <> 'request' ORDER BY kind, ts)"
	if got, want := rawText(t, r.db, q), fmt.Sprintf("beacon:%d:0 callback:%d:1 callback:%d:1 callback:%d:0 refused:%d:0", near, -rawDay, -near, near, near); got != want {
		t.Fatalf("rows left %q, want %q", got, want)
	}
	if got, want := rawText(t, r.db, "SELECT count(*) || ' ' || min(ts - "+strconv.FormatInt(cut, 10)+") FROM event WHERE kind = 'request'"), fmt.Sprint("1 ", near); got != want {
		t.Fatalf("request rows left %q, want %q", got, want)
	}
	if got, want := aggregates(t, r.db), "2027-01-10||human||0|0|1 ; 2027-01-11|v|human||0|1|0"; got != want {
		t.Fatalf("aggregate_day rows %q, want %q", got, want)
	}
	if got, want := metaValue(t, r.db, rollupDoneKey), "2027-01-10"; got != want {
		t.Fatalf("%s %s, want %s", rollupDoneKey, got, want)
	}
	if got, want := rawText(t, r.db, "SELECT group_concat(id, ' ') FROM session WHERE ip IS NOT NULL"), "ip1"; got != want {
		t.Fatalf("sessions with an address %q, want %q", got, want)
	}
	if got, want := metaValue(t, r.db, retentionLastKey), fmt.Sprint(s.UnixMilli()); got != want {
		t.Fatalf("retention_last %s, want %s", got, want)
	}
	if got, want := mintLeft(t, r.db), fmt.Sprintf("01/%d/2 01/%d/3", youngUnit, nowUnit+6); got != want {
		t.Fatalf("mint rows left %q, want %q", got, want)
	}
	if n := count(t, r.db, "SELECT count(*) FROM touched"); n != 2 {
		t.Fatalf("the clear wrote %d rows, want the 2 old callback rows", n)
	}
}

// addMintRows inserts n rows of the unit with first = 0 to n-1.
func addMintRows(t *testing.T, db *sql.DB, set byte, unit int64, n int) {
	t.Helper()
	mustExec(t, db, `WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM c WHERE i < ?)
		INSERT INTO mint SELECT ?, ?, i, 1, 's', 0 FROM c`, n-1, []byte{set}, unit)
}

// mintStepAfter returns the mint step with a window of units 100 to 4426, which
// is after all test units.
func mintStepAfter() retentionStep {
	return mintAt(unitTime(100 + mintDays))
}

// T-S-34: a unit that does not fit in the rest of a chunk is not split. Unit 5
// has 999 rows and unit 6 has 2 rows that cover one counter. The first call
// deletes unit 5, and it keeps both rows of unit 6. The next call deletes both.
func TestTS34MintUnitIsNotSplitByAChunk(t *testing.T) {
	db := migrated(t)
	addMintRows(t, db, 1, 5, 999)
	addMintRow(t, db, 1, 6, 500, 0)
	addMintRow(t, db, 1, 6, 505, 0)
	step := mintStepAfter()
	if n := callWithin(t, db, step, 1000); n != 1000 || mintLeft(t, db) != "01/6/500 01/6/505" {
		t.Fatalf("first call returned %d, %d rows left", n, count(t, db, "SELECT count(*) FROM mint"))
	}
	if n := callWithin(t, db, step, 1000); n != 2 || mintLeft(t, db) != "" {
		t.Fatalf("second call returned %d, rows left %q", n, mintLeft(t, db))
	}
}

// T-S-34: with a limit below a full chunk, a unit that does not fit stays. The
// call deletes no row and returns its limit.
func TestTS34MintUnitThatDoesNotFitStaysInASmallChunk(t *testing.T) {
	db := migrated(t)
	addMintRows(t, db, 1, 5, 999)
	if n := callWithin(t, db, mintStepAfter(), 998); n != 998 || count(t, db, "SELECT count(*) FROM mint") != 999 {
		t.Fatalf("returned %d, %d rows left; want 998 and 999", n, count(t, db, "SELECT count(*) FROM mint"))
	}
}

// T-S-34: a unit with more rows than one chunk is the only unit that splits. A
// full chunk deletes 1 000 rows in the order of the primary key, then 1 row.
func TestTS34MintUnitOfMoreThanAChunkSplits(t *testing.T) {
	db := migrated(t)
	addMintRows(t, db, 1, 5, 1001)
	step := mintStepAfter()
	if n := callWithin(t, db, step, 1000); n != 1000 || count(t, db, "SELECT count(*) FROM mint") != 1 ||
		mintLeft(t, db) != "01/5/1000" {
		t.Fatalf("first call returned %d, %d rows left", n, count(t, db, "SELECT count(*) FROM mint"))
	}
	if n := callWithin(t, db, step, 1000); n != 1 || mintLeft(t, db) != "" {
		t.Fatalf("second call returned %d, rows left %q", n, mintLeft(t, db))
	}
}

// T-S-34: the oldest unit goes first. With a limit of 1, unit 5 goes and unit 6
// stays.
func TestTS34MintOldestUnitGoesFirst(t *testing.T) {
	db := migrated(t)
	addMintRow(t, db, 1, 6, 6, 0)
	addMintRow(t, db, 1, 5, 5, 0)
	if n := callWithin(t, db, mintStepAfter(), 1); n != 1 || mintLeft(t, db) != "01/6/6" {
		t.Fatalf("returned %d, rows left %q", n, mintLeft(t, db))
	}
}

// T-U-11: ids that are not in ts order. Each row has a higher id and a lower
// ts than the row before. The first call clears the 1 000 rows with the lowest
// ts. The second call clears the rest.
func TestTU11FieldClearTakesRowsInTSOrder(t *testing.T) {
	db := migrated(t)
	addFull(t, db, "request", 1500, 2000, -1)
	step := newFieldClearStep(rollTDel, 30)
	if n := callWithin(t, db, step, 1000); n != 1000 ||
		count(t, db, "SELECT count(*) FROM event WHERE "+rawCleared+" AND ts <= 1500") != 1000 ||
		count(t, db, "SELECT count(*) FROM event WHERE "+rawCleared) != 1000 {
		t.Fatalf("first call returned %d, %d rows cleared", n, count(t, db, "SELECT count(*) FROM event WHERE "+rawCleared))
	}
	if n := callWithin(t, db, step, 1000); n != 500 || count(t, db, "SELECT count(*) FROM event WHERE "+rawFull) != 0 {
		t.Fatalf("second call returned %d, %d rows keep a value", n, count(t, db, "SELECT count(*) FROM event WHERE "+rawFull))
	}
}
